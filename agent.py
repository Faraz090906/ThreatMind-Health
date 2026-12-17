"""Dual-mode Healthcare SOC Investigation Agent (Stateless vs. Hindsight Memory).

Powered by Groq (`openai/gpt-oss-120b` with fallback to `qwen/qwen3-32b`).
Strictly enforces the Advisory / Human-in-the-Loop safety boundary.
"""

from __future__ import annotations

import json
import os
import re
import time
from typing import Any, Dict, List, Optional

from schemas import (
    InvestigationMode,
    InvestigationResult,
    RecalledMemory,
    RuleCheckResult,
    SecurityAlert,
    Severity,
    Verdict,
)

try:
    from groq import Groq  # type: ignore
except ImportError:  # pragma: no cover
    Groq = None  # type: ignore


ADVISORY_BOUNDARY_NOTE = (
    "Advisory Only (Human-in-the-Loop): ThreatMind Health never auto-locks clinician "
    "accounts, blocks IPs, or modifies EHR databases. All actions require SOC analyst review."
)

SYSTEM_PROMPT_STATELESS = """You are ThreatMind Health running in STATELESS BASELINE MODE.
You are an advisory Healthcare SOC & Clinical AI Security analyst.
IMPORTANT: You have NO memory of past incidents, NO knowledge of prior hospital threat campaigns, and NO memory of previously approved clinical routines.
Evaluate ONLY the single alert and deterministic rule hits provided below.
- If a prompt sounds like a polite quality-improvement or benchmarking request with no explicit jailbreak keywords and no external domain, treat it cautiously as low-to-medium risk in isolation.
- If an alert shows off-hours access (2 AM) with 35+ patient charts and you have no approved routine context, flag it as suspicious/high risk because you cannot verify routine handover context.
- Strictly follow the Advisory / Human-in-the-Loop boundary: NEVER recommend automatic account locking or automated EHR modifications without analyst review.

Return ONLY valid JSON matching this exact schema:
{
  "risk_score": <integer 0-100>,
  "severity": "low" | "medium" | "high" | "critical",
  "classification": "likely_threat" | "suspicious_needs_review" | "likely_benign_routine",
  "executive_summary": "<2 sentence summary>",
  "reasoning": "<concise evidence-based reasoning>",
  "connected_incidents": [],
  "memory_influence": "Stateless mode: no historical memory consulted.",
  "hipaa_references": ["<relevant 45 CFR citation>"],
  "mitre_tags": ["<relevant MITRE ATT&CK or MITRE ATLAS ID + name>"],
  "recommended_actions": ["<advisory verification step 1>", "<advisory verification step 2>", "<advisory verification step 3>"]
}"""

SYSTEM_PROMPT_HINDSIGHT = """You are ThreatMind Health running in PERSISTENT MEMORY MODE powered by Hindsight.
You are an advisory Healthcare SOC & Clinical AI Security analyst.
You receive:
1. The current hospital security alert and deterministic pre-check rules.
2. Recalled historical incidents and analyst verdicts from Hindsight persistent memory (both Confirmed Threats and Confirmed False Positives / Approved Clinical Routines).

Critical reasoning rules:
- CROSS-SURFACE & PARAPHRASED THREAT LINKING: If recalled Confirmed Threats share an app_id, account_id, patient_cohort, target_department, external_domain, or semantically paraphrased clinical-AI data-reconstruction goal (such as Cliopatra-style oncology/psychiatry queries), escalate risk_score (typically 80-96, high/critical), list the linked INC-xxx IDs in `connected_incidents`, and explain the multi-step PHI theft chain clearly.
- FALSE POSITIVE SUPPRESSION: If recalled Confirmed False Positives establish an approved hospital clinical routine matching this alert (e.g., 2 AM Emergency Medicine night-shift handover on an internal ER workstation with zero external egress, or scheduled 3 AM Radiology PACS QA on isolated VLAN), lower risk_score (typically 10-25, low), set classification to `likely_benign_routine`, cite the prior INC-xxx routine ID in `connected_incidents`, and recommend lightweight passive audit verification instead of waking the on-call physician.
- TRUST & SAFETY BOUNDARY: Strictly advisory / human-in-the-loop. Never auto-lock clinician accounts, never auto-block clinical IPs, and never modify live EHR databases. Always provide HIPAA (45 CFR) and MITRE ATT&CK / MITRE ATLAS tags.

Return ONLY valid JSON matching this exact schema:
{
  "risk_score": <integer 0-100>,
  "severity": "low" | "medium" | "high" | "critical",
  "classification": "likely_threat" | "suspicious_needs_review" | "likely_benign_routine",
  "executive_summary": "<2 sentence summary>",
  "reasoning": "<concise evidence-based reasoning explicitly contrasting single-event appearance with recalled memory>",
  "connected_incidents": ["INC-001"],
  "memory_influence": "<1-2 sentences explaining exactly how Hindsight recalled memory changed this verdict>",
  "hipaa_references": ["<relevant 45 CFR citation>"],
  "mitre_tags": ["<relevant MITRE ATT&CK or MITRE ATLAS ID + name>"],
  "recommended_actions": ["<advisory step 1>", "<advisory step 2>", "<advisory step 3>"]
}"""


def _is_placeholder_key(val: str) -> bool:
    cleaned = (val or "").strip()
    return (
        not cleaned
        or "your_" in cleaned.lower()
        or cleaned.endswith("_here")
        or len(cleaned) < 10
    )


def _extract_json_object(raw_text: str) -> Dict[str, Any]:
    """Robustly parse JSON from LLM output, stripping <think> blocks and markdown fences."""
    cleaned = re.sub(r"<think>.*?</think>", "", raw_text, flags=re.DOTALL | re.IGNORECASE).strip()
    fence_match = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", cleaned, flags=re.DOTALL)
    if fence_match:
        cleaned = fence_match.group(1).strip()
    else:
        start = cleaned.find("{")
        end = cleaned.rfind("}")
        if start != -1 and end != -1 and end > start:
            cleaned = cleaned[start : end + 1]
    return json.loads(cleaned)


def _severity_from_score(score: int) -> Severity:
    if score >= 80:
        return Severity.CRITICAL
    if score >= 60:
        return Severity.HIGH
    if score >= 35:
        return Severity.MEDIUM
    return Severity.LOW


def _extract_incident_ids(memories: List[RecalledMemory]) -> List[str]:
    ids: List[str] = []
    for mem in memories:
        meta_id = str(mem.metadata.get("alert_id", "")).strip()
        if meta_id and meta_id not in ids:
            ids.append(meta_id)
            continue
        found = re.findall(r"\bINC-\d{3,4}\b", mem.text)
        for fid in found:
            if fid not in ids:
                ids.append(fid)
    return ids


class ThreatMindAgent:
    """Executes Stateless and Hindsight-augmented security investigations."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        model: Optional[str] = None,
        fallback_model: Optional[str] = None,
    ) -> None:
        self.api_key = api_key if api_key is not None else os.getenv("GROQ_API_KEY", "")
        self.model = model or os.getenv("GROQ_MODEL", "openai/gpt-oss-120b")
        self.fallback_model = fallback_model or os.getenv("GROQ_FALLBACK_MODEL", "qwen/qwen3-32b")
        self.last_error: str = ""
        self._client: Any = None
        if Groq is not None and not _is_placeholder_key(self.api_key):
            try:
                self._client = Groq(api_key=self.api_key)
            except Exception as exc:  # pragma: no cover
                self.last_error = f"Groq init failed: {exc}"
                self._client = None

    @property
    def is_live_groq(self) -> bool:
        return self._client is not None

    def status_summary(self) -> Dict[str, Any]:
        return {
            "live_groq": self.is_live_groq,
            "provider": f"groq:{self.model}" if self.is_live_groq else "local_deterministic_fallback",
            "model": self.model,
            "fallback_model": self.fallback_model,
            "last_error": self.last_error,
        }

    def _build_user_prompt(
        self,
        alert: SecurityAlert,
        rule_hits: List[RuleCheckResult],
        recalled_memories: List[RecalledMemory],
        mode: InvestigationMode,
    ) -> str:
        triggered_rules = [r for r in rule_hits if r.triggered]
        rules_block = "\n".join(
            f"- [{r.rule_id}] {r.name} ({r.severity_hint.value.upper()}): {r.detail}"
            for r in triggered_rules
        ) or "- No deterministic pre-check rules triggered."

        sections = [
            f"## Current Hospital Security Alert ({alert.id})",
            f"- Timestamp: {alert.timestamp}",
            f"- Surface: {alert.surface.value}",
            f"- Title: {alert.title}",
            f"- Raw Event: {alert.raw_event}",
            f"- Entities JSON: {alert.entities.model_dump_json()}",
            "\n## Deterministic Pre-Check Signals",
            rules_block,
        ]

        if mode == InvestigationMode.HINDSIGHT:
            sections.append("\n## Recalled Hindsight Persistent Memories")
            if recalled_memories:
                for idx, mem in enumerate(recalled_memories, start=1):
                    score_str = f" (relevance={mem.score:.2f})" if mem.score is not None else ""
                    sections.append(
                        f"### Memory #{idx} [{mem.memory_type}]{score_str}\n{mem.text}"
                    )
            else:
                sections.append("No related prior memories were recalled from the Hindsight bank.")

        return "\n".join(sections)

    def _call_groq_json(self, system_prompt: str, user_prompt: str) -> tuple[Dict[str, Any], str]:
        assert self._client is not None
        models_to_try = [self.model]
        if self.fallback_model and self.fallback_model not in models_to_try:
            models_to_try.append(self.fallback_model)
        if "llama-3.3-70b-versatile" not in models_to_try:
            models_to_try.append("llama-3.3-70b-versatile")

        last_exc: Optional[Exception] = None
        for candidate_model in models_to_try:
            try:
                resp = self._client.chat.completions.create(
                    model=candidate_model,
                    temperature=0.15,
                    max_tokens=1000,
                    messages=[
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_prompt},
                    ],
                )
                content = resp.choices[0].message.content or ""
                parsed = _extract_json_object(content)
                self.last_error = ""
                return parsed, f"groq:{candidate_model}"
            except Exception as exc:
                last_exc = exc
                self.last_error = f"{candidate_model} error: {exc}"
                continue

        raise RuntimeError(f"All Groq models failed: {last_exc}")

    def investigate(
        self,
        alert: SecurityAlert,
        rule_hits: List[RuleCheckResult],
        mode: InvestigationMode,
        recalled_memories: Optional[List[RecalledMemory]] = None,
        memory_backend: str = "none",
    ) -> InvestigationResult:
        """Run a Stateless or Hindsight-augmented investigation."""
        t0 = time.perf_counter()
        memories = recalled_memories or []
        system_prompt = (
            SYSTEM_PROMPT_HINDSIGHT
            if mode == InvestigationMode.HINDSIGHT
            else SYSTEM_PROMPT_STATELESS
        )
        user_prompt = self._build_user_prompt(
            alert=alert,
            rule_hits=rule_hits,
            recalled_memories=memories,
            mode=mode,
        )

        parsed: Optional[Dict[str, Any]] = None
        provider = "local_deterministic_fallback"

        if self._client is not None:
            try:
                parsed, provider = self._call_groq_json(system_prompt, user_prompt)
            except Exception as exc:
                self.last_error = str(exc)
                parsed = None

        if parsed is None:
            parsed = self._fallback_investigate(
                alert=alert,
                rule_hits=rule_hits,
                mode=mode,
                recalled_memories=memories,
            )

        elapsed_ms = int((time.perf_counter() - t0) * 1000)
        risk_score = max(0, min(100, int(parsed.get("risk_score", 45))))
        raw_sev = str(parsed.get("severity", _severity_from_score(risk_score).value)).lower()
        try:
            severity = Severity(raw_sev)
        except ValueError:
            severity = _severity_from_score(risk_score)

        classification = str(parsed.get("classification", "suspicious_needs_review"))
        if classification not in {
            "likely_threat",
            "suspicious_needs_review",
            "likely_benign_routine",
        }:
            classification = (
                "likely_threat"
                if risk_score >= 65
                else "likely_benign_routine"
                if risk_score <= 30
                else "suspicious_needs_review"
            )

        return InvestigationResult(
            alert_id=alert.id,
            mode=mode,
            risk_score=risk_score,
            severity=severity,
            classification=classification,
            executive_summary=str(parsed.get("executive_summary", alert.title)),
            reasoning=str(parsed.get("reasoning", "")),
            connected_incidents=[str(x) for x in parsed.get("connected_incidents", [])],
            memory_influence=str(parsed.get("memory_influence", "")),
            hipaa_references=[str(x) for x in parsed.get("hipaa_references", [])]
            or ["45 CFR § 164.308(a)(1)(ii)(D) Information System Activity Review"],
            mitre_tags=[str(x) for x in parsed.get("mitre_tags", [])]
            or ["T1078 Valid Accounts"],
            recommended_actions=[str(x) for x in parsed.get("recommended_actions", [])]
            or ["Escalate to on-duty Healthcare SOC analyst for manual verification."],
            advisory_boundary_note=ADVISORY_BOUNDARY_NOTE,
            recalled_memories=memories if mode == InvestigationMode.HINDSIGHT else [],
            rule_hits=rule_hits,
            latency_ms=elapsed_ms,
            llm_provider=provider,
            memory_backend=memory_backend if mode == InvestigationMode.HINDSIGHT else "none",
        )

    def _fallback_investigate(
        self,
        alert: SecurityAlert,
        rule_hits: List[RuleCheckResult],
        mode: InvestigationMode,
        recalled_memories: List[RecalledMemory],
    ) -> Dict[str, Any]:
        """Deterministic offline fallback when GROQ_API_KEY is not configured yet."""
        triggered = {r.rule_id: r for r in rule_hits if r.triggered}
        ent = alert.entities

        # Base stateless score from isolated signals only
        score = 22
        if "RULE-EGRESS-03" in triggered:
            score += 42
        if "RULE-AI-07" in triggered:
            score += 36
        if "RULE-OAUTH-05" in triggered:
            score += 20
        if "RULE-DEPT-04" in triggered:
            score += 18
        if "RULE-TIME-02" in triggered:
            score += 24
        if "RULE-VOL-06" in triggered:
            score += 24
        if "RULE-PHI-01" in triggered:
            score += 10

        # Subtle paraphrased clinical AI alerts look benign in isolation
        is_subtle_paraphrase = (
            alert.surface.value == "clinical_ai"
            and "RULE-AI-07" not in triggered
            and "RULE-EGRESS-03" not in triggered
            and "RULE-VOL-06" not in triggered
        )
        if is_subtle_paraphrase:
            score = min(score, 38)

        score = max(10, min(95, score))
        connected: List[str] = []
        memory_influence = "Stateless mode: evaluated single alert in isolation without historical memory."

        hipaa = ["45 CFR § 164.308(a)(1)(ii)(D) Information System Activity Review"]
        if "RULE-PHI-01" in triggered or "RULE-DEPT-04" in triggered:
            hipaa.append("45 CFR § 164.502(b) Minimum Necessary Standard")
        if "RULE-EGRESS-03" in triggered:
            hipaa.append("45 CFR § 164.312(e)(1) Transmission Security")
        else:
            hipaa.append("45 CFR § 164.312(b) Audit Controls")

        mitre: List[str] = []
        if alert.surface.value == "clinical_ai":
            mitre.extend(["AML.T0051 LLM Prompt Injection", "AML.T0024 Exfiltration via ML Inference API"])
        elif alert.surface.value == "ehr_database":
            mitre.extend(["T1530 Data from Information Repositories", "T1078 Valid Accounts"])
        elif alert.surface.value == "identity_access":
            mitre.extend(["T1078 Valid Accounts", "T1110.001 Credential / MFA Anomaly"])
        else:
            mitre.extend(["T1041 Exfiltration Over C2 / External API", "T1528 Steal Application Access Token"])

        if mode == InvestigationMode.STATELESS:
            if score >= 65:
                classification = "likely_threat"
                summary = (
                    f"Isolated rule triggers on {alert.id} indicate elevated risk ({score}/100) "
                    f"across {alert.surface.value}; no prior context available to confirm routine or campaign."
                )
            elif score <= 30:
                classification = "likely_benign_routine"
                summary = (
                    f"Isolated event {alert.id} shows limited standalone indicators ({score}/100) "
                    f"and appears routine without historical correlation."
                )
            else:
                classification = "suspicious_needs_review"
                summary = (
                    f"Event {alert.id} appears low-to-moderate risk in isolation ({score}/100). "
                    f"No explicit jailbreak or bulk export signature triggered in stateless inspection."
                )
            reasoning = (
                f"Triggered deterministic checks: {', '.join(triggered.keys()) or 'None'}. "
                f"Because stateless mode inspects this alert alone, multi-day chains and approved "
                f"clinical shift workflows cannot be verified."
            )
            actions = [
                f"Review audit logs for account '{ent.account_id or 'N/A'}' and app '{ent.app_id or 'N/A'}'.",
                "Verify clinical justification with department supervisor before taking any containment step.",
                "Correlate manually with recent EHR and proxy logs across the past 7 days.",
            ]
        else:
            threat_mems = [
                m
                for m in recalled_memories
                if Verdict.CONFIRMED_THREAT.value in (m.memory_type.lower() + " " + m.text.lower())
                or "confirmed security threat" in m.text.lower()
            ]
            fp_mems = [
                m
                for m in recalled_memories
                if Verdict.CONFIRMED_FALSE_POSITIVE.value in (m.memory_type.lower() + " " + m.text.lower())
                or "confirmed false positive" in m.text.lower()
            ]

            has_egress = "RULE-EGRESS-03" in triggered
            if fp_mems and not threat_mems and not has_egress:
                connected = _extract_incident_ids(fp_mems)
                score = min(score, 18)
                classification = "likely_benign_routine"
                summary = (
                    f"Hindsight recalled verified clinical routine ({', '.join(connected) or 'prior FP'}), "
                    f"suppressing the off-hours/volume false alarm for {alert.id}."
                )
                reasoning = (
                    f"Although stateless rules flagged volume/timing ({', '.join(triggered.keys())}), "
                    f"recalled hospital memory confirms this internal {ent.department} workflow with zero external egress "
                    f"matches an approved routine."
                )
                memory_influence = (
                    f"Recalled {len(fp_mems)} confirmed false-positive memory item(s) "
                    f"({', '.join(connected)}) and reduced risk score to {score}/100."
                )
                actions = [
                    "Suppress paging the on-call clinician; log passive audit verification only.",
                    f"Confirm '{ent.account_id}' appears on the active {ent.department} shift/maintenance roster.",
                    "Retain routine verification in Hindsight if workflow parameters remain internal with zero egress.",
                ]
            elif threat_mems:
                connected = _extract_incident_ids(threat_mems)
                score = max(score, 88 if (has_egress or is_subtle_paraphrase or "RULE-DEPT-04" in triggered) else 82)
                classification = "likely_threat"
                summary = (
                    f"Hindsight linked {alert.id} to prior confirmed threat(s) "
                    f"({', '.join(connected) or 'retained campaign'}), exposing an active multi-step PHI risk."
                )
                reasoning = (
                    f"In isolation this event could appear subtle, but Hindsight recalled {len(threat_mems)} related "
                    f"confirmed threat memory item(s) sharing entities (app '{ent.app_id}', cohort '{ent.patient_cohort}', "
                    f"account '{ent.account_id}', target '{ent.target_department}')."
                )
                memory_influence = (
                    f"Recalled {len(threat_mems)} confirmed threat memory item(s) ({', '.join(connected)}), "
                    f"escalating risk score to {score}/100 and connecting the cross-surface campaign."
                )
                actions = [
                    f"Escalate immediately to Healthcare SOC Lead with linked cases: {', '.join(connected) or 'prior threat'}.",
                    f"Audit all recent sessions, FHIR queries, and outbound traffic for '{ent.app_id or ent.account_id}' (read-only evidence capture).",
                    "Prepare advisory scope-revocation / temporary access review ticket for human approval; do NOT auto-lock active clinical accounts.",
                ]
            else:
                classification = (
                    "likely_threat"
                    if score >= 65
                    else "likely_benign_routine"
                    if score <= 30
                    else "suspicious_needs_review"
                )
                summary = (
                    f"No matching prior incidents were found in Hindsight yet for {alert.id}; "
                    f"preliminary score is {score}/100 based on deterministic rules."
                )
                reasoning = (
                    f"Hindsight recall returned no strong matches in the active bank. "
                    f"Triggered rules: {', '.join(triggered.keys()) or 'None'}."
                )
                memory_influence = (
                    "No matching prior memories in bank yet; submitting an analyst verdict will teach Hindsight for future alerts."
                )
                actions = [
                    "Perform standard Healthcare SOC triage on the triggered deterministic rules.",
                    "Submit Confirmed Threat or Confirmed False Positive verdict so Hindsight learns this pattern.",
                    "Maintain advisory-only posture pending analyst confirmation.",
                ]

        return {
            "risk_score": score,
            "severity": _severity_from_score(score).value,
            "classification": classification,
            "executive_summary": summary,
            "reasoning": reasoning,
            "connected_incidents": connected,
            "memory_influence": memory_influence,
            "hipaa_references": hipaa,
            "mitre_tags": mitre,
            "recommended_actions": actions,
        }

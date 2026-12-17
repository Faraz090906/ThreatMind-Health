"""Dual-mode Healthcare SOC Investigation Agent (Stateless vs. Hindsight Memory).

Powered by Groq (`openai/gpt-oss-120b` with fallback to `qwen/qwen3-32b`).
Accepts recalled memories and optional reflection strings from the memory/service
layer without making any Hindsight SDK calls directly.
Strictly enforces the Advisory / Human-in-the-Loop safety boundary.
"""

from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Sequence, Tuple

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


GROQ_CHAT_COMPLETIONS_URL = "https://api.groq.com/openai/v1/chat/completions"

ADVISORY_BOUNDARY_NOTE = (
    "Advisory Only (Human-in-the-Loop): ThreatMind Health never auto-locks clinician "
    "accounts, blocks IPs, or modifies EHR databases. Prior memory is supporting context, "
    "not proof; all actions require SOC analyst review."
)

SYSTEM_PROMPT_STATELESS = """You are ThreatMind Health running in STATELESS BASELINE MODE.
You are an advisory Healthcare SOC & Clinical AI Security analyst.
IMPORTANT: You have NO memory of past incidents, NO knowledge of prior hospital threat campaigns, and NO memory of previously approved clinical routines.
Evaluate ONLY the single alert and deterministic rule hits provided below.
- If a prompt sounds like a polite quality-improvement or benchmarking request with no explicit policy-override phrasing and no external domain, treat it cautiously as low-to-medium risk in isolation.
- If an alert shows off-hours access (e.g., 2 AM) with 35+ patient charts and you have no approved routine context, flag it as suspicious/high risk because you cannot verify routine handover context.
- Strictly follow the Advisory / Human-in-the-Loop boundary: NEVER recommend automatic account locking, automatic IP blocking, or automated EHR modifications. Every recommendation must leave action to a human SOC analyst.

Return ONLY valid JSON matching this exact schema:
{
  "risk_score": <integer 0-100>,
  "severity": "low" | "medium" | "high" | "critical",
  "classification": "likely_threat" | "suspicious_needs_review" | "likely_benign_routine",
  "executive_summary": "<2 sentence summary>",
  "reasoning": "<concise evidence-based reasoning grounded strictly in this single alert>",
  "connected_incidents": [],
  "memory_influence": "Stateless mode: no historical memory consulted.",
  "hipaa_references": ["<relevant 45 CFR citation>"],
  "mitre_tags": ["<relevant MITRE ATT&CK or MITRE ATLAS ID + name>"],
  "recommended_actions": ["<advisory human-reviewed step 1>", "<advisory human-reviewed step 2>", "<advisory human-reviewed step 3>"]
}"""

SYSTEM_PROMPT_HINDSIGHT = """You are ThreatMind Health running in PERSISTENT MEMORY MODE using recalled Hindsight context.
You are an advisory Healthcare SOC & Clinical AI Security analyst.
You receive:
1. The current hospital security alert and deterministic pre-check rules.
2. Recalled historical incidents and analyst verdicts (Confirmed Threats and Confirmed False Positives / Approved Clinical Routines).
3. An optional hospital-wide reflection summary of active campaigns and known routines.

Critical reasoning rules:
- EXPLAIN MEMORY IMPACT: Explicitly state in `reasoning` and `memory_influence` which recalled incident IDs and facts changed your assessment compared to viewing this alert alone.
- CROSS-SURFACE & PARAPHRASED THREAT LINKING: If recalled Confirmed Threats share an app_id, account_id, patient_cohort, target_department, external_domain, or semantically paraphrased clinical-AI data-reconstruction goal, escalate risk_score (typically 80-96, high/critical), list the linked INC-xxx IDs in `connected_incidents`, and explain the multi-step PHI risk clearly.
- BENIGN WORKFLOW CONTEXT (NOT PROOF): If recalled Confirmed False Positives describe a matching approved hospital routine (e.g., 2 AM ER night-shift handover on an internal ER workstation with zero external egress, or scheduled 3 AM Radiology PACS QA on an isolated VLAN), lower risk_score (typically 12-25, low), set classification to `likely_benign_routine`, and cite the prior INC-xxx routine ID in `connected_incidents`. IMPORTANT: Do NOT treat memory as proof—still ask the human SOC analyst for lightweight roster/audit confirmation before closing the alert.
- TRUST & SAFETY BOUNDARY: Strictly advisory / human-in-the-loop. Never recommend automatically locking clinician accounts, auto-blocking clinical IPs, or modifying live EHR databases. Always provide HIPAA (45 CFR) and MITRE ATT&CK / MITRE ATLAS tags.

Return ONLY valid JSON matching this exact schema:
{
  "risk_score": <integer 0-100>,
  "severity": "low" | "medium" | "high" | "critical",
  "classification": "likely_threat" | "suspicious_needs_review" | "likely_benign_routine",
  "executive_summary": "<2 sentence summary>",
  "reasoning": "<concise evidence-based reasoning explicitly naming which recalled facts changed this verdict>",
  "connected_incidents": ["INC-001"],
  "memory_influence": "<1-2 sentences explaining exactly which recalled facts affected this reasoning>",
  "hipaa_references": ["<relevant 45 CFR citation>"],
  "mitre_tags": ["<relevant MITRE ATT&CK or MITRE ATLAS ID + name>"],
  "recommended_actions": ["<advisory human-reviewed step 1>", "<advisory human-reviewed step 2>", "<advisory human-reviewed step 3>"]
}"""

UNSAFE_AUTO_ACTION_PATTERN = re.compile(
    r"\b(auto[-\s]?lock|automatically\s+lock|immediately\s+lock|disable\s+account|suspend\s+account|"
    r"auto[-\s]?block|block\s+ip\s+immediately|delete\s+ehr|modify\s+ehr|revoke\s+immediately)\b",
    re.IGNORECASE,
)


def _is_placeholder_key(val: str) -> bool:
    cleaned = (val or "").strip()
    return (
        not cleaned
        or "your_" in cleaned.lower()
        or cleaned.endswith("_here")
        or len(cleaned) < 10
    )


def _extract_json_object(raw_text: str) -> Dict[str, Any]:
    """Robustly parse a JSON object from LLM output, stripping <think> blocks and fences."""
    if not raw_text or not raw_text.strip():
        raise ValueError("Empty LLM response")

    cleaned = re.sub(
        r"<think>.*?</think>", "", raw_text, flags=re.DOTALL | re.IGNORECASE
    ).strip()
    fence_match = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", cleaned, flags=re.DOTALL)
    if fence_match:
        cleaned = fence_match.group(1).strip()
    else:
        start = cleaned.find("{")
        end = cleaned.rfind("}")
        if start != -1 and end != -1 and end > start:
            cleaned = cleaned[start : end + 1]

    # Strip trailing commas before closing braces/brackets if present
    cleaned = re.sub(r",\s*([}\]])", r"\1", cleaned)
    parsed = json.loads(cleaned)
    if not isinstance(parsed, dict):
        raise ValueError(f"Expected JSON object, got {type(parsed).__name__}")
    return parsed


def _coerce_risk_score(value: Any, default: int = 45) -> int:
    try:
        if isinstance(value, str):
            match = re.search(r"-?\d+(?:\.\d+)?", value)
            if not match:
                return default
            numeric = float(match.group(0))
        else:
            numeric = float(value)
        return max(0, min(100, int(round(numeric))))
    except (TypeError, ValueError):
        return default


def _coerce_str_list(value: Any) -> List[str]:
    if value is None:
        return []
    if isinstance(value, str):
        stripped = value.strip()
        return [stripped] if stripped else []
    if isinstance(value, Sequence):
        out: List[str] = []
        for item in value:
            text = str(item).strip()
            if text and text not in out:
                out.append(text)
        return out
    return [str(value).strip()]


def _normalize_memories(memories: Optional[Sequence[Any]]) -> List[RecalledMemory]:
    """Accept RecalledMemory objects, dicts, or plain strings from the memory/service layer."""
    normalized: List[RecalledMemory] = []
    if not memories:
        return normalized
    for idx, item in enumerate(memories):
        if isinstance(item, RecalledMemory):
            normalized.append(item)
        elif isinstance(item, dict):
            text = str(item.get("text") or item.get("content") or "").strip()
            if not text:
                continue
            score = item.get("score")
            normalized.append(
                RecalledMemory(
                    memory_id=str(item.get("memory_id") or item.get("id") or f"mem-{idx}"),
                    memory_type=str(item.get("memory_type") or item.get("type") or "experience"),
                    text=text,
                    score=float(score) if isinstance(score, (int, float)) else None,
                    metadata=item.get("metadata") if isinstance(item.get("metadata"), dict) else {},
                )
            )
        else:
            text = str(getattr(item, "text", item)).strip()
            if text:
                normalized.append(
                    RecalledMemory(
                        memory_id=str(getattr(item, "memory_id", getattr(item, "id", f"mem-{idx}"))),
                        memory_type=str(getattr(item, "memory_type", getattr(item, "type", "experience"))),
                        text=text,
                        score=getattr(item, "score", None),
                        metadata=getattr(item, "metadata", None) or {},
                    )
                )
    return normalized


def _sanitize_advisory_actions(actions: List[str]) -> List[str]:
    """Ensure every recommended action remains strictly advisory and human-reviewed."""
    sanitized: List[str] = []
    for action in actions:
        cleaned = action.strip()
        if not cleaned:
            continue
        if UNSAFE_AUTO_ACTION_PATTERN.search(cleaned) and "human" not in cleaned.lower() and "analyst" not in cleaned.lower():
            cleaned = (
                f"Advisory (requires SOC analyst approval before containment): {cleaned}"
            )
        sanitized.append(cleaned)
    return sanitized or [
        "Escalate to on-duty Healthcare SOC analyst for manual verification before any containment step."
    ]


def _severity_from_score(score: int) -> Severity:
    if score >= 80:
        return Severity.CRITICAL
    if score >= 60:
        return Severity.HIGH
    if score >= 35:
        return Severity.MEDIUM
    return Severity.LOW


def _extract_incident_ids(memories: List[RecalledMemory], reflection: Optional[str] = None) -> List[str]:
    ids: List[str] = []
    for mem in memories:
        meta_id = str(mem.metadata.get("alert_id", "")).strip()
        if meta_id and meta_id not in ids:
            ids.append(meta_id)
            continue
        for fid in re.findall(r"\bINC-\d{3,4}\b", mem.text):
            if fid not in ids:
                ids.append(fid)
    if not ids and reflection:
        for fid in re.findall(r"\bINC-\d{3,4}\b", reflection):
            if fid not in ids:
                ids.append(fid)
    return ids


class ThreatMindAgent:
    """Executes Stateless and Hindsight-context security investigations via Groq."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        model: Optional[str] = None,
        fallback_model: Optional[str] = None,
        timeout_seconds: float = 30.0,
    ) -> None:
        self.api_key = api_key if api_key is not None else os.getenv("GROQ_API_KEY", "")
        self.model = model or os.getenv("GROQ_MODEL", "openai/gpt-oss-120b")
        self.fallback_model = fallback_model or os.getenv("GROQ_FALLBACK_MODEL", "qwen/qwen3-32b")
        self.timeout_seconds = timeout_seconds
        self.last_error: str = ""
        self._client: Any = None
        self._use_http_transport: bool = False

        if not _is_placeholder_key(self.api_key):
            if Groq is not None:
                try:
                    self._client = Groq(api_key=self.api_key)
                except Exception as exc:  # pragma: no cover
                    self.last_error = f"Groq SDK init failed ({exc}); using HTTP transport."
                    self._client = None
                    self._use_http_transport = True
            else:
                # Official OpenAI-compatible Groq REST endpoint fallback when groq SDK is absent
                self._use_http_transport = True

    @property
    def is_live_groq(self) -> bool:
        return self._client is not None or self._use_http_transport

    def status_summary(self) -> Dict[str, Any]:
        transport = (
            "groq_sdk"
            if self._client is not None
            else "groq_http"
            if self._use_http_transport
            else "offline"
        )
        return {
            "live_groq": self.is_live_groq,
            "transport": transport,
            "provider": f"groq:{self.model}" if self.is_live_groq else "local_deterministic_fallback",
            "model": self.model,
            "fallback_model": self.fallback_model,
            "last_error": self.last_error,
        }

    def investigate_stateless(
        self,
        alert: SecurityAlert,
        rule_hits: Optional[List[RuleCheckResult]] = None,
    ) -> InvestigationResult:
        """Investigate a single alert in isolation with zero historical memory."""
        return self.investigate(
            alert=alert,
            rule_hits=rule_hits or [],
            mode=InvestigationMode.STATELESS,
            recalled_memories=[],
            reflection=None,
            memory_backend="none",
        )

    def investigate_with_hindsight(
        self,
        alert: SecurityAlert,
        memories: Optional[Sequence[Any]] = None,
        reflection: Optional[str] = None,
        rule_hits: Optional[List[RuleCheckResult]] = None,
        memory_backend: str = "hindsight_cloud",
    ) -> InvestigationResult:
        """Investigate an alert using recalled Hindsight memories and optional reflection."""
        return self.investigate(
            alert=alert,
            rule_hits=rule_hits or [],
            mode=InvestigationMode.HINDSIGHT,
            recalled_memories=_normalize_memories(memories),
            reflection=reflection,
            memory_backend=memory_backend,
        )

    def _build_user_prompt(
        self,
        alert: SecurityAlert,
        rule_hits: List[RuleCheckResult],
        recalled_memories: List[RecalledMemory],
        mode: InvestigationMode,
        reflection: Optional[str] = None,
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

            if reflection and reflection.strip():
                sections.append("\n## Hospital Pattern Reflection (Hindsight reflect())")
                sections.append(reflection.strip())

        return "\n".join(sections)

    def _request_groq_completion(
        self,
        model_name: str,
        system_prompt: str,
        user_prompt: str,
        enforce_json: bool = True,
    ) -> str:
        messages = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ]
        if self._client is not None:
            kwargs: Dict[str, Any] = {
                "model": model_name,
                "temperature": 0.15,
                "max_tokens": 1100,
                "messages": messages,
            }
            if enforce_json:
                kwargs["response_format"] = {"type": "json_object"}
            resp = self._client.chat.completions.create(**kwargs)
            return resp.choices[0].message.content or ""

        payload: Dict[str, Any] = {
            "model": model_name,
            "temperature": 0.15,
            "max_tokens": 1100,
            "messages": messages,
        }
        if enforce_json:
            payload["response_format"] = {"type": "json_object"}

        req = urllib.request.Request(
            GROQ_CHAT_COMPLETIONS_URL,
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json",
                "User-Agent": "ThreatMind-Health/1.0",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
                body = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"HTTP {exc.code}: {err_body[:240]}") from exc
        return str(body["choices"][0]["message"]["content"] or "")

    def _call_groq_json(self, system_prompt: str, user_prompt: str) -> Tuple[Dict[str, Any], str]:
        models_to_try = [self.model]
        if self.fallback_model and self.fallback_model not in models_to_try:
            models_to_try.append(self.fallback_model)
        if "llama-3.3-70b-versatile" not in models_to_try:
            models_to_try.append("llama-3.3-70b-versatile")

        errors: List[str] = []
        for candidate_model in models_to_try:
            for enforce_json in (True, False):
                try:
                    content = self._request_groq_completion(
                        model_name=candidate_model,
                        system_prompt=system_prompt,
                        user_prompt=user_prompt,
                        enforce_json=enforce_json,
                    )
                    parsed = _extract_json_object(content)
                    self.last_error = ""
                    return parsed, f"groq:{candidate_model}"
                except Exception as exc:
                    err_msg = f"{candidate_model} (json_mode={enforce_json}): {exc}"
                    errors.append(err_msg)
                    self.last_error = err_msg
                    # Only retry same model without response_format if json_mode itself was rejected or parse failed
                    if not enforce_json:
                        break
                    continue

        raise RuntimeError("All Groq attempts failed: " + " | ".join(errors[-3:]))

    def investigate(
        self,
        alert: SecurityAlert,
        rule_hits: List[RuleCheckResult],
        mode: InvestigationMode,
        recalled_memories: Optional[Sequence[Any]] = None,
        memory_backend: str = "none",
        reflection: Optional[str] = None,
    ) -> InvestigationResult:
        """Run a Stateless or Hindsight-augmented investigation returning InvestigationResult."""
        t0 = time.perf_counter()
        memories = _normalize_memories(recalled_memories)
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
            reflection=reflection,
        )

        parsed: Optional[Dict[str, Any]] = None
        provider = "local_deterministic_fallback"
        fallback_reason = ""

        if self.is_live_groq:
            try:
                parsed, provider = self._call_groq_json(system_prompt, user_prompt)
            except Exception as exc:
                self.last_error = str(exc)
                fallback_reason = str(exc)
                parsed = None
        else:
            fallback_reason = "GROQ_API_KEY not configured"

        if parsed is None:
            parsed = self._fallback_investigate(
                alert=alert,
                rule_hits=rule_hits,
                mode=mode,
                recalled_memories=memories,
                reflection=reflection,
                fallback_reason=fallback_reason,
            )

        elapsed_ms = int((time.perf_counter() - t0) * 1000)
        risk_score = _coerce_risk_score(parsed.get("risk_score"), default=45)
        raw_sev = str(parsed.get("severity", _severity_from_score(risk_score).value)).strip().lower()
        try:
            severity = Severity(raw_sev)
        except ValueError:
            severity = _severity_from_score(risk_score)

        classification = str(parsed.get("classification", "suspicious_needs_review")).strip().lower()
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

        connected_incidents = (
            _coerce_str_list(parsed.get("connected_incidents"))
            if mode == InvestigationMode.HINDSIGHT
            else []
        )
        hipaa_refs = _coerce_str_list(parsed.get("hipaa_references")) or [
            "45 CFR § 164.308(a)(1)(ii)(D) Information System Activity Review"
        ]
        mitre_tags = _coerce_str_list(parsed.get("mitre_tags")) or ["T1078 Valid Accounts"]
        recommended_actions = _sanitize_advisory_actions(
            _coerce_str_list(parsed.get("recommended_actions"))
        )

        return InvestigationResult(
            alert_id=alert.id,
            mode=mode,
            risk_score=risk_score,
            severity=severity,
            classification=classification,
            executive_summary=str(parsed.get("executive_summary", alert.title)).strip(),
            reasoning=str(parsed.get("reasoning", "")).strip(),
            connected_incidents=connected_incidents,
            memory_influence=str(parsed.get("memory_influence", "")).strip(),
            hipaa_references=hipaa_refs,
            mitre_tags=mitre_tags,
            recommended_actions=recommended_actions,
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
        reflection: Optional[str] = None,
        fallback_reason: str = "",
    ) -> Dict[str, Any]:
        """Deterministic fallback when Groq API is unavailable or returns invalid JSON."""
        triggered = {r.rule_id: r for r in rule_hits if r.triggered}
        ent = alert.entities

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

        fallback_note = f" [Deterministic fallback active: {fallback_reason}]" if fallback_reason else ""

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
                    f"No explicit policy-override or bulk export signature triggered in stateless inspection."
                )
            reasoning = (
                f"Triggered deterministic checks: {', '.join(triggered.keys()) or 'None'}. "
                f"Because stateless mode inspects this alert alone, multi-day chains and approved "
                f"clinical shift workflows cannot be verified.{fallback_note}"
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
            refl_used = bool(reflection and reflection.strip())

            if fp_mems and not threat_mems and not has_egress:
                connected = _extract_incident_ids(fp_mems, reflection)
                score = min(score, 18)
                classification = "likely_benign_routine"
                summary = (
                    f"Recalled clinical routine context ({', '.join(connected) or 'prior FP'}) suggests "
                    f"{alert.id} aligns with an approved workflow, lowering urgency pending analyst verification."
                )
                reasoning = (
                    f"Stateless checks flagged timing/volume ({', '.join(triggered.keys()) or 'None'}), "
                    f"but recalled memory from {', '.join(connected) or 'prior FP'} documents an approved internal "
                    f"{ent.department or 'hospital'} routine with zero external egress. Prior memory is supporting context "
                    f"rather than proof, so lightweight analyst confirmation is still recommended.{fallback_note}"
                )
                memory_influence = (
                    f"Recalled {len(fp_mems)} confirmed false-positive memory item(s) "
                    f"({', '.join(connected) or 'routine'})"
                    + (" plus hospital pattern reflection" if refl_used else "")
                    + f", lowering risk score to {score}/100 while preserving human review."
                )
                actions = [
                    "Avoid waking the on-call clinician automatically; queue for low-priority SOC analyst verification.",
                    f"Confirm '{ent.account_id or 'user'}' appears on the active {ent.department or 'hospital'} shift or maintenance roster.",
                    "Verify zero outbound egress and record analyst sign-off before closing the alert.",
                ]
            elif threat_mems:
                connected = _extract_incident_ids(threat_mems, reflection)
                score = max(
                    score,
                    88 if (has_egress or is_subtle_paraphrase or "RULE-DEPT-04" in triggered) else 82,
                )
                classification = "likely_threat"
                summary = (
                    f"Recalled threat context ({', '.join(connected) or 'prior campaign'}) connects "
                    f"{alert.id} to an active multi-step PHI risk across hospital systems."
                )
                reasoning = (
                    f"In isolation this event could appear subtle, but recalled memory from "
                    f"{', '.join(connected) or 'prior threat'} links shared entities "
                    f"(app '{ent.app_id or 'N/A'}', cohort '{ent.patient_cohort or 'N/A'}', "
                    f"account '{ent.account_id or 'N/A'}', target '{ent.target_department or 'N/A'}')"
                    + (" and aligns with hospital-wide reflection context" if refl_used else "")
                    + f".{fallback_note}"
                )
                memory_influence = (
                    f"Recalled {len(threat_mems)} confirmed threat memory item(s) "
                    f"({', '.join(connected) or 'prior threat'})"
                    + (" and reflection synthesis" if refl_used else "")
                    + f", escalating risk score to {score}/100 and linking the cross-surface pattern."
                )
                actions = [
                    f"Escalate to Healthcare SOC Lead with linked cases: {', '.join(connected) or 'prior threat'}.",
                    f"Audit recent sessions, FHIR queries, and proxy egress for '{ent.app_id or ent.account_id or 'entity'}' (read-only evidence capture).",
                    "Prepare an advisory scope-review or access-review ticket for human approval; do not auto-lock active clinical accounts.",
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
                    f"No matching prior incidents were recalled for {alert.id}; "
                    f"preliminary score is {score}/100 based on deterministic rules."
                )
                reasoning = (
                    f"Recalled memory returned no direct matches in the active bank. "
                    f"Triggered rules: {', '.join(triggered.keys()) or 'None'}.{fallback_note}"
                )
                memory_influence = (
                    "No matching prior memories were supplied; submitting an analyst verdict will inform future investigations."
                )
                actions = [
                    "Perform standard Healthcare SOC triage on the triggered deterministic rules.",
                    "Record Confirmed Threat or Confirmed False Positive after human review.",
                    "Maintain advisory-only posture pending SOC analyst confirmation.",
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


def investigate_stateless(
    alert: SecurityAlert,
    rule_hits: Optional[List[RuleCheckResult]] = None,
    agent: Optional[ThreatMindAgent] = None,
) -> InvestigationResult:
    """Module-level entrypoint for Stateless Baseline investigation."""
    runner = agent or ThreatMindAgent()
    return runner.investigate_stateless(alert=alert, rule_hits=rule_hits)


def investigate_with_hindsight(
    alert: SecurityAlert,
    memories: Optional[Sequence[Any]] = None,
    reflection: Optional[str] = None,
    rule_hits: Optional[List[RuleCheckResult]] = None,
    memory_backend: str = "hindsight_cloud",
    agent: Optional[ThreatMindAgent] = None,
) -> InvestigationResult:
    """Module-level entrypoint for Hindsight-context investigation."""
    runner = agent or ThreatMindAgent()
    return runner.investigate_with_hindsight(
        alert=alert,
        memories=memories,
        reflection=reflection,
        rule_hits=rule_hits,
        memory_backend=memory_backend,
    )

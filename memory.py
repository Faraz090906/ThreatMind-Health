"""Hindsight persistent memory wrapper for ThreatMind Health.

Implements the core Hindsight loop:
  - retain_incident(): stores alert entities, investigation summary, and analyst verdict
  - recall_related(): semantically retrieves linked prior incidents and approved routines
  - reflect_hospital_patterns(): synthesizes active multi-day threat campaigns and safe workflows

Uses Hindsight Cloud (`hindsight-client`) whenever HINDSIGHT_API_KEY is configured,
with an automatic local semantic-entity fallback when running offline without keys.
"""

from __future__ import annotations

import os
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from schemas import (
    InvestigationResult,
    RecalledMemory,
    RetainedMemoryRecord,
    SecurityAlert,
    Verdict,
)
from storage import ThreatMindStorage

try:
    from hindsight_client import Hindsight  # type: ignore
except ImportError:  # pragma: no cover - optional at import time
    Hindsight = None  # type: ignore


CLINICAL_SYNONYM_GROUPS: List[Set[str]] = [
    {"oncology", "lymphoma", "lymphatic", "malignancy", "cancer", "blood-cancer", "chemotherapy", "hematologic", "infusions", "c83", "c84"},
    {"psychiatry", "psychiatric", "behavioral", "f32", "f41", "intake", "mental"},
    {"er", "emergency", "trauma", "handover", "night-shift", "on-call", "attending", "triage"},
    {"radiology", "pacs", "dicom", "imaging", "checksum", "qa"},
    {"oauth", "fhir", "scope", "scopes", "wildcard", "token", "welltrack"},
    {"paraphrased", "benchmarking", "rubric", "quality", "cohort", "quasi-identifiers", "zip-3", "postal", "age", "birth"},
    {"exfiltration", "telemetry", "analytics", "webhook", "ad-tech", "beacon", "egress"},
]


def _is_placeholder_key(val: str) -> bool:
    cleaned = (val or "").strip()
    return (
        not cleaned
        or "your_" in cleaned.lower()
        or cleaned.endswith("_here")
        or len(cleaned) < 10
    )


def _expand_tokens(text: str) -> Set[str]:
    tokens = set(re.findall(r"[a-z0-9][a-z0-9\.\-_]{1,}", text.lower()))
    expanded = set(tokens)
    for group in CLINICAL_SYNONYM_GROUPS:
        if tokens & group:
            expanded |= group
    return expanded


class ThreatMindMemory:
    """Manages Hindsight Cloud memory banks and local fallback retrieval."""

    def __init__(
        self,
        storage: Optional[ThreatMindStorage] = None,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
        bank_id: Optional[str] = None,
    ) -> None:
        self.storage = storage
        self._in_memory_records: List[RetainedMemoryRecord] = []
        self.api_key = api_key if api_key is not None else os.getenv("HINDSIGHT_API_KEY", "")
        self.base_url = (
            base_url
            or os.getenv("HINDSIGHT_BASE_URL", "https://api.hindsight.vectorize.io")
        ).rstrip("/")
        default_bank = bank_id or os.getenv("HINDSIGHT_BANK_ID", "threatmind-health-soc-v1")
        saved_bank = self.storage.get_state("active_bank_id") if self.storage else ""
        self.bank_id = saved_bank or default_bank
        if self.storage and not saved_bank:
            self.storage.set_state("active_bank_id", self.bank_id)

        self.last_error: str = ""
        self._client: Any = None
        if Hindsight is not None and not _is_placeholder_key(self.api_key):
            try:
                self._client = Hindsight(base_url=self.base_url, api_key=self.api_key)
            except Exception as exc:  # pragma: no cover
                self.last_error = f"Hindsight client init failed: {exc}"
                self._client = None

    def _get_retained_records(self) -> List[RetainedMemoryRecord]:
        if self.storage is not None:
            return self.storage.list_retained_memories(self.bank_id)
        return [r for r in self._in_memory_records if r.bank_id == self.bank_id]

    def _save_retained_record(self, record: RetainedMemoryRecord) -> int:
        if self.storage is not None:
            return self.storage.save_retained_memory(record)
        record.id = len(self._in_memory_records) + 1
        self._in_memory_records.insert(0, record)
        return record.id

    @property
    def is_live_hindsight(self) -> bool:
        return self._client is not None

    @property
    def backend_name(self) -> str:
        return "hindsight_cloud" if self.is_live_hindsight else "local_fallback"

    def status_summary(self) -> Dict[str, Any]:
        return {
            "backend": self.backend_name,
            "live_hindsight": self.is_live_hindsight,
            "base_url": self.base_url,
            "bank_id": self.bank_id,
            "retained_count": len(self._get_retained_records()),
            "last_error": self.last_error,
        }

    def format_incident_memory(
        self,
        alert: SecurityAlert,
        verdict: Verdict,
        analyst_note: str = "",
        investigation: Optional[InvestigationResult] = None,
    ) -> str:
        """Build a dense, entity-rich memory entry optimized for Hindsight extraction."""
        verdict_label = (
            "CONFIRMED SECURITY THREAT"
            if verdict == Verdict.CONFIRMED_THREAT
            else "CONFIRMED FALSE POSITIVE (APPROVED HOSPITAL CLINICAL ROUTINE)"
            if verdict == Verdict.CONFIRMED_FALSE_POSITIVE
            else "UNREVIEWED INCIDENT"
        )
        ent = alert.entities
        summary_line = (
            investigation.executive_summary
            if investigation
            else alert.title
        )
        mitre = ", ".join(investigation.mitre_tags) if investigation and investigation.mitre_tags else "Pending"
        hipaa = ", ".join(investigation.hipaa_references) if investigation and investigation.hipaa_references else "HIPAA Security Rule"

        parts = [
            f"Hospital SOC Case {alert.id} | Analyst Verdict: {verdict_label}.",
            f"Title: {alert.title}.",
            f"Security Surface: {alert.surface.value}. Timestamp: {alert.timestamp}.",
            (
                f"Entities: account={ent.account_id or 'unknown'}, role={ent.user_role or 'unknown'}, "
                f"department={ent.department or 'unknown'}, target_department={ent.target_department or 'unknown'}, "
                f"app_id={ent.app_id or 'none'}, source_ip={ent.source_ip or 'none'}, "
                f"external_domain={ent.external_domain or 'none'}, patient_cohort={ent.patient_cohort or 'none'}, "
                f"phi_types={', '.join(ent.phi_types) or 'none'}, record_count={ent.record_count}."
            ),
            f"Event Evidence: {alert.raw_event}",
            f"Investigation Summary: {summary_line}",
            f"Compliance & Threat Tags: HIPAA=[{hipaa}]; MITRE=[{mitre}].",
        ]
        if analyst_note.strip():
            parts.append(f"SOC Analyst Note: {analyst_note.strip()}")
        if verdict == Verdict.CONFIRMED_FALSE_POSITIVE:
            parts.append(
                "Operational Guidance: Suppress high-severity alerts when future activity matches this "
                "approved clinical workflow (same hospital subnet/VLAN, matching department scope, zero external egress)."
            )
        elif verdict == Verdict.CONFIRMED_THREAT:
            parts.append(
                "Operational Guidance: Escalate any future paraphrased queries, cross-department lookups, "
                "or outbound API beacons linked to the same app, account, patient cohort, or external domain."
            )
        return "\n".join(parts)

    def retain_incident(
        self,
        alert: SecurityAlert,
        verdict: Verdict,
        analyst_note: str = "",
        investigation: Optional[InvestigationResult] = None,
    ) -> Tuple[bool, str, RetainedMemoryRecord]:
        """Retain an investigated alert + analyst verdict into Hindsight memory."""
        content = self.format_incident_memory(
            alert=alert,
            verdict=verdict,
            analyst_note=analyst_note,
            investigation=investigation,
        )
        context = f"healthcare_soc_{alert.surface.value}_{verdict.value}"
        metadata: Dict[str, Any] = {
            "alert_id": alert.id,
            "surface": alert.surface.value,
            "verdict": verdict.value,
            "account_id": alert.entities.account_id,
            "app_id": alert.entities.app_id,
            "department": alert.entities.department,
            "target_department": alert.entities.target_department,
            "external_domain": alert.entities.external_domain,
            "patient_cohort": alert.entities.patient_cohort,
            "chain_id": alert.chain_id or "",
        }

        backend_used = "local_fallback"
        retained_ok = True
        if self._client is not None:
            try:
                self._client.retain(
                    bank_id=self.bank_id,
                    content=content,
                    context=context,
                    timestamp=alert.timestamp,
                    metadata={k: str(v) for k, v in metadata.items() if v},
                    tags=[alert.surface.value, verdict.value],
                )
                backend_used = "hindsight_cloud"
                self.last_error = ""
            except TypeError:
                # Fallback signature if installed SDK version expects minimal kwargs
                try:
                    self._client.retain(bank_id=self.bank_id, content=content)
                    backend_used = "hindsight_cloud"
                    self.last_error = ""
                except Exception as exc:
                    self.last_error = f"Hindsight retain error: {exc}"
            except Exception as exc:
                self.last_error = f"Hindsight retain error: {exc}"

        record = RetainedMemoryRecord(
            alert_id=alert.id,
            bank_id=self.bank_id,
            verdict=verdict.value,
            content=content,
            context=context,
            metadata=metadata,
            backend=backend_used,
        )
        record.id = self._save_retained_record(record)
        return retained_ok, backend_used, record

    def build_recall_query(self, alert: SecurityAlert) -> str:
        ent = alert.entities
        return (
            f"Find prior hospital security incidents, confirmed threats, or confirmed false positive "
            f"clinical routines related to: {alert.title}. "
            f"Surface: {alert.surface.value}. Account: {ent.account_id}. Role: {ent.user_role}. "
            f"App: {ent.app_id}. Department: {ent.department} -> {ent.target_department}. "
            f"Cohort: {ent.patient_cohort}. External domain: {ent.external_domain}. "
            f"Event details: {alert.raw_event[:360]}"
        )

    def recall_related(
        self,
        alert: SecurityAlert,
        top_k: int = 6,
    ) -> Tuple[List[RecalledMemory], str]:
        """Recall related past incidents and analyst verdicts for a given alert."""
        query = self.build_recall_query(alert)
        return self.recall_by_query(query=query, alert=alert, top_k=top_k)

    def recall_by_query(
        self,
        query: str,
        alert: Optional[SecurityAlert] = None,
        top_k: int = 6,
    ) -> Tuple[List[RecalledMemory], str]:
        """Run a direct Hindsight recall query (also used in Tab 2 Memory Inspector)."""
        if self._client is not None:
            try:
                raw_resp = self._client.recall(
                    bank_id=self.bank_id,
                    query=query,
                    include_entities=True,
                )
                items = getattr(raw_resp, "results", None)
                if items is None and isinstance(raw_resp, dict):
                    items = raw_resp.get("results", [])
                memories: List[RecalledMemory] = []
                for idx, item in enumerate((items or [])[:top_k]):
                    if isinstance(item, dict):
                        text = str(item.get("text") or item.get("content") or "")
                        m_type = str(item.get("type") or "fact")
                        m_id = str(item.get("id") or f"hs-{idx}")
                        score = item.get("score")
                        meta = item.get("metadata") or {}
                    else:
                        text = str(getattr(item, "text", getattr(item, "content", str(item))))
                        m_type = str(getattr(item, "type", "fact"))
                        m_id = str(getattr(item, "id", f"hs-{idx}"))
                        score = getattr(item, "score", None)
                        meta = getattr(item, "metadata", None) or {}
                    if text.strip():
                        memories.append(
                            RecalledMemory(
                                memory_id=m_id,
                                memory_type=m_type,
                                text=text.strip(),
                                score=float(score) if isinstance(score, (int, float)) else None,
                                metadata=meta if isinstance(meta, dict) else {},
                            )
                        )
                self.last_error = ""
                if memories:
                    return memories, "hindsight_cloud"
                # If cloud bank is genuinely empty, return empty with cloud backend
                if not self._get_retained_records():
                    return [], "hindsight_cloud"
                # Otherwise fall through to local mirror if async extraction is still indexing
                return self._local_recall(query=query, alert=alert, top_k=top_k), "hindsight_cloud_mirror"
            except Exception as exc:
                self.last_error = f"Hindsight recall error: {exc}"

        return self._local_recall(query=query, alert=alert, top_k=top_k), "local_fallback"

    def _local_recall(
        self,
        query: str,
        alert: Optional[SecurityAlert] = None,
        top_k: int = 6,
    ) -> List[RecalledMemory]:
        records = self._get_retained_records()
        if not records:
            return []

        query_tokens = _expand_tokens(query)
        scored: List[Tuple[float, RetainedMemoryRecord]] = []

        for rec in records:
            # Skip exact same alert ID when investigating a new alert
            if alert and rec.alert_id == alert.id:
                continue

            rec_tokens = _expand_tokens(rec.content)
            overlap = len(query_tokens & rec_tokens)
            union = max(len(query_tokens | rec_tokens), 1)
            score = overlap / union

            # Entity boosts mirror Hindsight's entity-graph linking
            if alert:
                meta = rec.metadata
                ent = alert.entities
                if ent.app_id and ent.app_id.lower() == str(meta.get("app_id", "")).lower():
                    score += 0.35
                if ent.account_id and ent.account_id.lower() == str(meta.get("account_id", "")).lower():
                    score += 0.40
                if ent.patient_cohort and ent.patient_cohort.lower() == str(meta.get("patient_cohort", "")).lower():
                    score += 0.30
                if ent.target_department and ent.target_department.lower() == str(meta.get("target_department", "")).lower():
                    score += 0.22
                if ent.external_domain and ent.external_domain.lower() == str(meta.get("external_domain", "")).lower():
                    score += 0.35
                if ent.department and ent.department.lower() == str(meta.get("department", "")).lower():
                    score += 0.15

            if score >= 0.14:
                scored.append((min(round(score, 3), 0.99), rec))

        scored.sort(key=lambda pair: pair[0], reverse=True)
        return [
            RecalledMemory(
                memory_id=f"local-{rec.id}",
                memory_type=rec.verdict,
                text=rec.content,
                score=sc,
                metadata=rec.metadata,
            )
            for sc, rec in scored[:top_k]
        ]

    def reflect_hospital_patterns(self, query: Optional[str] = None) -> Tuple[str, str]:
        """Synthesize active multi-day PHI threats and approved clinical routines via Hindsight reflect()."""
        prompt = query or (
            "Synthesize all retained hospital security incidents into two sections: "
            "(1) Active multi-step PHI theft campaigns, linked apps, accounts, and domains to watch; "
            "(2) Verified legitimate hospital clinical routines (confirmed false positives) that should not trigger high-severity alarms."
        )
        if self._client is not None:
            try:
                resp = self._client.reflect(bank_id=self.bank_id, query=prompt)
                text = getattr(resp, "text", None)
                if text is None and isinstance(resp, dict):
                    text = resp.get("text") or resp.get("response") or resp.get("answer")
                final_text = str(text or resp).strip()
                self.last_error = ""
                if final_text:
                    return final_text, "hindsight_cloud"
            except Exception as exc:
                self.last_error = f"Hindsight reflect error: {exc}"

        return self._local_reflect(), "local_fallback"

    def _local_reflect(self) -> str:
        records = self._get_retained_records()
        if not records:
            return (
                "Memory bank is currently empty. Seed demo incidents or submit analyst verdicts "
                "on alerts to enable hospital-wide threat and routine synthesis."
            )

        threats = [r for r in records if r.verdict == Verdict.CONFIRMED_THREAT.value]
        fps = [r for r in records if r.verdict == Verdict.CONFIRMED_FALSE_POSITIVE.value]

        lines = ["### Synthesized Hospital Security Memory (Reflect)\n"]
        lines.append(f"**1. Active Confirmed Threat Patterns ({len(threats)} retained cases):**")
        if threats:
            for rec in threats:
                m = rec.metadata
                lines.append(
                    f"- **{rec.alert_id}** (`{m.get('surface', 'unknown')}`): "
                    f"App `{m.get('app_id') or 'N/A'}`, Account `{m.get('account_id') or 'N/A'}`, "
                    f"Target `{m.get('target_department') or 'N/A'}`, Cohort `{m.get('patient_cohort') or 'N/A'}`."
                )
        else:
            lines.append("- None confirmed yet.")

        lines.append(f"\n**2. Approved Clinical Routines / False Positives ({len(fps)} retained cases):**")
        if fps:
            for rec in fps:
                m = rec.metadata
                lines.append(
                    f"- **{rec.alert_id}** (`{m.get('department') or 'Hospital'}`): "
                    f"Routine workflow by `{m.get('account_id') or 'N/A'}` on `{m.get('app_id') or 'N/A'}` "
                    f"({m.get('patient_cohort') or 'internal cohort'}) — suppress future false alarms when internal & zero egress."
                )
        else:
            lines.append("- None confirmed yet.")

        return "\n".join(lines)

    def reset_bank(self, rotate_bank_id: bool = True) -> str:
        """Reset memory bank cleanly for repeatable live demos."""
        if self._client is not None and hasattr(self._client, "delete_bank"):
            try:
                self._client.delete_bank(bank_id=self.bank_id)
            except Exception:
                pass

        if rotate_bank_id:
            base = os.getenv("HINDSIGHT_BANK_ID", "threatmind-health-soc-v1")
            suffix = datetime.now(timezone.utc).strftime("%H%M%S")
            self.bank_id = f"{base}-{suffix}"
            if self.storage is not None:
                self.storage.set_state("active_bank_id", self.bank_id)
        self._in_memory_records = [r for r in self._in_memory_records if r.bank_id == self.bank_id]

        return self.bank_id

    def reset_and_seed(
        self,
        seed_alerts: List[SecurityAlert],
        analyst_notes: Optional[Dict[str, str]] = None,
        rotate_bank_id: bool = True,
    ) -> List[RetainedMemoryRecord]:
        """Reset memory bank and retain a curated batch of labeled historical incidents."""
        self.reset_bank(rotate_bank_id=rotate_bank_id)
        notes = analyst_notes or {}
        records: List[RetainedMemoryRecord] = []
        for alert in seed_alerts:
            verdict = (
                alert.ground_truth_label
                if alert.ground_truth_label != Verdict.UNREVIEWED
                else (
                    Verdict.CONFIRMED_FALSE_POSITIVE
                    if alert.demo_role == "seed_fp"
                    else Verdict.CONFIRMED_THREAT
                )
            )
            _, _, rec = self.retain_incident(
                alert=alert,
                verdict=verdict,
                analyst_note=notes.get(alert.id, ""),
            )
            records.append(rec)
        return records

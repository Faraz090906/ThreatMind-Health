"""Hindsight memory adapter using the shared schemas.py contracts.

Only synthetic alert context and analyst verdicts should be retained. Cloud
failures are mirrored to the configured local storage adapter and reported as
``local_fallback``; this module never embeds credentials.
"""

from __future__ import annotations

import os
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from schemas import Alert, InvestigationReport, RecalledMemory, VerdictType

try:
    from hindsight_client import Hindsight  # type: ignore
except ImportError:  # pragma: no cover - optional when running offline
    Hindsight = None  # type: ignore


CLINICAL_SYNONYM_GROUPS: List[Set[str]] = [
    {"oncology", "lymphoma", "malignancy", "cancer", "chemotherapy", "hematologic", "c83", "c84"},
    {"psychiatry", "psychiatric", "behavioral", "mental", "f32", "f41"},
    {"er", "emergency", "trauma", "handover", "night-shift", "on-call", "triage"},
    {"radiology", "pacs", "dicom", "imaging", "checksum", "qa"},
    {"oauth", "fhir", "scope", "scopes", "wildcard", "token", "welltrack"},
    {"paraphrased", "benchmarking", "rubric", "quality", "cohort", "quasi-identifiers", "zip-3", "postal", "age", "birth"},
    {"exfiltration", "telemetry", "analytics", "webhook", "ad-tech", "beacon", "egress"},
]


@dataclass
class RetainedMemoryRecord:
    """Local persistence shape; kept here so schemas.py remains untouched."""

    alert_id: str
    bank_id: str
    verdict: str
    content: str
    context: str
    metadata: Dict[str, Any] = field(default_factory=dict)
    backend: str = "local_fallback"
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    id: Optional[int] = None


def _value(obj: Any, *names: str, default: Any = None) -> Any:
    for name in names:
        if hasattr(obj, name):
            value = getattr(obj, name)
            if value is not None:
                return value
    return default


def _alert_fields(alert: Alert) -> Dict[str, Any]:
    """Read either the current Alert schema or the older app's alert shape."""
    entities = _value(alert, "entities")
    if entities is not None:
        get_entity = lambda key, default="": _value(entities, key, default=default)
        account = get_entity("account_id")
        app_id = get_entity("app_id")
        external_domain = get_entity("external_domain")
        phi_types = get_entity("phi_types", []) or []
        department = get_entity("department")
        target_department = get_entity("target_department")
        patient_cohort = get_entity("patient_cohort")
        user_role = get_entity("user_role")
        source_ip = get_entity("source_ip")
        record_count = get_entity("record_count", 0)
    else:
        account = _value(alert, "account", default="")
        app_id = _value(alert, "app_id", default="")
        external_domain = _value(alert, "external_domain", default="")
        phi_types = _value(alert, "phi_types", default=[]) or []
        meta = _value(alert, "metadata", default={}) or {}
        department = meta.get("department", "")
        target_department = meta.get("target_department", "")
        patient_cohort = meta.get("patient_cohort", "")
        user_role = meta.get("user_role", "")
        source_ip = _value(alert, "source_ip", default="")
        record_count = _value(alert, "query_count", default=0) or 0
    return {
        "id": str(_value(alert, "id", "alert_id", default="unknown")),
        "timestamp": str(_value(alert, "timestamp", default="")),
        "title": str(_value(alert, "title", "description", default="Security alert")),
        "surface": str(getattr(_value(alert, "surface", default="unknown"), "value", _value(alert, "surface", default="unknown"))),
        "event": str(_value(alert, "raw_event", "description", default="")),
        "account": account or "",
        "app_id": app_id or "",
        "external_domain": external_domain or "",
        "phi_types": [str(v) for v in phi_types],
        "department": department or "",
        "target_department": target_department or "",
        "patient_cohort": patient_cohort or "",
        "user_role": user_role or "",
        "source_ip": source_ip or "",
        "record_count": int(record_count or 0),
        "chain_id": str(_value(alert, "chain_id", "attack_chain_id", default="") or ""),
    }


def _verdict_text(verdict: Any) -> str:
    raw = str(getattr(verdict, "value", verdict)).strip().lower().replace(" ", "_").replace("-", "_")
    if raw in {"false_positive", "confirmed_false_positive"}:
        return "CONFIRMED FALSE POSITIVE (APPROVED HOSPITAL CLINICAL ROUTINE)"
    if raw in {"confirmed_threat", "threat"}:
        return "CONFIRMED SECURITY THREAT"
    return "UNREVIEWED INCIDENT"


def _verdict_schema_value(value: Any) -> Optional[VerdictType]:
    normalized = str(getattr(value, "value", value) or "").strip().lower().replace(" ", "_")
    if normalized in {"false_positive", "confirmed_false_positive"}:
        return VerdictType.FALSE_POSITIVE
    if normalized in {"confirmed_threat", "threat"}:
        return VerdictType.CONFIRMED_THREAT
    return None


def _expand_tokens(text: str) -> Set[str]:
    tokens = set(re.findall(r"[a-z0-9][a-z0-9.\-_]{1,}", text.lower()))
    expanded = set(tokens)
    for group in CLINICAL_SYNONYM_GROUPS:
        if tokens & group:
            expanded |= group
    return expanded


def _record_metadata(text: str, metadata: Any) -> Dict[str, Any]:
    result = dict(metadata) if isinstance(metadata, dict) else {}
    patterns = {
        "account_id": r"\baccount=([^,\n]+)",
        "app_id": r"\bapp_id=([^,\n]+)",
        "external_domain": r"\bexternal_domain=([^,\n]+)",
        "patient_cohort": r"\bpatient_cohort=([^,\n]+)",
    }
    for key, pattern in patterns.items():
        if not result.get(key):
            match = re.search(pattern, text, re.IGNORECASE)
            if match and match.group(1).strip().lower() not in {"none", "unknown"}:
                result[key] = match.group(1).strip()
    if not result.get("phi_types"):
        match = re.search(r"\bphi_types=([^\n]+)", text, re.IGNORECASE)
        if match:
            result["phi_types"] = [part.strip() for part in match.group(1).split(",") if part.strip().lower() != "none"]
    if not result.get("alert_id"):
        match = re.search(r"Hospital SOC Case ([A-Za-z0-9_-]+)", text)
        if match:
            result["alert_id"] = match.group(1)
    if not result.get("verdict"):
        upper = text.upper()
        if "CONFIRMED FALSE POSITIVE" in upper:
            result["verdict"] = "confirmed_false_positive"
        elif "CONFIRMED SECURITY THREAT" in upper:
            result["verdict"] = "confirmed_threat"
    return result


class ThreatMindMemory:
    """Retain reviewed synthetic incidents and recall related case context."""

    def __init__(
        self,
        storage: Any,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
        bank_id: Optional[str] = None,
    ) -> None:
        try:
            from dotenv import load_dotenv  # type: ignore

            load_dotenv()
        except ImportError:  # pragma: no cover - environment variables still work
            pass
        self.storage = storage
        self.api_key = api_key if api_key is not None else os.getenv("HINDSIGHT_API_KEY", "")
        self.base_url = (base_url or os.getenv("HINDSIGHT_BASE_URL", "https://api.hindsight.vectorize.io")).rstrip("/")
        self.bank_id = bank_id or os.getenv("HINDSIGHT_BANK_ID", "threatmind-health-soc-v1")
        saved_bank = "" if bank_id else self._get_state("active_bank_id", "")
        if saved_bank:
            self.bank_id = saved_bank
        else:
            self._set_state("active_bank_id", self.bank_id)

        self.last_error = ""
        self._client: Any = None
        self._cloud_verified = False
        if Hindsight is not None and self.api_key and "your_" not in self.api_key.lower() and not self.api_key.endswith("_here"):
            try:
                self._client = Hindsight(base_url=self.base_url, api_key=self.api_key)
            except Exception as exc:  # pragma: no cover - depends on SDK/runtime
                self.last_error = f"Hindsight client init failed: {exc}"

    @property
    def is_live_hindsight(self) -> bool:
        return self._client is not None and self._cloud_verified

    @property
    def backend_name(self) -> str:
        return "hindsight_cloud" if self.is_live_hindsight else "local_fallback"

    def status_summary(self) -> Dict[str, Any]:
        records = self._list_local_records()
        return {
            "backend": self.backend_name,
            "live_hindsight": self.is_live_hindsight,
            "cloud_configured": self._client is not None,
            "base_url": self.base_url,
            "bank_id": self.bank_id,
            "retained_count": len(records),
            "last_error": self.last_error,
        }

    def format_incident_memory(
        self,
        alert: Alert,
        verdict: Any,
        analyst_note: str = "",
        investigation: Optional[InvestigationReport] = None,
    ) -> str:
        fields = _alert_fields(alert)
        summary = _value(investigation, "summary", "executive_summary", default=fields["title"])
        mitre = _value(investigation, "mitre_tags", default=[]) or []
        hipaa = _value(investigation, "hipaa_tags", "hipaa_references", default=[]) or []
        parts = [
            f"Hospital SOC Case {fields['id']} | Analyst Verdict: {_verdict_text(verdict)}.",
            f"Title: {fields['title']}.",
            f"Security Surface: {fields['surface']}. Timestamp: {fields['timestamp']}.",
            (
                f"Entities: account={fields['account'] or 'unknown'}, role={fields['user_role'] or 'unknown'}, "
                f"department={fields['department'] or 'unknown'}, target_department={fields['target_department'] or 'unknown'}, "
                f"app_id={fields['app_id'] or 'none'}, source_ip={fields['source_ip'] or 'none'}, "
                f"external_domain={fields['external_domain'] or 'none'}, patient_cohort={fields['patient_cohort'] or 'none'}, "
                f"phi_types={', '.join(fields['phi_types']) or 'none'}, record_count={fields['record_count']}."
            ),
            f"Event Evidence: {fields['event']}",
            f"Investigation Summary: {summary}",
            f"Compliance & Threat Tags: HIPAA=[{', '.join(map(str, hipaa)) or 'Pending'}]; MITRE=[{', '.join(map(str, mitre)) or 'Pending'}].",
        ]
        if analyst_note.strip():
            parts.append(f"SOC Analyst Note: {analyst_note.strip()}")
        if _verdict_schema_value(verdict) == VerdictType.FALSE_POSITIVE:
            parts.append("Operational Guidance: Treat matching clinical activity as a routine candidate only; verify scope and confirm no external egress before reducing priority.")
        elif _verdict_schema_value(verdict) == VerdictType.CONFIRMED_THREAT:
            parts.append("Operational Guidance: Escalate related paraphrased queries, cross-department lookups, or outbound beacons for analyst review.")
        return "\n".join(parts)

    def retain_incident(
        self,
        alert: Alert,
        verdict: Any,
        analyst_note: str = "",
        investigation: Optional[InvestigationReport] = None,
    ) -> Tuple[bool, str, RetainedMemoryRecord]:
        fields = _alert_fields(alert)
        content = self.format_incident_memory(alert, verdict, analyst_note, investigation)
        verdict_value = str(getattr(verdict, "value", verdict))
        context = f"healthcare_soc_{fields['surface']}_{verdict_value}"
        metadata: Dict[str, Any] = {
            "alert_id": fields["id"],
            "surface": fields["surface"],
            "verdict": verdict_value,
            "account_id": fields["account"],
            "app_id": fields["app_id"],
            "external_domain": fields["external_domain"],
            "patient_cohort": fields["patient_cohort"],
            "phi_types": fields["phi_types"],
            "chain_id": fields["chain_id"],
        }
        backend = "local_fallback"
        if self._client is not None:
            try:
                self._client.retain(
                    bank_id=self.bank_id,
                    content=content,
                    context=context,
                    timestamp=fields["timestamp"],
                    metadata={key: value for key, value in metadata.items() if value not in (None, "", [])},
                )
                backend = "hindsight_cloud"
                self._cloud_verified = True
                self.last_error = ""
            except TypeError:
                try:
                    self._client.retain(bank_id=self.bank_id, content=content)
                    backend = "hindsight_cloud"
                    self._cloud_verified = True
                    self.last_error = ""
                except Exception as exc:
                    self._cloud_verified = False
                    self.last_error = f"Hindsight retain error: {exc}"
            except Exception as exc:
                self._cloud_verified = False
                self.last_error = f"Hindsight retain error: {exc}"

        record = RetainedMemoryRecord(
            alert_id=fields["id"], bank_id=self.bank_id, verdict=verdict_value,
            content=content, context=context, metadata=metadata, backend=backend,
        )
        record.id = self._save_local_record(record)
        return True, backend, record

    def build_recall_query(self, alert: Alert) -> str:
        fields = _alert_fields(alert)
        return (
            f"Find prior hospital security incidents, analyst verdicts, or approved clinical routines related to: {fields['title']}. "
            f"Surface: {fields['surface']}. Account: {fields['account']}. App: {fields['app_id']}. "
            f"Department: {fields['department']} -> {fields['target_department']}. Cohort: {fields['patient_cohort']}. "
            f"External domain: {fields['external_domain']}. Event details: {fields['event'][:360]}"
        )

    def recall_related(self, alert: Alert, top_k: int = 6) -> Tuple[List[RecalledMemory], str]:
        return self.recall_by_query(self.build_recall_query(alert), alert=alert, top_k=top_k)

    def recall_by_query(
        self, query: str, alert: Optional[Alert] = None, top_k: int = 6
    ) -> Tuple[List[RecalledMemory], str]:
        if self._client is not None:
            try:
                response = self._client.recall(bank_id=self.bank_id, query=query)
                self._cloud_verified = True
                self.last_error = ""
                items = getattr(response, "results", None)
                if items is None and isinstance(response, dict):
                    items = response.get("results", [])
                memories = [
                    self._cloud_memory(item, idx)
                    for idx, item in enumerate((items or [])[:max(0, top_k)])
                ]
                memories = [item for item in memories if item is not None]
                if memories:
                    return memories, "hindsight_cloud"
                if not self._list_local_records():
                    return [], "hindsight_cloud"
                return self._local_recall(query, alert, top_k), "hindsight_cloud_mirror"
            except Exception as exc:
                self._cloud_verified = False
                self.last_error = f"Hindsight recall error: {exc}"
        return self._local_recall(query, alert, top_k), "local_fallback"

    def _cloud_memory(self, item: Any, idx: int) -> Optional[RecalledMemory]:
        if isinstance(item, dict):
            text = str(item.get("text") or item.get("content") or "").strip()
            memory_id = str(item.get("id") or f"hs-{idx}")
            score = item.get("score")
            metadata = item.get("metadata") or {}
            timestamp = item.get("timestamp")
        else:
            text = str(_value(item, "text", "content", default="")).strip()
            memory_id = str(_value(item, "id", default=f"hs-{idx}"))
            score = _value(item, "score")
            metadata = _value(item, "metadata", default={}) or {}
            timestamp = _value(item, "timestamp")
        if not text:
            return None
        metadata = _record_metadata(text, metadata)
        raw_score = float(score) if isinstance(score, (int, float)) else None
        score_value = min(max(raw_score, 0.0), 1.0) if raw_score is not None else None
        return RecalledMemory(
            memory_id=memory_id,
            incident_id=str(metadata.get("alert_id") or "unknown"),
            summary=text,
            account=metadata.get("account_id"),
            app_id=metadata.get("app_id"),
            external_domain=metadata.get("external_domain"),
            phi_types=metadata.get("phi_types") or [],
            analyst_verdict=_verdict_schema_value(metadata.get("verdict")),
            relevance_score=score_value,
            timestamp=timestamp,
        )

    def _list_local_records(self) -> List[Any]:
        payload = self._get_state(self._records_key(), "")
        if payload:
            try:
                raw_records = json.loads(payload)
                return [RetainedMemoryRecord(**item) for item in raw_records]
            except (TypeError, ValueError, json.JSONDecodeError) as exc:
                self.last_error = f"Local memory read error: {exc}"
                return []
        # Compatibility for the previous SQLite adapter, when supplied by a caller.
        list_records = getattr(self.storage, "list_retained_memories", None)
        return list_records(self.bank_id) if callable(list_records) else []

    def _records_key(self) -> str:
        return f"hindsight_memory_records:{self.bank_id}"

    def _get_state(self, key: str, default: str = "") -> str:
        getter = getattr(self.storage, "get_demo_state", None)
        if callable(getter):
            value = getter(key, default)
            return default if value is None else str(value)
        getter = getattr(self.storage, "get_state", None)
        if callable(getter):
            value = getter(key, default)
            return default if value is None else str(value)
        return default

    def _set_state(self, key: str, value: str) -> bool:
        setter = getattr(self.storage, "set_demo_state", None)
        if callable(setter):
            setter(key, value)
            return True
        setter = getattr(self.storage, "set_state", None)
        if callable(setter):
            setter(key, value)
            return True
        return False

    def _save_local_record(self, record: RetainedMemoryRecord) -> int:
        records = self._list_local_records()
        record.id = max((int(item.id or 0) for item in records), default=0) + 1
        records.append(record)
        serialized = [
            {
                "alert_id": item.alert_id,
                "bank_id": item.bank_id,
                "verdict": item.verdict,
                "content": item.content,
                "context": item.context,
                "metadata": item.metadata,
                "backend": item.backend,
                "created_at": item.created_at,
                "id": item.id,
            }
            for item in records
        ]
        if not self._set_state(self._records_key(), json.dumps(serialized)):
            raise RuntimeError("Storage adapter must provide set_demo_state(key, value) for local memory fallback.")
        return int(record.id)

    def _local_recall(self, query: str, alert: Optional[Alert], top_k: int) -> List[RecalledMemory]:
        fields = _alert_fields(alert) if alert is not None else {}
        query_tokens = _expand_tokens(query)
        scored: List[Tuple[float, Any]] = []
        for record in self._list_local_records():
            if alert is not None and record.alert_id == fields["id"]:
                continue
            tokens = _expand_tokens(str(record.content))
            union = max(len(query_tokens | tokens), 1)
            score = len(query_tokens & tokens) / union
            meta = record.metadata or {}
            if alert is not None:
                for key, weight in (
                    ("app_id", 0.35), ("account_id", 0.40), ("patient_cohort", 0.30),
                    ("external_domain", 0.35), ("department", 0.15), ("target_department", 0.22),
                ):
                    value = fields.get(key) or ""
                    if value and value.lower() == str(meta.get(key, "")).lower():
                        score += weight
            if score >= 0.14:
                scored.append((min(round(score, 3), 0.99), record))
        scored.sort(key=lambda pair: pair[0], reverse=True)
        result: List[RecalledMemory] = []
        for score, record in scored[:max(0, top_k)]:
            meta = _record_metadata(record.content, record.metadata)
            result.append(RecalledMemory(
                memory_id=f"local-{record.id or record.alert_id}",
                incident_id=record.alert_id,
                summary=record.content,
                account=meta.get("account_id"),
                app_id=meta.get("app_id"),
                external_domain=meta.get("external_domain"),
                phi_types=meta.get("phi_types") or [],
                analyst_verdict=_verdict_schema_value(record.verdict),
                relevance_score=score,
                timestamp=record.created_at,
            ))
        return result

    def reflect_hospital_patterns(self, query: Optional[str] = None) -> Tuple[str, str]:
        prompt = query or (
            "Summarize retained confirmed threats and analyst-confirmed false-positive clinical routines. "
            "Treat memories as context for human review, not proof."
        )
        if self._client is not None:
            try:
                response = self._client.reflect(bank_id=self.bank_id, query=prompt)
                self._cloud_verified = True
                text = _value(response, "text", default=None)
                if text is None and isinstance(response, dict):
                    text = response.get("text") or response.get("response") or response.get("answer")
                if text:
                    self.last_error = ""
                    return str(text).strip(), "hindsight_cloud"
            except Exception as exc:
                self._cloud_verified = False
                self.last_error = f"Hindsight reflect error: {exc}"
        return self._local_reflect(), "local_fallback"

    def _local_reflect(self) -> str:
        records = self._list_local_records()
        if not records:
            return "Memory bank is empty. Retain a synthetic alert and analyst verdict to add context."
        threats = [r for r in records if _verdict_schema_value(r.verdict) == VerdictType.CONFIRMED_THREAT]
        routines = [r for r in records if _verdict_schema_value(r.verdict) == VerdictType.FALSE_POSITIVE]
        lines = ["### Retained Hospital Security Context", "", "**Confirmed threat verdicts:**"]
        lines.extend([f"- {r.alert_id}: {r.content}" for r in threats] or ["- None retained."])
        lines.extend(["", "**Confirmed false-positive routines:**"])
        lines.extend([f"- {r.alert_id}: {r.content}" for r in routines] or ["- None retained."])
        return "\n".join(lines)

    def reset_bank(self, rotate_bank_id: bool = True) -> str:
        if self._client is not None and hasattr(self._client, "delete_bank"):
            try:
                self._client.delete_bank(bank_id=self.bank_id)
            except Exception as exc:
                self.last_error = f"Hindsight bank reset notice: {exc}"
        if rotate_bank_id:
            base = os.getenv("HINDSIGHT_BANK_ID", "threatmind-health-soc-v1")
            self.bank_id = f"{base}-{datetime.now(timezone.utc).strftime('%H%M%S')}"
            self._set_state("active_bank_id", self.bank_id)
        return self.bank_id

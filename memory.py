"""Hindsight memory adapter using the shared schemas.py contracts.

Only synthetic alert context and analyst verdicts should be retained. Cloud
failures are mirrored to the configured local storage adapter and reported as
``local_fallback``; this module never embeds credentials.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Iterator, List, Optional, Set, Tuple

from schemas import Alert, AnalystVerdict, InvestigationReport, RecalledMemory, VerdictType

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
    """Local persistence shape; kept here so schemas.py remains untouched.

    Supports both attribute access (``record.backend``) and dict-style access
    (``record["backend"]``) for callers like service.py, ui/workbench.py, and tests.
    """

    alert_id: str
    bank_id: str
    verdict: str
    content: str
    context: str
    metadata: Dict[str, Any] = field(default_factory=dict)
    backend: str = "local_fallback"
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    id: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "alert_id": self.alert_id,
            "bank_id": self.bank_id,
            "verdict": self.verdict,
            "content": self.content,
            "context": self.context,
            "metadata": self.metadata,
            "backend": self.backend,
            "created_at": self.created_at,
        }

    def __getitem__(self, key: str) -> Any:
        return self.to_dict()[key]

    def get(self, key: str, default: Any = None) -> Any:
        return self.to_dict().get(key, default)

    def keys(self):
        return self.to_dict().keys()

    def items(self):
        return self.to_dict().items()

    def __iter__(self) -> Iterator[str]:
        return iter(self.to_dict())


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
        title = str(_value(alert, "title", "description", default="Security alert"))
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
        title = str(meta.get("title") or _value(alert, "description", default="Security alert"))

    raw_ts = _value(alert, "timestamp", default="")
    timestamp_str = raw_ts.isoformat() if isinstance(raw_ts, datetime) else str(raw_ts)
    return {
        "id": str(_value(alert, "alert_id", "id", default="unknown")),
        "timestamp": timestamp_str,
        "title": title,
        "surface": str(getattr(_value(alert, "surface", default="unknown"), "value", _value(alert, "surface", default="unknown"))),
        "event": str(_value(alert, "description", "raw_event", default="")),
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
        "chain_id": str(_value(alert, "attack_chain_id", "chain_id", default="") or ""),
    }


def _verdict_text(verdict: Any) -> str:
    raw = str(getattr(verdict, "value", verdict)).strip().lower().replace(" ", "_").replace("-", "_")
    if raw in {"false_positive", "confirmed_false_positive"}:
        return "CONFIRMED FALSE POSITIVE (APPROVED HOSPITAL CLINICAL ROUTINE)"
    if raw in {"confirmed_threat", "threat"}:
        return "CONFIRMED SECURITY THREAT"
    return "UNREVIEWED INCIDENT"


def _verdict_schema_value(value: Any) -> Optional[VerdictType]:
    normalized = str(getattr(value, "value", value) or "").strip().lower().replace(" ", "_").replace("-", "_")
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
    phi_raw = result.get("phi_types")
    if isinstance(phi_raw, str):
        result["phi_types"] = [part.strip() for part in phi_raw.split(",") if part.strip() and part.strip().lower() != "none"]
    elif not phi_raw:
        match = re.search(r"\bphi_types=([^\n]+)", text, re.IGNORECASE)
        if match:
            cleaned = match.group(1).split(", record_count=")[0]
            result["phi_types"] = [part.strip() for part in cleaned.split(",") if part.strip() and part.strip().lower() != "none"]
    if not result.get("alert_id"):
        match = re.search(r"Hospital SOC Case ([A-Za-z0-9_-]+)", text)
        if match:
            result["alert_id"] = match.group(1)
        else:
            inc_match = re.search(r"\b(?:INC|ALT|CUSTOM)-[A-Za-z0-9_-]+\b", text)
            if inc_match:
                result["alert_id"] = inc_match.group(0)
    if not result.get("verdict"):
        upper = text.upper()
        if "CONFIRMED FALSE POSITIVE" in upper or "FALSE_POSITIVE" in upper:
            result["verdict"] = VerdictType.FALSE_POSITIVE.value
        elif "CONFIRMED SECURITY THREAT" in upper or "CONFIRMED_THREAT" in upper:
            result["verdict"] = VerdictType.CONFIRMED_THREAT.value
    return result


def _stringify_metadata(metadata: Dict[str, Any]) -> Dict[str, str]:
    """Convert metadata to dict[str, str] as required by hindsight-client retain()."""
    out: Dict[str, str] = {}
    for key, value in metadata.items():
        if value in (None, "", []):
            continue
        if isinstance(value, (list, tuple)):
            joined = ", ".join(str(v).strip() for v in value if str(v).strip())
            if joined:
                out[key] = joined
        else:
            out[key] = str(value)
    return out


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
        saved_bank = self._get_state("active_bank_id", "")
        if saved_bank and bank_id is None:
            self.bank_id = saved_bank
        else:
            self._set_state("active_bank_id", self.bank_id)

        self.last_error = ""
        self._client: Any = None
        self._cloud_verified = False
        if Hindsight is not None and self.api_key and "your_" not in self.api_key.lower() and not self.api_key.endswith("_here"):
            try:
                self._client = Hindsight(base_url=self.base_url, api_key=self.api_key, timeout=30.0, max_attempts=1)
            except TypeError:
                try:
                    self._client = Hindsight(base_url=self.base_url, api_key=self.api_key)
                except Exception as exc:  # pragma: no cover
                    self.last_error = f"Hindsight client init failed: {exc}"
            except Exception as exc:  # pragma: no cover - depends on SDK/runtime
                self.last_error = f"Hindsight client init failed: {exc}"

    @property
    def client(self) -> Any:
        """Compatibility alias for callers/tests inspecting or disabling the client."""
        return self._client

    @client.setter
    def client(self, value: Any) -> None:
        self._client = value
        if value is None:
            self._cloud_verified = False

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

    def records(self) -> List[Dict[str, Any]]:
        """Return retained local records as JSON-friendly dicts for Memory Inspector UI."""
        return [
            r.to_dict() if isinstance(r, RetainedMemoryRecord) else dict(r)
            for r in reversed(self._list_local_records())
        ]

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
            parts.append(
                "Operational Guidance: Treat matching clinical activity as supporting routine context only, not proof; "
                "require human analyst review to confirm shift scope and zero external egress."
            )
        elif _verdict_schema_value(verdict) == VerdictType.CONFIRMED_THREAT:
            parts.append(
                "Operational Guidance: Treat related paraphrased queries, cross-department lookups, or outbound beacons "
                "as elevated context for human analyst triage."
            )
        return "\n".join(parts)

    def retain_incident(
        self,
        alert: Alert,
        verdict: Any,
        analyst_note: Any = "",
        investigation: Optional[InvestigationReport] = None,
        *,
        report: Optional[InvestigationReport] = None,
    ) -> RetainedMemoryRecord:
        """Retain a reviewed synthetic alert into Hindsight Cloud with local mirror fallback.

        Accepts both ``(alert, AnalystVerdict, report)`` (used by service.py / eval.py)
        and ``(alert, VerdictType, analyst_note, investigation)``.
        """
        resolved_note = ""
        resolved_report = report or investigation
        resolved_verdict = verdict

        if isinstance(verdict, AnalystVerdict):
            resolved_verdict = verdict.verdict
            resolved_note = verdict.note or ""
            if isinstance(analyst_note, InvestigationReport):
                resolved_report = analyst_note
            elif isinstance(analyst_note, str) and analyst_note.strip() and not resolved_note:
                resolved_note = analyst_note.strip()
        else:
            if isinstance(analyst_note, InvestigationReport):
                resolved_report = analyst_note
            elif isinstance(analyst_note, str):
                resolved_note = analyst_note

        fields = _alert_fields(alert)
        content = self.format_incident_memory(alert, resolved_verdict, resolved_note, resolved_report)
        verdict_value = str(getattr(resolved_verdict, "value", resolved_verdict))
        context = f"healthcare_soc_{fields['surface']}_{verdict_value}"
        metadata: Dict[str, Any] = {
            "alert_id": fields["id"],
            "surface": fields["surface"],
            "verdict": verdict_value,
            "account_id": fields["account"],
            "app_id": fields["app_id"],
            "department": fields["department"],
            "target_department": fields["target_department"],
            "external_domain": fields["external_domain"],
            "patient_cohort": fields["patient_cohort"],
            "phi_types": fields["phi_types"],
            "note": resolved_note,
        }
        backend = "local_fallback"
        if self._client is not None:
            cloud_meta = _stringify_metadata(metadata)
            try:
                self._client.retain(
                    bank_id=self.bank_id,
                    content=content,
                    context=context,
                    timestamp=fields["timestamp"],
                    metadata=cloud_meta,
                    tags=[fields["surface"], verdict_value],
                )
                backend = "hindsight_cloud"
                self._cloud_verified = True
                self.last_error = ""
            except TypeError:
                try:
                    self._client.retain(bank_id=self.bank_id, content=content, metadata=cloud_meta)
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
            alert_id=fields["id"],
            bank_id=self.bank_id,
            verdict=verdict_value,
            content=content,
            context=context,
            metadata=metadata,
            backend=backend,
        )
        record.id = self._save_local_record(record)
        return record

    def build_recall_query(self, alert: Alert) -> str:
        fields = _alert_fields(alert)
        return (
            f"Find prior hospital security incidents, analyst verdicts, or clinical routines related to: {fields['title']}. "
            f"Surface: {fields['surface']}. Account: {fields['account']}. App: {fields['app_id']}. "
            f"Department: {fields['department']} -> {fields['target_department']}. Cohort: {fields['patient_cohort']}. "
            f"External domain: {fields['external_domain']}. Event details: {fields['event'][:360]}"
        )

    def recall_related(self, alert: Alert, top_k: int = 6) -> Tuple[List[RecalledMemory], str]:
        return self.recall_by_query(self.build_recall_query(alert), top_k=top_k, alert=alert)

    def recall_by_query(
        self,
        query: str,
        top_k: int = 6,
        alert: Optional[Alert] = None,
    ) -> Tuple[List[RecalledMemory], str]:
        current_id = _alert_fields(alert)["id"] if alert is not None else None
        local_by_id = {r.alert_id: r for r in self._list_local_records()}

        if self._client is not None:
            try:
                response = self._client.recall(bank_id=self.bank_id, query=query)
                self._cloud_verified = True
                self.last_error = ""
                items = getattr(response, "results", None)
                if items is None and isinstance(response, dict):
                    items = response.get("results", [])
                memories: List[RecalledMemory] = []
                for idx, item in enumerate(items or []):
                    mem = self._cloud_memory(item, idx, local_by_id)
                    if mem is None:
                        continue
                    if current_id and mem.incident_id == current_id:
                        continue
                    memories.append(mem)
                    if len(memories) >= max(0, top_k):
                        break
                if memories:
                    return memories, "hindsight_cloud"
                if not local_by_id:
                    return [], "hindsight_cloud"
                return self._local_recall(query, alert, top_k), "hindsight_cloud_mirror"
            except Exception as exc:
                self._cloud_verified = False
                self.last_error = f"Hindsight recall error: {exc}"
        return self._local_recall(query, alert, top_k), "local_fallback"

    def _cloud_memory(
        self,
        item: Any,
        idx: int,
        local_by_id: Optional[Dict[str, RetainedMemoryRecord]] = None,
    ) -> Optional[RecalledMemory]:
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
        incident_id = str(metadata.get("alert_id") or f"hs-{idx}")

        # Hydrate structured entity/verdict fields from matching local audit metadata if Cloud omitted metadata
        if local_by_id and incident_id in local_by_id:
            local_meta = local_by_id[incident_id].metadata or {}
            for key in ("account_id", "app_id", "external_domain", "phi_types", "verdict"):
                if not metadata.get(key) and local_meta.get(key):
                    metadata[key] = local_meta[key]

        raw_score = float(score) if isinstance(score, (int, float)) else None
        score_value = min(max(raw_score, 0.0), 1.0) if raw_score is not None else None
        return RecalledMemory(
            memory_id=memory_id,
            incident_id=incident_id,
            summary=text,
            account=metadata.get("account_id") or None,
            app_id=metadata.get("app_id") or None,
            external_domain=metadata.get("external_domain") or None,
            phi_types=metadata.get("phi_types") if isinstance(metadata.get("phi_types"), list) else [],
            analyst_verdict=_verdict_schema_value(metadata.get("verdict")),
            relevance_score=score_value,
            timestamp=timestamp,
        )

    def _list_local_records(self) -> List[RetainedMemoryRecord]:
        payload = self._get_state(self._records_key(), "")
        if payload:
            try:
                raw_records = json.loads(payload)
                return [RetainedMemoryRecord(**item) for item in raw_records]
            except (TypeError, ValueError, json.JSONDecodeError) as exc:
                self.last_error = f"Local memory read error: {exc}"
                return []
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
        records = [r for r in self._list_local_records() if r.alert_id != record.alert_id]
        record.id = max((int(item.id or 0) for item in records), default=0) + 1
        records.append(record)
        serialized = [item.to_dict() for item in records]
        if not self._set_state(self._records_key(), json.dumps(serialized)):
            raise RuntimeError("Storage adapter must provide set_demo_state(key, value) for local memory fallback.")
        return int(record.id)

    def _local_recall(self, query: str, alert: Optional[Alert], top_k: int) -> List[RecalledMemory]:
        fields = _alert_fields(alert) if alert is not None else {}
        query_tokens = _expand_tokens(query)
        scored: List[Tuple[float, RetainedMemoryRecord]] = []
        for record in self._list_local_records():
            if alert is not None and record.alert_id == fields["id"]:
                continue
            tokens = _expand_tokens(str(record.content))
            union = max(len(query_tokens | tokens), 1)
            score = len(query_tokens & tokens) / union
            meta = record.metadata or {}
            if alert is not None:
                entity_pairs = (
                    ("app_id", "app_id", 0.35),
                    ("account", "account_id", 0.40),
                    ("patient_cohort", "patient_cohort", 0.30),
                    ("external_domain", "external_domain", 0.35),
                    ("department", "department", 0.15),
                    ("target_department", "target_department", 0.22),
                )
                for field_key, meta_key, weight in entity_pairs:
                    value = str(fields.get(field_key) or "").strip()
                    if value and value.lower() == str(meta.get(meta_key, "")).strip().lower():
                        score += weight
            if score >= 0.14:
                scored.append((min(round(score, 3), 0.99), record))
        scored.sort(key=lambda pair: pair[0], reverse=True)
        result: List[RecalledMemory] = []
        for score, record in scored[:max(0, top_k)]:
            meta = _record_metadata(record.content, record.metadata)
            result.append(
                RecalledMemory(
                    memory_id=f"local-{record.id or record.alert_id}",
                    incident_id=record.alert_id,
                    summary=record.content,
                    account=meta.get("account_id") or None,
                    app_id=meta.get("app_id") or None,
                    external_domain=meta.get("external_domain") or None,
                    phi_types=meta.get("phi_types") if isinstance(meta.get("phi_types"), list) else [],
                    analyst_verdict=_verdict_schema_value(record.verdict),
                    relevance_score=score,
                    timestamp=record.created_at,
                )
            )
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
        if rotate_bank_id:
            base = os.getenv("HINDSIGHT_BANK_ID", "threatmind-health-soc-v1")
            self.bank_id = f"{base}-{datetime.now(timezone.utc).strftime('%H%M%S')}"
            self._set_state("active_bank_id", self.bank_id)
        return self.bank_id

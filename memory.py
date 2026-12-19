"""Hindsight cognitive memory engine using the shared schemas.py contracts.

Leverages Hindsight 1.3.2 native capabilities:
  - Bank domain mission (`set_mission`) & clinical safety directive (`create_directive`)
  - Structured entity-graph `retain()` (`document_id`, `entities`, `metadata`, `tags`, `timestamp`)
    with strict `RetainResponse.success` verification
  - Explainable `recall()` extracting real Hindsight `RecallScores` (`final`, `semantic`,
    `keyword`, `reranker`), `document_id`, `entities`, `occurred_start`, incident deduplication,
    and entity-overlap explanations (`explain_recall`)
  - Memory Provenance (`get_incident_provenance`) linking any recalled ID back to its
    original Alert, InvestigationReports, and AnalystVerdict
  - Grounded Hindsight `reflect()` (`include_facts=True`, `based_on` provenance) that never
    masquerades local dumps as real Hindsight reflections

Only synthetic alert context and analyst verdicts should be retained. Cloud
failures are mirrored locally and labeled honestly as ``local_fallback``.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Iterator, List, Optional, Set, Tuple

from backend.schemas import Alert, AnalystVerdict, InvestigationMode, InvestigationReport, RecalledMemory, VerdictType

try:
    from hindsight_client import Hindsight  # type: ignore
except ImportError:  # pragma: no cover - optional when running offline
    Hindsight = None  # type: ignore


BANK_MISSION = (
    "Healthcare SOC persistent memory bank for ThreatMind Health. Track multi-step synthetic PHI "
    "access/exfiltration sequences across clinical AI chatbots, EHR databases, IAM, and outbound APIs, "
    "as well as analyst-verified routine clinical workflows (e.g., ER shift handovers, radiology QA)."
)

BANK_DIRECTIVE_NAME = "healthcare_soc_advisory_boundary"
BANK_DIRECTIVE_CONTENT = (
    "Treat every prior CONFIRMED_THREAT or FALSE_POSITIVE verdict strictly as supporting historical "
    "context for human SOC analyst review, never as automatic proof or automatic alert suppression. "
    "Always preserve incident IDs, overlapping entities, and uncertainty."
)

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
    entities: List[Dict[str, str]] = field(default_factory=list)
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
            "entities": self.entities,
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


def _parse_utc_dt(value: Any) -> Optional[datetime]:
    """Parse datetime or ISO-8601 string into a timezone-aware UTC datetime."""
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc) if value.tzinfo else value.replace(tzinfo=timezone.utc)
    try:
        parsed = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
        return parsed.astimezone(timezone.utc) if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _alert_fields(alert: Alert) -> Dict[str, Any]:
    """Read either the current Alert schema or the older alert shape."""
    entities = _value(alert, "entities")
    meta = _value(alert, "metadata", default={}) or {}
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
        external_domain = _value(alert, "external_domain", default="") or str(meta.get("destination") or "")
        phi_types = _value(alert, "phi_types", default=[]) or []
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
        "event_type": str(meta.get("event_type") or ""),
        "outcome": str(meta.get("outcome") or ""),
        "resource_ref": (
            f"ref:{hashlib.sha256(str(raw_ref).encode('utf-8')).hexdigest()[:12]}"
            if (raw_ref := str(meta.get("resource_ref") or meta.get("resource_reference") or "").strip())
            else ""
        ),
        "indicator_tags": [
            str(t).strip().lower()[:40]
            for t in (meta.get("indicator_tags") or [])
            if str(t).strip()
        ][:6] if isinstance(meta.get("indicator_tags"), (list, tuple, set)) else [],
        "prompt_injection_detected": bool(meta.get("prompt_injection_detected")),
    }


def _build_hindsight_entities(fields: Dict[str, Any]) -> List[Dict[str, str]]:
    """Build explicit Hindsight EntityInput list [{'text': ..., 'type': ...}] for graph linking."""
    candidates = [
        (fields.get("id"), "incident"),
        (fields.get("account"), "account"),
        (fields.get("app_id"), "application"),
        (fields.get("external_domain"), "external_domain"),
        (fields.get("patient_cohort"), "patient_cohort"),
        (fields.get("department"), "department"),
        (fields.get("target_department"), "target_department"),
    ]
    seen: Set[Tuple[str, str]] = set()
    entities: List[Dict[str, str]] = []
    for raw_text, ent_type in candidates:
        text = str(raw_text or "").strip()
        if not text or text.lower() in {"none", "unknown"}:
            continue
        key = (text.lower(), ent_type)
        if key not in seen:
            seen.add(key)
            entities.append({"text": text, "type": ent_type})
    return entities


def _verdict_text(verdict: Any) -> str:
    raw = str(getattr(verdict, "value", verdict)).strip().lower().replace(" ", "_").replace("-", "_")
    if raw in {"false_positive", "confirmed_false_positive"}:
        return "CONFIRMED FALSE POSITIVE (VERIFIED HOSPITAL CLINICAL ROUTINE)"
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


def _extract_scores(item: Any) -> Tuple[Optional[float], Dict[str, Optional[float]]]:
    """Extract Hindsight 1.3.2 RecallScores (final, reranker, semantic, keyword)."""
    raw_scores = item.get("scores") if isinstance(item, dict) else _value(item, "scores")
    breakdown: Dict[str, Optional[float]] = {
        "final": None,
        "reranker": None,
        "semantic": None,
        "keyword": None,
    }
    if raw_scores is not None:
        for k in ("final", "reranker", "semantic", "keyword"):
            val = raw_scores.get(k) if isinstance(raw_scores, dict) else getattr(raw_scores, k, None)
            if isinstance(val, (int, float)):
                breakdown[k] = round(min(max(float(val), 0.0), 1.0), 4)
    else:
        legacy = item.get("score") if isinstance(item, dict) else _value(item, "score")
        if isinstance(legacy, (int, float)):
            breakdown["final"] = round(min(max(float(legacy), 0.0), 1.0), 4)

    primary = breakdown["final"] or breakdown["reranker"] or breakdown["semantic"] or breakdown["keyword"]
    return primary, breakdown


def _record_metadata(text: str, metadata: Any, document_id: Optional[str] = None) -> Dict[str, Any]:
    result = dict(metadata) if isinstance(metadata, dict) else {}
    if document_id and not result.get("alert_id"):
        result["alert_id"] = str(document_id).strip()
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


class _HindsightCloudProxy:
    """Lazy, event-loop-safe proxy for Hindsight Cloud SDK operations.

    Avoids instantiating a persistent `Hindsight` client (and its bound `aiohttp` loop)
    inside `__init__`, preventing Python 3.13 loop-deprecation warnings and unclosed
    session errors during threadpool / pytest teardown.
    """

    def __init__(self, memory_ref: "ThreatMindMemory") -> None:
        self._mem = memory_ref

    def _op(self, async_name: str, sync_name: str, **kwargs: Any) -> Any:
        return self._mem.run_cloud_op(async_name, sync_name, **kwargs)

    def retain(self, **kwargs: Any) -> Any:
        return self._op("aretain", "retain", **kwargs)

    def recall(self, **kwargs: Any) -> Any:
        return self._op("arecall", "recall", **kwargs)

    def reflect(self, **kwargs: Any) -> Any:
        return self._op("areflect", "reflect", **kwargs)

    def set_mission(self, **kwargs: Any) -> Any:
        return self._op("aset_mission", "set_mission", **kwargs)

    def create_directive(self, **kwargs: Any) -> Any:
        return self._op("acreate_directive", "create_directive", **kwargs)

    def create_mental_model(self, **kwargs: Any) -> Any:
        return self._op("acreate_mental_model", "create_mental_model", **kwargs)

    def list_mental_models(self, **kwargs: Any) -> Any:
        return self._op("alist_mental_models", "list_mental_models", **kwargs)

    def refresh_mental_model(self, **kwargs: Any) -> Any:
        return self._op("arefresh_mental_model", "refresh_mental_model", **kwargs)

    def create_knowledge_bank(self, **kwargs: Any) -> Any:
        return self._op("acreate_knowledge_bank", "create_knowledge_bank", **kwargs)

    def ingest_knowledge_texts(self, **kwargs: Any) -> Any:
        return self._op("aingest_knowledge_texts", "ingest_knowledge_texts", **kwargs)

    def search_knowledge_bank(self, **kwargs: Any) -> Any:
        return self._op("asearch_knowledge_bank", "search_knowledge_bank", **kwargs)

    def close(self) -> None:
        return None


class ThreatMindMemory:
    """Structured Hindsight persistent memory engine with provenance & explainable recall."""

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
        except ImportError:  # pragma: no cover
            pass
        self.storage = storage
        raw_api_key = api_key if api_key is not None else os.getenv("HINDSIGHT_API_KEY", "")
        self.api_key = (raw_api_key or "").strip()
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
        self._configured_banks: Set[str] = set()
        self._last_recall_details: Dict[str, Dict[str, Any]] = {}
        self._last_recall_meta: Dict[str, Any] = {}
        self._lock = threading.RLock()
        self.cache_ttl_seconds = int(os.getenv("HINDSIGHT_CACHE_TTL_S", "3600"))
        self._stats: Dict[str, int] = {
            "retain_calls": 0,
            "cloud_retain_calls": 0,
            "duplicate_retain_skips": 0,
            "recall_calls": 0,
            "cloud_recall_calls": 0,
            "reflect_calls": 0,
            "cache_hits": 0,
            "cache_misses": 0,
        }

        if Hindsight is not None and self.api_key and "your_" not in self.api_key.lower() and not self.api_key.endswith("_here"):
            self._client = _HindsightCloudProxy(self)

    @property
    def client(self) -> Any:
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

    @property
    def last_recall_metadata(self) -> Dict[str, Any]:
        return dict(self._last_recall_meta)

    def efficiency_stats(self) -> Dict[str, Any]:
        """Return observed Hindsight call, cache hit/miss, and duplicate-suppression counters."""
        with self._lock:
            hits = self._stats["cache_hits"]
            misses = self._stats["cache_misses"]
            total_cache = hits + misses
            cache_entries = (
                self.storage.count_recall_cache(self.bank_id)
                if hasattr(self.storage, "count_recall_cache")
                else 0
            )
            return {
                **self._stats,
                "cache_hit_rate": round(hits / total_cache, 3) if total_cache else 0.0,
                "cache_ttl_seconds": self.cache_ttl_seconds,
                "recall_cache_entries": cache_entries,
            }

    def sweep_expired_cache(self) -> int:
        """Sweep expired rows from the dedicated SQLite recall cache table."""
        if hasattr(self.storage, "sweep_expired_recall_cache"):
            return int(self.storage.sweep_expired_recall_cache(time.time()))
        return 0

    def recall_structured(
        self,
        alert: Alert,
        top_k: int = 6,
        *,
        budget: str = "mid",
        use_cache: bool = True,
    ) -> Dict[str, Any]:
        """Return explicitly separated threat_memories and routine_memories with provenance."""
        memories, backend = self.recall_related(
            alert,
            top_k=top_k,
            budget=budget,
            split_by_verdict=True,
            use_cache=use_cache,
        )
        explanations = {e["incident_id"]: e for e in self.explain_recall(alert, memories)}
        comparisons = {c["incident_id"]: c for c in self.compare_workflow_behavior(alert, memories)}

        def _entry(m: RecalledMemory) -> Dict[str, Any]:
            exp = explanations.get(m.incident_id, {})
            cmp_item = comparisons.get(m.incident_id, {})
            return {
                "incident_id": m.incident_id,
                "analyst_verdict": m.analyst_verdict.value if m.analyst_verdict else "UNREVIEWED",
                "relevance": m.relevance_score,
                "matched_attributes": cmp_item.get("matched_attributes", exp.get("overlapping_entities", [])),
                "deviations": cmp_item.get("deviations", []),
                "prior_verdict_cannot_auto_apply": cmp_item.get("prior_verdict_cannot_auto_apply", False),
                "summary": m.summary,
            }

        threats = [_entry(m) for m in memories if m.analyst_verdict == VerdictType.CONFIRMED_THREAT]
        routines = [_entry(m) for m in memories if m.analyst_verdict == VerdictType.FALSE_POSITIVE]
        return {
            "threat_memories": threats,
            "routine_memories": routines,
            "source_backend": backend,
            "recall_metadata": self.last_recall_metadata,
        }

    def _memory_version(self) -> str:
        return self._get_state(f"memory_version:{self.bank_id}", "0")

    def _bump_memory_version(self) -> str:
        try:
            nxt = str(int(self._memory_version()) + 1)
        except ValueError:
            nxt = "1"
        self._set_state(f"memory_version:{self.bank_id}", nxt)
        if hasattr(self.storage, "invalidate_recall_cache"):
            self.storage.invalidate_recall_cache(self.bank_id)
        return nxt

    def _read_recall_cache(self, cache_key: str) -> Optional[str]:
        if hasattr(self.storage, "get_recall_cache"):
            return self.storage.get_recall_cache(cache_key, time.time())
        return self._get_state(cache_key) or None

    def _write_recall_cache(self, cache_key: str, payload: Dict[str, Any]) -> None:
        raw = json.dumps(payload)
        if hasattr(self.storage, "set_recall_cache"):
            self.storage.set_recall_cache(
                cache_key=cache_key,
                bank_id=self.bank_id,
                memory_version=self._memory_version(),
                payload_json=raw,
                expires_at=time.time() + self.cache_ttl_seconds,
            )
            return
        self._set_state(cache_key, raw)

    def run_cloud_op(self, async_method: str, sync_method: str, **kwargs: Any) -> Any:
        """Execute a Hindsight SDK operation safely across threads and event loops.

        The `hindsight_client` sync wrapper binds a cached `aiohttp.ClientSession` to its
        initial event loop, which raises `Timeout context manager should be used inside a task`
        under Python 3.13 / Starlette worker threads or after `asyncio.run()`. For real
        `Hindsight` instances we run each operation on an isolated async client + `aclose()`;
        for injected mock/test clients we call the sync method directly.
        """
        if self._client is None:
            raise RuntimeError("Hindsight client is not configured.")
        if (
            Hindsight is not None
            and isinstance(self._client, (Hindsight, _HindsightCloudProxy))
            and self.api_key
            and hasattr(Hindsight, async_method)
        ):
            async def _exec() -> Any:
                client = Hindsight(
                    base_url=self.base_url,
                    api_key=self.api_key,
                    timeout=45.0,
                    max_attempts=1,
                )
                try:
                    return await getattr(client, async_method)(**kwargs)
                finally:
                    if hasattr(client, "aclose"):
                        try:
                            await client.aclose()
                        except Exception:
                            pass

            try:
                asyncio.get_running_loop()
            except RuntimeError:
                return asyncio.run(_exec())

            from concurrent.futures import ThreadPoolExecutor

            with ThreadPoolExecutor(max_workers=1) as pool:
                return pool.submit(asyncio.run, _exec()).result()

        fn = getattr(self._client, sync_method)
        return fn(**kwargs)

    def configure_bank(self) -> Dict[str, bool]:
        """Configure bank mission and clinical advisory directive on Hindsight Cloud (idempotent)."""
        result = {"mission_set": False, "directive_set": False}
        if self._client is None or self.bank_id in self._configured_banks:
            return result

        if hasattr(self._client, "set_mission"):
            try:
                self.run_cloud_op("aset_mission", "set_mission", bank_id=self.bank_id, mission=BANK_MISSION)
                result["mission_set"] = True
            except Exception:
                pass

        if hasattr(self._client, "create_directive"):
            try:
                self.run_cloud_op(
                    "acreate_directive",
                    "create_directive",
                    bank_id=self.bank_id,
                    name=BANK_DIRECTIVE_NAME,
                    content=BANK_DIRECTIVE_CONTENT,
                    priority=10,
                    is_active=True,
                )
                result["directive_set"] = True
            except Exception:
                pass

        if result["mission_set"] or result["directive_set"]:
            self._configured_banks.add(self.bank_id)
        return result

    def status_summary(self) -> Dict[str, Any]:
        records = self._list_local_records()
        return {
            "backend": self.backend_name,
            "live_hindsight": self.is_live_hindsight,
            "cloud_configured": self._client is not None,
            "bank_configured": self.bank_id in self._configured_banks,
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
        """Format a structured, entity-rich clinical security memory entry."""
        fields = _alert_fields(alert)
        summary = _value(investigation, "summary", "executive_summary", default=fields["title"])
        risk = _value(investigation, "risk_level", default=None)
        risk_str = risk.value if hasattr(risk, "value") else (str(risk) if risk else "Unassessed")
        mitre = _value(investigation, "mitre_tags", default=[]) or []
        hipaa = _value(investigation, "hipaa_tags", "hipaa_references", default=[]) or []
        linked = _value(investigation, "linked_past_incidents", default=[]) or []

        cid = fields["id"]
        parts = [
            f"[Case {cid}] Hospital SOC Case {cid} | Analyst Verdict: {_verdict_text(verdict)}.",
            f"[Case {cid}] Timestamp: {fields['timestamp']} | Surface: {fields['surface']} | Title: {fields['title']}.",
            (
                f"[Case {cid}] Entities: account={fields['account'] or 'unknown'}, role={fields['user_role'] or 'unknown'}, "
                f"department={fields['department'] or 'unknown'}, target_department={fields['target_department'] or 'unknown'}, "
                f"app_id={fields['app_id'] or 'none'}, source_ip={fields['source_ip'] or 'none'}, "
                f"external_domain={fields['external_domain'] or 'none'}, patient_cohort={fields['patient_cohort'] or 'none'}, "
                f"phi_types={', '.join(fields['phi_types']) or 'none'}, record_count={fields['record_count']}."
            ),
            f"[Case {cid}] Observed Event: {fields['event']}",
            f"[Case {cid}] Investigation Findings (Risk={risk_str}): {summary}",
            f"[Case {cid}] Frameworks: HIPAA=[{', '.join(map(str, hipaa)) or 'None'}]; MITRE=[{', '.join(map(str, mitre)) or 'None'}].",
        ]
        if fields["indicator_tags"] or fields["prompt_injection_detected"]:
            tag_list = ", ".join(fields["indicator_tags"]) or "prompt_injection_detected"
            parts.append(f"[Case {cid}] Sanitized Security Indicators: {tag_list}.")
        if linked:
            parts.append(f"[Case {cid}] Established Related Incidents: {', '.join(map(str, linked))}.")
        if analyst_note.strip():
            parts.append(f"[Case {cid}] Analyst Explanation: {analyst_note.strip()}")
        if _verdict_schema_value(verdict) == VerdictType.FALSE_POSITIVE:
            parts.append(
                f"[Case {cid}] Context Boundary: Prior FALSE_POSITIVE documents a verified clinical routine as supporting context only, "
                "not proof; future alerts still require human analyst verification of scope and zero egress."
            )
        elif _verdict_schema_value(verdict) == VerdictType.CONFIRMED_THREAT:
            parts.append(
                f"[Case {cid}] Context Boundary: Prior CONFIRMED_THREAT provides elevated historical context when linked entities or "
                "similar behaviors recur; human SOC analyst verification remains required."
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
        """Retain structured incident + entities + analyst verdict into Hindsight Cloud."""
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
        entities = _build_hindsight_entities(fields)
        linked = list(_value(resolved_report, "linked_past_incidents", default=[]) or [])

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
            "event_type": fields["event_type"],
            "outcome": fields["outcome"],
            "resource_ref": fields["resource_ref"],
            "user_role": fields["user_role"],
            "indicator_tags": fields["indicator_tags"],
            "prompt_injection_detected": fields["prompt_injection_detected"],
            "linked_incidents": linked,
            "note": resolved_note,
            "occurred_at": fields["timestamp"],
        }

        backend = "local_fallback"
        retain_payload = f"{self.bank_id}|{fields['id']}|{verdict_value}|{resolved_note}|{content}"
        retain_hash = hashlib.sha256(retain_payload.encode("utf-8")).hexdigest()
        hash_key = f"retain_hash:{self.bank_id}:{fields['id']}"
        existing_hash = self._get_state(hash_key)
        expected_backend = "hindsight_cloud" if self._client is not None else "local_fallback"
        with self._lock:
            self._stats["retain_calls"] += 1
            if existing_hash == retain_hash:
                for existing in reversed(self._list_local_records()):
                    if existing.alert_id == fields["id"] and existing.backend == expected_backend:
                        self._stats["duplicate_retain_skips"] += 1
                        return existing

            if self._client is not None:
                self._stats["cloud_retain_calls"] += 1
                self.configure_bank()
                cloud_meta = _stringify_metadata(metadata)
                try:
                    response = self.run_cloud_op(
                        "aretain",
                        "retain",
                        bank_id=self.bank_id,
                        content=content,
                        context=context,
                        timestamp=fields["timestamp"],
                        document_id=fields["id"],
                        metadata=cloud_meta,
                        entities=entities,
                        tags=[fields["surface"], verdict_value],
                        update_mode="replace",
                    )
                    if getattr(response, "success", False) is True:
                        backend = "hindsight_cloud"
                        self._cloud_verified = True
                        self.last_error = ""
                    else:
                        self._cloud_verified = False
                        self.last_error = "Hindsight retain returned success=False; saved locally."
                except TypeError:
                    try:
                        response = self.run_cloud_op(
                            "aretain",
                            "retain",
                            bank_id=self.bank_id,
                            content=content,
                            context=context,
                            timestamp=fields["timestamp"],
                            document_id=fields["id"],
                            metadata=cloud_meta,
                            entities=entities,
                            tags=[fields["surface"], verdict_value],
                        )
                        if getattr(response, "success", False) is True:
                            backend = "hindsight_cloud"
                            self._cloud_verified = True
                            self.last_error = ""
                        else:
                            self._cloud_verified = False
                            self.last_error = "Hindsight retain returned success=False; saved locally."
                    except TypeError:
                        try:
                            response = self.run_cloud_op(
                                "aretain", "retain", bank_id=self.bank_id, content=content, metadata=cloud_meta
                            )
                            if getattr(response, "success", False) is True:
                                backend = "hindsight_cloud"
                                self._cloud_verified = True
                                self.last_error = ""
                            else:
                                self._cloud_verified = False
                                self.last_error = "Hindsight retain returned success=False; saved locally."
                        except Exception as exc:
                            self._cloud_verified = False
                            self.last_error = f"Hindsight retain error: {exc}"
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
                entities=entities,
                backend=backend,
            )
            record.id = self._save_local_record(record)
            self._set_state(hash_key, retain_hash)
            self._set_state(f"reflect_dirty:{self.bank_id}", "1")
            self._bump_memory_version()
            return record

    def build_recall_query(self, alert: Alert) -> str:
        fields = _alert_fields(alert)
        segments: List[str] = []
        if fields["account"]:
            segments.append(f"account:{fields['account']}")
        if fields["app_id"]:
            segments.append(f"app:{fields['app_id']}")
        if fields["patient_cohort"]:
            segments.append(f"cohort:{fields['patient_cohort']}")
        if fields["external_domain"]:
            segments.append(f"domain:{fields['external_domain']}")
        if fields["department"] or fields["target_department"]:
            segments.append(f"dept:{fields['department']}->{fields['target_department']}")
        if fields["phi_types"]:
            segments.append(f"phi:{','.join(fields['phi_types'])}")
        if fields["event_type"]:
            segments.append(f"event:{fields['event_type']}")
        if fields["outcome"]:
            segments.append(f"outcome:{fields['outcome']}")
        if fields["indicator_tags"]:
            segments.append(f"indicators:{','.join(fields['indicator_tags'])}")
        if fields["prompt_injection_detected"]:
            segments.append("prompt_injection_detected")
        if fields["user_role"]:
            segments.append(f"role:{fields['user_role']}")
        segments.append(f"surface:{fields['surface']}")
        if fields["title"]:
            segments.append(fields["title"])
        if fields["event"]:
            segments.append(fields["event"][:280])
        return " | ".join(segments)

    def recall_related(
        self,
        alert: Alert,
        top_k: int = 6,
        *,
        budget: str = "mid",
        split_by_verdict: bool = True,
        use_cache: bool = True,
    ) -> Tuple[List[RecalledMemory], str]:
        query = self.build_recall_query(alert)
        alert_dt = _parse_utc_dt(_value(alert, "timestamp"))
        cutoff_str = alert_dt.isoformat() if alert_dt else ""
        cache_sig = hashlib.sha256(
            f"{self.bank_id}|{self._memory_version()}|{self._client is not None}|{query}|{top_k}|{budget}|{split_by_verdict}|{cutoff_str}".encode("utf-8")
        ).hexdigest()[:24]
        cache_key = f"recall_cache:{self.bank_id}:{cache_sig}"
        if use_cache:
            raw_cached = self._read_recall_cache(cache_key)
            if raw_cached:
                try:
                    cached = json.loads(raw_cached)
                    cached_at = float(cached.get("cached_at", 0.0) or 0.0)
                    if cached_at > 0 and (time.time() - cached_at) <= self.cache_ttl_seconds:
                        mems = [RecalledMemory.model_validate(item) for item in cached.get("memories", [])]
                        self._last_recall_details = cached.get("details", {})
                        self._last_recall_meta = {**cached.get("meta", {}), "cache_hit": True}
                        with self._lock:
                            self._stats["cache_hits"] += 1
                        return mems, str(cached.get("backend", "local_fallback"))
                except Exception:
                    pass
            with self._lock:
                self._stats["cache_misses"] += 1

        if split_by_verdict and top_k >= 2:
            threat_k = max(1, top_k // 2)
            routine_k = max(1, top_k - threat_k)
            threats, t_backend = self.recall_by_query(
                query,
                top_k=threat_k,
                alert=alert,
                budget=budget,
                tags=[VerdictType.CONFIRMED_THREAT.value],
            )
            threat_details = dict(self._last_recall_details)
            t_tag_mode = self._last_recall_meta.get("tag_filter_mode", "unfiltered")
            routines, r_backend = self.recall_by_query(
                query,
                top_k=routine_k,
                alert=alert,
                budget=budget,
                tags=[VerdictType.FALSE_POSITIVE.value],
            )
            routine_details = dict(self._last_recall_details)
            r_tag_mode = self._last_recall_meta.get("tag_filter_mode", "unfiltered")

            merged: Dict[str, RecalledMemory] = {}
            merged_details: Dict[str, Dict[str, Any]] = {}
            for mem in [*threats, *routines]:
                if mem.incident_id not in merged:
                    merged[mem.incident_id] = mem
                    if mem.incident_id in threat_details:
                        merged_details[mem.incident_id] = threat_details[mem.incident_id]
                    elif mem.incident_id in routine_details:
                        merged_details[mem.incident_id] = routine_details[mem.incident_id]
            self._last_recall_details = merged_details
            resolved_backend = (
                "hindsight_cloud"
                if (t_backend == "hindsight_cloud" or r_backend == "hindsight_cloud")
                else ("hindsight_cloud_mirror" if (t_backend == "hindsight_cloud_mirror" or r_backend == "hindsight_cloud_mirror") else "local_fallback")
            )
            has_untagged_local = any(
                str(r.verdict or "").upper() not in {VerdictType.CONFIRMED_THREAT.value, VerdictType.FALSE_POSITIVE.value}
                for r in self._list_local_records()
            )
            if merged or not has_untagged_local:
                result_list = list(merged.values())[:top_k]
                meta = {
                    "budget": budget,
                    "split_by_verdict": True,
                    "tag_filter_mode": t_tag_mode if t_tag_mode == r_tag_mode else f"{t_tag_mode}/{r_tag_mode}",
                    "threat_count": len(threats),
                    "routine_count": len(routines),
                    "backend": resolved_backend,
                    "cache_hit": False,
                }
                self._last_recall_meta = meta
                if use_cache and not self.last_error:
                    self._write_recall_cache(
                        cache_key,
                        {
                            "cached_at": time.time(),
                            "backend": resolved_backend,
                            "memories": [m.model_dump(mode="json") for m in result_list],
                            "details": self._last_recall_details,
                            "meta": meta,
                        },
                    )
                return result_list, resolved_backend

        mems, backend = self.recall_by_query(query, top_k=top_k, alert=alert, budget=budget)
        meta = {
            "budget": budget,
            "split_by_verdict": split_by_verdict,
            "tag_filter_mode": self._last_recall_meta.get("tag_filter_mode", "unfiltered"),
            "threat_count": sum(1 for m in mems if m.analyst_verdict == VerdictType.CONFIRMED_THREAT),
            "routine_count": sum(1 for m in mems if m.analyst_verdict == VerdictType.FALSE_POSITIVE),
            "backend": backend,
            "cache_hit": False,
        }
        self._last_recall_meta = meta
        if use_cache and not self.last_error:
            self._write_recall_cache(
                cache_key,
                {
                    "cached_at": time.time(),
                    "backend": backend,
                    "memories": [m.model_dump(mode="json") for m in mems],
                    "details": self._last_recall_details,
                    "meta": meta,
                },
            )
        return mems, backend

    def recall_by_query(
        self,
        query: str,
        top_k: int = 6,
        alert: Optional[Alert] = None,
        *,
        budget: str = "mid",
        max_tokens: Optional[int] = None,
        tags: Optional[List[str]] = None,
    ) -> Tuple[List[RecalledMemory], str]:
        current_id = _alert_fields(alert)["id"] if alert is not None else None
        cutoff_dt = _parse_utc_dt(_value(alert, "timestamp")) if alert is not None else None
        tag_set = {str(t).strip().upper() for t in (tags or []) if str(t).strip()}
        local_by_id = {r.alert_id: r for r in self._list_local_records()}
        self._last_recall_details = {}
        budget_tokens = max_tokens or {"low": 700, "mid": 1800, "high": 3000}.get(budget, 1800)

        with self._lock:
            self._stats["recall_calls"] += 1
        if self._client is not None:
            with self._lock:
                self._stats["cloud_recall_calls"] += 1
            tag_filter_mode = "cloud_tags_strict" if tag_set else "unfiltered"
            try:
                try:
                    kwargs: Dict[str, Any] = {
                        "bank_id": self.bank_id,
                        "query": query,
                        "budget": budget,
                        "max_tokens": budget_tokens,
                        "include_entities": True,
                        "include_source_facts": True,
                    }
                    if cutoff_dt is not None:
                        kwargs["query_timestamp"] = cutoff_dt.isoformat()
                    if tags:
                        kwargs["tags"] = tags
                        kwargs["tags_match"] = "any_strict"
                    response = self.run_cloud_op("arecall", "recall", **kwargs)
                except TypeError:
                    tag_filter_mode = "cloud_tags" if tag_set else "unfiltered"
                    try:
                        fallback_kwargs: Dict[str, Any] = {
                            "bank_id": self.bank_id,
                            "query": query,
                            "budget": budget,
                            "max_tokens": budget_tokens,
                            "include_entities": True,
                            "include_source_facts": True,
                        }
                        if tags:
                            fallback_kwargs["tags"] = tags
                        response = self.run_cloud_op("arecall", "recall", **fallback_kwargs)
                    except TypeError:
                        tag_filter_mode = "local_postfilter" if tag_set else "unfiltered"
                        try:
                            response = self.run_cloud_op(
                                "arecall",
                                "recall",
                                bank_id=self.bank_id,
                                query=query,
                                budget=budget,
                                max_tokens=budget_tokens,
                                include_entities=True,
                                include_source_facts=True,
                            )
                        except TypeError:
                            response = self.run_cloud_op("arecall", "recall", bank_id=self.bank_id, query=query)

                self._cloud_verified = True
                self.last_error = ""
                items = getattr(response, "results", None)
                if items is None and isinstance(response, dict):
                    items = response.get("results", [])

                deduped: Dict[str, RecalledMemory] = {}
                for idx, item in enumerate(items or []):
                    mem, detail = self._cloud_memory(item, idx, local_by_id)
                    if mem is None:
                        continue
                    if current_id and mem.incident_id == current_id:
                        continue
                    if cutoff_dt is not None:
                        mem_dt = _parse_utc_dt(mem.timestamp)
                        if mem_dt is not None and mem_dt > cutoff_dt:
                            continue
                    if tag_set:
                        mem_verdict = mem.analyst_verdict.value.upper() if mem.analyst_verdict else ""
                        if mem_verdict and mem_verdict not in tag_set:
                            continue
                        if not mem_verdict and tag_filter_mode == "local_postfilter":
                            continue
                    if mem.incident_id in deduped:
                        existing = deduped[mem.incident_id]
                        if mem.summary not in existing.summary:
                            existing.summary = f"{existing.summary} | {mem.summary}"
                        if mem.relevance_score is not None and (
                            existing.relevance_score is None or mem.relevance_score > existing.relevance_score
                        ):
                            existing.relevance_score = mem.relevance_score
                        prev_detail = self._last_recall_details.get(mem.incident_id, {})
                        merged_ents = sorted(set(prev_detail.get("hindsight_entities", [])) | set(detail.get("hindsight_entities", [])))
                        prev_detail["hindsight_entities"] = merged_ents
                        prev_detail["fact_count"] = prev_detail.get("fact_count", 1) + 1
                        self._last_recall_details[mem.incident_id] = prev_detail
                    elif len(deduped) < max(0, top_k):
                        deduped[mem.incident_id] = mem
                        self._last_recall_details[mem.incident_id] = detail

                memories = list(deduped.values())
                self._last_recall_meta = {"budget": budget, "tag_filter_mode": tag_filter_mode}
                if memories:
                    return memories, "hindsight_cloud"
                if not local_by_id:
                    return [], "hindsight_cloud"
                local_mems = self._local_recall(query, alert, top_k, tags=tags)
                self._last_recall_meta = {
                    "budget": budget,
                    "tag_filter_mode": "local_mirror_tags" if tag_set else "unfiltered",
                }
                return local_mems, "hindsight_cloud_mirror"
            except Exception as exc:
                self._cloud_verified = False
                self.last_error = f"Hindsight recall error: {exc}"
        local_mems = self._local_recall(query, alert, top_k, tags=tags)
        self._last_recall_meta = {
            "budget": budget,
            "tag_filter_mode": "local_tags" if tag_set else "unfiltered",
        }
        return local_mems, "local_fallback"

    def _cloud_memory(
        self,
        item: Any,
        idx: int,
        local_by_id: Optional[Dict[str, RetainedMemoryRecord]] = None,
    ) -> Tuple[Optional[RecalledMemory], Dict[str, Any]]:
        if isinstance(item, dict):
            text = str(item.get("text") or item.get("content") or "").strip()
            memory_id = str(item.get("id") or f"hs-{idx}")
            document_id = item.get("document_id")
            metadata = item.get("metadata") or {}
            timestamp = item.get("occurred_start") or item.get("mentioned_at") or item.get("timestamp")
            hs_entities = item.get("entities") or []
            proof_count = item.get("proof_count")
        else:
            text = str(_value(item, "text", "content", default="")).strip()
            memory_id = str(_value(item, "id", default=f"hs-{idx}"))
            document_id = _value(item, "document_id")
            metadata = _value(item, "metadata", default={}) or {}
            timestamp = _value(item, "occurred_start", "mentioned_at", "timestamp")
            hs_entities = _value(item, "entities", default=[]) or []
            proof_count = _value(item, "proof_count")

        if not text:
            return None, {}

        score_value, score_breakdown = _extract_scores(item)
        metadata = _record_metadata(text, metadata, document_id=document_id)
        incident_id = str(metadata.get("alert_id") or document_id or "").strip()

        # Resolve atomic Hindsight facts that omitted the incident ID back to the real retained case
        if not incident_id and local_by_id:
            fact_tokens = _expand_tokens(text)
            best_id = ""
            best_overlap = 0.0
            for cand_id, rec in local_by_id.items():
                rec_tokens = _expand_tokens(rec.content)
                ov = len(fact_tokens & rec_tokens) / max(len(fact_tokens), 1)
                if ov > best_overlap:
                    best_overlap = ov
                    best_id = cand_id
            if best_id and best_overlap >= 0.25:
                incident_id = best_id

        # Never emit synthetic placeholder IDs (e.g., "hs-1") as incident_id
        if not incident_id:
            return None, {}

        if local_by_id and incident_id in local_by_id:
            local_meta = local_by_id[incident_id].metadata or {}
            for key in ("account_id", "app_id", "external_domain", "phi_types", "verdict", "note", "occurred_at"):
                if not metadata.get(key) and local_meta.get(key):
                    metadata[key] = local_meta[key]
            if not timestamp and local_meta.get("occurred_at"):
                timestamp = local_meta["occurred_at"]

        mem = RecalledMemory(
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
        detail = {
            "incident_id": incident_id,
            "scores": score_breakdown,
            "hindsight_entities": [str(e) for e in hs_entities],
            "proof_count": proof_count,
            "analyst_note": str(metadata.get("note") or ""),
            "fact_count": 1,
        }
        return mem, detail

    def explain_recall(
        self,
        alert: Alert,
        memories: List[RecalledMemory],
    ) -> List[Dict[str, Any]]:
        """Explain why each recalled incident matched, which entities overlap, and applicability."""
        fields = _alert_fields(alert)
        local_by_id = {r.alert_id: r for r in self._list_local_records()}
        explanations: List[Dict[str, Any]] = []

        alert_dt: Optional[datetime] = None
        if isinstance(alert.timestamp, datetime):
            alert_dt = alert.timestamp
        else:
            try:
                alert_dt = datetime.fromisoformat(fields["timestamp"].replace("Z", "+00:00"))
            except ValueError:
                alert_dt = None

        for mem in memories:
            detail = self._last_recall_details.get(mem.incident_id, {})
            local_rec = local_by_id.get(mem.incident_id)
            local_meta = local_rec.metadata if local_rec else {}

            overlaps: List[str] = []
            if fields["account"] and mem.account and fields["account"].lower() == mem.account.lower():
                overlaps.append(f"account:{mem.account}")
            if fields["app_id"] and mem.app_id and fields["app_id"].lower() == mem.app_id.lower():
                overlaps.append(f"app:{mem.app_id}")
            if fields["external_domain"] and mem.external_domain and fields["external_domain"].lower() == mem.external_domain.lower():
                overlaps.append(f"domain:{mem.external_domain}")
            shared_phi = sorted({p.lower() for p in fields["phi_types"]} & {p.lower() for p in mem.phi_types})
            if shared_phi:
                overlaps.append(f"phi_types:{','.join(shared_phi)}")
            if fields["patient_cohort"] and str(local_meta.get("patient_cohort", "")).lower() == fields["patient_cohort"].lower():
                overlaps.append(f"cohort:{fields['patient_cohort']}")
            if fields["target_department"] and str(local_meta.get("target_department", "")).lower() == fields["target_department"].lower():
                overlaps.append(f"target_dept:{fields['target_department']}")

            age_note = "Timestamp gap unknown"
            if alert_dt and mem.timestamp:
                try:
                    delta_days = (alert_dt - mem.timestamp).total_seconds() / 86400.0
                    age_note = f"{abs(delta_days):.1f} day(s) {'prior' if delta_days >= 0 else 'later'}"
                except Exception:
                    pass

            analyst_note = detail.get("analyst_note") or str(local_meta.get("note") or "")
            verdict_str = mem.analyst_verdict.value if mem.analyst_verdict else "UNREVIEWED"
            why = (
                f"Overlapping entities ({', '.join(overlaps)})"
                if overlaps
                else "Semantic/contextual similarity via Hindsight recall (no exact entity string match)"
            )
            explanations.append(
                {
                    "incident_id": mem.incident_id,
                    "memory_id": mem.memory_id,
                    "previous_verdict": verdict_str,
                    "analyst_note": analyst_note,
                    "overlapping_entities": overlaps,
                    "hindsight_entities": detail.get("hindsight_entities", []),
                    "relevance_score": mem.relevance_score,
                    "score_breakdown": detail.get("scores", {}),
                    "why_relevant": why,
                    "temporal_distance": age_note,
                    "applicability_note": (
                        f"Occurred {age_note}; treat prior {verdict_str} verdict as supporting context requiring "
                        f"human verification against current evidence."
                    ),
                }
            )
        return explanations

    def get_incident_provenance(self, incident_id: str) -> Dict[str, Any]:
        """Standout feature: retrieve original Alert, Investigations, Verdict, and retained memory for any recalled ID."""
        alert = self.storage.get_alert(incident_id) if hasattr(self.storage, "get_alert") else None
        verdict = self.storage.get_verdict(incident_id) if hasattr(self.storage, "get_verdict") else None
        stateless_rep = (
            self.storage.get_report(incident_id, InvestigationMode.STATELESS)
            if hasattr(self.storage, "get_report")
            else None
        )
        hindsight_rep = (
            self.storage.get_report(incident_id, InvestigationMode.HINDSIGHT)
            if hasattr(self.storage, "get_report")
            else None
        )
        retained = next((r for r in self._list_local_records() if r.alert_id == incident_id), None)

        return {
            "incident_id": incident_id,
            "found": any(x is not None for x in (alert, verdict, retained)),
            "original_alert": alert.model_dump(mode="json") if alert is not None else None,
            "stateless_report": stateless_rep.model_dump(mode="json") if stateless_rep is not None else None,
            "hindsight_report": hindsight_rep.model_dump(mode="json") if hindsight_rep is not None else None,
            "analyst_verdict": verdict.model_dump(mode="json") if verdict is not None else None,
            "retained_memory": retained.to_dict() if retained is not None else None,
        }

    def compare_workflow_behavior(
        self,
        alert: Alert,
        memories: List[RecalledMemory],
    ) -> List[Dict[str, Any]]:
        """Standout Feature B & E: Behavioural Deviation Detection ('Why Is This Different?').

        Compares the current alert against each recalled historical incident to identify
        matched attributes, concrete behavioural deviations (destination, PHI scope, volume,
        timing, source IP), and why a prior FALSE_POSITIVE verdict cannot automatically apply.
        """
        cur = _alert_fields(alert)
        local_by_id = {r.alert_id: r for r in self._list_local_records()}
        comparisons: List[Dict[str, Any]] = []

        cur_hour: Optional[int] = None
        if isinstance(alert.timestamp, datetime):
            cur_hour = alert.timestamp.hour
        from backend.rules import APPROVED_DOMAINS

        approved_internal = set(APPROVED_DOMAINS)
        raw_cur_domain = (cur["external_domain"] or "").strip().lower()
        cur_domain = "" if raw_cur_domain in approved_internal else raw_cur_domain
        cur_phi = {p.lower() for p in cur["phi_types"] if p}

        for mem in memories:
            local_rec = local_by_id.get(mem.incident_id)
            local_meta = local_rec.metadata if local_rec else {}
            prev_verdict = mem.analyst_verdict.value if mem.analyst_verdict else "UNREVIEWED"
            analyst_note = str(local_meta.get("note") or "")

            matched: List[str] = []
            deviations: List[Dict[str, Any]] = []

            if cur["account"] and mem.account and cur["account"].lower() == mem.account.lower():
                matched.append(f"account:{mem.account}")
            elif cur["account"] and mem.account:
                deviations.append({
                    "attribute": "account",
                    "baseline": mem.account,
                    "current": cur["account"],
                    "severity": "LOW",
                    "reason": "Different account executing a similar pattern.",
                })

            if cur["app_id"] and mem.app_id and cur["app_id"].lower() == mem.app_id.lower():
                matched.append(f"app:{mem.app_id}")

            raw_prev_domain = (mem.external_domain or str(local_meta.get("external_domain") or "")).strip().lower()
            prev_domain = "" if raw_prev_domain in approved_internal else raw_prev_domain
            if cur_domain == prev_domain:
                if cur_domain:
                    matched.append(f"destination:{cur_domain}")
                else:
                    matched.append("destination:internal_only")
            elif cur_domain and not prev_domain:
                deviations.append({
                    "attribute": "destination",
                    "baseline": "internal_only",
                    "current": cur_domain,
                    "severity": "HIGH",
                    "reason": "External destination introduced where prior workflow had zero external egress.",
                })
            elif cur_domain and prev_domain and cur_domain != prev_domain:
                deviations.append({
                    "attribute": "destination",
                    "baseline": prev_domain,
                    "current": cur_domain,
                    "severity": "HIGH",
                    "reason": f"Destination changed from '{prev_domain}' to '{cur_domain}'.",
                })

            prev_phi = {p.lower() for p in (mem.phi_types or []) if p}
            shared_phi = sorted(cur_phi & prev_phi)
            new_phi = sorted(cur_phi - prev_phi)
            if shared_phi:
                matched.append(f"phi_types:{','.join(shared_phi)}")
            if new_phi and prev_phi:
                deviations.append({
                    "attribute": "data_category",
                    "baseline": sorted(prev_phi),
                    "current": sorted(cur_phi),
                    "severity": "HIGH" if any(k in {"ssn", "mrn", "diagnosis", "psychiatry notes"} for k in new_phi) else "MEDIUM",
                    "reason": f"Expanded data categories beyond prior workflow: {', '.join(new_phi)}.",
                })

            if cur_hour is not None and mem.timestamp is not None:
                prev_hour = mem.timestamp.hour
                hour_diff = min(abs(cur_hour - prev_hour), 24 - abs(cur_hour - prev_hour))
                if hour_diff <= 2:
                    matched.append(f"time_window:{cur_hour:02d}:xx")
                else:
                    deviations.append({
                        "attribute": "time_window",
                        "baseline": f"{prev_hour:02d}:xx",
                        "current": f"{cur_hour:02d}:xx",
                        "severity": "MEDIUM",
                        "reason": f"Access hour shifted by {hour_diff}h from prior baseline.",
                    })

            has_high_dev = any(d["severity"] == "HIGH" for d in deviations)
            is_prior_fp = prev_verdict == VerdictType.FALSE_POSITIVE.value
            verdict_override_blocked = bool(is_prior_fp and deviations)

            summary = (
                f"Matches prior {prev_verdict} {mem.incident_id} on ({', '.join(matched) or 'context'}), "
                f"but DEVIATES on ({', '.join(d['attribute'] for d in deviations)})."
                if deviations
                else f"Closely matches prior {prev_verdict} {mem.incident_id} on ({', '.join(matched) or 'context'}) with no detected attribute deviations; human verification still required."
            )

            comparisons.append({
                "incident_id": mem.incident_id,
                "previous_verdict": prev_verdict,
                "analyst_note": analyst_note,
                "matched_attributes": matched,
                "deviations": deviations,
                "has_high_deviation": has_high_dev,
                "prior_verdict_cannot_auto_apply": verdict_override_blocked,
                "why_different_summary": summary,
            })

        # Sort deviations of prior approved workflows / high-severity deviations first
        comparisons.sort(key=lambda c: (not c["has_high_deviation"], not bool(c["deviations"]), c["incident_id"]))
        return comparisons

    def build_memory_graph(
        self,
        alert: Optional[Alert] = None,
        memories: Optional[List[RecalledMemory]] = None,
    ) -> Dict[str, Any]:
        """Standout Feature A: Hospital Memory Graph built strictly from observed/recalled entities.

        Never fabricates connections: every node and edge is traceable to a retained record,
        a recalled memory, or the current alert.
        """
        nodes: Dict[str, Dict[str, Any]] = {}
        edges: List[Dict[str, Any]] = []
        edge_seen: Set[Tuple[str, str, str]] = set()

        def _add_node(node_id: str, label: str, node_type: str, provenance: str) -> None:
            if node_id not in nodes:
                nodes[node_id] = {"id": node_id, "label": label, "type": node_type, "provenance": provenance}

        def _add_edge(src: str, dst: str, relation: str, provenance: str) -> None:
            key = (src, dst, relation)
            if key not in edge_seen:
                edge_seen.add(key)
                edges.append({"source": src, "target": dst, "relation": relation, "provenance": provenance})

        def _ingest(inc_id: str, account: str, app_id: str, domain: str, phi: List[str], verdict: str, prov: str) -> None:
            _add_node(f"inc:{inc_id}", f"{inc_id} ({verdict})", "incident", prov)
            if account:
                _add_node(f"acct:{account}", account, "account", prov)
                _add_edge(f"acct:{account}", f"inc:{inc_id}", "involved_in", prov)
            if app_id:
                _add_node(f"app:{app_id}", app_id, "application", prov)
                _add_edge(f"inc:{inc_id}", f"app:{app_id}", "used_app", prov)
            if domain:
                _add_node(f"dom:{domain}", domain, "destination", prov)
                _add_edge(f"inc:{inc_id}", f"dom:{domain}", "sent_to", prov)
            for p in phi:
                _add_node(f"phi:{p}", p, "data_category", prov)
                _add_edge(f"inc:{inc_id}", f"phi:{p}", "touched_data", prov)

        if memories is not None:
            for mem in memories:
                _ingest(
                    mem.incident_id,
                    mem.account or "",
                    mem.app_id or "",
                    mem.external_domain or "",
                    mem.phi_types or [],
                    mem.analyst_verdict.value if mem.analyst_verdict else "UNREVIEWED",
                    "recalled_memory",
                )
        else:
            for rec in self._list_local_records():
                meta = rec.metadata or {}
                _ingest(
                    rec.alert_id,
                    str(meta.get("account_id") or ""),
                    str(meta.get("app_id") or ""),
                    str(meta.get("external_domain") or ""),
                    meta.get("phi_types") if isinstance(meta.get("phi_types"), list) else [],
                    rec.verdict,
                    "retained_memory",
                )

        if alert is not None:
            f = _alert_fields(alert)
            _ingest(f["id"], f["account"], f["app_id"], f["external_domain"], f["phi_types"], "CURRENT_ALERT", "current_alert")

        return {
            "bank_id": self.bank_id,
            "node_count": len(nodes),
            "edge_count": len(edges),
            "nodes": list(nodes.values()),
            "edges": edges,
        }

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

    def _local_recall(
        self,
        query: str,
        alert: Optional[Alert],
        top_k: int,
        *,
        tags: Optional[List[str]] = None,
    ) -> List[RecalledMemory]:
        fields = _alert_fields(alert) if alert is not None else {}
        cutoff_dt = _parse_utc_dt(_value(alert, "timestamp")) if alert is not None else None
        tag_set = {str(t).strip().upper() for t in (tags or []) if str(t).strip()}
        query_tokens = _expand_tokens(query)
        scored: List[Tuple[float, RetainedMemoryRecord]] = []
        for record in self._list_local_records():
            if alert is not None and record.alert_id == fields["id"]:
                continue
            meta = record.metadata or {}
            if cutoff_dt is not None:
                rec_dt = _parse_utc_dt(meta.get("occurred_at") or record.created_at)
                if rec_dt is not None and rec_dt > cutoff_dt:
                    continue
            if tag_set:
                rec_tags = {
                    str(record.verdict or "").upper(),
                    str(meta.get("surface") or "").upper(),
                }
                if not (tag_set & rec_tags):
                    continue
            tokens = _expand_tokens(str(record.content))
            union = max(len(query_tokens | tokens), 1)
            score = len(query_tokens & tokens) / union
            if alert is None and query_tokens:
                # For free-text analyst queries (where query is much shorter than structured incident text),
                # blend query-token coverage and exact entity mentions so account/domain lookups match cleanly.
                q_low = query.lower()
                coverage = len(query_tokens & tokens) / max(len(query_tokens), 1)
                score = max(score, coverage * 0.55)
                for meta_key, boost in (
                    ("alert_id", 0.50),
                    ("account_id", 0.40),
                    ("external_domain", 0.35),
                    ("app_id", 0.25),
                    ("department", 0.18),
                ):
                    val = str(meta.get(meta_key) or "").strip().lower()
                    if val and len(val) >= 3 and val in q_low:
                        score += boost
            if alert is not None:
                entity_pairs = (
                    ("account", "account_id", 0.45),
                    ("external_domain", "external_domain", 0.40),
                    ("patient_cohort", "patient_cohort", 0.35),
                    ("app_id", "app_id", 0.28),
                    ("surface", "surface", 0.22),
                    ("target_department", "target_department", 0.20),
                    ("department", "department", 0.14),
                    ("event_type", "event_type", 0.14),
                )
                for field_key, meta_key, weight in entity_pairs:
                    value = str(fields.get(field_key) or "").strip()
                    if value and value.lower() == str(meta.get(meta_key, "")).strip().lower():
                        score += weight
                # Correlate repeated suspicious/blocked chatbot probes via sanitized indicator tags (zero raw prompts/PHI).
                cur_tags = set(fields.get("indicator_tags") or [])
                rec_tags = {
                    str(t).strip().lower()
                    for t in (meta.get("indicator_tags") or [])
                    if str(t).strip()
                }
                if cur_tags and (cur_tags & rec_tags):
                    score += 0.25
                if fields.get("prompt_injection_detected") and meta.get("prompt_injection_detected"):
                    score += 0.15
            if score >= 0.14:
                # Keep raw score uncapped during sorting so strong multi-attribute matches outrank partial ties.
                scored.append((round(score, 4), record))
        scored.sort(key=lambda pair: pair[0], reverse=True)
        result: List[RecalledMemory] = []
        for raw_score, record in scored[: max(0, top_k)]:
            score = min(round(raw_score, 3), 0.99)
            meta = _record_metadata(record.content, record.metadata)
            self._last_recall_details[record.alert_id] = {
                "incident_id": record.alert_id,
                "scores": {"final": score, "reranker": None, "semantic": None, "keyword": score},
                "hindsight_entities": [e["text"] for e in (record.entities or []) if isinstance(e, dict) and e.get("text")],
                "proof_count": None,
                "analyst_note": str(meta.get("note") or ""),
                "fact_count": 1,
            }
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
                    timestamp=meta.get("occurred_at") or record.created_at,
                )
            )
        return result

    def reflect_with_provenance(
        self,
        query: Optional[str] = None,
        *,
        use_cache: bool = False,
    ) -> Dict[str, Any]:
        """Run Hindsight Cloud reflect() and return text + source-fact provenance.

        Only marks ``is_cloud_reflection=True`` when Hindsight Cloud genuinely produced it.
        When ``use_cache=True`` and no new retentions occurred since the last reflection,
        returns the cached cloud reflection to avoid redundant API calls.
        """
        cache_key = f"reflect_cache:{self.bank_id}"
        dirty_key = f"reflect_dirty:{self.bank_id}"
        if use_cache and query is None and self._get_state(dirty_key, "1") == "0":
            raw_cached = self._get_state(cache_key)
            if raw_cached:
                try:
                    cached = json.loads(raw_cached)
                    if isinstance(cached, dict) and cached.get("is_cloud_reflection"):
                        return {**cached, "cached": True}
                except ValueError:
                    pass

        prompt = query or (
            "Synthesize retained healthcare security incidents into 4 concise sections: "
            "(1) Recurring suspicious access behaviors & multi-step PHI sequences; "
            "(2) Analyst-verified legitimate clinical workflows (false-positive routines); "
            "(3) Repeated account, application, and external-domain relationships; "
            "(4) Previously investigated activity and open verification caveats. "
            "Treat all memories as supporting context for human review, never proof."
        )
        if self._client is not None:
            with self._lock:
                self._stats["reflect_calls"] += 1
            self.configure_bank()
            try:
                if Hindsight is not None and isinstance(self._client, (Hindsight, _HindsightCloudProxy)) and self.api_key:
                    async def _run_reflect() -> Any:
                        client = Hindsight(
                            base_url=self.base_url,
                            api_key=self.api_key,
                            timeout=30.0,
                            max_attempts=1,
                        )
                        try:
                            try:
                                return await client.areflect(
                                    bank_id=self.bank_id,
                                    query=prompt,
                                    budget="mid",
                                    include_facts=True,
                                    apply_all_directives=True,
                                )
                            except TypeError:
                                try:
                                    return await client.areflect(
                                        bank_id=self.bank_id, query=prompt, include_facts=True
                                    )
                                except TypeError:
                                    return await client.areflect(bank_id=self.bank_id, query=prompt)
                        finally:
                            if hasattr(client, "aclose"):
                                await client.aclose()

                    response = asyncio.run(_run_reflect())
                else:
                    try:
                        response = self._client.reflect(
                            bank_id=self.bank_id,
                            query=prompt,
                            budget="mid",
                            include_facts=True,
                            apply_all_directives=True,
                        )
                    except TypeError:
                        try:
                            response = self._client.reflect(bank_id=self.bank_id, query=prompt, include_facts=True)
                        except TypeError:
                            response = self._client.reflect(bank_id=self.bank_id, query=prompt)
                self._cloud_verified = True
                text = _value(response, "text", default=None)
                if text is None and isinstance(response, dict):
                    text = response.get("text") or response.get("response") or response.get("answer")
                based_on = _value(response, "based_on", default=None)
                based_mems = []
                based_dirs = []
                if based_on is not None:
                    raw_m = getattr(based_on, "memories", None) or (based_on.get("memories") if isinstance(based_on, dict) else [])
                    raw_d = getattr(based_on, "directives", None) or (based_on.get("directives") if isinstance(based_on, dict) else [])
                    for m in raw_m or []:
                        based_mems.append(str(getattr(m, "text", m)))
                    for d in raw_d or []:
                        based_dirs.append(str(getattr(d, "name", getattr(d, "content", d))))
                if text:
                    self.last_error = ""
                    result_payload = {
                        "text": str(text).strip(),
                        "backend": "hindsight_cloud",
                        "is_cloud_reflection": True,
                        "based_on_memories": based_mems,
                        "based_on_directives": based_dirs,
                        "error": "",
                        "cached": False,
                    }
                    if query is None:
                        self._set_state(cache_key, json.dumps(result_payload))
                        self._set_state(dirty_key, "0")
                    return result_payload
            except Exception as exc:
                self._cloud_verified = False
                self.last_error = f"Hindsight reflect error: {exc}"
                return {
                    "text": "",
                    "backend": "unavailable",
                    "is_cloud_reflection": False,
                    "based_on_memories": [],
                    "based_on_directives": [],
                    "error": self.last_error,
                }

        return {
            "text": "",
            "backend": "unavailable",
            "is_cloud_reflection": False,
            "based_on_memories": [],
            "based_on_directives": [],
            "error": "Hindsight Cloud not configured; reflection requires live Hindsight Cloud.",
        }

    def reflect_hospital_patterns(self, query: Optional[str] = None) -> Tuple[str, str]:
        """Return (reflection_text, backend). Only returns Hindsight Cloud reflection when available."""
        info = self.reflect_with_provenance(query=query)
        if info["is_cloud_reflection"]:
            return info["text"], "hindsight_cloud"
        return (
            "Hindsight Cloud reflection is unavailable in offline/fallback mode. "
            "Inspect retained incidents directly in the local retention log."
        ), "unavailable"

    def ensure_soc_mental_models(self, *, refresh: bool = False) -> Dict[str, Any]:
        """Create (or optionally refresh) persistent Hindsight Mental Models on the SOC bank.

        Mental Models synthesize continuously updated institutional understanding across
        retained incidents without altering advisory-only human review boundaries.
        """
        specs = [
            (
                "soc_threat_patterns",
                "Active Multi-Surface Healthcare Threat Patterns",
                "Summarize recurring confirmed healthcare security threats across clinical AI chatbots, "
                "EHR databases, IAM, and outbound APIs, including repeated prompt injection patterns, "
                "unauthorized PHI egress domains, and multi-step escalation chains.",
                ["CONFIRMED_THREAT"],
            ),
            (
                "soc_verified_routines",
                "Analyst-Verified Routine Hospital Clinical Workflows",
                "Summarize analyst-verified legitimate hospital clinical routines (false positives) "
                "such as scheduled radiology PACS archives, ER shift handovers, and routine departmental "
                "workflows, highlighting exact baseline destinations and hours so deviations stand out.",
                ["FALSE_POSITIVE"],
            ),
            (
                "soc_actor_risk_profiles",
                "Recurring Account, Application & Domain Relationships",
                "Map recurring hospital accounts, third-party applications, departments, and external "
                "domains appearing across retained SOC incidents, separating confirmed threats from "
                "verified routine operations for human analyst triage.",
                None,
            ),
        ]
        out: Dict[str, Any] = {
            "bank_id": self.bank_id,
            "backend": "unavailable",
            "models": [],
            "errors": [],
        }
        if self._client is None or not hasattr(self._client, "create_mental_model"):
            return out

        self.configure_bank()
        out["backend"] = "hindsight_cloud"
        existing_ids: Set[str] = set()
        if hasattr(self._client, "list_mental_models"):
            try:
                listed = self.run_cloud_op("alist_mental_models", "list_mental_models", bank_id=self.bank_id)
                raw_items = getattr(listed, "items", None) or getattr(listed, "mental_models", None) or (
                    listed if isinstance(listed, list) else []
                )
                for item in raw_items or []:
                    mid = getattr(item, "id", None) or (item.get("id") if isinstance(item, dict) else None)
                    if mid:
                        existing_ids.add(str(mid))
            except Exception:
                pass

        for model_id, name, source_query, tags in specs:
            status = "existing"
            try:
                if model_id not in existing_ids:
                    kwargs: Dict[str, Any] = {
                        "bank_id": self.bank_id,
                        "id": model_id,
                        "name": name,
                        "source_query": source_query,
                        "max_tokens": 1200,
                    }
                    if tags:
                        kwargs["tags"] = tags
                    try:
                        self.run_cloud_op("acreate_mental_model", "create_mental_model", **kwargs)
                    except TypeError:
                        self.run_cloud_op(
                            "acreate_mental_model",
                            "create_mental_model",
                            bank_id=self.bank_id,
                            name=name,
                            source_query=source_query,
                            id=model_id,
                        )
                    status = "created"
                elif refresh and hasattr(self._client, "refresh_mental_model"):
                    try:
                        self.run_cloud_op(
                            "arefresh_mental_model",
                            "refresh_mental_model",
                            bank_id=self.bank_id,
                            mental_model_id=model_id,
                            mode="full",
                        )
                    except TypeError:
                        self.run_cloud_op(
                            "arefresh_mental_model",
                            "refresh_mental_model",
                            bank_id=self.bank_id,
                            mental_model_id=model_id,
                        )
                    status = "refreshed"
                out["models"].append({"id": model_id, "name": name, "status": status})
            except Exception as exc:
                msg = str(exc)
                if "already exists" in msg.lower() or "409" in msg:
                    out["models"].append({"id": model_id, "name": name, "status": "existing"})
                else:
                    out["errors"].append(f"{model_id}: {type(exc).__name__}: {msg[:160]}")
        return out

    def list_soc_mental_models(self) -> Dict[str, Any]:
        """List existing Hindsight Mental Models for the active SOC bank."""
        if self._client is None or not hasattr(self._client, "list_mental_models"):
            return {"bank_id": self.bank_id, "backend": "unavailable", "models": []}
        try:
            listed = self.run_cloud_op("alist_mental_models", "list_mental_models", bank_id=self.bank_id)
            raw_items = getattr(listed, "items", None) or getattr(listed, "mental_models", None) or (
                listed if isinstance(listed, list) else []
            )
            models = []
            for item in raw_items or []:
                if isinstance(item, dict):
                    models.append({
                        "id": item.get("id", ""),
                        "name": item.get("name", ""),
                        "content": str(item.get("content") or "")[:1200],
                        "source_query": item.get("source_query", ""),
                        "updated_at": str(item.get("updated_at") or ""),
                    })
                else:
                    models.append({
                        "id": str(getattr(item, "id", "") or ""),
                        "name": str(getattr(item, "name", "") or ""),
                        "content": str(getattr(item, "content", "") or "")[:1200],
                        "source_query": str(getattr(item, "source_query", "") or ""),
                        "updated_at": str(getattr(item, "updated_at", "") or ""),
                    })
            return {"bank_id": self.bank_id, "backend": "hindsight_cloud", "models": models}
        except Exception as exc:
            return {"bank_id": self.bank_id, "backend": "error", "models": [], "error": str(exc)[:200]}

    def sync_hospital_knowledge_bank(
        self,
        documents: List[Dict[str, Any]],
        *,
        knowledge_bank_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Ingest strictly non-PHI approved hospital documents into a dedicated Hindsight Knowledge Bank.

        Maintains complete separation from the shared SOC bank (`self.bank_id`) and patient data.
        """
        kb_id = (
            knowledge_bank_id
            or os.getenv("HINDSIGHT_KNOWLEDGE_BANK_ID", "threatmind-hospital-knowledge")
        ).strip()
        if kb_id == self.bank_id:
            raise ValueError("Hospital knowledge bank must be separate from the SOC memory bank.")
        if self._client is None or not hasattr(self._client, "create_knowledge_bank"):
            return {
                "knowledge_bank_id": kb_id,
                "backend": "unavailable",
                "ingested_count": 0,
            }

        try:
            self.run_cloud_op("acreate_knowledge_bank", "create_knowledge_bank", bank_id=kb_id)
        except Exception:
            pass

        items: List[Dict[str, Any]] = []
        for doc in documents or []:
            doc_id = str(doc.get("doc_id") or "").strip()
            if not doc_id.startswith("DOC-"):
                continue
            title = str(doc.get("title") or doc_id).strip()
            dept = str(doc.get("department") or "Hospital").strip()
            category = str(doc.get("category") or "guideline").strip()
            version = str(doc.get("version") or "v1.0").strip()
            review_date = str(doc.get("review_date") or "").strip()
            owner = str(doc.get("owner") or dept).strip()
            summary = str(doc.get("summary") or doc.get("content") or "").strip()
            content_text = (
                f"Approved Hospital Document {doc_id} ({version}) — {title}.\n"
                f"Department: {dept} | Category: {category} | Owner: {owner} | Review Date: {review_date}.\n"
                f"Guidance: {summary}"
            )
            items.append(
                {
                    "document_id": doc_id,
                    "text": content_text,
                    "filename": f"{doc_id}.md",
                    "tags": [dept, category, doc_id, "APPROVED_HOSPITAL_DOC"],
                }
            )
        if not items:
            return {"knowledge_bank_id": kb_id, "backend": "hindsight_cloud", "ingested_count": 0}

        try:
            self.run_cloud_op(
                "aingest_knowledge_texts",
                "ingest_knowledge_texts",
                bank_id=kb_id,
                items=items,
                ingest_async=False,
            )
            return {
                "knowledge_bank_id": kb_id,
                "backend": "hindsight_cloud",
                "ingested_count": len(items),
                "document_ids": [it["document_id"] for it in items],
            }
        except Exception as exc:
            return {
                "knowledge_bank_id": kb_id,
                "backend": "error",
                "ingested_count": 0,
                "error": f"{type(exc).__name__}: {str(exc)[:220]}",
            }

    def search_hospital_knowledge_bank(
        self,
        query: str,
        *,
        budget: str = "mid",
        max_tokens: int = 1024,
        tags: Optional[List[str]] = None,
        knowledge_bank_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Semantically search the Hindsight Hospital Knowledge Bank (caller MUST enforce RBAC)."""
        kb_id = (
            knowledge_bank_id
            or os.getenv("HINDSIGHT_KNOWLEDGE_BANK_ID", "threatmind-hospital-knowledge")
        ).strip()
        if self._client is None or not hasattr(self._client, "search_knowledge_bank") or not query.strip():
            return []
        try:
            kwargs: Dict[str, Any] = {
                "bank_id": kb_id,
                "query": query.strip()[:300],
                "budget": budget if budget in {"low", "mid", "high"} else "mid",
                "max_tokens": max(256, min(int(max_tokens or 1024), 4096)),
            }
            if tags:
                kwargs["tags"] = tags
            resp = self.run_cloud_op("asearch_knowledge_bank", "search_knowledge_bank", **kwargs)
            raw = getattr(resp, "results", None) or getattr(resp, "items", None) or (
                resp.get("results") if isinstance(resp, dict) else []
            )
            hits: List[Dict[str, Any]] = []
            for item in (raw or [])[:5]:
                txt = getattr(item, "text", None) or getattr(item, "content", None) or (
                    item.get("text") or item.get("content") if isinstance(item, dict) else ""
                )
                doc_id = getattr(item, "document_id", None) or (
                    item.get("document_id") if isinstance(item, dict) else ""
                )
                if not doc_id and txt:
                    m = re.search(r"\bDOC-[A-Z0-9-]+\b", str(txt))
                    if m:
                        doc_id = m.group(0)
                if txt:
                    hits.append({"doc_id": str(doc_id or ""), "text": str(txt)[:360]})
            return hits
        except Exception:
            return []

    def reset_bank(self, rotate_bank_id: bool = True) -> str:
        if rotate_bank_id:
            base = os.getenv("HINDSIGHT_BANK_ID", "threatmind-health-soc-v1")
            self.bank_id = f"{base}-{datetime.now(timezone.utc).strftime('%H%M%S')}"
            self._set_state("active_bank_id", self.bank_id)
        self._bump_memory_version()
        return self.bank_id

    def close(self) -> None:
        """Close the underlying Hindsight HTTP client session cleanly if open."""
        if self._client is not None and hasattr(self._client, "close"):
            try:
                self._client.close()
            except Exception:
                pass

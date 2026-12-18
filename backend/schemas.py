"""
schemas.py — ThreatMind Health shared data contracts.

Every module imports its data shapes from here, so field names never drift:

    data/incidents.json -> list of Alert dicts          (ML/DS 2)
    rules.py            -> returns RuleFlags            (SWE 1)
    memory.py           -> returns RecalledMemory list  (ML/DS 1)
    agent.py            -> returns InvestigationReport  (ML/DS 2)
    storage.py          -> saves/loads all models as JSON (SWE 1)
    service.py          -> returns DualInvestigationResult / MemoryState (SWE 1)
    eval.py             -> returns EvalMetrics          (ML/DS 1)
    ui/*                -> renders these objects        (SWE 2, SWE 3)

Rule of thumb: if two people need to agree on a field name, it lives here.

All data in this project is SYNTHETIC. Never put real patient data or secrets here.
Requires: Python 3.11+, pydantic>=2
"""

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator


# ─────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────
def utc_now() -> datetime:
    """Current time as a timezone-aware UTC datetime."""
    return datetime.now(timezone.utc)


def _normalize_enum_text(value: Any) -> Any:
    """'high' / 'High ' / 'confirmed threat' / 'chatbot-ai' -> 'HIGH' / 'CONFIRMED_THREAT' / 'CHATBOT_AI'.

    LLMs and humans are inconsistent with casing; this lets enums accept them.
    Non-strings (e.g. an Enum member) pass through untouched.
    """
    if isinstance(value, str):
        return value.strip().upper().replace(" ", "_").replace("-", "_")
    return value


def _ensure_utc(value: Optional[datetime]) -> Optional[datetime]:
    """Treat timestamps without a timezone as UTC so they can always be compared/sorted."""
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


def _check_unit_interval(value: Optional[float], field_name: str) -> Optional[float]:
    """Raise a friendly error unless value is in [0.0, 1.0] (None is allowed)."""
    if value is not None and not 0.0 <= value <= 1.0:
        raise ValueError(
            f"{field_name} must be between 0.0 and 1.0 (e.g. 0.85 for 85%), got {value}"
        )
    return value


# ─────────────────────────────────────────────────────────────
# 1. Enums — the fixed vocabularies everyone shares
# ─────────────────────────────────────────────────────────────
class Surface(str, Enum):
    """The 4 hospital attack surfaces (also used by the UI sidebar filter)."""

    CHATBOT_AI = "CHATBOT_AI"      # clinical AI chatbots / integrated health apps
    EHR_DB = "EHR_DB"              # EHR patient database
    IAM = "IAM"                    # staff identity & access / logins
    OUTBOUND_API = "OUTBOUND_API"  # third-party outbound API calls


class RiskLevel(str, Enum):
    """How dangerous the agent thinks an alert is."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class InvestigationMode(str, Enum):
    """Which investigator produced a report."""

    STATELESS = "STATELESS"  # baseline: no memory
    HINDSIGHT = "HINDSIGHT"  # with persistent Hindsight memory


class VerdictType(str, Enum):
    """A human analyst's final ruling on an alert."""

    CONFIRMED_THREAT = "CONFIRMED_THREAT"
    FALSE_POSITIVE = "FALSE_POSITIVE"


class AlertStatus(str, Enum):
    """Where an alert is in the queue (used by storage.py and the UI)."""

    PENDING = "PENDING"            # not investigated yet
    INVESTIGATED = "INVESTIGATED"  # reports generated, waiting for analyst
    RESOLVED = "RESOLVED"          # analyst verdict submitted


class _Base(BaseModel):
    """Shared config for every model.

    - extra="ignore": unknown keys (common in LLM output) are dropped instead of crashing.
    - str_strip_whitespace: "  ALT-001 " becomes "ALT-001".
    """

    model_config = ConfigDict(extra="ignore", str_strip_whitespace=True)


# ─────────────────────────────────────────────────────────────
# 2. Alert — what comes IN (data/incidents.json or the custom alert form)
# ─────────────────────────────────────────────────────────────
# Keys inside Alert.metadata that hold answers for eval.py; hidden from the LLM.
GROUND_TRUTH_METADATA_KEYS = {"expected_label", "expected_verdict", "day"}


class Alert(_Base):
    """An incoming hospital security alert from one of the 4 surfaces."""

    alert_id: str = Field(min_length=1, description='e.g. "ALT-001"')
    surface: Surface
    timestamp: datetime = Field(description='ISO 8601, e.g. "2026-12-14T02:47:00Z"')
    account: str = Field(min_length=1, description='e.g. "billing_svc_07", "dr.synth_patel"')
    description: str = Field(min_length=1)

    source_ip: Optional[str] = None
    app_id: Optional[str] = None             # e.g. "symptom-checker-plugin-v2"
    external_domain: Optional[str] = None    # e.g. "analytics-medcloud.example"
    phi_types: list[str] = Field(default_factory=list)  # e.g. ["diagnosis", "mrn"]
    query_count: Optional[int] = Field(default=None, ge=0)  # records/queries touched
    metadata: dict[str, Any] = Field(default_factory=dict)  # raw log payload, extras
    attack_chain_id: Optional[str] = None    # ground truth: "chain_1".."chain_3" or None

    @field_validator("surface", mode="before")
    @classmethod
    def _normalize_surface(cls, v: Any) -> Any:
        return _normalize_enum_text(v)

    @field_validator("timestamp")
    @classmethod
    def _utc_timestamp(cls, v: datetime) -> datetime:
        return _ensure_utc(v)

    @field_validator("phi_types", "metadata", mode="before")
    @classmethod
    def _none_to_empty(cls, v: Any, info) -> Any:
        if v is None:
            return [] if info.field_name == "phi_types" else {}
        return v

    def for_llm(self) -> dict[str, Any]:
        """Alert as a JSON-safe dict WITHOUT ground-truth fields (prevents answer leakage)."""
        data = self.model_dump(mode="json", exclude={"attack_chain_id"})
        data["metadata"] = {
            k: v for k, v in data["metadata"].items() if k not in GROUND_TRUTH_METADATA_KEYS
        }
        return data


# ─────────────────────────────────────────────────────────────
# 3. RuleFlags — deterministic pre-checks (rules.py output)
# ─────────────────────────────────────────────────────────────
class RuleFlags(_Base):
    unauthorized_access: bool = False
    """Results of fast, deterministic security checks run before the AI agent."""

    possible_phi: bool = False              # PHI regex hit (diagnosis, MRN, age, ...)
    off_hours: bool = False                 # outside normal working hours
    unknown_domain: bool = False            # external domain not on the allow-list
    bulk_access: bool = False               # query_count above threshold
    unusual_access_volume: bool = False     # query_count far above account baseline
    repeated_failed_auth: bool = False      # multiple failed logins in time window
    privilege_escalation: bool = False      # action/role outside assigned permissions
    sensitive_data_export: bool = False     # large export/download involving PHI
    attack_chain_correlation: bool = False  # linked to related suspicious alerts
    correlated_alert_ids: list[str] = Field(default_factory=list)  # observable-only links
    suspicious_patterns: list[str] = Field(default_factory=list)   # human-readable evidence

    @field_validator("suspicious_patterns", "correlated_alert_ids", mode="before")
    @classmethod
    def _none_to_list(cls, v: Any) -> Any:
        return [] if v is None else v

    @property
    def triggered(self) -> list[str]:
        """Names of the flags that fired, e.g. ["off_hours", "bulk_access"]."""
        names = (
            "unauthorized_access",
            "possible_phi",
            "off_hours",
            "unknown_domain",
            "bulk_access",
            "unusual_access_volume",
            "repeated_failed_auth",
            "privilege_escalation",
            "sensitive_data_export",
            "attack_chain_correlation",
        )
        return [n for n in names if getattr(self, n)]

    @property
    def any_triggered(self) -> bool:
        """True if at least one flag fired."""
        return bool(self.triggered)


# ─────────────────────────────────────────────────────────────
# 4. RecalledMemory — past incident from Hindsight (memory.py output)
# ─────────────────────────────────────────────────────────────
class RecalledMemory(_Base):
    """A previous incident retrieved from Hindsight memory for the current alert."""

    memory_id: str = Field(min_length=1)
    incident_id: str = Field(min_length=1)   # past alert_id this memory came from
    summary: str

    account: Optional[str] = None
    app_id: Optional[str] = None
    external_domain: Optional[str] = None
    phi_types: list[str] = Field(default_factory=list)
    analyst_verdict: Optional[VerdictType] = None
    relevance_score: Optional[float] = None  # 0..1 similarity, if Hindsight provides it
    timestamp: Optional[datetime] = None

    @field_validator("analyst_verdict", mode="before")
    @classmethod
    def _normalize_verdict(cls, v: Any) -> Any:
        return _normalize_enum_text(v)

    @field_validator("relevance_score")
    @classmethod
    def _check_relevance(cls, v: Optional[float]) -> Optional[float]:
        return _check_unit_interval(v, "relevance_score")

    @field_validator("timestamp")
    @classmethod
    def _utc_timestamp(cls, v: Optional[datetime]) -> Optional[datetime]:
        return _ensure_utc(v)

    @field_validator("phi_types", mode="before")
    @classmethod
    def _none_to_list(cls, v: Any) -> Any:
        return [] if v is None else v


# ─────────────────────────────────────────────────────────────
# 5. InvestigationReport — the AI's result (agent.py output)
# ─────────────────────────────────────────────────────────────
class InvestigationReport(_Base):
    """The AI investigator's result for one alert in one mode (STATELESS or HINDSIGHT)."""

    alert_id: str = Field(min_length=1)
    mode: InvestigationMode
    risk_level: RiskLevel
    confidence: float  # 0..1
    summary: str

    evidence: list[str] = Field(default_factory=list)
    linked_past_incidents: list[str] = Field(default_factory=list)  # past alert_ids
    hipaa_tags: list[str] = Field(default_factory=list)   # e.g. "164.312(b) Audit Controls"
    mitre_tags: list[str] = Field(default_factory=list)   # e.g. "T1078 Valid Accounts", "AML.T0024"
    advisory_steps: list[str] = Field(default_factory=list)
    what_memory_changed: Optional[str] = None  # HINDSIGHT mode only
    reasoning_summary: str = ""  # short, user-facing explanation (NOT hidden chain-of-thought)
    error: Optional[str] = None  # set when the LLM failed and this is a fallback report
    created_at: datetime = Field(default_factory=utc_now)

    @field_validator("mode", "risk_level", mode="before")
    @classmethod
    def _normalize_enums(cls, v: Any) -> Any:
        return _normalize_enum_text(v)

    @field_validator("confidence")
    @classmethod
    def _check_confidence(cls, v: float) -> float:
        return _check_unit_interval(v, "confidence")

    @field_validator(
        "evidence", "linked_past_incidents", "hipaa_tags", "mitre_tags", "advisory_steps",
        mode="before",
    )
    @classmethod
    def _none_to_list(cls, v: Any) -> Any:
        return [] if v is None else v

    @field_validator("created_at")
    @classmethod
    def _utc_created(cls, v: datetime) -> datetime:
        return _ensure_utc(v)

    @classmethod
    def fallback(cls, alert_id: str, mode: InvestigationMode, error: str) -> "InvestigationReport":
        """Safe report when the LLM call fails or returns bad JSON, so the UI never crashes."""
        return cls(
            alert_id=alert_id,
            mode=mode,
            risk_level=RiskLevel.MEDIUM,
            confidence=0.0,
            summary="Automated analysis unavailable. Manual review required.",
            advisory_steps=["Escalate to a human analyst for manual triage."],
            reasoning_summary="The AI investigator failed; no automated assessment was made.",
            error=error,
        )


# ─────────────────────────────────────────────────────────────
# 6. AnalystVerdict — the human decision (UI -> service -> storage + memory)
# ─────────────────────────────────────────────────────────────
class AnalystVerdict(_Base):
    """A human analyst's final decision on an alert."""

    alert_id: str = Field(min_length=1)
    verdict: VerdictType
    note: Optional[str] = None
    analyst_id: Optional[str] = None
    timestamp: datetime = Field(default_factory=utc_now)

    @field_validator("verdict", mode="before")
    @classmethod
    def _normalize_verdict(cls, v: Any) -> Any:
        return _normalize_enum_text(v)

    @field_validator("timestamp")
    @classmethod
    def _utc_timestamp(cls, v: datetime) -> datetime:
        return _ensure_utc(v)


# ─────────────────────────────────────────────────────────────
# 7. Service-layer bundles (what the UI receives from service.py)
# ─────────────────────────────────────────────────────────────
class DualInvestigationResult(_Base):
    """Everything the workbench needs after 'Run Dual Investigation' (side-by-side view)."""

    alert: Alert
    stateless: InvestigationReport
    hindsight: InvestigationReport
    rule_flags: RuleFlags = Field(default_factory=RuleFlags)
    recalled_memories: list[RecalledMemory] = Field(default_factory=list)
    reflection: str = ""  # Hindsight reflect() summary used in this run


class MemoryState(_Base):
    """What the Memory Inspector tab shows about the Hindsight memory bank."""

    total_retained: int = Field(default=0, ge=0)
    reflection: str = ""
    recent_memories: list[RecalledMemory] = Field(default_factory=list)
    bank_id: Optional[str] = None


class EvalMetrics(_Base):
    """eval.py output for one mode: feeds the Tab 3 learning chart and the README."""

    mode: InvestigationMode
    total_alerts: int = Field(ge=0)
    threats_total: int = Field(ge=0)
    threats_detected: int = Field(ge=0)
    false_positives_total: int = Field(ge=0)
    false_positives_flagged: int = Field(ge=0)  # benign alerts wrongly called threats

    @field_validator("mode", mode="before")
    @classmethod
    def _normalize_mode(cls, v: Any) -> Any:
        return _normalize_enum_text(v)

    @property
    def detection_rate(self) -> float:
        """Share of real threats that were caught (0..1)."""
        return self.threats_detected / self.threats_total if self.threats_total else 0.0

    @property
    def false_positive_rate(self) -> float:
        """Share of benign alerts wrongly flagged as threats (0..1)."""
        return (
            self.false_positives_flagged / self.false_positives_total
            if self.false_positives_total
            else 0.0
        )


__all__ = [
    "Surface", "RiskLevel", "InvestigationMode", "VerdictType", "AlertStatus",
    "Alert", "RuleFlags", "RecalledMemory", "InvestigationReport", "AnalystVerdict",
    "DualInvestigationResult", "MemoryState", "EvalMetrics",
    "GROUND_TRUTH_METADATA_KEYS", "utc_now",
]

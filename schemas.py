"""Shared Pydantic data contracts for ThreatMind Health."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class SecuritySurface(str, Enum):
    CLINICAL_AI = "clinical_ai"
    EHR_DATABASE = "ehr_database"
    IDENTITY_ACCESS = "identity_access"
    OUTBOUND_API = "outbound_api"


SURFACE_LABELS: Dict[str, str] = {
    SecuritySurface.CLINICAL_AI.value: "Clinical AI & Health Apps",
    SecuritySurface.EHR_DATABASE.value: "EHR & Patient Database",
    SecuritySurface.IDENTITY_ACCESS.value: "Identity & Access (IAM)",
    SecuritySurface.OUTBOUND_API.value: "Outbound API & Integrations",
}


class Verdict(str, Enum):
    UNREVIEWED = "unreviewed"
    CONFIRMED_THREAT = "confirmed_threat"
    CONFIRMED_FALSE_POSITIVE = "confirmed_false_positive"


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class InvestigationMode(str, Enum):
    STATELESS = "stateless"
    HINDSIGHT = "hindsight"


class AlertEntities(BaseModel):
    account_id: str = ""
    user_role: str = ""
    department: str = ""
    target_department: str = ""
    app_id: str = ""
    source_ip: str = ""
    external_domain: str = ""
    oauth_scopes: List[str] = Field(default_factory=list)
    patient_cohort: str = ""
    phi_types: List[str] = Field(default_factory=list)
    record_count: int = 0
    session_id: str = ""


class SecurityAlert(BaseModel):
    id: str
    timestamp: str
    title: str
    surface: SecuritySurface
    raw_event: str
    entities: AlertEntities = Field(default_factory=AlertEntities)
    ground_truth_label: Verdict = Verdict.UNREVIEWED
    chain_id: Optional[str] = None
    chain_stage: Optional[int] = None
    demo_role: str = "queue"  # "seed_threat", "seed_fp", "demo_test", "queue"
    tags: List[str] = Field(default_factory=list)
    is_custom: bool = False


class RuleCheckResult(BaseModel):
    rule_id: str
    name: str
    triggered: bool
    severity_hint: Severity = Severity.LOW
    detail: str


class RecalledMemory(BaseModel):
    memory_id: str = ""
    memory_type: str = "experience"
    text: str
    score: Optional[float] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)


class InvestigationResult(BaseModel):
    alert_id: str
    mode: InvestigationMode
    risk_score: int = Field(ge=0, le=100)
    severity: Severity
    classification: str  # "likely_threat", "suspicious_needs_review", "likely_benign_routine"
    executive_summary: str
    reasoning: str
    connected_incidents: List[str] = Field(default_factory=list)
    memory_influence: str = ""
    hipaa_references: List[str] = Field(default_factory=list)
    mitre_tags: List[str] = Field(default_factory=list)
    recommended_actions: List[str] = Field(default_factory=list)
    advisory_boundary_note: str = (
        "Advisory only: human SOC analyst approval required before any account, "
        "network, or EHR intervention."
    )
    recalled_memories: List[RecalledMemory] = Field(default_factory=list)
    rule_hits: List[RuleCheckResult] = Field(default_factory=list)
    latency_ms: int = 0
    llm_provider: str = "groq"
    memory_backend: str = "none"
    created_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )


class AnalystFeedback(BaseModel):
    alert_id: str
    verdict: Verdict
    analyst_note: str = ""
    reviewed_by: str = "soc.analyst"
    reviewed_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    retained_in_hindsight: bool = False
    memory_backend: str = "none"


class RetainedMemoryRecord(BaseModel):
    id: Optional[int] = None
    alert_id: str
    bank_id: str
    verdict: str
    content: str
    context: str
    metadata: Dict[str, Any] = Field(default_factory=dict)
    backend: str = "hindsight_cloud"
    created_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )


class EvalModeSummary(BaseModel):
    mode: str
    total_evaluated: int
    threat_count: int
    benign_count: int
    true_positives: int
    false_positives: int
    true_negatives: int
    false_negatives: int
    threat_detection_rate: float
    fp_suppression_rate: float
    precision: float
    recall: float
    f1_score: float
    avg_threat_risk_score: float
    avg_benign_risk_score: float

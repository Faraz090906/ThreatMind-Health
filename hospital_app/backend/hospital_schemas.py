"""Typed Pydantic request contracts for ThreatMind Health hospital HTTP endpoints.

All models enforce `extra="forbid"` so unexpected fields (such as client-supplied roles
or privilege flags) are rejected at the HTTP validation boundary with HTTP 400.
"""
from __future__ import annotations

from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field


class _StrictModel(BaseModel):
    # Reject unknown properties and trim outer whitespace on every string input.
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


# ── Authentication & Account Setup Contracts ──────────────────
class RegisterPatientRequest(_StrictModel):
    """Public patient self-registration payload (role is always forced to PATIENT server-side)."""

    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=12, max_length=128)
    full_name: str = Field(default="", max_length=120)
    dob: str = Field(default="1988-04-12", max_length=20)
    department: str = Field(default="General Medicine", max_length=80)


class LoginRequest(_StrictModel):
    """Credentials verified against scrypt password hashes in HospitalService.login()."""

    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


_STAFF_ROLE_LITERAL = Literal[
    "DOCTOR",
    "SURGEON",
    "NURSE",
    "PHARMACIST",
    "LAB_STAFF",
    "INVENTORY_MANAGER",
    "HOSPITAL_ADMIN",
    "STAFF",
]


# ── IAM Administration Contracts ──────────────────────────────
class CreateStaffRequest(_StrictModel):
    """Admin-only staff provisioning payload; created accounts start with approved=0."""

    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=12, max_length=128)
    role: _STAFF_ROLE_LITERAL
    department: str = Field(min_length=1, max_length=80)


class UpdateStaffRoleRequest(_StrictModel):
    """Admin-only staff role/department reassignment payload."""

    role: _STAFF_ROLE_LITERAL
    department: Optional[str] = Field(default=None, max_length=80)


class AssignPatientRequest(_StrictModel):
    """Admin-only mapping linking an approved clinician/staff account to a synthetic patient."""

    account_id: str = Field(min_length=1, max_length=64)
    patient_id: str = Field(min_length=1, max_length=64)


class CreateDepartmentRequest(_StrictModel):
    """Admin-only hospital department registration payload."""

    name: str = Field(min_length=2, max_length=80)
    code: str = Field(min_length=2, max_length=16)
    description: str = Field(default="", max_length=300)


# ── Clinical Workflow & Chatbot Contracts ─────────────────────
class SymptomSubmitRequest(_StrictModel):
    """Patient-only personal symptom intake payload."""

    symptoms: str = Field(min_length=1, max_length=1000)
    severity: Literal["mild", "moderate", "severe"] = "moderate"


class ConsultationRequest(_StrictModel):
    """Assigned Doctor/Surgeon/Nurse consultation note payload."""

    chief_complaint: str = Field(min_length=1, max_length=300)
    clinical_notes: str = Field(min_length=1, max_length=4000)
    followup_instructions: str = Field(default="", max_length=1000)
    released: bool = True


class HospitalChatRequest(_StrictModel):
    """Controlled hospital chatbot request.

    - patient_id omitted by PATIENT: backend auto-resolves caller's own patient_id from session.
    - patient_id omitted by staff/admin: routes to guidelines, inventory, care tasks, ops, or SOC scope.
    - patient_id supplied: backend enforces ownership or assignment before any LLM call.
    - prefer_deterministic=True: answers straightforward DB/inventory/ops queries without a Groq call.
    """

    patient_id: Optional[str] = Field(default=None, max_length=64)
    question: str = Field(min_length=1, max_length=2000)
    use_groq: bool = True
    prefer_deterministic: bool = False
    alert_id: Optional[str] = Field(default=None, max_length=80)


class ReplenishmentRequest(_StrictModel):
    """Staff request for hospital materials replenishment (requires Inventory Manager/Admin approval)."""

    item_id: str = Field(min_length=1, max_length=64)
    quantity_requested: int = Field(ge=1, le=5000)
    reason: str = Field(default="", max_length=500)


# ── Outbound API & Data Export Contracts ──────────────────────
class RegisterIntegrationRequest(_StrictModel):
    """Admin-only allowlisted partner integration registration payload."""

    name: str = Field(min_length=2, max_length=100)
    domain: str = Field(min_length=3, max_length=120)
    allowed_categories: list[str] = Field(min_length=1)
    requires_approval: bool = True


class DataExportRequest(_StrictModel):
    """Controlled synthetic data export request checked against allowlist and patient permissions."""

    destination: str = Field(min_length=3, max_length=120)
    data_categories: list[str] = Field(min_length=1)
    record_count: int = Field(default=1, ge=1, le=50000)
    patient_ids: Optional[list[str]] = None


# ── SOC Investigation, Response & Notification Contracts ──────
class HospitalInvestigateRequest(_StrictModel):
    """Admin-only ThreatMind dual investigation trigger options."""

    recall_budget: Optional[Literal["low", "mid", "high"]] = None
    include_reflection: bool = False
    auto_triage: bool = False


class HospitalVerdictRequest(_StrictModel):
    """Human analyst verdict retained into Hindsight persistent security memory."""

    verdict: Literal["CONFIRMED_THREAT", "FALSE_POSITIVE"]
    note: str = Field(default="", max_length=2000)


class RevokeSessionRequest(_StrictModel):
    """Step 1 of controlled response: create a PENDING session revocation request."""

    alert_id: str = Field(min_length=1, max_length=80)
    target_account_id: str = Field(min_length=1, max_length=64)


class DraftNotificationRequest(_StrictModel):
    """Create a local privacy-minimized DRAFT security notification (never sent automatically)."""

    alert_id: str = Field(min_length=1, max_length=80)
    recipient_id: str = Field(min_length=1, max_length=64)


class AcknowledgeNotificationRequest(_StrictModel):
    """Recipient confirmation response recorded against a security notification."""

    response_choice: Literal["confirmed_me", "not_me"]

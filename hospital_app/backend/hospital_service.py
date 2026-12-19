"""Synthetic hospital backend. All record access requires a server-side session.

Provides modular SQLite persistence (portable to PostgreSQL via repository boundaries),
deny-by-default RBAC and resource-level authorization across all 9 hospital roles
(PATIENT, DOCTOR, SURGEON, NURSE, PHARMACIST, LAB_STAFF, INVENTORY_MANAGER,
HOSPITAL_ADMIN, ADMIN/Security Analyst + legacy STAFF), relational clinical, knowledge,
operations, and security tables, 6 documented FHIR R4-style resources, and continuous
security event emission across all four ThreatMind surfaces:
  1. Clinical AI Chatbots (CHATBOT_AI)
  2. EHR & FHIR Chart Explorer (EHR_DB)
  3. Identity & Access Management (IAM)
  4. Outbound APIs & Data Exports (OUTBOUND_API)
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import sqlite3
import threading
from contextlib import contextmanager
from datetime import timedelta
from pathlib import Path
from typing import Any, Callable, Iterator
from uuid import uuid4

from backend.privacy_gateway import DataClassification, PRIVACY_GATEWAY
from backend.schemas import Alert, Surface, utc_now


_SCHEMA = """
-- ── Identity & Organizational Structure ─────────────────────
CREATE TABLE IF NOT EXISTS hospital_departments (
    id TEXT PRIMARY KEY,
    name TEXT UNIQUE NOT NULL,
    code TEXT UNIQUE NOT NULL,
    description TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS hospital_accounts (
    id TEXT PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL,
    department TEXT NOT NULL,
    approved INTEGER NOT NULL,
    patient_id TEXT
);

-- ── Clinical Records (Relational, Foreign-Key Enforced) ─────
CREATE TABLE IF NOT EXISTS hospital_records (
    patient_id TEXT PRIMARY KEY,
    record_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS hospital_patients (
    patient_id TEXT PRIMARY KEY,
    mrn TEXT UNIQUE NOT NULL,
    full_name TEXT NOT NULL,
    dob TEXT NOT NULL,
    department TEXT NOT NULL DEFAULT 'General Medicine',
    primary_doctor_id TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY(patient_id) REFERENCES hospital_records(patient_id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS hospital_assignments (
    account_id TEXT NOT NULL,
    patient_id TEXT NOT NULL,
    PRIMARY KEY(account_id, patient_id),
    FOREIGN KEY(account_id) REFERENCES hospital_accounts(id) ON DELETE CASCADE,
    FOREIGN KEY(patient_id) REFERENCES hospital_records(patient_id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS hospital_appointments (
    id TEXT PRIMARY KEY,
    patient_id TEXT NOT NULL,
    doctor_id TEXT,
    department TEXT NOT NULL,
    appointment_type TEXT NOT NULL,
    scheduled_at TEXT NOT NULL,
    status TEXT NOT NULL,
    notes TEXT NOT NULL DEFAULT '',
    FOREIGN KEY(patient_id) REFERENCES hospital_records(patient_id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS hospital_consultations (
    id TEXT PRIMARY KEY,
    patient_id TEXT NOT NULL,
    author_id TEXT NOT NULL,
    author_role TEXT NOT NULL,
    department TEXT NOT NULL,
    chief_complaint TEXT NOT NULL,
    clinical_notes TEXT NOT NULL,
    created_at TEXT NOT NULL,
    followup_instructions TEXT NOT NULL DEFAULT '',
    released INTEGER NOT NULL DEFAULT 1,
    FOREIGN KEY(patient_id) REFERENCES hospital_records(patient_id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS hospital_reports (
    id TEXT PRIMARY KEY,
    patient_id TEXT NOT NULL,
    category TEXT NOT NULL,
    title TEXT NOT NULL,
    summary TEXT NOT NULL,
    status TEXT NOT NULL,
    authored_by TEXT,
    created_at TEXT NOT NULL,
    released INTEGER NOT NULL DEFAULT 1,
    FOREIGN KEY(patient_id) REFERENCES hospital_records(patient_id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS hospital_prescriptions (
    id TEXT PRIMARY KEY,
    patient_id TEXT NOT NULL,
    prescriber_id TEXT,
    medication TEXT NOT NULL,
    dosage TEXT NOT NULL,
    frequency TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    review_status TEXT NOT NULL DEFAULT 'Verified',
    FOREIGN KEY(patient_id) REFERENCES hospital_records(patient_id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS hospital_symptoms (
    id TEXT PRIMARY KEY,
    patient_id TEXT NOT NULL,
    submitted_by TEXT NOT NULL,
    symptoms TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY(patient_id) REFERENCES hospital_records(patient_id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS hospital_lab_orders (
    id TEXT PRIMARY KEY,
    patient_id TEXT NOT NULL,
    ordered_by TEXT,
    test_name TEXT NOT NULL,
    specimen_status TEXT NOT NULL,
    result_summary TEXT NOT NULL DEFAULT '',
    released INTEGER NOT NULL DEFAULT 1,
    department TEXT NOT NULL DEFAULT 'Laboratory',
    created_at TEXT NOT NULL,
    FOREIGN KEY(patient_id) REFERENCES hospital_records(patient_id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS hospital_imaging_reports (
    id TEXT PRIMARY KEY,
    patient_id TEXT NOT NULL,
    modality TEXT NOT NULL,
    title TEXT NOT NULL,
    findings_summary TEXT NOT NULL,
    pacs_ref TEXT NOT NULL DEFAULT '',
    released INTEGER NOT NULL DEFAULT 1,
    authored_by TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY(patient_id) REFERENCES hospital_records(patient_id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS hospital_care_tasks (
    id TEXT PRIMARY KEY,
    patient_id TEXT NOT NULL,
    assigned_to TEXT NOT NULL,
    task_type TEXT NOT NULL,
    description TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'PENDING',
    handover_note TEXT NOT NULL DEFAULT '',
    due_at TEXT NOT NULL,
    FOREIGN KEY(patient_id) REFERENCES hospital_records(patient_id) ON DELETE CASCADE,
    FOREIGN KEY(assigned_to) REFERENCES hospital_accounts(id) ON DELETE CASCADE
);

-- ── Approved Hospital Knowledge Base (Versioned & Role-Scoped) ─
CREATE TABLE IF NOT EXISTS hospital_guidelines (
    id TEXT PRIMARY KEY,
    department TEXT NOT NULL,
    title TEXT NOT NULL,
    summary TEXT NOT NULL,
    reference_code TEXT UNIQUE NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS hospital_documents (
    doc_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    category TEXT NOT NULL,
    department TEXT NOT NULL,
    version TEXT NOT NULL,
    owner TEXT NOT NULL,
    review_date TEXT NOT NULL,
    classification TEXT NOT NULL,
    allowed_roles_json TEXT NOT NULL,
    sections_json TEXT NOT NULL,
    content TEXT NOT NULL,
    created_at TEXT NOT NULL
);

-- ── Hospital Operations, Equipment & Materials Inventory ─────
CREATE TABLE IF NOT EXISTS hospital_inventory (
    item_id TEXT PRIMARY KEY,
    item_name TEXT NOT NULL,
    category TEXT NOT NULL,
    department TEXT NOT NULL,
    storage_location TEXT NOT NULL,
    quantity_available INTEGER NOT NULL,
    reorder_threshold INTEGER NOT NULL,
    supplier_ref TEXT NOT NULL,
    approval_status TEXT NOT NULL DEFAULT 'APPROVED',
    maintenance_status TEXT NOT NULL DEFAULT 'OPERATIONAL',
    last_updated TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS hospital_replenishment_requests (
    id TEXT PRIMARY KEY,
    item_id TEXT NOT NULL,
    requester_id TEXT NOT NULL,
    department TEXT NOT NULL,
    quantity_requested INTEGER NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'PENDING',
    approved_by TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY(item_id) REFERENCES hospital_inventory(item_id) ON DELETE CASCADE,
    FOREIGN KEY(requester_id) REFERENCES hospital_accounts(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS hospital_inventory_ledger (
    id TEXT PRIMARY KEY,
    item_id TEXT NOT NULL,
    delta INTEGER NOT NULL,
    quantity_after INTEGER NOT NULL,
    actor_id TEXT NOT NULL,
    request_id TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    timestamp TEXT NOT NULL,
    FOREIGN KEY(item_id) REFERENCES hospital_inventory(item_id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS hospital_outbox_archive (
    id TEXT PRIMARY KEY,
    alert_json TEXT NOT NULL,
    archived_at TEXT NOT NULL
);

-- ── Chatbot Conversations (Isolated Per User; Separate from SOC) ─
-- Per-user isolated chat audit metadata (no raw prompts/PHI)
CREATE TABLE IF NOT EXISTS hospital_chat_history (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL,
    patient_id TEXT NOT NULL,
    role TEXT NOT NULL,
    turn_index INTEGER NOT NULL,
    status TEXT NOT NULL,
    summary_note TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY(account_id) REFERENCES hospital_accounts(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS hospital_conversations (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL,
    scope_key TEXT NOT NULL,
    resource_refs_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    last_activity TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    UNIQUE(account_id, scope_key),
    FOREIGN KEY(account_id) REFERENCES hospital_accounts(id) ON DELETE CASCADE
);
-- Per-user isolated multi-turn conversation store (scoped strictly to account_id + scope_key;
-- NEVER copied into SOC alerts, audit logs, or shared Hindsight security memory)
CREATE TABLE IF NOT EXISTS hospital_chat_turns (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL,
    scope_key TEXT NOT NULL,
    sender TEXT NOT NULL,
    content TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY(account_id) REFERENCES hospital_accounts(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS hospital_chat_metrics (
    id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    role TEXT NOT NULL,
    intent TEXT NOT NULL,
    execution_path TEXT NOT NULL,
    latency_ms REAL NOT NULL,
    db_queries INTEGER NOT NULL,
    groq_calls INTEGER NOT NULL,
    hindsight_calls INTEGER NOT NULL,
    cache_hit INTEGER NOT NULL DEFAULT 0,
    auth_denied INTEGER NOT NULL DEFAULT 0
);
-- Strictly non-PHI per-user assistant context (approved hospital doc IDs & workflow topics ONLY;
-- isolated from shared SOC Hindsight bank and re-verified against current RBAC on every recall)
CREATE TABLE IF NOT EXISTS hospital_assistant_memory (
    account_id TEXT NOT NULL,
    doc_id TEXT NOT NULL,
    doc_title TEXT NOT NULL,
    department TEXT NOT NULL DEFAULT '',
    topic TEXT NOT NULL DEFAULT '',
    user_namespace TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL,
    PRIMARY KEY(account_id, doc_id),
    FOREIGN KEY(account_id) REFERENCES hospital_accounts(id) ON DELETE CASCADE
);

-- ── Outbound Integrations, Auth Sessions, Audit & SOC Response ─
CREATE TABLE IF NOT EXISTS hospital_integrations (
    id TEXT PRIMARY KEY,
    name TEXT UNIQUE NOT NULL,
    domain TEXT UNIQUE NOT NULL,
    allowed_categories_json TEXT NOT NULL,
    requires_approval INTEGER NOT NULL DEFAULT 1,
    active INTEGER NOT NULL DEFAULT 1,
    mock_endpoint TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS hospital_exports (
    id TEXT PRIMARY KEY,
    requester_id TEXT NOT NULL,
    integration_id TEXT,
    destination TEXT NOT NULL,
    data_categories_json TEXT NOT NULL,
    record_count INTEGER NOT NULL,
    status TEXT NOT NULL,
    approved_by TEXT,
    outcome TEXT NOT NULL,
    alert_id TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS hospital_sessions (
    token_hash TEXT PRIMARY KEY,
    account_id TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    source_ip TEXT NOT NULL DEFAULT '',
    device_info TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS hospital_login_limits (
    username_hash TEXT PRIMARY KEY,
    failures INTEGER NOT NULL,
    window_start TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS hospital_audit (
    id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    actor_id TEXT,
    action TEXT NOT NULL,
    details_json TEXT NOT NULL,
    correlation_id TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS hospital_outbox (
    id TEXT PRIMARY KEY,
    alert_json TEXT NOT NULL,
    delivered INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS hospital_actions (
    id TEXT PRIMARY KEY,
    alert_id TEXT NOT NULL,
    target_id TEXT NOT NULL,
    requested_by TEXT NOT NULL,
    approved_by TEXT,
    status TEXT NOT NULL,
    result_json TEXT
);
CREATE TABLE IF NOT EXISTS hospital_notifications (
    id TEXT PRIMARY KEY,
    alert_id TEXT NOT NULL,
    recipient_id TEXT NOT NULL,
    message TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    user_response TEXT NOT NULL DEFAULT '',
    provider_detail TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS hospital_assistant_episodes (
    episode_key TEXT PRIMARY KEY,
    account_id TEXT NOT NULL,
    patient_id TEXT NOT NULL DEFAULT '',
    workflow_topic TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL,
    doc_ids_json TEXT NOT NULL DEFAULT '[]',
    content_hash TEXT NOT NULL,
    hindsight_synced INTEGER NOT NULL DEFAULT 0,
    user_namespace TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    memory_scope TEXT NOT NULL DEFAULT 'individual_assistant',
    doc_versions_json TEXT NOT NULL DEFAULT '{}',
    corrected INTEGER NOT NULL DEFAULT 0,
    expires_at TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS hospital_assistant_recall_cache (
    cache_key TEXT PRIMARY KEY,
    account_id TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS hospital_patient_consents (
    patient_id TEXT PRIMARY KEY,
    restricted_categories_json TEXT NOT NULL DEFAULT '[]',
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS hospital_emergency_access (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL,
    patient_id TEXT NOT NULL,
    justification TEXT NOT NULL,
    granted_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS hospital_chat_summaries (
    request_id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    account_ref TEXT NOT NULL,
    role TEXT NOT NULL,
    department TEXT NOT NULL,
    intent TEXT NOT NULL,
    workflow_type TEXT NOT NULL,
    tools_invoked_json TEXT NOT NULL DEFAULT '[]',
    authorization_result TEXT NOT NULL,
    memory_recalled INTEGER NOT NULL DEFAULT 0,
    memory_recall_status TEXT NOT NULL DEFAULT 'skipped',
    memory_retention_status TEXT NOT NULL DEFAULT 'skipped',
    cache_hit INTEGER NOT NULL DEFAULT 0,
    groq_calls INTEGER NOT NULL DEFAULT 0,
    hindsight_calls INTEGER NOT NULL DEFAULT 0,
    response_status TEXT NOT NULL,
    latency_ms REAL NOT NULL DEFAULT 0.0,
    security_flags_json TEXT NOT NULL DEFAULT '[]',
    linked_alert_id TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_hosp_assist_ep_acct ON hospital_assistant_episodes(account_id, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_hosp_assist_cache_acct ON hospital_assistant_recall_cache(account_id);
CREATE INDEX IF NOT EXISTS idx_hosp_emerg_acct_pat ON hospital_emergency_access(account_id, patient_id, expires_at);
CREATE INDEX IF NOT EXISTS idx_hosp_chat_sum_ts ON hospital_chat_summaries(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_hosp_audit_ts ON hospital_audit(timestamp);
CREATE INDEX IF NOT EXISTS idx_hosp_sessions_acct ON hospital_sessions(account_id);
CREATE INDEX IF NOT EXISTS idx_hosp_exports_req ON hospital_exports(requester_id);
CREATE INDEX IF NOT EXISTS idx_hosp_docs_dept ON hospital_documents(department);
CREATE INDEX IF NOT EXISTS idx_hosp_inv_dept ON hospital_inventory(department);
CREATE INDEX IF NOT EXISTS idx_hosp_labs_pat ON hospital_lab_orders(patient_id);
CREATE INDEX IF NOT EXISTS idx_hosp_tasks_acct ON hospital_care_tasks(assigned_to);
CREATE INDEX IF NOT EXISTS idx_hosp_accounts_role_dept ON hospital_accounts(role, department, approved);
CREATE INDEX IF NOT EXISTS idx_hosp_assign_patient ON hospital_assignments(patient_id);
CREATE INDEX IF NOT EXISTS idx_hosp_appts_patient_sched ON hospital_appointments(patient_id, scheduled_at DESC);
CREATE INDEX IF NOT EXISTS idx_hosp_consult_patient_ts ON hospital_consultations(patient_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_hosp_reports_patient_ts ON hospital_reports(patient_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_hosp_rx_patient_ts ON hospital_prescriptions(patient_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_hosp_img_patient_ts ON hospital_imaging_reports(patient_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_hosp_patients_dept ON hospital_patients(department);
CREATE INDEX IF NOT EXISTS idx_hosp_ledger_item_ts ON hospital_inventory_ledger(item_id, timestamp DESC);
"""

# Documented FHIR R4-style resources backed by relational SQLite tables.
SUPPORTED_FHIR_RESOURCES = (
    "Patient",
    "Appointment",
    "Encounter",
    "Observation",
    "DiagnosticReport",
    "MedicationRequest",
)
ALLOWED_RECORD_SECTIONS = {"assessments", "appointments", "prescriptions", "consultations", "reports", "symptoms"}

# Complete 11-role hospital model (+ legacy STAFF alias preserved for existing tests).
CLINICAL_CHART_ROLES = {"DOCTOR", "SURGEON", "NURSE", "STAFF"}
ASSIGNED_PATIENT_ROLES = CLINICAL_CHART_ROLES | {"PHARMACIST", "LAB_STAFF", "RADIOLOGIST"}
STAFF_ROLES = {
    "DOCTOR",
    "SURGEON",
    "NURSE",
    "PHARMACIST",
    "LAB_STAFF",
    "RADIOLOGIST",
    "RECEPTIONIST",
    "INVENTORY_MANAGER",
    "HOSPITAL_ADMIN",
    "STAFF",
}
INVENTORY_READ_ROLES = {
    "DOCTOR",
    "SURGEON",
    "NURSE",
    "PHARMACIST",
    "LAB_STAFF",
    "RADIOLOGIST",
    "INVENTORY_MANAGER",
    "HOSPITAL_ADMIN",
    "ADMIN",
    "STAFF",
}
INVENTORY_MANAGE_ROLES = {"INVENTORY_MANAGER", "HOSPITAL_ADMIN", "ADMIN"}
ADMIN_OPS_ROLES = {"HOSPITAL_ADMIN", "ADMIN"}
SECURITY_ADMIN_ROLES = {"ADMIN"}
ALL_ROLES = {"PATIENT"} | STAFF_ROLES | SECURITY_ADMIN_ROLES

# Five strictly separated memory scopes preventing cross-user, cross-role, and SOC contamination.
MEMORY_SCOPES: frozenset[str] = frozenset({
    "individual_assistant",
    "patient_care_workflow",
    "institutional_knowledge",
    "department_workflow",
    "shared_soc",
})


def _password_hash(password: str) -> str:
    """Hash a password using scrypt with a fresh 16-byte cryptographic salt."""
    if len(password) < 12:
        raise ValueError("Password must have at least 12 characters.")
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=16384, r=8, p=1)
    return f"{salt.hex()}:{digest.hex()}"


def _password_matches(password: str, stored: str) -> bool:
    """Verify a plaintext password against a stored `salt:digest` scrypt hash in constant time."""
    try:
        salt, expected = stored.split(":", 1)
        digest = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=16384, r=8, p=1)
        # Constant-time comparison prevents timing side-channel leaks.
        return hmac.compare_digest(digest.hex(), expected)
    except (ValueError, TypeError):
        return False


def _token_hash(token: str) -> str:
    """Hash opaque bearer tokens with SHA-256 so raw session tokens are never persisted to SQLite."""
    return hashlib.sha256(token.encode()).hexdigest()


def _safe_ref(value: str) -> str:
    """Accept only 32-hex synthetic UUID references so arbitrary user input never enters security metadata."""
    return value if re.fullmatch(r"[a-f0-9]{32}", value or "") else ""


def _default_mrn(patient_id: str) -> str:
    return f"SYN-MRN-{patient_id[:8].upper()}"


class HospitalService:
    """Backend contract for the hospital platform and SOC. Never accept a role from the UI."""

    def __init__(self, db_path: str | Path, soc: Any = None, *, owns_soc: bool = False) -> None:
        if str(db_path) != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(str(db_path), timeout=30.0, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA foreign_keys = ON;")
        # Enable WAL mode & busy_timeout on file-backed SQLite DBs for dual-server concurrency.
        if str(db_path) != ":memory:":
            self._db.execute("PRAGMA busy_timeout = 10000;")
            self._db.execute("PRAGMA journal_mode = WAL;")
            self._db.execute("PRAGMA synchronous = NORMAL;")
        self._lock = threading.RLock()
        self._dummy_hash = _password_hash(secrets.token_urlsafe(32))
        self.soc = soc
        self._owns_soc = owns_soc
        self._configured_assistant_banks: set[str] = set()
        with self._lock, self._db:
            self._db.executescript(_SCHEMA)
            self._ensure_column_migrations(self._db)
            self._seed_defaults_if_empty(self._db)

    def _ensure_column_migrations(self, db: sqlite3.Connection) -> None:
        """Safely add new columns to pre-existing local SQLite databases without resetting data."""
        migrations = {
            "hospital_sessions": [
                ("source_ip", "TEXT NOT NULL DEFAULT ''"),
                ("device_info", "TEXT NOT NULL DEFAULT ''"),
                ("created_at", "TEXT NOT NULL DEFAULT ''"),
            ],
            "hospital_audit": [
                ("correlation_id", "TEXT NOT NULL DEFAULT ''"),
            ],
            "hospital_notifications": [
                ("user_response", "TEXT NOT NULL DEFAULT ''"),
                ("provider_detail", "TEXT NOT NULL DEFAULT ''"),
            ],
            "hospital_consultations": [
                ("followup_instructions", "TEXT NOT NULL DEFAULT ''"),
                ("released", "INTEGER NOT NULL DEFAULT 1"),
            ],
            "hospital_reports": [
                ("released", "INTEGER NOT NULL DEFAULT 1"),
            ],
            "hospital_prescriptions": [
                ("review_status", "TEXT NOT NULL DEFAULT 'Verified'"),
            ],
            "hospital_assistant_episodes": [
                ("memory_scope", "TEXT NOT NULL DEFAULT 'individual_assistant'"),
                ("doc_versions_json", "TEXT NOT NULL DEFAULT '{}'"),
                ("corrected", "INTEGER NOT NULL DEFAULT 0"),
                ("expires_at", "TEXT NOT NULL DEFAULT ''"),
            ],
        }
        for table, columns in migrations.items():
            existing = {r["name"] for r in db.execute(f"PRAGMA table_info({table})")}
            for col_name, col_def in columns:
                if col_name not in existing:
                    db.execute(f"ALTER TABLE {table} ADD COLUMN {col_name} {col_def}")

    def _seed_defaults_if_empty(self, db: sqlite3.Connection) -> None:
        """Populate departments, integrations, guidelines, 24 approved documents, and 42 inventory items from data/hospital_catalog.json."""
        from hospital_app.backend.hospital_catalog_builder import load_or_create_catalog

        catalog = load_or_create_catalog()
        now = utc_now().isoformat()
        if db.execute("SELECT COUNT(*) FROM hospital_departments").fetchone()[0] == 0:
            db.executemany(
                "INSERT OR IGNORE INTO hospital_departments VALUES (?, ?, ?, ?)",
                [(d["id"], d["name"], d["code"], d["description"]) for d in catalog["departments"]],
            )
        if db.execute("SELECT COUNT(*) FROM hospital_integrations").fetchone()[0] == 0:
            db.executemany(
                "INSERT OR IGNORE INTO hospital_integrations VALUES (?, ?, ?, ?, ?, ?, ?)",
                [
                    (
                        i["id"],
                        i["name"],
                        i["domain"],
                        json.dumps(i["allowed_categories"]),
                        int(i["requires_approval"]),
                        int(i["active"]),
                        i["mock_endpoint"],
                    )
                    for i in catalog["integrations"]
                ],
            )
        if db.execute("SELECT COUNT(*) FROM hospital_guidelines").fetchone()[0] == 0:
            db.executemany(
                "INSERT OR IGNORE INTO hospital_guidelines VALUES (?, ?, ?, ?, ?, ?)",
                [(g["id"], g["department"], g["title"], g["summary"], g["reference_code"], now) for g in catalog["guidelines"]],
            )
        if db.execute("SELECT COUNT(*) FROM hospital_documents").fetchone()[0] == 0:
            db.executemany(
                "INSERT OR IGNORE INTO hospital_documents VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    (
                        d["doc_id"],
                        d["title"],
                        d["category"],
                        d["department"],
                        d["version"],
                        d["owner"],
                        d["review_date"],
                        d["classification"],
                        json.dumps(d["allowed_roles"]),
                        json.dumps(d["sections"]),
                        d["content"],
                        now,
                    )
                    for d in catalog["documents"]
                ],
            )
        # Use INSERT OR IGNORE so existing DBs seamlessly receive newly added catalog items without overwriting live stock.
        db.executemany(
            "INSERT OR IGNORE INTO hospital_inventory VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (
                    it["item_id"],
                    it["item_name"],
                    it["category"],
                    it["department"],
                    it["storage_location"],
                    int(it["quantity_available"]),
                    int(it["reorder_threshold"]),
                    it["supplier_ref"],
                    it["approval_status"],
                    it["maintenance_status"],
                    now,
                )
                for it in catalog["inventory"]
            ],
        )

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        with self._lock, self._db:
            yield self._db

    def close(self) -> None:
        with self._lock:
            self._db.close()
        if self._owns_soc and self.soc is not None:
            self.soc.close()

    def _audit(
        self,
        db: sqlite3.Connection,
        actor: str | None,
        action: str,
        *,
        correlation_id: str = "",
        **details: Any,
    ) -> str:
        cid = correlation_id or uuid4().hex[:16]
        db.execute(
            "INSERT INTO hospital_audit (id, timestamp, actor_id, action, details_json, correlation_id) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (uuid4().hex, utc_now().isoformat(), actor, action, json.dumps(details), cid),
        )
        return cid

    def _event(
        self,
        db: sqlite3.Connection,
        actor: str,
        role: str,
        department: str,
        event: str,
        outcome: str,
        resource: str = "",
        *,
        surface_override: Surface | None = None,
        source_app: str = "hospital-portal",
        destination: str = "",
        data_categories: list[str] | None = None,
        record_count: int = 1,
        source_ip: str = "",
        session_ref: str = "",
        correlation_id: str = "",
        extra_metadata: dict[str, Any] | None = None,
    ) -> str:
        if surface_override is not None:
            surface = surface_override
        elif event == "chat":
            surface = Surface.CHATBOT_AI
        elif event in {"login", "role_change", "staff_approval", "session_revocation", "assignment_change"}:
            surface = Surface.IAM
        elif event == "export":
            surface = Surface.OUTBOUND_API
        else:
            surface = Surface.EHR_DB

        cid = correlation_id or uuid4().hex[:16]
        meta: dict[str, Any] = {
            "department": department,
            "user_role": role,
            "event_type": event,
            "outcome": outcome,
            "resource_ref": _safe_ref(resource),
            "resource_reference": _safe_ref(resource),
            "source_application": source_app,
            "session_ref": session_ref[:12] if session_ref else "",
            "destination": destination,
            "data_categories": list(data_categories or []),
            "record_count": int(record_count),
            "correlation_id": cid,
            "event_source": "live_hospital",
        }
        if extra_metadata:
            meta.update(extra_metadata)

        desc = f"Hospital {event}: {outcome}."
        if destination:
            desc = f"Hospital {event} to {destination}: {outcome}."

        alert = Alert(
            alert_id=f"HOSP-{uuid4().hex}",
            timestamp=utc_now(),
            surface=surface,
            account=actor,
            app_id=source_app,
            external_domain=destination or None,
            source_ip=source_ip or None,
            query_count=max(1, int(record_count)),
            phi_types=list(data_categories or []),
            description=desc,
            metadata=meta,
        )
        db.execute(
            "INSERT OR IGNORE INTO hospital_outbox (id, alert_json, delivered) VALUES (?, ?, 0)",
            (alert.alert_id, alert.model_dump_json()),
        )
        return alert.alert_id

    def flush_security_events(self) -> dict[str, Any]:
        """Deliver durable events to the existing SOC; failed writes remain retryable."""
        if self.soc is None:
            return {"delivered": 0, "pending": self._pending_outbox_count(), "error": "SOC service not configured"}
        delivered = 0
        with self._lock:
            rows = self._db.execute("SELECT id, alert_json FROM hospital_outbox WHERE delivered=0").fetchall()
            for row in rows:
                try:
                    self.soc.save_alert(Alert.model_validate_json(row["alert_json"]))
                    with self._db:
                        self._db.execute("UPDATE hospital_outbox SET delivered=1 WHERE id=?", (row["id"],))
                    delivered += 1
                except Exception as exc:
                    return {
                        "delivered": delivered,
                        "pending": self._pending_outbox_count(),
                        "error": type(exc).__name__,
                    }
        return {"delivered": delivered, "pending": self._pending_outbox_count(), "error": None}

    def _pending_outbox_count(self) -> int:
        with self._lock:
            return int(self._db.execute("SELECT COUNT(*) FROM hospital_outbox WHERE delivered=0").fetchone()[0])

    def monitoring_status(self, token: str) -> dict[str, Any]:
        """Return live continuous monitoring health for the SOC."""
        with self._transaction() as db:
            self._admin(db, token)
            total_events = int(db.execute("SELECT COUNT(*) FROM hospital_outbox").fetchone()[0])
            pending_events = int(db.execute("SELECT COUNT(*) FROM hospital_outbox WHERE delivered=0").fetchone()[0])
            delivered_events = total_events - pending_events
            active_sessions = int(
                db.execute(
                    "SELECT COUNT(*) FROM hospital_sessions WHERE revoked=0 AND expires_at > ?",
                    (utc_now().isoformat(),),
                ).fetchone()[0]
            )
            accounts = int(db.execute("SELECT COUNT(*) FROM hospital_accounts").fetchone()[0])
            patients = int(db.execute("SELECT COUNT(*) FROM hospital_records").fetchone()[0])
            pending_actions = int(
                db.execute("SELECT COUNT(*) FROM hospital_actions WHERE status IN ('PENDING','APPROVED')").fetchone()[0]
            )
            exports_pending = int(
                db.execute("SELECT COUNT(*) FROM hospital_exports WHERE status='PENDING_APPROVAL'").fetchone()[0]
            )
        return {
            "monitoring_active": True,
            "soc_connected": self.soc is not None,
            "events_total": total_events,
            "events_delivered": delivered_events,
            "events_pending": pending_events,
            "active_sessions": active_sessions,
            "accounts_total": accounts,
            "patients_total": patients,
            "pending_response_actions": pending_actions,
            "pending_export_approvals": exports_pending,
            "surfaces": [s.value for s in Surface],
        }

    def _identity(self, db: sqlite3.Connection, token: str) -> sqlite3.Row:
        """Resolve a verified account strictly from a hashed server-side session token.

        Enforces deny-by-default: missing, revoked, unapproved, or expired sessions always raise PermissionError.
        """
        if not token:
            raise PermissionError("Login required.")
        token_hash = _token_hash(token)
        row = db.execute(
            """
            SELECT a.*, s.expires_at, s.revoked, s.token_hash AS session_hash,
                   s.source_ip AS session_ip, s.device_info AS session_device
            FROM hospital_sessions s
            JOIN hospital_accounts a ON a.id=s.account_id
            WHERE s.token_hash=?
            """,
            (token_hash,),
        ).fetchone()
        if not row or row["revoked"] or not row["approved"] or row["expires_at"] <= utc_now().isoformat():
            raise PermissionError("Session invalid or expired.")
        return row

    def _admin(self, db: sqlite3.Connection, token: str) -> sqlite3.Row:
        """Require an authenticated, approved Security ADMIN session (never trusts client-claimed roles)."""
        row = self._identity(db, token)
        if row["role"] not in SECURITY_ADMIN_ROLES:
            raise PermissionError("Administrator access required.")
        return row

    def _ops_admin(self, db: sqlite3.Connection, token: str) -> sqlite3.Row:
        """Require HOSPITAL_ADMIN or Security ADMIN for operational oversight and staff approval."""
        row = self._identity(db, token)
        if row["role"] not in ADMIN_OPS_ROLES:
            raise PermissionError("Hospital administrator access required.")
        return row

    # ── Authentication & Account Setup ─────────────────────────
    def bootstrap_admin(self, username: str, password: str) -> str:
        """One-time local setup. Refuses once any administrator exists."""
        hashed = _password_hash(password)
        with self._transaction() as db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT 1 FROM hospital_accounts WHERE role='ADMIN'").fetchone():
                raise PermissionError("Administrator already exists.")
            account_id = uuid4().hex
            db.execute(
                "INSERT INTO hospital_accounts VALUES (?, ?, ?, 'ADMIN', 'Security', 1, NULL)",
                (account_id, username.strip().lower(), hashed),
            )
            self._audit(db, account_id, "bootstrap_admin")
            return account_id

    def register_patient(
        self,
        username: str,
        password: str,
        *,
        full_name: str = "",
        dob: str = "1988-04-12",
        department: str = "General Medicine",
    ) -> str:
        """Registration creates a new empty record, never binds an existing patient."""
        clean_user = username.strip().lower()
        if not clean_user or len(clean_user) < 3:
            raise ValueError("Username must have at least 3 characters.")
        hashed = _password_hash(password)
        account_id, patient_id = uuid4().hex, uuid4().hex
        display_name = full_name.strip() or f"Synthetic Patient ({clean_user})"
        now = utc_now().isoformat()
        with self._transaction() as db:
            try:
                db.execute(
                    "INSERT INTO hospital_accounts VALUES (?, ?, ?, 'PATIENT', 'Patient', 1, ?)",
                    (account_id, clean_user, hashed, patient_id),
                )
            except sqlite3.IntegrityError as exc:
                raise ValueError("Username already exists.") from exc
            db.execute(
                "INSERT INTO hospital_records VALUES (?, ?)",
                (patient_id, json.dumps({"assessments": [], "appointments": [], "prescriptions": []})),
            )
            db.execute(
                "INSERT INTO hospital_patients VALUES (?, ?, ?, ?, ?, NULL, ?)",
                (patient_id, _default_mrn(patient_id), display_name, dob, department, now),
            )
            self._audit(db, account_id, "patient_registered", patient_id=patient_id)
        return account_id

    def create_staff(self, token: str, username: str, password: str, role: str, department: str) -> str:
        role_upper = role.strip().upper()
        if role_upper not in STAFF_ROLES:
            raise ValueError(f"Unsupported staff role. Allowed: {sorted(STAFF_ROLES)}")
        clean_user = username.strip().lower()
        if not clean_user or len(clean_user) < 3:
            raise ValueError("Username must have at least 3 characters.")
        hashed = _password_hash(password)
        with self._transaction() as db:
            admin = self._ops_admin(db, token)
            account_id = uuid4().hex
            try:
                db.execute(
                    "INSERT INTO hospital_accounts VALUES (?, ?, ?, ?, ?, 0, NULL)",
                    (account_id, clean_user, hashed, role_upper, department.strip() or "General Medicine"),
                )
            except sqlite3.IntegrityError as exc:
                raise ValueError("Username already exists.") from exc
            self._audit(db, admin["id"], "staff_created", account_id=account_id, role=role_upper, department=department)
        return account_id

    def approve_staff(self, token: str, account_id: str) -> None:
        with self._transaction() as db:
            admin = self._ops_admin(db, token)
            placeholders = ",".join("?" for _ in STAFF_ROLES)
            changed = db.execute(
                f"UPDATE hospital_accounts SET approved=1 WHERE id=? AND role IN ({placeholders})",
                (account_id, *sorted(STAFF_ROLES)),
            ).rowcount
            if not changed:
                raise ValueError("Staff account not found.")
            cid = self._audit(db, admin["id"], "staff_approved", account_id=account_id)
            self._event(
                db,
                admin["id"],
                admin["role"],
                admin["department"],
                "staff_approval",
                "allowed",
                account_id,
                surface_override=Surface.IAM,
                source_app="iam-admin",
                correlation_id=cid,
            )
        self.flush_security_events()

    def update_staff_role(self, token: str, account_id: str, role: str, department: str | None = None) -> dict[str, Any]:
        role_upper = role.strip().upper()
        if role_upper not in STAFF_ROLES:
            raise ValueError("Unsupported staff role.")
        with self._transaction() as db:
            admin = self._ops_admin(db, token)
            existing = db.execute("SELECT * FROM hospital_accounts WHERE id=?", (account_id,)).fetchone()
            if not existing or existing["role"] not in STAFF_ROLES:
                raise ValueError("Staff account not found.")
            new_dept = department.strip() if department else existing["department"]
            db.execute(
                "UPDATE hospital_accounts SET role=?, department=? WHERE id=?",
                (role_upper, new_dept, account_id),
            )
            db.execute("DELETE FROM hospital_assistant_recall_cache WHERE account_id=?", (account_id,))
            cid = self._audit(
                db,
                admin["id"],
                "staff_role_updated",
                account_id=account_id,
                old_role=existing["role"],
                new_role=role_upper,
                department=new_dept,
            )
            self._event(
                db,
                admin["id"],
                admin["role"],
                admin["department"],
                "role_change",
                "allowed",
                account_id,
                surface_override=Surface.IAM,
                source_app="iam-admin",
                correlation_id=cid,
                extra_metadata={"old_role": existing["role"], "new_role": role_upper},
            )
        self.flush_security_events()
        return {"account_id": account_id, "role": role_upper, "department": new_dept}

    def assign_patient(self, token: str, account_id: str, patient_id: str) -> None:
        with self._transaction() as db:
            admin = self._ops_admin(db, token)
            staff = db.execute("SELECT role FROM hospital_accounts WHERE id=? AND approved=1", (account_id,)).fetchone()
            patient = db.execute("SELECT 1 FROM hospital_records WHERE patient_id=?", (patient_id,)).fetchone()
            if not staff or staff["role"] not in ASSIGNED_PATIENT_ROLES or not patient:
                raise ValueError("Approved clinical/pharmacy/lab/radiology staff and existing patient required.")
            db.execute("INSERT OR IGNORE INTO hospital_assignments VALUES (?, ?)", (account_id, patient_id))
            db.execute("DELETE FROM hospital_assistant_recall_cache WHERE account_id=?", (account_id,))
            if staff["role"] in {"DOCTOR", "SURGEON"}:
                db.execute(
                    "UPDATE hospital_patients SET primary_doctor_id=COALESCE(primary_doctor_id, ?) WHERE patient_id=?",
                    (account_id, patient_id),
                )
            cid = self._audit(db, admin["id"], "patient_assigned", account_id=account_id, patient_id=patient_id)
            self._event(
                db,
                admin["id"],
                admin["role"],
                admin["department"],
                "assignment_change",
                "allowed",
                patient_id,
                surface_override=Surface.IAM,
                source_app="iam-admin",
                correlation_id=cid,
                extra_metadata={"assigned_account_id": account_id, "action": "assigned"},
            )
        self.flush_security_events()

    def unassign_patient(self, token: str, account_id: str, patient_id: str) -> None:
        """Remove a clinician's assignment so subsequent reads and prior chat turns are immediately blocked."""
        with self._transaction() as db:
            admin = self._ops_admin(db, token)
            db.execute(
                "DELETE FROM hospital_assignments WHERE account_id=? AND patient_id=?",
                (account_id, patient_id),
            )
            db.execute("DELETE FROM hospital_assistant_recall_cache WHERE account_id=?", (account_id,))
            cid = self._audit(db, admin["id"], "patient_unassigned", account_id=account_id, patient_id=patient_id)
            self._event(
                db,
                admin["id"],
                admin["role"],
                admin["department"],
                "assignment_change",
                "allowed",
                patient_id,
                surface_override=Surface.IAM,
                source_app="iam-admin",
                correlation_id=cid,
                extra_metadata={"assigned_account_id": account_id, "action": "unassigned"},
            )
        self.flush_security_events()

    def login(
        self,
        username: str,
        password: str,
        *,
        source_ip: str = "",
        device_info: str = "",
    ) -> dict[str, Any]:
        normalized = username.strip().lower()
        username_hash = _token_hash(normalized)
        now = utc_now()
        with self._transaction() as db:
            db.execute("BEGIN IMMEDIATE")
            limit = db.execute("SELECT * FROM hospital_login_limits WHERE username_hash=?", (username_hash,)).fetchone()
            if limit and limit["window_start"] <= (now - timedelta(minutes=15)).isoformat():
                db.execute("DELETE FROM hospital_login_limits WHERE username_hash=?", (username_hash,))
                limit = None
            row = db.execute("SELECT * FROM hospital_accounts WHERE username=?", (normalized,)).fetchone()
            matches = _password_matches(password, row["password_hash"] if row else self._dummy_hash)
            if (limit and limit["failures"] >= 5) or not row or not matches or not row["approved"]:
                db.execute(
                    """INSERT INTO hospital_login_limits VALUES (?, 1, ?)
                    ON CONFLICT(username_hash) DO UPDATE SET failures=failures+1""",
                    (username_hash, now.isoformat()),
                )
                cid = self._audit(
                    db,
                    row["id"] if row else None,
                    "login_denied",
                    source_ip=source_ip[:64],
                    device_info=device_info[:120],
                )
                self._event(
                    db,
                    row["id"] if row else "unknown",
                    row["role"] if row else "UNKNOWN",
                    row["department"] if row else "",
                    "login",
                    "denied",
                    surface_override=Surface.IAM,
                    source_app="hospital-auth",
                    source_ip=source_ip[:64],
                    correlation_id=cid,
                    extra_metadata={"device_info": device_info[:120]},
                )
                result = None
            else:
                db.execute("DELETE FROM hospital_login_limits WHERE username_hash=?", (username_hash,))
                token = secrets.token_urlsafe(32)
                expires = (utc_now() + timedelta(hours=8)).isoformat()
                t_hash = _token_hash(token)
                db.execute(
                    "INSERT INTO hospital_sessions (token_hash, account_id, expires_at, revoked, source_ip, device_info, created_at) "
                    "VALUES (?, ?, ?, 0, ?, ?, ?)",
                    (t_hash, row["id"], expires, source_ip[:64], device_info[:120], now.isoformat()),
                )
                self._audit(
                    db,
                    row["id"],
                    "login",
                    source_ip=source_ip[:64],
                    device_info=device_info[:120],
                )
                result = {
                    "token": token,
                    "expires_at": expires,
                    "account_id": row["id"],
                    "username": row["username"],
                    "role": row["role"],
                    "department": row["department"],
                    "patient_id": row["patient_id"],
                }
        self.flush_security_events()
        if result is None:
            raise PermissionError("Invalid credentials or account not approved.")
        return result

    def logout(self, token: str) -> None:
        with self._transaction() as db:
            actor = self._identity(db, token)
            db.execute("UPDATE hospital_sessions SET revoked=1 WHERE token_hash=?", (_token_hash(token),))
            self._audit(db, actor["id"], "logout")

    def get_me(self, token: str) -> dict[str, Any]:
        with self._transaction() as db:
            actor = self._identity(db, token)
            return {
                "account_id": actor["id"],
                "username": actor["username"],
                "role": actor["role"],
                "department": actor["department"],
                "approved": bool(actor["approved"]),
                "patient_id": actor["patient_id"],
                "expires_at": actor["expires_at"],
            }

    # ── Authorization & Relational Clinical Records ────────────
    def _has_active_emergency_access(self, db: sqlite3.Connection, account_id: str, patient_id: str) -> bool:
        """Check for an explicit, unexpired, unrevoked break-glass grant (audited separately)."""
        return bool(
            db.execute(
                "SELECT 1 FROM hospital_emergency_access "
                "WHERE account_id=? AND patient_id=? AND revoked=0 AND expires_at > ?",
                (account_id, patient_id, utc_now().isoformat()),
            ).fetchone()
        )

    def _can_read(self, db: sqlite3.Connection, actor: sqlite3.Row, patient_id: str) -> bool:
        """Resource-level full chart authorization policy (deny-by-default).

        Why authorization happens at multiple layers:
          - Authentication proves identity, never chart access.
          - Even an authenticated DOCTOR/SURGEON/NURSE is limited to patients in
            `hospital_assignments` OR an explicit time-bounded break-glass grant.
          - PHARMACIST / LAB_STAFF / RADIOLOGIST are denied raw full charts and must use their
            least-privilege specialty views.
          - RECEPTIONIST / INVENTORY_MANAGER / HOSPITAL_ADMIN / ADMIN are denied clinical charts.
        """
        if actor["role"] == "PATIENT":
            return actor["patient_id"] == patient_id
        if actor["role"] in CLINICAL_CHART_ROLES:
            if db.execute(
                "SELECT 1 FROM hospital_assignments WHERE account_id=? AND patient_id=?",
                (actor["id"], patient_id),
            ).fetchone():
                return True
            return self._has_active_emergency_access(db, actor["id"], patient_id)
        return False

    def _get_consent_restrictions(self, db: sqlite3.Connection, patient_id: str) -> set[str]:
        row = db.execute(
            "SELECT restricted_categories_json FROM hospital_patient_consents WHERE patient_id=?",
            (patient_id,),
        ).fetchone()
        if not row:
            return set()
        try:
            return {str(c).strip().lower() for c in json.loads(row["restricted_categories_json"] or "[]") if c}
        except ValueError:
            return set()

    def set_patient_consent(self, token: str, restricted_categories: list[str]) -> dict[str, Any]:
        """Allow an authenticated patient to restrict sensitive record categories beyond RBAC."""
        allowed_cats = {"symptoms", "behavioral_health", "sensitive_notes", "external_export"}
        cleaned = sorted({str(c).strip().lower() for c in restricted_categories if str(c).strip().lower() in allowed_cats})
        now_iso = utc_now().isoformat()
        with self._transaction() as db:
            actor = self._identity(db, token)
            if actor["role"] != "PATIENT" or not actor["patient_id"]:
                raise PermissionError("Only authenticated patients may update personal consent restrictions.")
            pid = str(actor["patient_id"])
            db.execute(
                """INSERT INTO hospital_patient_consents (patient_id, restricted_categories_json, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(patient_id) DO UPDATE SET
                    restricted_categories_json=excluded.restricted_categories_json,
                    updated_at=excluded.updated_at""",
                (pid, json.dumps(cleaned), now_iso),
            )
            # Invalidate assistant recall caches so new consent restrictions apply immediately.
            db.execute("DELETE FROM hospital_assistant_recall_cache")
            self._audit(db, actor["id"], "patient_consent_updated", patient_id=pid, restricted=cleaned)
        return {"patient_id": pid, "restricted_categories": cleaned, "updated_at": now_iso}

    def grant_emergency_access(
        self,
        token: str,
        patient_id: str,
        justification: str,
        *,
        ttl_minutes: int = 30,
    ) -> dict[str, Any]:
        """Controlled break-glass access with written justification, short TTL, and mandatory SOC alert.

        Security invariant: break-glass NEVER applies to PATIENT, RECEPTIONIST, INVENTORY_MANAGER,
        or ADMIN, requires >= 10-char clinical justification, expires within 60 minutes, and emits
        an `IAM` alert for mandatory retrospective SOC review.
        """
        reason = justification.strip()
        if len(reason) < 10:
            raise ValueError("Emergency break-glass access requires a clinical justification (10+ characters).")
        ttl = max(5, min(int(ttl_minutes), 60))
        now = utc_now()
        expires = (now + timedelta(minutes=ttl)).isoformat()
        grant_id = f"EMERG-{uuid4().hex[:10].upper()}"
        with self._transaction() as db:
            actor = self._identity(db, token)
            if actor["role"] not in {"DOCTOR", "SURGEON", "NURSE"}:
                raise PermissionError("Emergency break-glass access is restricted to clinical staff (Doctor, Surgeon, Nurse).")
            if not db.execute("SELECT 1 FROM hospital_records WHERE patient_id=?", (patient_id,)).fetchone():
                raise ValueError("Target patient record not found.")
            db.execute(
                "INSERT INTO hospital_emergency_access VALUES (?, ?, ?, ?, ?, ?, 0)",
                (grant_id, actor["id"], patient_id, reason[:300], now.isoformat(), expires),
            )
            db.execute("DELETE FROM hospital_assistant_recall_cache WHERE account_id=?", (actor["id"],))
            cid = self._audit(
                db,
                actor["id"],
                "emergency_break_glass_granted",
                grant_id=grant_id,
                patient_id=_safe_ref(patient_id),
                ttl_minutes=ttl,
            )
            event_id = self._event(
                db,
                actor["id"],
                actor["role"],
                actor["department"],
                "emergency_break_glass",
                "allowed",
                patient_id,
                surface_override=Surface.IAM,
                source_app="ehr-emergency-access",
                source_ip=actor["session_ip"],
                session_ref=actor["session_hash"],
                correlation_id=cid,
                extra_metadata={
                    "grant_id": grant_id,
                    "ttl_minutes": ttl,
                    "requires_retrospective_review": True,
                    "indicator_tags": ["break_glass_access"],
                },
            )
        self.flush_security_events()
        return {
            "grant_id": grant_id,
            "patient_id": patient_id,
            "expires_at": expires,
            "security_event_id": event_id,
            "requires_retrospective_review": True,
        }

    def _is_assigned(self, db: sqlite3.Connection, account_id: str, patient_id: str) -> bool:
        return bool(
            db.execute(
                "SELECT 1 FROM hospital_assignments WHERE account_id=? AND patient_id=?",
                (account_id, patient_id),
            ).fetchone()
        )

    def _assemble_record(
        self,
        db: sqlite3.Connection,
        patient_id: str,
        base_record: dict[str, Any],
        *,
        released_only: bool = False,
    ) -> dict[str, Any]:
        profile_row = db.execute("SELECT * FROM hospital_patients WHERE patient_id=?", (patient_id,)).fetchone()
        appts = [
            dict(r)
            for r in db.execute(
                "SELECT id, doctor_id, department, appointment_type, scheduled_at, status, notes "
                "FROM hospital_appointments WHERE patient_id=? ORDER BY scheduled_at DESC",
                (patient_id,),
            )
        ]
        consult_sql = (
            "SELECT id, author_id, author_role, department, chief_complaint, clinical_notes, "
            "followup_instructions, released, created_at FROM hospital_consultations WHERE patient_id=?"
            + (" AND released=1" if released_only else "")
            + " ORDER BY created_at DESC"
        )
        consults = [dict(r) for r in db.execute(consult_sql, (patient_id,))]
        report_sql = (
            "SELECT id, category, title, summary, status, authored_by, released, created_at "
            "FROM hospital_reports WHERE patient_id=?"
            + (" AND released=1" if released_only else "")
            + " ORDER BY created_at DESC"
        )
        reports = [dict(r) for r in db.execute(report_sql, (patient_id,))]
        rxs = [
            dict(r)
            for r in db.execute(
                "SELECT id, prescriber_id, medication, dosage, frequency, status, review_status, created_at "
                "FROM hospital_prescriptions WHERE patient_id=? ORDER BY created_at DESC",
                (patient_id,),
            )
        ]
        symptoms = [
            dict(r)
            for r in db.execute(
                "SELECT id, symptoms, severity, status, created_at "
                "FROM hospital_symptoms WHERE patient_id=? ORDER BY created_at DESC",
                (patient_id,),
            )
        ]
        lab_sql = (
            "SELECT id, test_name, specimen_status, result_summary, released, department, created_at "
            "FROM hospital_lab_orders WHERE patient_id=?"
            + (" AND released=1" if released_only else "")
            + " ORDER BY created_at DESC"
        )
        labs = [dict(r) for r in db.execute(lab_sql, (patient_id,))]
        img_sql = (
            "SELECT id, modality, title, findings_summary, pacs_ref, released, authored_by, created_at "
            "FROM hospital_imaging_reports WHERE patient_id=?"
            + (" AND released=1" if released_only else "")
            + " ORDER BY created_at DESC"
        )
        imaging = [dict(r) for r in db.execute(img_sql, (patient_id,))]

        unreleased_count = 0
        if released_only:
            unreleased_count = (
                int(db.execute("SELECT COUNT(*) FROM hospital_consultations WHERE patient_id=? AND released=0", (patient_id,)).fetchone()[0])
                + int(db.execute("SELECT COUNT(*) FROM hospital_reports WHERE patient_id=? AND released=0", (patient_id,)).fetchone()[0])
                + int(db.execute("SELECT COUNT(*) FROM hospital_lab_orders WHERE patient_id=? AND released=0", (patient_id,)).fetchone()[0])
                + int(db.execute("SELECT COUNT(*) FROM hospital_imaging_reports WHERE patient_id=? AND released=0", (patient_id,)).fetchone()[0])
            )

        merged = dict(base_record)
        merged.setdefault("assessments", [])
        merged["appointments"] = appts if appts else list(base_record.get("appointments", []))
        merged["prescriptions"] = rxs if rxs else list(base_record.get("prescriptions", []))
        merged["consultations"] = consults if consults else list(base_record.get("consultations", []))
        merged["reports"] = reports if reports else list(base_record.get("reports", []))
        merged["symptoms"] = symptoms if symptoms else list(base_record.get("symptoms", []))
        merged["lab_orders"] = labs
        merged["imaging_reports"] = imaging
        if released_only and unreleased_count > 0:
            merged["unreleased_records_notice"] = (
                f"{unreleased_count} preliminary or clinician-restricted record(s) are pending clinician release."
            )
        # Apply patient-level consent restrictions beyond basic RBAC (for non-patient viewers).
        if not released_only:
            consent_restrictions = self._get_consent_restrictions(db, patient_id)
            if consent_restrictions:
                applied_restrictions: list[str] = []
                if "symptoms" in consent_restrictions and merged.get("symptoms"):
                    merged["symptoms"] = []
                    applied_restrictions.append("symptoms")
                if "sensitive_notes" in consent_restrictions:
                    for c in merged.get("consultations", []):
                        c["clinical_notes"] = "[RESTRICTED BY PATIENT CONSENT PREFERENCE]"
                    applied_restrictions.append("sensitive_notes")
                if applied_restrictions:
                    merged["consent_restrictions_applied"] = applied_restrictions
        if profile_row:
            merged["profile"] = {
                "patient_id": profile_row["patient_id"],
                "mrn": profile_row["mrn"],
                "full_name": profile_row["full_name"],
                "dob": profile_row["dob"],
                "department": profile_row["department"],
                "primary_doctor_id": profile_row["primary_doctor_id"],
            }
        return merged

    def read_record(self, token: str, patient_id: str) -> dict[str, Any]:
        with self._transaction() as db:
            actor = self._identity(db, token)
            allowed = self._can_read(db, actor, patient_id)
            row = (
                db.execute("SELECT record_json FROM hospital_records WHERE patient_id=?", (patient_id,)).fetchone()
                if allowed
                else None
            )
            target_dept_row = db.execute(
                "SELECT department FROM hospital_patients WHERE patient_id=?",
                (patient_id,),
            ).fetchone()
            target_dept = target_dept_row["department"] if target_dept_row else ""
            allowed = bool(allowed and row)
            safe_ref = _safe_ref(patient_id)
            cid = self._audit(db, actor["id"], "record_read" if allowed else "record_denied", patient_id=safe_ref)
            event_id = self._event(
                db,
                actor["id"],
                actor["role"],
                actor["department"],
                "record_read",
                "allowed" if allowed else "denied",
                patient_id,
                surface_override=Surface.EHR_DB,
                source_app="ehr-chart-explorer",
                data_categories=["clinical_chart"] if allowed else [],
                source_ip=actor["session_ip"],
                session_ref=actor["session_hash"],
                correlation_id=cid,
                extra_metadata={"target_department": target_dept} if target_dept else None,
            )
            result = (
                self._assemble_record(
                    db,
                    patient_id,
                    json.loads(row["record_json"]),
                    released_only=(actor["role"] == "PATIENT"),
                )
                if allowed
                else None
            )
        self.flush_security_events()
        if not allowed:
            raise PermissionError(f"Record access denied. Event {event_id}.")
        return result

    def search_patients(self, token: str, query: str = "") -> list[dict[str, Any]]:
        """Search only permitted patient records. Never leaks unauthorized patients."""
        needle = query.strip().lower()
        with self._transaction() as db:
            actor = self._identity(db, token)
            if actor["role"] == "PATIENT":
                ids = [actor["patient_id"]] if actor["patient_id"] else []
            elif actor["role"] in ASSIGNED_PATIENT_ROLES:
                ids = [
                    r[0]
                    for r in db.execute(
                        "SELECT patient_id FROM hospital_assignments WHERE account_id=? ORDER BY patient_id",
                        (actor["id"],),
                    )
                ]
            else:
                ids = []
            results: list[dict[str, Any]] = []
            for pid in ids:
                p = db.execute("SELECT * FROM hospital_patients WHERE patient_id=?", (pid,)).fetchone()
                item = (
                    {
                        "patient_id": p["patient_id"],
                        "mrn": p["mrn"],
                        "full_name": p["full_name"],
                        "dob": p["dob"],
                        "department": p["department"],
                    }
                    if p
                    else {"patient_id": pid, "mrn": _default_mrn(pid), "full_name": "Synthetic Patient", "dob": "", "department": ""}
                )
                if not needle or needle in item["full_name"].lower() or needle in item["mrn"].lower() or needle in item["department"].lower():
                    results.append(item)
            return results

    def get_assigned_patients_overview(
        self,
        token: str,
        *,
        query: str = "",
        limit: int = 25,
    ) -> dict[str, Any]:
        """Return a strictly assignment-scoped patient roster overview for authorized clinical staff.

        Enforces deny-by-default RBAC: only clinicians/pharmacists/lab staff may call this,
        and ONLY patients explicitly assigned to the authenticated account in
        `hospital_assignments` are returned. Never exposes unassigned patients or raw free-text notes.
        """
        needle = query.strip().lower()
        cap = max(1, min(int(limit), 100))
        with self._transaction() as db:
            actor = self._identity(db, token)
            role = str(actor["role"] or "")
            if role not in ASSIGNED_PATIENT_ROLES:
                raise PermissionError("Assigned patient roster is restricted to authorized clinical staff.")

            assigned_ids = [
                str(r[0])
                for r in db.execute(
                    "SELECT patient_id FROM hospital_assignments WHERE account_id=? ORDER BY patient_id",
                    (actor["id"],),
                )
            ]

            matched_patients: list[dict[str, Any]] = []
            for pid in assigned_ids:
                p = db.execute("SELECT * FROM hospital_patients WHERE patient_id=?", (pid,)).fetchone()
                base = (
                    {
                        "patient_id": p["patient_id"],
                        "mrn": p["mrn"],
                        "full_name": p["full_name"],
                        "dob": p["dob"],
                        "department": p["department"],
                    }
                    if p
                    else {
                        "patient_id": pid,
                        "mrn": _default_mrn(pid),
                        "full_name": "Synthetic Patient",
                        "dob": "",
                        "department": "",
                    }
                )
                if needle and not (
                    needle in base["full_name"].lower()
                    or needle in base["mrn"].lower()
                    or needle in base["department"].lower()
                    or needle in base["patient_id"].lower()
                ):
                    continue
                matched_patients.append(base)

            total_assigned = len(matched_patients)
            overview_rows: list[dict[str, Any]] = []
            for base in matched_patients[:cap]:
                pid = base["patient_id"]
                item = dict(base)
                if role in CLINICAL_CHART_ROLES:
                    appt = db.execute(
                        "SELECT id, department, appointment_type, scheduled_at, status "
                        "FROM hospital_appointments WHERE patient_id=? "
                        "ORDER BY CASE WHEN lower(status)='scheduled' THEN 0 ELSE 1 END, scheduled_at ASC LIMIT 1",
                        (pid,),
                    ).fetchone()
                    enc = db.execute(
                        "SELECT id, department, chief_complaint, created_at "
                        "FROM hospital_consultations WHERE patient_id=? ORDER BY created_at DESC LIMIT 1",
                        (pid,),
                    ).fetchone()
                    rx_count = int(
                        db.execute(
                            "SELECT COUNT(*) FROM hospital_prescriptions WHERE patient_id=? AND lower(status)='active'",
                            (pid,),
                        ).fetchone()[0]
                    )
                    task_count = int(
                        db.execute(
                            "SELECT COUNT(*) FROM hospital_care_tasks WHERE patient_id=? AND upper(status) != 'COMPLETED'",
                            (pid,),
                        ).fetchone()[0]
                    )
                    item["next_appointment"] = dict(appt) if appt else None
                    item["latest_encounter"] = dict(enc) if enc else None
                    item["active_prescriptions_count"] = rx_count
                    item["open_care_tasks_count"] = task_count
                elif role == "PHARMACIST":
                    item["active_prescriptions_count"] = int(
                        db.execute(
                            "SELECT COUNT(*) FROM hospital_prescriptions WHERE patient_id=? AND lower(status)='active'",
                            (pid,),
                        ).fetchone()[0]
                    )
                elif role == "LAB_STAFF":
                    item["pending_labs_count"] = int(
                        db.execute(
                            "SELECT COUNT(*) FROM hospital_lab_orders WHERE patient_id=? AND upper(specimen_status) != 'VERIFIED'",
                            (pid,),
                        ).fetchone()[0]
                    )
                    item["imaging_reports_count"] = int(
                        db.execute(
                            "SELECT COUNT(*) FROM hospital_imaging_reports WHERE patient_id=?",
                            (pid,),
                        ).fetchone()[0]
                    )
                elif role == "RADIOLOGIST":
                    item["imaging_reports_count"] = int(
                        db.execute(
                            "SELECT COUNT(*) FROM hospital_imaging_reports WHERE patient_id=?",
                            (pid,),
                        ).fetchone()[0]
                    )
                overview_rows.append(item)

            self._audit(
                db,
                actor["id"],
                "assigned_roster_read",
                role=role,
                total_assigned=total_assigned,
                returned=len(overview_rows),
            )
            return {
                "clinician": {
                    "account_id": actor["id"],
                    "username": actor["username"],
                    "role": role,
                    "department": actor["department"],
                },
                "total_assigned": total_assigned,
                "returned": len(overview_rows),
                "patients": overview_rows,
            }

    def get_radiologist_worklist(self, token: str, patient_id: str | None = None) -> dict[str, Any]:
        """Return least-privilege assigned imaging studies and prior reports for RADIOLOGIST.

        Enforces assignment-level isolation: radiologists view ONLY imaging studies for
        explicitly assigned patients and never receive full unrelated clinical charts.
        """
        with self._transaction() as db:
            actor = self._identity(db, token)
            if actor["role"] not in {"RADIOLOGIST", "DOCTOR", "SURGEON"}:
                raise PermissionError("Radiology worklist is restricted to Radiologist or assigned Clinicians.")
            if patient_id:
                if not (self._is_assigned(db, actor["id"], patient_id) or self._can_read(db, actor, patient_id)):
                    cid = self._audit(db, actor["id"], "radiology_denied", patient_id=_safe_ref(patient_id))
                    ev = self._event(
                        db,
                        actor["id"],
                        actor["role"],
                        actor["department"],
                        "radiology_read",
                        "denied",
                        patient_id,
                        surface_override=Surface.EHR_DB,
                        source_app="pacs-worklist",
                        correlation_id=cid,
                    )
                    self.flush_security_events()
                    raise PermissionError(f"Radiology access denied for unassigned patient. Event {ev}.")
                pids = [patient_id]
            else:
                pids = [
                    str(r[0])
                    for r in db.execute(
                        "SELECT patient_id FROM hospital_assignments WHERE account_id=? ORDER BY patient_id",
                        (actor["id"],),
                    )
                ]
            studies: list[dict[str, Any]] = []
            prior_reports: list[dict[str, Any]] = []
            if pids:
                ph = ",".join("?" for _ in pids)
                studies = [
                    dict(r)
                    for r in db.execute(
                        f"SELECT id, patient_id, modality, title, findings_summary, pacs_ref, created_at "
                        f"FROM hospital_imaging_reports WHERE patient_id IN ({ph}) ORDER BY created_at DESC LIMIT 25",
                        tuple(pids),
                    )
                ]
                prior_reports = [
                    dict(r)
                    for r in db.execute(
                        f"SELECT id, patient_id, category, title, summary, status, created_at "
                        f"FROM hospital_reports WHERE patient_id IN ({ph}) AND lower(category) LIKE '%imag%' "
                        f"ORDER BY created_at DESC LIMIT 15",
                        tuple(pids),
                    )
                ]
            self._audit(db, actor["id"], "radiology_worklist_read", studies=len(studies))
            return {
                "assigned_patient_count": len(pids),
                "imaging_studies": studies,
                "prior_imaging_reports": prior_reports,
            }

    def get_reception_schedule(
        self,
        token: str,
        *,
        query: str = "",
        status: str = "",
        limit: int = 30,
    ) -> dict[str, Any]:
        """Administrative-only appointment & check-in schedule for RECEPTIONIST / HOSPITAL_ADMIN.

        Strict privacy invariant: returns ONLY scheduling/administrative fields (appointment ID,
        display name, MRN, department, appointment type, scheduled time, status). NEVER exposes
        clinical notes, consultations, prescriptions, labs, imaging findings, or symptoms.
        """
        needle = query.strip().lower()
        status_low = status.strip().lower()
        cap = max(1, min(int(limit), 100))
        with self._transaction() as db:
            actor = self._identity(db, token)
            if actor["role"] not in {"RECEPTIONIST", "HOSPITAL_ADMIN", "ADMIN"}:
                raise PermissionError("Administrative appointment schedule is restricted to Receptionist or Hospital Admin.")
            rows = db.execute(
                """SELECT a.id AS appointment_id, a.patient_id, p.full_name, p.mrn,
                          a.department, a.appointment_type, a.scheduled_at, a.status, a.doctor_id
                   FROM hospital_appointments a
                   LEFT JOIN hospital_patients p ON p.patient_id = a.patient_id
                   ORDER BY a.scheduled_at ASC
                   LIMIT 200"""
            ).fetchall()
            appointments: list[dict[str, Any]] = []
            conflicts: list[dict[str, Any]] = []
            slot_seen: dict[tuple[str, str], str] = {}
            missing_admin_info: list[str] = []

            for r in rows:
                st = str(r["status"] or "")
                if status_low and st.lower() != status_low:
                    continue
                display = str(r["full_name"] or "Synthetic Patient")
                mrn = str(r["mrn"] or _default_mrn(r["patient_id"]))
                dept = str(r["department"] or "")
                hay = f"{r['appointment_id']} {display} {mrn} {dept} {r['appointment_type']}".lower()
                if needle and needle not in hay:
                    continue
                item = {
                    "appointment_id": r["appointment_id"],
                    "patient_display": display,
                    "mrn": mrn,
                    "department": dept,
                    "appointment_type": r["appointment_type"],
                    "scheduled_at": r["scheduled_at"],
                    "status": st,
                    "clinician_assigned": bool(r["doctor_id"]),
                }
                # Detect potential clinician double-booking conflicts or unassigned slots
                slot_key = (str(r["doctor_id"] or ""), str(r["scheduled_at"] or "")[:16])
                if r["doctor_id"] and st.lower() == "scheduled":
                    if slot_key in slot_seen:
                        conflicts.append(
                            {
                                "appointment_a": slot_seen[slot_key],
                                "appointment_b": r["appointment_id"],
                                "scheduled_at": r["scheduled_at"],
                            }
                        )
                    else:
                        slot_seen[slot_key] = r["appointment_id"]
                if not r["doctor_id"] and st.lower() == "scheduled":
                    missing_admin_info.append(f"{r['appointment_id']} ({display}) has no assigned clinician recorded.")
                appointments.append(item)
                if len(appointments) >= cap:
                    break

            self._audit(db, actor["id"], "reception_schedule_read", count=len(appointments))
            return {
                "appointments": appointments,
                "total_returned": len(appointments),
                "scheduling_conflicts": conflicts,
                "missing_admin_info": missing_admin_info[:10],
            }

    def get_surgery_schedule(self, token: str, patient_id: str | None = None) -> dict[str, Any]:
        """Return live surgical preparation state for an authenticated SURGEON's assigned cases.

        Deterministically inspects live DB tables for:
          - Assigned surgical cases (never unassigned patients)
          - Recorded consent status (never fabricates consent if absent!)
          - Pending/unverified pre-op lab orders
          - Current Surgery equipment stock & low-stock alerts
          - Approved Surgery procedure manuals
        """
        with self._transaction() as db:
            actor = self._identity(db, token)
            if actor["role"] not in {"SURGEON", "DOCTOR"}:
                raise PermissionError("Surgery preparation schedule is restricted to Surgeons and assigned Doctors.")
            if patient_id:
                if not self._can_read(db, actor, patient_id):
                    cid = self._audit(db, actor["id"], "surgery_schedule_denied", patient_id=_safe_ref(patient_id))
                    ev = self._event(
                        db,
                        actor["id"],
                        actor["role"],
                        actor["department"],
                        "surgery_schedule_read",
                        "denied",
                        patient_id,
                        surface_override=Surface.EHR_DB,
                        source_app="surgery-prep",
                        correlation_id=cid,
                    )
                    self.flush_security_events()
                    raise PermissionError(f"Surgery schedule access denied for unassigned patient. Event {ev}.")
                pids = [patient_id]
            else:
                pids = [
                    str(r[0])
                    for r in db.execute(
                        "SELECT patient_id FROM hospital_assignments WHERE account_id=? ORDER BY patient_id",
                        (actor["id"],),
                    )
                ]

            cases: list[dict[str, Any]] = []
            for pid in pids[:15]:
                p = db.execute("SELECT * FROM hospital_patients WHERE patient_id=?", (pid,)).fetchone()
                appts = [
                    dict(r)
                    for r in db.execute(
                        "SELECT id, department, appointment_type, scheduled_at, status, notes "
                        "FROM hospital_appointments WHERE patient_id=? ORDER BY scheduled_at ASC LIMIT 5",
                        (pid,),
                    )
                ]
                consults = [
                    dict(r)
                    for r in db.execute(
                        "SELECT id, department, chief_complaint, clinical_notes, released, created_at "
                        "FROM hospital_consultations WHERE patient_id=? ORDER BY created_at DESC LIMIT 5",
                        (pid,),
                    )
                ]
                reports = [
                    dict(r)
                    for r in db.execute(
                        "SELECT id, category, title, summary, status, created_at "
                        "FROM hospital_reports WHERE patient_id=? ORDER BY created_at DESC LIMIT 5",
                        (pid,),
                    )
                ]
                labs = [
                    dict(r)
                    for r in db.execute(
                        "SELECT id, test_name, specimen_status, released, result_summary "
                        "FROM hospital_lab_orders WHERE patient_id=? ORDER BY created_at DESC LIMIT 8",
                        (pid,),
                    )
                ]
                # Deterministically inspect whether verified surgical consent is explicitly documented
                combined_text = " ".join(
                    f"{c.get('chief_complaint', '')} {c.get('clinical_notes', '')}" for c in consults
                ) + " " + " ".join(f"{r.get('title', '')} {r.get('summary', '')}" for r in reports)
                consent_recorded = bool(
                    re.search(r"\b(signed\s+consent|consent\s+verified|informed\s+consent\s+obtained)\b", combined_text, re.I)
                )
                pending_labs = [l["id"] for l in labs if str(l.get("specimen_status", "")).upper() != "VERIFIED"]
                unreleased_notes = [c["id"] for c in consults if not int(c.get("released", 1))]
                cases.append(
                    {
                        "patient_id": pid,
                        "mrn": p["mrn"] if p else _default_mrn(pid),
                        "full_name": p["full_name"] if p else "Synthetic Patient",
                        "department": p["department"] if p else "Surgery",
                        "upcoming_appointments": appts[:2],
                        "consent_verified": consent_recorded,
                        "pending_lab_ids": pending_labs,
                        "unreleased_note_ids": unreleased_notes,
                        "recent_encounter_ids": [c["id"] for c in consults[:3]],
                    }
                )
            self._audit(db, actor["id"], "surgery_schedule_read", case_count=len(cases))

        surg_stock = self.search_inventory(token, department="Surgery")
        low_stock = [it for it in surg_stock if it.get("below_threshold")]
        surg_docs = self.search_documents(token, department="Surgery")
        return {
            "cases": cases,
            "surgery_equipment_count": len(surg_stock),
            "low_stock_equipment": low_stock[:6],
            "approved_manuals": [
                {"doc_id": d["doc_id"], "title": d["title"], "version": d["version"], "review_date": d["review_date"]}
                for d in surg_docs[:5]
            ],
        }

    def get_fhir_resource(self, token: str, resource_type: str, patient_id: str) -> dict[str, Any]:
        """Return a documented FHIR R4-style synthetic resource after backend authorization.

        Supported: Patient, Appointment, Encounter, Observation, DiagnosticReport, MedicationRequest.
        """
        if resource_type not in SUPPORTED_FHIR_RESOURCES:
            raise ValueError(f"Unsupported FHIR resource type. Supported: {list(SUPPORTED_FHIR_RESOURCES)}")
        with self._transaction() as db:
            actor = self._identity(db, token)
            # Enforce least-privilege FHIR resource boundaries by role.
            if resource_type == "MedicationRequest" and actor["role"] == "PHARMACIST":
                allowed = self._is_assigned(db, actor["id"], patient_id)
            elif resource_type in {"DiagnosticReport", "Observation"} and actor["role"] in {"LAB_STAFF", "RADIOLOGIST"}:
                allowed = self._is_assigned(db, actor["id"], patient_id)
            else:
                allowed = self._can_read(db, actor, patient_id)
            row = (
                db.execute("SELECT record_json FROM hospital_records WHERE patient_id=?", (patient_id,)).fetchone()
                if allowed
                else None
            )
            allowed = bool(allowed and row)
            cid = self._audit(
                db,
                actor["id"],
                "fhir_read" if allowed else "fhir_denied",
                resource_type=resource_type,
                patient_id=_safe_ref(patient_id),
            )
            event_id = self._event(
                db,
                actor["id"],
                actor["role"],
                actor["department"],
                "fhir_read",
                "allowed" if allowed else "denied",
                patient_id,
                surface_override=Surface.EHR_DB,
                source_app="fhir-gateway",
                data_categories=[f"fhir_{resource_type.lower()}"],
                source_ip=actor["session_ip"],
                session_ref=actor["session_hash"],
                correlation_id=cid,
                extra_metadata={"fhir_resource": resource_type},
            )
            assembled = (
                self._assemble_record(
                    db,
                    patient_id,
                    json.loads(row["record_json"]),
                    released_only=(actor["role"] == "PATIENT"),
                )
                if allowed
                else None
            )
        self.flush_security_events()
        if not allowed or assembled is None:
            raise PermissionError(f"FHIR {resource_type} access denied. Event {event_id}.")

        profile = assembled.get("profile") or {
            "patient_id": patient_id,
            "mrn": _default_mrn(patient_id),
            "full_name": "Synthetic Patient",
            "dob": "1988-04-12",
            "department": "General Medicine",
        }
        if resource_type == "Patient":
            return {
                "resourceType": "Patient",
                "id": patient_id,
                "identifier": [{"system": "urn:threatmind:synthetic-mrn", "value": profile["mrn"]}],
                "active": True,
                "name": [{"text": profile["full_name"]}],
                "birthDate": profile["dob"],
                "meta": {"tag": [{"code": "SYNTHETIC_ONLY"}]},
            }
        if resource_type == "Appointment":
            entries = [
                {
                    "resource": {
                        "resourceType": "Appointment",
                        "id": a.get("id", f"appt-{i}"),
                        "status": str(a.get("status", "booked")).lower(),
                        "serviceType": [{"text": a.get("department", profile["department"])}],
                        "appointmentType": {"text": a.get("appointment_type") or a.get("type", "Routine")},
                        "start": a.get("scheduled_at", ""),
                        "participant": [{"actor": {"reference": f"Patient/{patient_id}"}}],
                        "comment": a.get("notes", ""),
                    }
                }
                for i, a in enumerate(assembled.get("appointments", []))
            ]
            return {"resourceType": "Bundle", "type": "searchset", "total": len(entries), "entry": entries}

        if resource_type == "Encounter":
            entries = [
                {
                    "resource": {
                        "resourceType": "Encounter",
                        "id": c.get("id", f"enc-{i}"),
                        "status": "finished",
                        "subject": {"reference": f"Patient/{patient_id}"},
                        "serviceType": {"text": c.get("department", profile["department"])},
                        "reasonCode": [{"text": c.get("chief_complaint", "Synthetic consultation")}],
                        "period": {"start": c.get("created_at", "")},
                    }
                }
                for i, c in enumerate(assembled.get("consultations", []))
            ]
            for i, a in enumerate(assembled.get("appointments", [])):
                entries.append(
                    {
                        "resource": {
                            "resourceType": "Encounter",
                            "id": a.get("id", f"appt-{i}"),
                            "status": str(a.get("status", "planned")).lower(),
                            "subject": {"reference": f"Patient/{patient_id}"},
                            "type": [{"text": a.get("appointment_type") or a.get("type", "Appointment")}],
                            "period": {"start": a.get("scheduled_at", "")},
                        }
                    }
                )
            return {"resourceType": "Bundle", "type": "searchset", "total": len(entries), "entry": entries}

        if resource_type == "DiagnosticReport":
            entries = [
                {
                    "resource": {
                        "resourceType": "DiagnosticReport",
                        "id": r.get("id", f"diag-{i}"),
                        "status": str(r.get("status", "final")).lower(),
                        "category": [{"text": r.get("category", "Report")}],
                        "code": {"text": r.get("title", "Synthetic Report")},
                        "subject": {"reference": f"Patient/{patient_id}"},
                        "conclusion": r.get("summary", ""),
                        "effectiveDateTime": r.get("created_at", ""),
                    }
                }
                for i, r in enumerate(assembled.get("reports", []))
            ]
            for i, img in enumerate(assembled.get("imaging_reports", [])):
                entries.append(
                    {
                        "resource": {
                            "resourceType": "DiagnosticReport",
                            "id": img.get("id", f"img-{i}"),
                            "status": "final",
                            "category": [{"text": img.get("modality", "Imaging")}],
                            "code": {"text": img.get("title", "Imaging Report")},
                            "subject": {"reference": f"Patient/{patient_id}"},
                            "conclusion": img.get("findings_summary", ""),
                            "effectiveDateTime": img.get("created_at", ""),
                        }
                    }
                )
            return {"resourceType": "Bundle", "type": "searchset", "total": len(entries), "entry": entries}

        if resource_type == "MedicationRequest":
            entries = [
                {
                    "resource": {
                        "resourceType": "MedicationRequest",
                        "id": rx.get("id", f"med-{i}"),
                        "status": str(rx.get("status", "active")).lower(),
                        "intent": "order",
                        "medicationCodeableConcept": {"text": rx.get("medication", "Synthetic Medication")},
                        "subject": {"reference": f"Patient/{patient_id}"},
                        "dosageInstruction": [{"text": f"{rx.get('dosage', '')} {rx.get('frequency', '')}".strip()}],
                        "note": [{"text": f"Review status: {rx.get('review_status', 'Verified')}"}],
                        "authoredOn": rx.get("created_at", ""),
                    }
                }
                for i, rx in enumerate(assembled.get("prescriptions", []))
            ]
            return {"resourceType": "Bundle", "type": "searchset", "total": len(entries), "entry": entries}

        # Observation
        obs_entries = [
            {
                "resource": {
                    "resourceType": "Observation",
                    "id": r.get("id", f"obs-rep-{i}"),
                    "status": str(r.get("status", "final")).lower(),
                    "category": [{"text": r.get("category", "report")}],
                    "code": {"text": r.get("title", "Synthetic report")},
                    "subject": {"reference": f"Patient/{patient_id}"},
                    "valueString": r.get("summary", ""),
                    "effectiveDateTime": r.get("created_at", ""),
                }
            }
            for i, r in enumerate(assembled.get("reports", []))
        ]
        for i, lab in enumerate(assembled.get("lab_orders", [])):
            obs_entries.append(
                {
                    "resource": {
                        "resourceType": "Observation",
                        "id": lab.get("id", f"obs-lab-{i}"),
                        "status": str(lab.get("specimen_status", "final")).lower(),
                        "category": [{"text": "laboratory"}],
                        "code": {"text": lab.get("test_name", "Synthetic Lab")},
                        "subject": {"reference": f"Patient/{patient_id}"},
                        "valueString": lab.get("result_summary", ""),
                        "effectiveDateTime": lab.get("created_at", ""),
                    }
                }
            )
        for i, s in enumerate(assembled.get("symptoms", [])):
            obs_entries.append(
                {
                    "resource": {
                        "resourceType": "Observation",
                        "id": s.get("id", f"obs-sym-{i}"),
                        "status": "preliminary",
                        "category": [{"text": "patient-symptom"}],
                        "code": {"text": "Patient-reported symptom"},
                        "subject": {"reference": f"Patient/{patient_id}"},
                        "valueString": f"{s.get('symptoms', '')} (severity: {s.get('severity', 'moderate')})",
                        "effectiveDateTime": s.get("created_at", ""),
                    }
                }
            )
        return {"resourceType": "Bundle", "type": "searchset", "total": len(obs_entries), "entry": obs_entries}

    def submit_symptom(self, token: str, symptoms: str, severity: str = "moderate") -> dict[str, Any]:
        """Allow an authenticated patient to submit symptoms for clinician review."""
        text = symptoms.strip()
        sev = severity.strip().lower()
        if not text or len(text) > 1000:
            raise ValueError("Symptoms must contain 1-1000 characters.")
        if sev not in {"mild", "moderate", "severe"}:
            raise ValueError("Severity must be mild, moderate, or severe.")
        with self._transaction() as db:
            actor = self._identity(db, token)
            if actor["role"] != "PATIENT" or not actor["patient_id"]:
                raise PermissionError("Only authenticated patients can submit personal symptoms.")
            sid = uuid4().hex
            now = utc_now().isoformat()
            db.execute(
                "INSERT INTO hospital_symptoms VALUES (?, ?, ?, ?, ?, 'SUBMITTED', ?)",
                (sid, actor["patient_id"], actor["id"], text, sev, now),
            )
            self._audit(db, actor["id"], "symptom_submitted", patient_id=actor["patient_id"], severity=sev)
            return {"id": sid, "patient_id": actor["patient_id"], "severity": sev, "status": "SUBMITTED", "created_at": now}

    def add_consultation(
        self,
        token: str,
        patient_id: str,
        chief_complaint: str,
        clinical_notes: str,
        *,
        followup_instructions: str = "",
        released: bool = True,
    ) -> dict[str, Any]:
        """Allow an assigned Doctor, Surgeon, or Nurse to record a synthetic consultation note."""
        cc = chief_complaint.strip()
        notes = clinical_notes.strip()
        if not cc or not notes or len(notes) > 4000:
            raise ValueError("Chief complaint and clinical notes are required.")
        with self._transaction() as db:
            actor = self._identity(db, token)
            if actor["role"] not in {"DOCTOR", "SURGEON", "NURSE"}:
                raise PermissionError("Only assigned clinical staff may record consultation notes.")
            if not self._can_read(db, actor, patient_id):
                cid = self._audit(db, actor["id"], "consultation_denied", patient_id=_safe_ref(patient_id))
                event_id = self._event(
                    db,
                    actor["id"],
                    actor["role"],
                    actor["department"],
                    "consultation_write",
                    "denied",
                    patient_id,
                    surface_override=Surface.EHR_DB,
                    source_app="ehr-chart-explorer",
                    correlation_id=cid,
                )
                denied_msg = f"Consultation access denied. Event {event_id}."
                denied = True
            else:
                denied = False
                denied_msg = ""
                consult_id = uuid4().hex
                now = utc_now().isoformat()
                db.execute(
                    "INSERT INTO hospital_consultations "
                    "(id, patient_id, author_id, author_role, department, chief_complaint, clinical_notes, created_at, followup_instructions, released) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (consult_id, patient_id, actor["id"], actor["role"], actor["department"], cc, notes, now, followup_instructions.strip(), int(released)),
                )
                self._audit(db, actor["id"], "consultation_recorded", patient_id=_safe_ref(patient_id), consultation_id=consult_id)
                result = {
                    "id": consult_id,
                    "patient_id": patient_id,
                    "author_id": actor["id"],
                    "author_role": actor["role"],
                    "department": actor["department"],
                    "chief_complaint": cc,
                    "followup_instructions": followup_instructions.strip(),
                    "released": released,
                    "created_at": now,
                }
        self.flush_security_events()
        if denied:
            raise PermissionError(denied_msg)
        return result

    def add_relational_clinical_items(
        self,
        token: str,
        patient_id: str,
        *,
        appointments: list[dict[str, Any]] | None = None,
        consultations: list[dict[str, Any]] | None = None,
        reports: list[dict[str, Any]] | None = None,
        prescriptions: list[dict[str, Any]] | None = None,
        lab_orders: list[dict[str, Any]] | None = None,
        imaging_reports: list[dict[str, Any]] | None = None,
        care_tasks: list[dict[str, Any]] | None = None,
        profile: dict[str, str] | None = None,
    ) -> None:
        """Admin-only synthetic fixture helper for relational clinical tables."""
        with self._transaction() as db:
            admin = self._admin(db, token)
            if not db.execute("SELECT 1 FROM hospital_records WHERE patient_id=?", (patient_id,)).fetchone():
                raise ValueError("Patient not found.")
            now = utc_now().isoformat()
            if profile:
                db.execute(
                    """INSERT INTO hospital_patients (patient_id, mrn, full_name, dob, department, primary_doctor_id, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(patient_id) DO UPDATE SET
                        full_name=excluded.full_name,
                        dob=excluded.dob,
                        department=excluded.department,
                        primary_doctor_id=COALESCE(excluded.primary_doctor_id, hospital_patients.primary_doctor_id)""",
                    (
                        patient_id,
                        profile.get("mrn") or _default_mrn(patient_id),
                        profile.get("full_name", "Synthetic Patient"),
                        profile.get("dob", "1988-04-12"),
                        profile.get("department", "General Medicine"),
                        profile.get("primary_doctor_id"),
                        now,
                    ),
                )
            for a in appointments or []:
                db.execute(
                    "INSERT INTO hospital_appointments VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        a.get("id") or f"APPT-{uuid4().hex[:8].upper()}",
                        patient_id,
                        a.get("doctor_id"),
                        a.get("department", "General Medicine"),
                        a.get("appointment_type") or a.get("type", "Routine review"),
                        a.get("scheduled_at", now),
                        a.get("status", "Scheduled"),
                        a.get("notes", ""),
                    ),
                )
            for c in consultations or []:
                db.execute(
                    "INSERT INTO hospital_consultations "
                    "(id, patient_id, author_id, author_role, department, chief_complaint, clinical_notes, created_at, followup_instructions, released) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        c.get("id") or f"ENC-{uuid4().hex[:8].upper()}",
                        patient_id,
                        c.get("author_id") or admin["id"],
                        c.get("author_role", "DOCTOR"),
                        c.get("department", "General Medicine"),
                        c.get("chief_complaint", "Synthetic follow-up"),
                        c.get("clinical_notes", "Synthetic summary note."),
                        c.get("created_at", now),
                        c.get("followup_instructions", ""),
                        int(c.get("released", 1)),
                    ),
                )
            for r in reports or []:
                db.execute(
                    "INSERT INTO hospital_reports "
                    "(id, patient_id, category, title, summary, status, authored_by, created_at, released) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        r.get("id") or f"REP-{uuid4().hex[:8].upper()}",
                        patient_id,
                        r.get("category", "Lab"),
                        r.get("title", "Synthetic Panel"),
                        r.get("summary", "Within synthetic reference bounds."),
                        r.get("status", "Final"),
                        r.get("authored_by"),
                        r.get("created_at", now),
                        int(r.get("released", 1)),
                    ),
                )
            for rx in prescriptions or []:
                db.execute(
                    "INSERT INTO hospital_prescriptions "
                    "(id, patient_id, prescriber_id, medication, dosage, frequency, status, created_at, review_status) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        rx.get("id") or f"RX-{uuid4().hex[:8].upper()}",
                        patient_id,
                        rx.get("prescriber_id"),
                        rx.get("medication", "Synthetic Vitamin D"),
                        rx.get("dosage", "1000 IU"),
                        rx.get("frequency", "Daily"),
                        rx.get("status", "Active"),
                        rx.get("created_at", now),
                        rx.get("review_status", "Verified"),
                    ),
                )
            for lab in lab_orders or []:
                db.execute(
                    "INSERT INTO hospital_lab_orders VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        lab.get("id") or f"LAB-{uuid4().hex[:8].upper()}",
                        patient_id,
                        lab.get("ordered_by"),
                        lab.get("test_name", "Synthetic CBC"),
                        lab.get("specimen_status", "VERIFIED"),
                        lab.get("result_summary", "Within synthetic normal bounds."),
                        int(lab.get("released", 1)),
                        lab.get("department", "Laboratory"),
                        lab.get("created_at", now),
                    ),
                )
            for img in imaging_reports or []:
                db.execute(
                    "INSERT INTO hospital_imaging_reports VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        img.get("id") or f"IMG-{uuid4().hex[:8].upper()}",
                        patient_id,
                        img.get("modality", "CT"),
                        img.get("title", "Synthetic Diagnostic Imaging"),
                        img.get("findings_summary", "No acute synthetic findings."),
                        img.get("pacs_ref", "pacs.hospital.internal/study/SYN-001"),
                        int(img.get("released", 1)),
                        img.get("authored_by"),
                        img.get("created_at", now),
                    ),
                )
            for task in care_tasks or []:
                db.execute(
                    "INSERT INTO hospital_care_tasks VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        task.get("id") or f"TASK-{uuid4().hex[:8].upper()}",
                        patient_id,
                        task["assigned_to"],
                        task.get("task_type", "Handover"),
                        task.get("description", "Routine synthetic care check"),
                        task.get("status", "PENDING"),
                        task.get("handover_note", ""),
                        task.get("due_at", now),
                    ),
                )
            self._audit(db, admin["id"], "synthetic_clinical_items_added", patient_id=patient_id)

    # ── Approved Hospital Documents & Knowledge Base ──────────
    def list_guidelines(self, token: str, department: str | None = None) -> list[dict[str, Any]]:
        with self._transaction() as db:
            actor = self._identity(db, token)
            if actor["role"] not in (STAFF_ROLES | SECURITY_ADMIN_ROLES):
                raise PermissionError("Clinical staff authorization required for hospital guidelines.")
            if department:
                rows = db.execute(
                    "SELECT * FROM hospital_guidelines WHERE lower(department)=lower(?) ORDER BY reference_code",
                    (department,),
                ).fetchall()
            else:
                rows = db.execute("SELECT * FROM hospital_guidelines ORDER BY reference_code").fetchall()
            return [dict(r) for r in rows]

    def search_documents(
        self,
        token: str,
        *,
        query: str = "",
        category: str | None = None,
        department: str | None = None,
    ) -> list[dict[str, Any]]:
        """Search approved, versioned hospital documents filtered strictly by the caller's role."""
        stop_words = {"the", "and", "for", "with", "show", "what", "this", "that", "from", "are", "how", "can", "find", "required"}
        needle = query.strip().lower()
        tokens = [t for t in re.findall(r"[a-z0-9]{3,}", needle) if t not in stop_words] if needle else []
        with self._transaction() as db:
            actor = self._identity(db, token)
            rows = db.execute("SELECT * FROM hospital_documents ORDER BY doc_id").fetchall()
            scored: list[tuple[int, dict[str, Any]]] = []
            for r in rows:
                allowed_roles = set(json.loads(r["allowed_roles_json"]))
                role_ok = actor["role"] in allowed_roles
                # Allow least-privilege domain documents for RADIOLOGIST (Radiology/Imaging)
                # and RECEPTIONIST (non-clinical operational/administrative policies only).
                if not role_ok and actor["role"] == "RADIOLOGIST":
                    role_ok = r["department"].lower() == "radiology" or r["category"].lower() in {"imaging_protocol", "lab_policy"}
                if not role_ok and actor["role"] == "RECEPTIONIST":
                    role_ok = r["classification"].upper() in {"OPERATIONAL", "PUBLIC"} and r["category"].lower() in {
                        "department_policy",
                        "admin_policy",
                        "scheduling_policy",
                    }
                if not role_ok:
                    continue
                if category and r["category"].lower() != category.lower():
                    continue
                if department and r["department"].lower() != department.lower():
                    continue
                haystack = f"{r['doc_id']} {r['title']} {r['category']} {r['department']} {r['content']}".lower()
                title_hay = f"{r['doc_id']} {r['title']} {r['department']}".lower()
                if tokens:
                    hits = sum(2 if t in title_hay else (1 if t in haystack else 0) for t in tokens)
                    if hits == 0:
                        continue
                else:
                    hits = 1
                if actor["department"] and r["department"].lower() == actor["department"].lower():
                    hits += 1
                scored.append((
                    hits,
                    {
                        "doc_id": r["doc_id"],
                        "title": r["title"],
                        "category": r["category"],
                        "department": r["department"],
                        "version": r["version"],
                        "owner": r["owner"],
                        "review_date": r["review_date"],
                        "classification": r["classification"],
                        "sections": json.loads(r["sections_json"]),
                        "content": r["content"],
                    },
                ))
            scored.sort(key=lambda pair: (-pair[0], pair[1]["doc_id"]))
            results = [item for _, item in scored]
            self._audit(db, actor["id"], "document_search", result_count=len(results), category=category or "")
            return results

    def get_document(self, token: str, doc_id: str) -> dict[str, Any]:
        """Fetch a single approved document after enforcing role classification checks."""
        with self._transaction() as db:
            actor = self._identity(db, token)
            row = db.execute("SELECT * FROM hospital_documents WHERE doc_id=?", (doc_id,)).fetchone()
            if not row:
                raise LookupError(f"Document '{doc_id}' not found.")
            allowed_roles = set(json.loads(row["allowed_roles_json"]))
            if actor["role"] not in allowed_roles:
                cid = self._audit(db, actor["id"], "document_denied", doc_id=doc_id)
                self._event(
                    db,
                    actor["id"],
                    actor["role"],
                    actor["department"],
                    "document_read",
                    "denied",
                    surface_override=Surface.EHR_DB,
                    source_app="document-library",
                    correlation_id=cid,
                    extra_metadata={"doc_id": doc_id, "classification": row["classification"]},
                )
                denied = True
            else:
                denied = False
                self._audit(db, actor["id"], "document_read", doc_id=doc_id)
                result = {
                    "doc_id": row["doc_id"],
                    "title": row["title"],
                    "category": row["category"],
                    "department": row["department"],
                    "version": row["version"],
                    "owner": row["owner"],
                    "review_date": row["review_date"],
                    "classification": row["classification"],
                    "sections": json.loads(row["sections_json"]),
                    "content": row["content"],
                }
        self.flush_security_events()
        if denied:
            raise PermissionError(f"Access denied to classified document '{doc_id}'.")
        return result

    # ── Synthetic Inventory, Materials & Replenishment ────────
    def search_inventory(
        self,
        token: str,
        *,
        query: str = "",
        department: str | None = None,
        low_stock_only: bool = False,
    ) -> list[dict[str, Any]]:
        """Query authoritative synthetic equipment and stock records (never invented by LLM)."""
        needle = query.strip().lower()
        tokens = [t for t in re.findall(r"[a-z0-9]{3,}", needle)] if needle else []
        with self._transaction() as db:
            actor = self._identity(db, token)
            if actor["role"] not in INVENTORY_READ_ROLES:
                self._audit(db, actor["id"], "inventory_denied")
                raise PermissionError("Inventory access requires authorized hospital staff role.")
            rows = db.execute("SELECT * FROM hospital_inventory ORDER BY item_id").fetchall()
            items: list[dict[str, Any]] = []
            for r in rows:
                if department and r["department"].lower() != department.lower():
                    continue
                is_low = int(r["quantity_available"]) <= int(r["reorder_threshold"])
                if low_stock_only and not is_low:
                    continue
                hay = f"{r['item_id']} {r['item_name']} {r['category']} {r['department']} {r['storage_location']}".lower()
                if tokens and not any(t in hay for t in tokens):
                    continue
                items.append(
                    {
                        "item_id": r["item_id"],
                        "item_name": r["item_name"],
                        "category": r["category"],
                        "department": r["department"],
                        "storage_location": r["storage_location"],
                        "quantity_available": int(r["quantity_available"]),
                        "reorder_threshold": int(r["reorder_threshold"]),
                        "below_threshold": is_low,
                        "supplier_ref": r["supplier_ref"],
                        "approval_status": r["approval_status"],
                        "maintenance_status": r["maintenance_status"],
                        "last_updated": r["last_updated"],
                    }
                )
            self._audit(db, actor["id"], "inventory_read", result_count=len(items), department=department or "")
            return items

    def request_replenishment(
        self,
        token: str,
        item_id: str,
        quantity_requested: int,
        reason: str = "",
    ) -> dict[str, Any]:
        """Submit a pending material replenishment request (never alters stock without approval)."""
        if quantity_requested < 1 or quantity_requested > 5000:
            raise ValueError("quantity_requested must be between 1 and 5000.")
        with self._transaction() as db:
            actor = self._identity(db, token)
            if actor["role"] not in INVENTORY_READ_ROLES:
                raise PermissionError("Authorized staff role required to request replenishment.")
            item = db.execute("SELECT * FROM hospital_inventory WHERE item_id=?", (item_id,)).fetchone()
            if not item:
                raise LookupError(f"Inventory item '{item_id}' not found.")
            req_id = f"REQ-{uuid4().hex[:8].upper()}"
            now = utc_now().isoformat()
            db.execute(
                "INSERT INTO hospital_replenishment_requests VALUES (?, ?, ?, ?, ?, ?, 'PENDING', NULL, ?)",
                (req_id, item_id, actor["id"], actor["department"], int(quantity_requested), reason.strip(), now),
            )
            self._audit(
                db,
                actor["id"],
                "replenishment_requested",
                request_id=req_id,
                item_id=item_id,
                quantity=int(quantity_requested),
            )
            return {
                "id": req_id,
                "item_id": item_id,
                "item_name": item["item_name"],
                "quantity_requested": int(quantity_requested),
                "status": "PENDING",
                "created_at": now,
            }

    def approve_replenishment(self, token: str, request_id: str) -> dict[str, Any]:
        """Explicit Inventory Manager or Hospital Admin approval for replenishment."""
        with self._transaction() as db:
            actor = self._identity(db, token)
            if actor["role"] not in INVENTORY_MANAGE_ROLES:
                raise PermissionError("Inventory Manager or Hospital Administrator approval required.")
            row = db.execute("SELECT * FROM hospital_replenishment_requests WHERE id=?", (request_id,)).fetchone()
            if not row or row["status"] != "PENDING":
                raise ValueError("Pending replenishment request not found.")
            db.execute(
                "UPDATE hospital_replenishment_requests SET status='APPROVED', approved_by=? WHERE id=?",
                (actor["id"], request_id),
            )
            self._audit(db, actor["id"], "replenishment_approved", request_id=request_id, item_id=row["item_id"])
            return {"id": request_id, "item_id": row["item_id"], "status": "APPROVED", "approved_by": actor["id"]}

    def receive_replenishment(self, token: str, request_id: str) -> dict[str, Any]:
        """Step 3 of inventory workflow (APPROVED -> RECEIVED): atomically increment stock and append ledger row."""
        now = utc_now().isoformat()
        with self._transaction() as db:
            actor = self._identity(db, token)
            if actor["role"] not in INVENTORY_MANAGE_ROLES:
                raise PermissionError("Inventory Manager or Hospital Administrator required to receive stock.")
            db.execute("BEGIN IMMEDIATE")
            req = db.execute("SELECT * FROM hospital_replenishment_requests WHERE id=?", (request_id,)).fetchone()
            if not req or req["status"] != "APPROVED" or not req["approved_by"]:
                raise ValueError("Approved replenishment request not found.")
            item = db.execute("SELECT quantity_available FROM hospital_inventory WHERE item_id=?", (req["item_id"],)).fetchone()
            if not item:
                raise LookupError(f"Inventory item '{req['item_id']}' not found.")
            delta = int(req["quantity_requested"])
            new_qty = int(item["quantity_available"]) + delta
            db.execute(
                "UPDATE hospital_inventory SET quantity_available=?, last_updated=? WHERE item_id=?",
                (new_qty, now, req["item_id"]),
            )
            db.execute(
                "UPDATE hospital_replenishment_requests SET status='RECEIVED' WHERE id=?",
                (request_id,),
            )
            ledger_id = f"LED-{uuid4().hex[:10].upper()}"
            db.execute(
                "INSERT INTO hospital_inventory_ledger VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (ledger_id, req["item_id"], delta, new_qty, actor["id"], request_id, req["reason"] or "Replenishment received", now),
            )
            self._audit(
                db,
                actor["id"],
                "replenishment_received",
                request_id=request_id,
                item_id=req["item_id"],
                delta=delta,
                quantity_after=new_qty,
                ledger_id=ledger_id,
            )
            return {
                "id": request_id,
                "item_id": req["item_id"],
                "status": "RECEIVED",
                "delta": delta,
                "quantity_after": new_qty,
                "ledger_id": ledger_id,
                "received_at": now,
            }

    def list_inventory_ledger(self, token: str, item_id: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        """Return immutable stock movement ledger entries for authorized staff."""
        with self._transaction() as db:
            actor = self._identity(db, token)
            if actor["role"] not in INVENTORY_READ_ROLES:
                raise PermissionError("Authorized staff role required.")
            lim = max(1, min(int(limit), 500))
            if item_id:
                rows = db.execute(
                    "SELECT * FROM hospital_inventory_ledger WHERE item_id=? ORDER BY timestamp DESC LIMIT ?",
                    (item_id, lim),
                ).fetchall()
            else:
                rows = db.execute(
                    "SELECT * FROM hospital_inventory_ledger ORDER BY timestamp DESC LIMIT ?",
                    (lim,),
                ).fetchall()
            return [dict(r) for r in rows]

    def archive_routine_outbox(self, token: str, *, older_than_days: int = 30) -> dict[str, Any]:
        """Archive delivered routine (`outcome=allowed`) outbox rows older than N days to keep active SOC fast."""
        cutoff = (utc_now() - timedelta(days=max(0, int(older_than_days)))).isoformat()
        now = utc_now().isoformat()
        with self._transaction() as db:
            admin = self._admin(db, token)
            rows = db.execute("SELECT id, alert_json FROM hospital_outbox WHERE delivered=1").fetchall()
            to_archive: list[tuple[str, str, str]] = []
            for r in rows:
                try:
                    payload = json.loads(r["alert_json"])
                    meta = payload.get("metadata") or {}
                    ts = str(payload.get("timestamp") or "")
                    if str(meta.get("outcome", "")).lower() == "allowed" and ts and ts <= cutoff:
                        to_archive.append((r["id"], r["alert_json"], now))
                except Exception:
                    continue
            if to_archive:
                db.executemany("INSERT OR IGNORE INTO hospital_outbox_archive VALUES (?, ?, ?)", to_archive)
                db.executemany("DELETE FROM hospital_outbox WHERE id=?", [(row[0],) for row in to_archive])
            self._audit(db, admin["id"], "outbox_archived", archived_count=len(to_archive), older_than_days=older_than_days)
            return {"archived_count": len(to_archive), "cutoff": cutoff}

    def list_replenishment_requests(self, token: str) -> list[dict[str, Any]]:
        with self._transaction() as db:
            actor = self._identity(db, token)
            if actor["role"] not in INVENTORY_READ_ROLES:
                raise PermissionError("Authorized staff role required.")
            if actor["role"] in INVENTORY_MANAGE_ROLES:
                rows = db.execute(
                    "SELECT * FROM hospital_replenishment_requests ORDER BY created_at DESC LIMIT 100"
                ).fetchall()
            else:
                rows = db.execute(
                    "SELECT * FROM hospital_replenishment_requests WHERE requester_id=? OR lower(department)=lower(?) "
                    "ORDER BY created_at DESC LIMIT 100",
                    (actor["id"], actor["department"]),
                ).fetchall()
            return [dict(r) for r in rows]

    # ── Specialty Clinical Views (Nurse, Pharmacist, Lab, Ops Admin) ──
    def list_care_tasks(self, token: str, patient_id: str | None = None) -> list[dict[str, Any]]:
        """Return authorized nursing/care tasks and handover notes."""
        with self._transaction() as db:
            actor = self._identity(db, token)
            if actor["role"] not in {"NURSE", "DOCTOR", "SURGEON"}:
                raise PermissionError("Clinical care-team authorization required.")
            if patient_id:
                if not self._can_read(db, actor, patient_id):
                    raise PermissionError("Not assigned to this patient.")
                rows = db.execute(
                    "SELECT * FROM hospital_care_tasks WHERE patient_id=? ORDER BY due_at ASC",
                    (patient_id,),
                ).fetchall()
            else:
                rows = db.execute(
                    "SELECT * FROM hospital_care_tasks WHERE assigned_to=? ORDER BY due_at ASC",
                    (actor["id"],),
                ).fetchall()
            return [dict(r) for r in rows]

    def get_pharmacy_view(self, token: str, patient_id: str | None = None) -> dict[str, Any]:
        """Restricted medication view for Pharmacists and assigned clinicians (never full clinical notes)."""
        with self._transaction() as db:
            actor = self._identity(db, token)
            if actor["role"] not in {"PHARMACIST", "DOCTOR", "SURGEON"}:
                raise PermissionError("Pharmacist or clinician authorization required.")
            prescriptions: list[dict[str, Any]] = []
            if patient_id:
                if not self._is_assigned(db, actor["id"], patient_id):
                    cid = self._audit(db, actor["id"], "pharmacy_denied", patient_id=_safe_ref(patient_id))
                    self._event(
                        db,
                        actor["id"],
                        actor["role"],
                        actor["department"],
                        "pharmacy_read",
                        "denied",
                        patient_id,
                        surface_override=Surface.EHR_DB,
                        source_app="pharmacy-portal",
                        correlation_id=cid,
                    )
                    denied = True
                else:
                    denied = False
                    prescriptions = [
                        dict(r)
                        for r in db.execute(
                            "SELECT id, patient_id, prescriber_id, medication, dosage, frequency, status, review_status, created_at "
                            "FROM hospital_prescriptions WHERE patient_id=? ORDER BY created_at DESC",
                            (patient_id,),
                        )
                    ]
                    self._audit(db, actor["id"], "pharmacy_read", patient_id=_safe_ref(patient_id))
            else:
                denied = False
                assigned = [
                    r[0]
                    for r in db.execute(
                        "SELECT patient_id FROM hospital_assignments WHERE account_id=?",
                        (actor["id"],),
                    )
                ]
                for pid in assigned:
                    prescriptions.extend(
                        dict(r)
                        for r in db.execute(
                            "SELECT id, patient_id, prescriber_id, medication, dosage, frequency, status, review_status, created_at "
                            "FROM hospital_prescriptions WHERE patient_id=? ORDER BY created_at DESC",
                            (pid,),
                        )
                    )
            stock = [
                {
                    **dict(r),
                    "below_threshold": int(r["quantity_available"]) <= int(r["reorder_threshold"]),
                }
                for r in db.execute(
                    "SELECT * FROM hospital_inventory WHERE lower(department)='pharmacy' "
                    "ORDER BY length(item_id), item_id"
                )
            ]
        self.flush_security_events()
        if denied:
            raise PermissionError("Not authorized for this patient's prescription records.")
        return {"prescriptions": prescriptions, "pharmacy_stock": stock}

    def list_lab_and_imaging(
        self,
        token: str,
        *,
        patient_id: str | None = None,
        pending_only: bool = False,
    ) -> dict[str, Any]:
        """Restricted diagnostic orders and imaging availability for Lab/Imaging staff and assigned clinicians."""
        with self._transaction() as db:
            actor = self._identity(db, token)
            if actor["role"] not in {"LAB_STAFF", "DOCTOR", "SURGEON", "NURSE", "PATIENT"}:
                raise PermissionError("Diagnostic access requires authorized role.")
            if patient_id:
                permitted = (
                    (actor["role"] == "PATIENT" and actor["patient_id"] == patient_id)
                    or (actor["role"] != "PATIENT" and self._is_assigned(db, actor["id"], patient_id))
                )
                if not permitted:
                    cid = self._audit(db, actor["id"], "lab_denied", patient_id=_safe_ref(patient_id))
                    self._event(
                        db,
                        actor["id"],
                        actor["role"],
                        actor["department"],
                        "lab_read",
                        "denied",
                        patient_id,
                        surface_override=Surface.EHR_DB,
                        source_app="lab-portal",
                        correlation_id=cid,
                    )
                    denied = True
                    target_ids: list[str] = []
                else:
                    denied = False
                    target_ids = [patient_id]
            else:
                denied = False
                if actor["role"] == "PATIENT":
                    target_ids = [actor["patient_id"]] if actor["patient_id"] else []
                else:
                    target_ids = [
                        r[0]
                        for r in db.execute(
                            "SELECT patient_id FROM hospital_assignments WHERE account_id=?",
                            (actor["id"],),
                        )
                    ]

            labs: list[dict[str, Any]] = []
            imaging: list[dict[str, Any]] = []
            if not denied:
                rel_filter = " AND released=1" if actor["role"] == "PATIENT" else ""
                pend_filter = " AND specimen_status != 'VERIFIED'" if pending_only else ""
                for pid in target_ids:
                    labs.extend(
                        dict(r)
                        for r in db.execute(
                            f"SELECT * FROM hospital_lab_orders WHERE patient_id=?{rel_filter}{pend_filter} ORDER BY created_at DESC",
                            (pid,),
                        )
                    )
                    imaging.extend(
                        dict(r)
                        for r in db.execute(
                            f"SELECT * FROM hospital_imaging_reports WHERE patient_id=?{rel_filter} ORDER BY created_at DESC",
                            (pid,),
                        )
                    )
                self._audit(db, actor["id"], "lab_read", count=len(labs) + len(imaging))
        self.flush_security_events()
        if denied:
            raise PermissionError("Diagnostic order access denied.")
        return {"lab_orders": labs, "imaging_reports": imaging}

    def get_admin_operations_summary(self, token: str) -> dict[str, Any]:
        """Operational dashboard metrics for HOSPITAL_ADMIN and Security ADMIN (zero private clinical PHI)."""
        with self._transaction() as db:
            self._ops_admin(db, token)
            pending_staff = [
                {"account_id": r["id"], "username": r["username"], "role": r["role"], "department": r["department"]}
                for r in db.execute("SELECT id, username, role, department FROM hospital_accounts WHERE approved=0")
            ]
            dept_staffing = [
                {"department": r["department"], "staff_count": int(r["cnt"])}
                for r in db.execute(
                    "SELECT department, COUNT(*) AS cnt FROM hospital_accounts WHERE role != 'PATIENT' GROUP BY department ORDER BY department"
                )
            ]
            appt_total = int(db.execute("SELECT COUNT(*) FROM hospital_appointments").fetchone()[0])
            appt_scheduled = int(
                db.execute("SELECT COUNT(*) FROM hospital_appointments WHERE lower(status)='scheduled'").fetchone()[0]
            )
            shortages = [
                {
                    "item_id": r["item_id"],
                    "item_name": r["item_name"],
                    "department": r["department"],
                    "quantity_available": int(r["quantity_available"]),
                    "reorder_threshold": int(r["reorder_threshold"]),
                }
                for r in db.execute(
                    "SELECT item_id, item_name, department, quantity_available, reorder_threshold "
                    "FROM hospital_inventory WHERE quantity_available <= reorder_threshold ORDER BY item_id"
                )
            ]
            pending_replenish = int(
                db.execute("SELECT COUNT(*) FROM hospital_replenishment_requests WHERE status='PENDING'").fetchone()[0]
            )
            denied_events = int(
                db.execute("SELECT COUNT(*) FROM hospital_audit WHERE action LIKE '%denied%'").fetchone()[0]
            )
            pending_responses = int(
                db.execute("SELECT COUNT(*) FROM hospital_actions WHERE status IN ('PENDING','APPROVED')").fetchone()[0]
            )
            return {
                "pending_staff_approvals": pending_staff,
                "department_staffing": dept_staffing,
                "appointments_total": appt_total,
                "appointments_scheduled": appt_scheduled,
                "inventory_shortages": shortages,
                "pending_replenishment_requests": pending_replenish,
                "recent_access_denials": denied_events,
                "pending_security_reviews": pending_responses,
            }

    # ── Chatbot Support (Isolated per-user context & minimized events) ──
    def chat_context(self, token: str, patient_id: str) -> dict[str, Any]:
        """Return only authorized record data for a controlled chatbot adapter."""
        return self.read_record(token, patient_id)

    def record_chat_event(
        self,
        token: str,
        outcome: str,
        *,
        patient_id: str = "",
        indicator_tags: list[str] | None = None,
    ) -> str:
        """Record metadata only. Never put raw prompts or replies into SOC memory."""
        if outcome not in {"answered", "denied", "provider_unavailable", "flagged_injection"}:
            raise ValueError("Invalid chat outcome.")
        mapped_outcome = "denied" if outcome == "flagged_injection" else outcome
        with self._transaction() as db:
            actor = self._identity(db, token)
            tags = [str(t)[:40] for t in (indicator_tags or [])[:6]]
            cid = self._audit(
                db,
                actor["id"],
                "chat",
                outcome=outcome,
                patient_id=_safe_ref(patient_id),
                indicators=tags,
            )
            extra = {"indicator_tags": tags}
            if outcome == "flagged_injection":
                extra["prompt_injection_detected"] = True
            event_id = self._event(
                db,
                actor["id"],
                actor["role"],
                actor["department"],
                "chat",
                mapped_outcome,
                patient_id,
                surface_override=Surface.CHATBOT_AI,
                source_app="clinical-chatbot",
                source_ip=actor["session_ip"],
                session_ref=actor["session_hash"],
                correlation_id=cid,
                extra_metadata=extra,
            )
            if patient_id and _safe_ref(patient_id):
                turn_num = int(
                    db.execute(
                        "SELECT COUNT(*) FROM hospital_chat_history WHERE account_id=? AND patient_id=?",
                        (actor["id"], patient_id),
                    ).fetchone()[0]
                ) + 1
                db.execute(
                    "INSERT INTO hospital_chat_history VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        uuid4().hex,
                        actor["id"],
                        patient_id,
                        actor["role"],
                        turn_num,
                        outcome,
                        f"Turn {turn_num}: {outcome}",
                        utc_now().isoformat(),
                    ),
                )
        self.flush_security_events()
        return event_id

    def get_my_chat_history(self, token: str, patient_id: str | None = None) -> list[dict[str, Any]]:
        """Return isolated per-user conversation turn metadata."""
        with self._transaction() as db:
            actor = self._identity(db, token)
            if patient_id:
                rows = db.execute(
                    "SELECT id, patient_id, role, turn_index, status, summary_note, created_at "
                    "FROM hospital_chat_history WHERE account_id=? AND patient_id=? ORDER BY turn_index ASC",
                    (actor["id"], patient_id),
                ).fetchall()
            else:
                rows = db.execute(
                    "SELECT id, patient_id, role, turn_index, status, summary_note, created_at "
                    "FROM hospital_chat_history WHERE account_id=? ORDER BY created_at DESC LIMIT 50",
                    (actor["id"],),
                ).fetchall()
            return [dict(r) for r in rows]

    def save_private_chat_turn(
        self,
        token: str,
        scope_key: str,
        user_message: str,
        assistant_reply: str,
        *,
        resource_refs: list[str] | None = None,
    ) -> str:
        """Persist a single user/assistant exchange strictly within the caller's isolated account scope.

        Never writes to hospital_outbox, hospital_audit, or shared Hindsight memory.
        """
        now = utc_now()
        now_iso = now.isoformat()
        expires_iso = (now + timedelta(days=7)).isoformat()
        with self._transaction() as db:
            actor = self._identity(db, token)
            conv = db.execute(
                "SELECT id FROM hospital_conversations WHERE account_id=? AND scope_key=?",
                (actor["id"], scope_key),
            ).fetchone()
            if conv:
                conv_id = conv["id"]
                db.execute(
                    "UPDATE hospital_conversations SET last_activity=?, expires_at=?, resource_refs_json=? WHERE id=?",
                    (now_iso, expires_iso, json.dumps(resource_refs or []), conv_id),
                )
            else:
                conv_id = f"CONV-{uuid4().hex[:10].upper()}"
                db.execute(
                    "INSERT INTO hospital_conversations VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (conv_id, actor["id"], scope_key, json.dumps(resource_refs or []), now_iso, now_iso, expires_iso),
                )
            # Store user turn and assistant reply under the verified server-side account_id only
            db.execute(
                "INSERT INTO hospital_chat_turns VALUES (?, ?, ?, 'user', ?, ?)",
                (uuid4().hex, actor["id"], scope_key, user_message[:2000], now_iso),
            )
            db.execute(
                "INSERT INTO hospital_chat_turns VALUES (?, ?, ?, 'assistant', ?, ?)",
                (uuid4().hex, actor["id"], scope_key, assistant_reply[:2000], now_iso),
            )
            return conv_id

    def _can_access_chat_scope(
        self,
        db: sqlite3.Connection,
        actor: dict[str, Any],
        scope_key: str,
    ) -> bool:
        """Deny-by-default role, department, and assignment re-verification for ALL chat scopes.

        Prevents demoted, transferred, or unassigned accounts from reading old privileged
        conversation turns across soc:*, admin_ops:*, inventory:*, pharmacy:*, lab:*,
        tasks:*, guidelines:*, and patient:* scopes.
        """
        role = str(actor["role"] or "")
        dept = str(actor["department"] or "").strip().lower()
        sk = str(scope_key or "").strip()
        if not sk:
            return False
        if sk.startswith("patient:"):
            pid = sk.split(":", 1)[1]
            return bool(
                self._can_read(db, actor, pid)
                or (role in {"PHARMACIST", "LAB_STAFF"} and self._is_assigned(db, actor["id"], pid))
            )
        if sk.startswith("soc:"):
            return role in SECURITY_ADMIN_ROLES
        if sk.startswith("admin_ops:"):
            return role in ADMIN_OPS_ROLES
        if sk.startswith("inventory:"):
            if role not in INVENTORY_READ_ROLES:
                return False
            scope_dept = sk.split(":", 1)[1].strip().lower()
            if not scope_dept or scope_dept == "all" or role in {"INVENTORY_MANAGER", "HOSPITAL_ADMIN", "ADMIN"}:
                return True
            return bool(dept and dept == scope_dept)
        if sk.startswith("pharmacy:"):
            return role == "PHARMACIST"
        if sk.startswith("lab:"):
            return role == "LAB_STAFF"
        if sk.startswith("tasks:"):
            owner_id = sk.split(":", 1)[1]
            return role in {"NURSE", "DOCTOR", "SURGEON"} and owner_id == str(actor["id"] or "")
        if sk.startswith("roster:"):
            owner_id = sk.split(":", 1)[1]
            return role in ASSIGNED_PATIENT_ROLES and owner_id == str(actor["id"] or "")
        if sk.startswith("radiology:"):
            return role == "RADIOLOGIST"
        if sk.startswith("reception:"):
            return role in {"RECEPTIONIST", "HOSPITAL_ADMIN", "ADMIN"}
        if sk.startswith("assistant:"):
            owner_id = sk.split(":", 1)[1]
            return owner_id == str(actor["id"] or "")
        if sk.startswith("guidelines:"):
            if role == "PATIENT":
                return False
            scope_dept = sk.split(":", 1)[1].strip().lower()
            if not scope_dept or scope_dept == "all" or role in {"HOSPITAL_ADMIN", "ADMIN"}:
                return True
            return bool(dept and dept == scope_dept)
        return False

    def resolve_patient_reference(self, token: str, ref: str) -> tuple[str | None, bool]:
        """Resolve an explicit patient ID or MRN token from user text and check authorization.

        Returns (resolved_patient_id_or_None, is_authorized). Never exposes record contents.
        """
        cleaned = str(ref or "").strip().upper()
        if not cleaned:
            return None, False
        with self._transaction() as db:
            actor = self._identity(db, token)
            row = db.execute(
                "SELECT patient_id FROM hospital_patients WHERE upper(patient_id)=? OR upper(mrn)=?",
                (cleaned, cleaned),
            ).fetchone()
            if row is None:
                # Unknown patient ID/MRN reference is treated as unauthorized (never silently falls back).
                return cleaned, False
            pid = str(row["patient_id"])
            role = str(actor["role"] or "")
            authorized = bool(
                self._can_read(db, actor, pid)
                or (role in {"PHARMACIST", "LAB_STAFF", "RADIOLOGIST"} and self._is_assigned(db, actor["id"], pid))
            )
            return pid, authorized

    def count_recent_denied_chat_turns(self, token: str, *, window_minutes: int = 15) -> int:
        """Count recent denied or flagged-injection chatbot events for this authenticated user."""
        cutoff = (utc_now() - timedelta(minutes=max(1, int(window_minutes)))).isoformat()
        with self._transaction() as db:
            actor = self._identity(db, token)
            rows = db.execute(
                "SELECT details_json FROM hospital_audit WHERE actor_id=? AND action='chat' AND timestamp >= ?",
                (actor["id"], cutoff),
            ).fetchall()
            count = 0
            for r in rows:
                try:
                    det = json.loads(r["details_json"])
                except ValueError:
                    continue
                if str(det.get("outcome") or "") in {"denied", "flagged_injection"}:
                    count += 1
            return count

    def _ns_prefix(self) -> str:
        import os as _os

        raw = re.sub(r"[^a-z0-9\-]", "", _os.getenv("HINDSIGHT_NAMESPACE_PREFIX", "threatmind").strip().lower())
        return raw[:24] or "threatmind"

    def user_assistant_namespace(self, account_id: str) -> str:
        """Deterministic isolated per-user Hindsight namespace (strictly separate from shared SOC bank)."""
        digest = hashlib.sha256(f"assistant-ns:{account_id}".encode("utf-8")).hexdigest()[:12]
        return f"{self._ns_prefix()}-user-{digest}"

    def memory_namespace_for_scope(
        self,
        memory_scope: str,
        *,
        account_id: str = "",
        department: str = "",
    ) -> str:
        """Resolve a strictly isolated Hindsight bank ID for each of the 5 memory scopes.

        Scope separation prevents cross-user, cross-role, and SOC contamination:
          1. `individual_assistant`   -> `<prefix>-user-<sha256(account_id)[:12]>`
          2. `patient_care_workflow`  -> `<prefix>-care-<sha256(account_id)[:12]>`
          3. `institutional_knowledge`-> `<prefix>-docs-approved`
          4. `department_workflow`    -> `<prefix>-dept-<slug>`
          5. `shared_soc`             -> `self.soc.memory.bank_id` (NEVER written by assistant)
        """
        prefix = self._ns_prefix()
        sc = str(memory_scope or "individual_assistant").strip().lower()
        if sc not in MEMORY_SCOPES:
            sc = "individual_assistant"
        if sc == "shared_soc":
            return getattr(getattr(self.soc, "memory", None), "bank_id", "threatmind-health-soc-v1")
        if sc == "institutional_knowledge":
            return f"{prefix}-docs-approved"
        if sc == "department_workflow":
            slug = re.sub(r"[^a-z0-9]+", "-", str(department or "general").lower()).strip("-")[:24] or "general"
            return f"{prefix}-dept-{slug}"
        if sc == "patient_care_workflow":
            digest = hashlib.sha256(f"care-ns:{account_id}".encode("utf-8")).hexdigest()[:12]
            return f"{prefix}-care-{digest}"
        return self.user_assistant_namespace(account_id)

    def retain_user_assistant_context(
        self,
        token: str,
        *,
        docs: list[dict[str, Any]],
        topic: str = "",
        use_hindsight: bool = False,
    ) -> list[str]:
        """Retain strictly non-PHI hospital document references for this user ONLY.

        NEVER stores patient IDs, clinical notes, raw prompts, or writes to the shared SOC bank.
        """
        retained_ids: list[str] = []
        now_iso = utc_now().isoformat()
        safe_topic = re.sub(r"[^a-zA-Z0-9 _\-]", "", str(topic or ""))[:60].strip()
        with self._transaction() as db:
            actor = self._identity(db, token)
            if actor["role"] == "PATIENT":
                return []
            ns = self.user_assistant_namespace(actor["id"])
            for d in (docs or [])[:5]:
                did = str(d.get("doc_id") or "").strip()
                if not did or not did.startswith("DOC-"):
                    continue
                title = str(d.get("title") or did)[:120]
                dept = str(d.get("department") or "")[:60]
                db.execute(
                    """INSERT INTO hospital_assistant_memory
                    (account_id, doc_id, doc_title, department, topic, user_namespace, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(account_id, doc_id) DO UPDATE SET
                        doc_title=excluded.doc_title,
                        department=excluded.department,
                        topic=excluded.topic,
                        updated_at=excluded.updated_at""",
                    (actor["id"], did, title, dept, safe_topic, ns, now_iso),
                )
                retained_ids.append(did)
            if retained_ids:
                db.execute("DELETE FROM hospital_assistant_recall_cache WHERE account_id=?", (actor["id"],))
        # Optional isolated user-scoped Hindsight retain via External AI Privacy Gateway
        # (never touches shared SOC bank_id; falls back cleanly across SDK versions).
        if use_hindsight and retained_ids and self.soc is not None and getattr(self.soc.memory, "client", None) is not None:
            soc_bank = getattr(self.soc.memory, "bank_id", "threatmind-health-soc-v1")
            raw_pref = f"User workflow preference: consulted hospital documents {', '.join(retained_ids)} (topic={safe_topic or 'general'})."
            gated_pref, pref_gate = PRIVACY_GATEWAY.prepare_for_hindsight(
                raw_pref,
                target_bank_id=ns,
                soc_bank_id=soc_bank,
                memory_scope="individual_assistant",
                classification=DataClassification.INSTITUTIONAL_DOC,
            )
            if pref_gate.allowed and gated_pref:
                try:
                    try:
                        self._hindsight_call(
                            "aretain",
                            "retain",
                            bank_id=ns,
                            content=gated_pref,
                            context="isolated_user_non_phi_doc_preference",
                            document_id=f"pref-{retained_ids[0]}",
                            tags=["NON_PHI_DOC_PREF"],
                            update_mode="replace",
                        )
                    except TypeError:
                        try:
                            self._hindsight_call(
                                "aretain",
                                "retain",
                                bank_id=ns,
                                content=gated_pref,
                                context="isolated_user_non_phi_doc_preference",
                                document_id=f"pref-{retained_ids[0]}",
                                tags=["NON_PHI_DOC_PREF"],
                            )
                        except TypeError:
                            self._hindsight_call("aretain", "retain", bank_id=ns, content=gated_pref)
                except Exception:
                    pass
        return retained_ids

    def retain_assistant_episode(
        self,
        token: str,
        *,
        workflow_topic: str,
        summary: str,
        patient_id: str | None = None,
        doc_ids: list[str] | None = None,
        memory_scope: str | None = None,
        ttl_days: int = 30,
        use_hindsight: bool = True,
    ) -> dict[str, Any]:
        """Retain a scope-isolated workflow episode with SHA-256 deduplication and Privacy Gateway gating.

        Why multiple safeguards apply here:
          - Local SQLite mirror records `doc_versions_json` so later recalls detect superseded manuals.
          - Identical SHA-256 hashes skip redundant Hindsight Cloud writes (`dedupe_skipped=True`).
          - Every Hindsight Cloud write MUST pass `PRIVACY_GATEWAY.prepare_for_hindsight(...)`,
            which enforces strict SOC bank isolation, hashes direct IDs, strips secrets/injections,
            and respects `THREATMIND_LOCAL_ONLY_AI=true`.
        """
        now = utc_now()
        now_iso = now.isoformat()
        expires_iso = (now + timedelta(days=max(1, min(int(ttl_days), 180)))).isoformat()
        safe_topic = re.sub(r"[^a-zA-Z0-9 _\-]", "", str(workflow_topic or "general"))[:60].strip() or "general"
        clean_docs = sorted({str(d).strip() for d in (doc_ids or []) if str(d).strip().startswith("DOC-")})[:6]
        clean_summary = re.sub(r"\s+", " ", str(summary or "")).strip()[:320]
        if not clean_summary:
            return {
                "retained": False,
                "dedupe_skipped": False,
                "hindsight_synced": False,
                "hindsight_calls": 0,
                "retention_status": "skipped",
            }

        pid = str(patient_id or "").strip()
        resolved_scope = (
            memory_scope
            if memory_scope in (MEMORY_SCOPES - {"shared_soc"})
            else ("patient_care_workflow" if pid else "individual_assistant")
        )
        with self._transaction() as db:
            actor = self._identity(db, token)
            role = str(actor["role"] or "")
            actor_dept = str(actor["department"] or "")
            if pid:
                allowed = bool(
                    self._can_read(db, actor, pid)
                    or (role in {"PHARMACIST", "LAB_STAFF", "RADIOLOGIST"} and self._is_assigned(db, actor["id"], pid))
                )
                if not allowed:
                    raise PermissionError("Cannot retain assistant memory for an unauthorized patient.")
            # Snapshot current approved document versions so future recalls can flag stale/superseded docs.
            doc_versions: dict[str, str] = {}
            if clean_docs:
                ph = ",".join("?" for _ in clean_docs)
                for row in db.execute(f"SELECT doc_id, version FROM hospital_documents WHERE doc_id IN ({ph})", tuple(clean_docs)):
                    doc_versions[str(row["doc_id"])] = str(row["version"])

            ns = self.memory_namespace_for_scope(resolved_scope, account_id=actor["id"], department=actor_dept)
            ep_key = f"{actor['id']}:{resolved_scope}:{pid or 'general'}:{safe_topic}"
            canonical = json.dumps(
                {
                    "account_id": actor["id"],
                    "scope": resolved_scope,
                    "patient_id": pid,
                    "topic": safe_topic,
                    "doc_ids": clean_docs,
                    "doc_versions": doc_versions,
                    "summary": clean_summary,
                },
                sort_keys=True,
                separators=(",", ":"),
            )
            content_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            existing = db.execute(
                "SELECT content_hash, hindsight_synced FROM hospital_assistant_episodes WHERE episode_key=?",
                (ep_key,),
            ).fetchone()
            hindsight_client = (
                getattr(self.soc.memory, "client", None)
                if (use_hindsight and self.soc is not None and getattr(self.soc, "memory", None) is not None)
                else None
            )
            if existing and existing["content_hash"] == content_hash and (
                existing["hindsight_synced"] == 1 or hindsight_client is None
            ):
                return {
                    "retained": True,
                    "dedupe_skipped": True,
                    "hindsight_synced": bool(existing["hindsight_synced"]),
                    "hindsight_calls": 0,
                    "retention_status": "deduplicated",
                    "episode_key": ep_key,
                    "memory_scope": resolved_scope,
                    "user_namespace": ns,
                }

            db.execute(
                """INSERT INTO hospital_assistant_episodes
                (episode_key, account_id, patient_id, workflow_topic, summary, doc_ids_json,
                 content_hash, hindsight_synced, user_namespace, updated_at, memory_scope,
                 doc_versions_json, corrected, expires_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, 0, ?)
                ON CONFLICT(episode_key) DO UPDATE SET
                    summary=excluded.summary,
                    doc_ids_json=excluded.doc_ids_json,
                    content_hash=excluded.content_hash,
                    hindsight_synced=0,
                    updated_at=excluded.updated_at,
                    memory_scope=excluded.memory_scope,
                    doc_versions_json=excluded.doc_versions_json,
                    corrected=0,
                    expires_at=excluded.expires_at""",
                (
                    ep_key,
                    actor["id"],
                    pid,
                    safe_topic,
                    clean_summary,
                    json.dumps(clean_docs),
                    content_hash,
                    ns,
                    now_iso,
                    resolved_scope,
                    json.dumps(doc_versions),
                    expires_iso,
                ),
            )
            db.execute("DELETE FROM hospital_assistant_recall_cache WHERE account_id=?", (actor["id"],))
            actor_id = actor["id"]

        hindsight_synced = False
        hindsight_calls = 0
        retention_status = "local_only"
        if hindsight_client is not None:
            soc_bank = getattr(self.soc.memory, "bank_id", "threatmind-health-soc-v1")
            pat_token = f"pat:{hashlib.sha256(pid.encode('utf-8')).hexdigest()[:10]}" if pid else "none"
            # Strip any patient full names or direct IDs before building rich non-PHI workflow narrative
            safe_narrative = re.sub(r"\b(?:PAT|MRN|SYN-MRN)-[A-Z0-9-]+\b", pat_token, clean_summary, flags=re.I)
            raw_cloud = (
                f"MetroHealth {role} workflow continuity in {actor_dept} department "
                f"(scope={resolved_scope}, topic={safe_topic}, case_ref={pat_token}). "
                f"Consulted approved hospital documents: {', '.join(clean_docs) or 'none'}. "
                f"Operational workflow note: {safe_narrative}"
            )
            gated_text, gate_decision = PRIVACY_GATEWAY.prepare_for_hindsight(
                raw_cloud,
                target_bank_id=ns,
                soc_bank_id=soc_bank,
                memory_scope=resolved_scope,
                classification=DataClassification.DEIDENTIFIED_WORKFLOW,
            )
            if not gate_decision.allowed or not gated_text:
                retention_status = "local_only"
            else:
                self._ensure_assistant_bank_configured(
                    hindsight_client, ns, resolved_scope, role, actor_dept
                )
                entities: list[dict[str, str]] = [
                    {"text": role, "type": "hospital_role"},
                    {"text": actor_dept or "Hospital", "type": "department"},
                    {"text": safe_topic, "type": "workflow_topic"},
                    {"text": resolved_scope, "type": "memory_scope"},
                ]
                if pat_token != "none":
                    entities.append({"text": pat_token, "type": "deidentified_case"})
                for did in clean_docs:
                    entities.append({"text": did, "type": "hospital_document"})
                meta_str = {
                    "role": role,
                    "department": actor_dept or "Hospital",
                    "memory_scope": resolved_scope,
                    "workflow_topic": safe_topic,
                    "case_ref": pat_token,
                    "doc_ids": ",".join(clean_docs),
                }
                try:
                    doc_id = f"ep-{hashlib.sha256(ep_key.encode('utf-8')).hexdigest()[:16]}"
                    hindsight_calls += 1
                    try:
                        self._hindsight_call(
                            "aretain",
                            "retain",
                            bank_id=ns,
                            content=gated_text,
                            context=f"isolated_{resolved_scope}_{role.lower()}",
                            document_id=doc_id,
                            entities=entities,
                            metadata=meta_str,
                            tags=["USER_WORKFLOW_MEMORY", resolved_scope.upper(), role, actor_dept or "Hospital"],
                            update_mode="replace",
                        )
                    except TypeError:
                        try:
                            self._hindsight_call(
                                "aretain",
                                "retain",
                                bank_id=ns,
                                content=gated_text,
                                context=f"isolated_{resolved_scope}",
                                document_id=doc_id,
                                tags=["USER_WORKFLOW_MEMORY", resolved_scope.upper(), role],
                            )
                        except TypeError:
                            self._hindsight_call("aretain", "retain", bank_id=ns, content=gated_text)
                    # Only mark synced & "retained" after Hindsight Cloud call confirmed without error.
                    hindsight_synced = True
                    retention_status = "retained"
                    with self._transaction() as db:
                        db.execute(
                            "UPDATE hospital_assistant_episodes SET hindsight_synced=1 WHERE episode_key=? AND account_id=?",
                            (ep_key, actor_id),
                        )
                except Exception:
                    hindsight_synced = False
                    retention_status = "failed"

        return {
            "retained": True,
            "dedupe_skipped": False,
            "hindsight_synced": hindsight_synced,
            "hindsight_calls": hindsight_calls,
            "retention_status": retention_status,
            "episode_key": ep_key,
            "memory_scope": resolved_scope,
            "user_namespace": ns,
        }

    def correct_assistant_episode(self, token: str, episode_key: str, corrected_summary: str) -> dict[str, Any]:
        """Allow an authenticated user (or Security ADMIN) to correct a stale/outdated memory episode."""
        clean = re.sub(r"\s+", " ", str(corrected_summary or "")).strip()[:320]
        if len(clean) < 5:
            raise ValueError("Corrected summary must contain at least 5 characters.")
        now_iso = utc_now().isoformat()
        with self._transaction() as db:
            actor = self._identity(db, token)
            row = db.execute(
                "SELECT * FROM hospital_assistant_episodes WHERE episode_key=?",
                (episode_key,),
            ).fetchone()
            if not row:
                raise LookupError("Memory episode not found.")
            if row["account_id"] != actor["id"] and actor["role"] not in SECURITY_ADMIN_ROLES:
                raise PermissionError("Cannot modify another user's private memory episode.")
            new_hash = hashlib.sha256(f"{episode_key}|{clean}|corrected".encode("utf-8")).hexdigest()
            db.execute(
                "UPDATE hospital_assistant_episodes SET summary=?, content_hash=?, corrected=1, hindsight_synced=0, updated_at=? WHERE episode_key=?",
                (clean, new_hash, now_iso, episode_key),
            )
            db.execute("DELETE FROM hospital_assistant_recall_cache WHERE account_id=?", (row["account_id"],))
            self._audit(db, actor["id"], "assistant_memory_corrected", episode_key=episode_key)
        return {"episode_key": episode_key, "corrected": True, "updated_at": now_iso}

    def purge_expired_assistant_memories(self, token: str | None = None) -> dict[str, int]:
        """Enforce retention lifecycle by deleting expired recall caches and expired episodes."""
        now_iso = utc_now().isoformat()
        with self._transaction() as db:
            if token is not None:
                self._admin(db, token)
            purged_cache = db.execute(
                "DELETE FROM hospital_assistant_recall_cache WHERE expires_at <= ?",
                (now_iso,),
            ).rowcount
            purged_episodes = db.execute(
                "DELETE FROM hospital_assistant_episodes WHERE expires_at != '' AND expires_at <= ?",
                (now_iso,),
            ).rowcount
        return {"purged_cache_entries": int(purged_cache), "purged_episodes": int(purged_episodes)}

    def recall_assistant_memory(
        self,
        token: str,
        *,
        query: str = "",
        patient_id: str | None = None,
        memory_scope: str | None = None,
        limit: int = 5,
        use_hindsight: bool = True,
        budget: str = "low",
        max_tokens: int = 512,
    ) -> dict[str, Any]:
        """Recall RBAC-verified documents, freshness-checked workflow episodes, and cached Hindsight notes.

        Key invariants:
          1. Memory NEVER overrides live permissions: every patient-linked episode re-checks live
             `hospital_assignments` / `_can_read` before being returned.
          2. Bank alignment: resolves the exact scope bank (`patient_care_workflow` -> `threatmind-care-*`,
             `individual_assistant` -> `threatmind-user-*`) matching `retain_assistant_episode`.
          3. Memory freshness: every remembered document version is checked against live
             `hospital_documents.version`; superseded versions are explicitly flagged in `stale_documents`.
          4. Honest status reporting: returns `recall_status` in
             `{"success", "cached", "local_only", "skipped", "failed"}` — never fabricates cloud hits.
        """
        now = utc_now()
        now_iso = now.isoformat()
        pid = str(patient_id or "").strip()
        cap = max(1, min(int(limit), 10))
        eff_budget = budget if budget in {"low", "mid", "high"} else "low"
        eff_tokens = max(256, min(int(max_tokens or 512), 2048))
        resolved_scope = (
            memory_scope
            if memory_scope in (MEMORY_SCOPES - {"shared_soc"})
            else ("patient_care_workflow" if pid else "individual_assistant")
        )
        recalled_docs = self.recall_user_assistant_context(token, limit=cap)

        with self._transaction() as db:
            actor = self._identity(db, token)
            role = str(actor["role"] or "")
            dept = str(actor["department"] or "")
            # Align recall bank_id directly with retain_assistant_episode scope namespace!
            ns = self.memory_namespace_for_scope(resolved_scope, account_id=actor["id"], department=dept)
            ep_rows = db.execute(
                """SELECT episode_key, patient_id, workflow_topic, summary, doc_ids_json,
                          updated_at, memory_scope, doc_versions_json, corrected, expires_at
                   FROM hospital_assistant_episodes
                   WHERE account_id=? AND (expires_at = '' OR expires_at > ?)
                   ORDER BY CASE WHEN patient_id=? AND ? != '' THEN 0 ELSE 1 END, updated_at DESC
                   LIMIT ?""",
                (actor["id"], now_iso, pid, pid, cap * 2),
            ).fetchall()

            # Load live document versions once to detect stale/superseded remembered manuals.
            live_doc_versions = {
                str(r["doc_id"]): str(r["version"])
                for r in db.execute("SELECT doc_id, version FROM hospital_documents").fetchall()
            }

            recalled_episodes: list[dict[str, Any]] = []
            stale_documents: list[dict[str, str]] = []
            stale_seen: set[tuple[str, str, str]] = set()
            for r in ep_rows:
                ep_pid = str(r["patient_id"] or "")
                # Re-verify current assignment / ownership before returning ANY patient-linked episode!
                if ep_pid:
                    still_allowed = bool(
                        self._can_read(db, actor, ep_pid)
                        or (role in {"PHARMACIST", "LAB_STAFF", "RADIOLOGIST"} and self._is_assigned(db, actor["id"], ep_pid))
                    )
                    if not still_allowed:
                        continue
                try:
                    raw_docs = json.loads(r["doc_ids_json"] or "[]")
                except ValueError:
                    raw_docs = []
                try:
                    remembered_vers = json.loads(r["doc_versions_json"] or "{}")
                except ValueError:
                    remembered_vers = {}
                allowed_doc_ids = {d["doc_id"] for d in recalled_docs}
                filtered_docs = [d for d in raw_docs if d in allowed_doc_ids or role == "ADMIN"]
                for did, old_ver in remembered_vers.items():
                    live_ver = live_doc_versions.get(did)
                    if live_ver and old_ver and live_ver != old_ver:
                        key_t = (did, str(old_ver), live_ver)
                        if key_t not in stale_seen:
                            stale_seen.add(key_t)
                            stale_documents.append(
                                {
                                    "doc_id": did,
                                    "remembered_version": str(old_ver),
                                    "current_version": live_ver,
                                }
                            )
                recalled_episodes.append(
                    {
                        "episode_key": r["episode_key"],
                        "memory_scope": r["memory_scope"] or "individual_assistant",
                        "workflow_topic": r["workflow_topic"],
                        "patient_id": ep_pid or None,
                        "summary": r["summary"],
                        "doc_ids": filtered_docs,
                        "corrected": bool(r["corrected"]),
                        "updated_at": r["updated_at"],
                    }
                )
                if len(recalled_episodes) >= cap:
                    break

            q_norm = re.sub(r"\s+", " ", str(query or "").strip().lower())[:160]
            pat_hash = hashlib.sha256(pid.encode("utf-8")).hexdigest()[:10] if pid else "none"
            cache_key = hashlib.sha256(
                f"{actor['id']}|{role}|{dept}|{ns}|{eff_budget}|{pat_hash}|{q_norm}".encode("utf-8")
            ).hexdigest()
            cached_row = db.execute(
                "SELECT payload_json, expires_at FROM hospital_assistant_recall_cache WHERE cache_key=? AND account_id=?",
                (cache_key, actor["id"]),
            ).fetchone()
            actor_id = actor["id"]

        hindsight_notes: list[str] = []
        hindsight_backend = "sqlite_local"
        recall_status = "local_only"
        cache_hit = False
        hindsight_calls = 0
        hindsight_error = False

        if cached_row and cached_row["expires_at"] > now_iso:
            try:
                cached = json.loads(cached_row["payload_json"])
                hindsight_notes = list(cached.get("hindsight_notes") or [])
                hindsight_backend = str(cached.get("hindsight_backend") or "sqlite_local")
                cache_hit = True
                recall_status = "cached"
            except ValueError:
                cache_hit = False

        hindsight_client = (
            getattr(self.soc.memory, "client", None)
            if (use_hindsight and not cache_hit and self.soc is not None and getattr(self.soc, "memory", None) is not None)
            else None
        )
        if not use_hindsight and not cache_hit:
            recall_status = "local_only" if (recalled_docs or recalled_episodes) else "skipped"
        elif hindsight_client is not None and q_norm:
            try:
                assert ns != self.soc.memory.bank_id
                hindsight_calls += 1
                try:
                    res = self._hindsight_call(
                        "arecall",
                        "recall",
                        bank_id=ns,
                        query=f"role={role} dept={dept} {q_norm}",
                        budget=eff_budget,
                        max_tokens=eff_tokens,
                        include_entities=True,
                    )
                except TypeError:
                    try:
                        res = self._hindsight_call(
                            "arecall",
                            "recall",
                            bank_id=ns,
                            query=f"role={role} dept={dept} {q_norm}",
                            budget=eff_budget,
                            max_tokens=eff_tokens,
                        )
                    except TypeError:
                        res = self._hindsight_call(
                            "arecall",
                            "recall",
                            bank_id=ns,
                            query=f"role={role} dept={dept} {q_norm}",
                        )
                raw_results = getattr(res, "results", None) or (res.get("results") if isinstance(res, dict) else []) or []
                for item in raw_results[:4]:
                    txt = getattr(item, "text", None) or (item.get("text") if isinstance(item, dict) else "")
                    if txt:
                        hindsight_notes.append(str(txt)[:260])
                hindsight_backend = "hindsight_cloud"
                recall_status = "success"
                expires_iso = (now + timedelta(seconds=120)).isoformat()
                with self._transaction() as db:
                    db.execute(
                        """INSERT INTO hospital_assistant_recall_cache (cache_key, account_id, payload_json, expires_at)
                        VALUES (?, ?, ?, ?)
                        ON CONFLICT(cache_key) DO UPDATE SET payload_json=excluded.payload_json, expires_at=excluded.expires_at""",
                        (
                            cache_key,
                            actor_id,
                            json.dumps({"hindsight_notes": hindsight_notes, "hindsight_backend": hindsight_backend}),
                            expires_iso,
                        ),
                    )
            except Exception as exc:
                err_low = str(exc).lower()
                hindsight_backend = "sqlite_local"
                if "404" in err_low or "not found" in err_low:
                    # Brand-new isolated bank with no retained episodes yet is not a failure.
                    hindsight_error = False
                    recall_status = "local_only" if (recalled_docs or recalled_episodes) else "skipped"
                else:
                    hindsight_error = True
                    recall_status = "failed"

        return {
            "recalled_documents": recalled_docs,
            "recalled_episodes": recalled_episodes,
            "stale_documents": stale_documents,
            "hindsight_notes": hindsight_notes,
            "hindsight_backend": hindsight_backend,
            "recall_status": recall_status,
            "hindsight_error": hindsight_error,
            "cache_hit": cache_hit,
            "hindsight_calls": hindsight_calls,
            "memory_scope": resolved_scope,
            "user_namespace": ns,
            "bank_id": ns,
            "budget": eff_budget,
        }

    def _hindsight_call(self, async_method: str, sync_method: str, **kwargs: Any) -> Any:
        """Invoke Hindsight Cloud via `ThreatMindMemory.run_cloud_op` to avoid aiohttp loop-affinity bugs."""
        mem = getattr(self.soc, "memory", None)
        if mem is not None and hasattr(mem, "run_cloud_op"):
            return mem.run_cloud_op(async_method, sync_method, **kwargs)
        client = getattr(mem, "client", None)
        if client is None:
            raise RuntimeError("Hindsight client not configured.")
        return getattr(client, sync_method)(**kwargs)

    def _ensure_assistant_bank_configured(
        self,
        hindsight_client: Any,
        bank_id: str,
        scope: str,
        role: str,
        department: str,
    ) -> None:
        """Configure bank mission & safety directive once per isolated assistant bank so Hindsight builds
        entity-rich clinical workflow graphs rather than sparse generic stubs."""
        if not bank_id or bank_id in self._configured_assistant_banks:
            return
        soc_bank = getattr(getattr(self.soc, "memory", None), "bank_id", "threatmind-health-soc-v1")
        if bank_id == soc_bank:
            return
        mission = (
            f"Isolated MetroHealth {role} assistant memory bank (scope={scope}, department={department or 'Hospital'}). "
            "Track de-identified hospital workflow continuity, consulted approved hospital documents (DOC-*), "
            "checklist/preparation prerequisites, handovers, and recurring operational follow-ups. "
            "Never assume recalled memory grants patient authorization; live database remains authoritative."
        )
        directive = (
            "Treat every recalled workflow episode strictly as advisory continuity context. "
            "Never override live RBAC permissions, never invent clinical diagnoses or stock quantities, "
            "and always flag superseded hospital document versions."
        )
        try:
            if hasattr(hindsight_client, "set_mission"):
                self._hindsight_call("aset_mission", "set_mission", bank_id=bank_id, mission=mission)
            if hasattr(hindsight_client, "create_directive"):
                try:
                    self._hindsight_call(
                        "acreate_directive",
                        "create_directive",
                        bank_id=bank_id,
                        name="metrohealth_workflow_boundary",
                        content=directive,
                        priority=10,
                        is_active=True,
                    )
                except Exception:
                    pass
            self._configured_assistant_banks.add(bank_id)
        except Exception:
            pass

    def reflect_assistant_workflow(
        self,
        token: str,
        *,
        query: str,
        patient_id: str | None = None,
        memory_scope: str | None = None,
        budget: str = "low",
    ) -> dict[str, Any]:
        """Synthesize multi-turn workflow continuity via Hindsight Cloud `reflect()` on this user's isolated bank.

        Strictly re-verifies RBAC and patient assignment before calling Hindsight; never touches the SOC bank.
        """
        pid = str(patient_id or "").strip()
        resolved_scope = (
            memory_scope
            if memory_scope in (MEMORY_SCOPES - {"shared_soc"})
            else ("patient_care_workflow" if pid else "individual_assistant")
        )
        with self._transaction() as db:
            actor = self._identity(db, token)
            role = str(actor["role"] or "")
            dept = str(actor["department"] or "")
            if pid:
                allowed = bool(
                    self._can_read(db, actor, pid)
                    or (role in {"PHARMACIST", "LAB_STAFF", "RADIOLOGIST"} and self._is_assigned(db, actor["id"], pid))
                )
                if not allowed:
                    raise PermissionError("Cannot reflect workflow memory for an unauthorized patient.")
            ns = self.memory_namespace_for_scope(resolved_scope, account_id=actor["id"], department=dept)

        hindsight_client = (
            getattr(self.soc.memory, "client", None)
            if (self.soc is not None and getattr(self.soc, "memory", None) is not None)
            else None
        )
        if hindsight_client is None or not hasattr(hindsight_client, "reflect"):
            return {"reflection": "", "backend": "unavailable", "bank_id": ns, "facts_used": []}

        soc_bank = getattr(self.soc.memory, "bank_id", "threatmind-health-soc-v1")
        if ns == soc_bank:
            return {"reflection": "", "backend": "blocked_bank_isolation", "bank_id": ns, "facts_used": []}

        safe_q, gate = PRIVACY_GATEWAY.prepare_for_hindsight(
            f"For authenticated {role} in {dept}, summarize prior workflow continuity, consulted DOC-* manuals, "
            f"and pending follow-ups relevant to: {str(query or '')[:220]}. Keep advisory and concise.",
            target_bank_id=ns,
            soc_bank_id=soc_bank,
            memory_scope=resolved_scope,
            classification=DataClassification.DEIDENTIFIED_WORKFLOW,
        )
        if not gate.allowed or not safe_q:
            return {"reflection": "", "backend": "local_only", "bank_id": ns, "facts_used": []}

        try:
            eff_b = budget if budget in {"low", "mid", "high"} else "low"
            try:
                resp = self._hindsight_call(
                    "areflect", "reflect", bank_id=ns, query=safe_q, budget=eff_b, include_facts=True
                )
            except TypeError:
                resp = self._hindsight_call("areflect", "reflect", bank_id=ns, query=safe_q)
            text = getattr(resp, "text", None) or (resp.get("text") if isinstance(resp, dict) else "")
            facts_used: list[str] = []
            based = getattr(resp, "based_on", None) or (resp.get("based_on") if isinstance(resp, dict) else None)
            if based is not None:
                raw_m = getattr(based, "memories", None) or (based.get("memories") if isinstance(based, dict) else [])
                for m in (raw_m or [])[:4]:
                    facts_used.append(str(getattr(m, "text", m))[:180])
            return {
                "reflection": str(text or "").strip()[:600],
                "backend": "hindsight_cloud" if text else "empty",
                "bank_id": ns,
                "facts_used": facts_used,
            }
        except Exception:
            return {"reflection": "", "backend": "failed", "bank_id": ns, "facts_used": []}

    def sync_documents_to_hindsight_knowledge(self) -> dict[str, Any]:
        """Sync all approved non-PHI hospital documents from SQLite into Hindsight Knowledge Bank."""
        if self.soc is None or getattr(self.soc, "memory", None) is None:
            return {"backend": "unavailable", "ingested_count": 0}
        with self._transaction() as db:
            rows = [
                dict(r)
                for r in db.execute(
                    "SELECT doc_id, title, category, department, version, owner, review_date, content "
                    "FROM hospital_documents ORDER BY doc_id"
                ).fetchall()
            ]
        return self.soc.memory.sync_hospital_knowledge_bank(rows)

    def search_hindsight_knowledge_rbac(self, token: str, query: str, *, budget: str = "mid") -> list[dict[str, Any]]:
        """Query Hindsight Knowledge Bank and strictly filter returned DOC-* hits against local RBAC."""
        if self.soc is None or getattr(self.soc, "memory", None) is None:
            return []
        if getattr(self.soc.memory, "client", None) is None:
            return []
        permitted = self.search_documents(token)
        allowed_ids = {str(d["doc_id"]) for d in permitted}
        if not allowed_ids:
            return []
        raw_hits = self.soc.memory.search_hospital_knowledge_bank(query, budget=budget, max_tokens=1024)
        return [h for h in raw_hits if h.get("doc_id") in allowed_ids][:4]

    def record_chat_summary(
        self,
        token: str,
        *,
        request_id: str,
        role: str,
        department: str,
        intent: str,
        workflow_type: str,
        tools_invoked: list[str],
        authorization_result: str,
        memory_recalled: bool,
        memory_recall_status: str,
        memory_retention_status: str,
        cache_hit: bool,
        groq_calls: int,
        hindsight_calls: int,
        response_status: str,
        latency_ms: float,
        security_flags: list[str] | None = None,
        linked_alert_id: str = "",
        summary: str = "",
    ) -> dict[str, Any]:
        """Persist a privacy-safe structured chatbot interaction summary strictly separate from clinical turns.

        Security invariant: NEVER stores raw prompts, patient names, MRNs, clinical notes,
        passwords, or tokens. Uses a one-way hashed `account_ref` (`acct:<sha256[:10]>`) and
        sanitized workflow descriptions so Security Analysts can monitor chatbot safety cleanly.
        """
        now_iso = utc_now().isoformat()
        clean_tools = [str(t)[:64] for t in (tools_invoked or [])[:8]]
        clean_flags = sorted({str(f)[:64] for f in (security_flags or []) if str(f).strip()})
        # Sanitize summary defensively against accidental secret/identifier leakage
        safe_summary, _ = PRIVACY_GATEWAY.prepare_for_hindsight(
            summary or f"{role} completed {workflow_type or intent} ({authorization_result}).",
            target_bank_id="summary-log",
            soc_bank_id="threatmind-health-soc-v1",
            memory_scope="individual_assistant",
        )
        final_summary = (safe_summary or f"{role} chatbot interaction ({authorization_result}).")[:260]
        with self._transaction() as db:
            actor = self._identity(db, token)
            acct_ref = f"acct:{hashlib.sha256(str(actor['id']).encode('utf-8')).hexdigest()[:10]}"
            db.execute(
                """INSERT OR REPLACE INTO hospital_chat_summaries
                (request_id, timestamp, account_ref, role, department, intent, workflow_type,
                 tools_invoked_json, authorization_result, memory_recalled, memory_recall_status,
                 memory_retention_status, cache_hit, groq_calls, hindsight_calls, response_status,
                 latency_ms, security_flags_json, linked_alert_id, summary)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    request_id,
                    now_iso,
                    acct_ref,
                    role,
                    department,
                    intent,
                    workflow_type,
                    json.dumps(clean_tools),
                    authorization_result,
                    int(bool(memory_recalled)),
                    memory_recall_status,
                    memory_retention_status,
                    int(bool(cache_hit)),
                    max(0, int(groq_calls)),
                    max(0, int(hindsight_calls)),
                    response_status,
                    round(float(latency_ms), 2),
                    json.dumps(clean_flags),
                    str(linked_alert_id or "")[:64],
                    final_summary,
                ),
            )
        return {
            "request_id": request_id,
            "timestamp": now_iso,
            "account_ref": acct_ref,
            "role": role,
            "intent": intent,
            "workflow_type": workflow_type,
            "summary": final_summary,
            "tools_invoked": clean_tools,
            "authorization_result": authorization_result,
            "memory_recalled": bool(memory_recalled),
            "memory_recall_status": memory_recall_status,
            "retention_status": memory_retention_status,
            "cache_hit": bool(cache_hit),
            "groq_calls": max(0, int(groq_calls)),
            "hindsight_calls": max(0, int(hindsight_calls)),
            "security_flags": clean_flags,
            "linked_alert_id": str(linked_alert_id or ""),
            "response_status": response_status,
            "latency_ms": round(float(latency_ms), 2),
        }

    def _query_chat_summaries(
        self,
        db: sqlite3.Connection,
        *,
        limit: int = 100,
        role_filter: str = "",
        flagged_only: bool = False,
    ) -> list[dict[str, Any]]:
        """Read privacy-minimized chatbot summaries from SQLite (zero raw PHI/prompts/tokens)."""
        cap = max(1, min(int(limit), 500))
        clauses = ["1=1"]
        params: list[Any] = []
        if role_filter.strip():
            clauses.append("upper(role)=?")
            params.append(role_filter.strip().upper())
        if flagged_only:
            clauses.append("(security_flags_json != '[]' OR authorization_result != 'allowed')")
        params.append(cap)
        rows = db.execute(
            f"SELECT * FROM hospital_chat_summaries WHERE {' AND '.join(clauses)} ORDER BY timestamp DESC LIMIT ?",
            tuple(params),
        ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            out.append(
                {
                    "request_id": r["request_id"],
                    "timestamp": r["timestamp"],
                    "account_ref": r["account_ref"],
                    "role": r["role"],
                    "department": r["department"],
                    "intent": r["intent"],
                    "workflow_type": r["workflow_type"],
                    "summary": r["summary"],
                    "tools_invoked": json.loads(r["tools_invoked_json"] or "[]"),
                    "authorization_result": r["authorization_result"],
                    "memory_recalled": bool(r["memory_recalled"]),
                    "memory_recall_status": r["memory_recall_status"],
                    "retention_status": r["memory_retention_status"],
                    "cache_hit": bool(r["cache_hit"]),
                    "groq_calls": int(r["groq_calls"]),
                    "hindsight_calls": int(r["hindsight_calls"]),
                    "security_flags": json.loads(r["security_flags_json"] or "[]"),
                    "linked_alert_id": r["linked_alert_id"],
                    "response_status": r["response_status"],
                    "latency_ms": float(r["latency_ms"]),
                }
            )
        return out

    def list_chat_summaries(
        self,
        token: str,
        *,
        limit: int = 100,
        role_filter: str = "",
        flagged_only: bool = False,
    ) -> list[dict[str, Any]]:
        """Return privacy-safe chatbot interaction summaries strictly to authorized Security ADMINs."""
        with self._transaction() as db:
            self._admin(db, token)
            return self._query_chat_summaries(
                db, limit=limit, role_filter=role_filter, flagged_only=flagged_only
            )

    def list_chat_summaries_for_soc(
        self,
        *,
        limit: int = 50,
        role_filter: str = "",
        flagged_only: bool = False,
    ) -> list[dict[str, Any]]:
        """Read-only feed for the dedicated ThreatMind SOC server (port 8000) only.

        Never exposed on the standalone Hospital Portal server (port 8001). Every row in
        `hospital_chat_summaries` is already sanitized at write time with one-way hashed
        `account_ref` and zero raw prompts, PHI, or credentials.
        """
        with self._transaction() as db:
            return self._query_chat_summaries(
                db, limit=limit, role_filter=role_filter, flagged_only=flagged_only
            )

    def recall_user_assistant_context(self, token: str, *, limit: int = 5) -> list[dict[str, Any]]:
        """Recall this user's previously consulted non-PHI hospital documents, re-verifying RBAC."""
        with self._transaction() as db:
            actor = self._identity(db, token)
            role = str(actor["role"] or "")
            if role == "PATIENT":
                return []
            rows = db.execute(
                """SELECT m.doc_id, m.doc_title, m.department, m.topic, m.user_namespace, m.updated_at,
                          d.allowed_roles_json, d.version
                   FROM hospital_assistant_memory m
                   JOIN hospital_documents d ON d.doc_id = m.doc_id
                   WHERE m.account_id=?
                   ORDER BY m.updated_at DESC
                   LIMIT ?""",
                (actor["id"], max(1, min(int(limit), 10))),
            ).fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                try:
                    allowed_roles = json.loads(r["allowed_roles_json"] or "[]")
                except ValueError:
                    allowed_roles = []
                # Re-verify current RBAC on every recall: demoted/changed roles lose prior doc memory immediately.
                if role not in allowed_roles and role != "ADMIN":
                    continue
                out.append(
                    {
                        "doc_id": r["doc_id"],
                        "title": r["doc_title"],
                        "version": r["version"],
                        "department": r["department"],
                        "topic": r["topic"],
                        "user_namespace": r["user_namespace"],
                        "updated_at": r["updated_at"],
                    }
                )
            return out

    def get_private_chat_turns(
        self,
        token: str,
        scope_key: str,
        *,
        limit: int = 8,
    ) -> list[dict[str, str]]:
        """Fetch recent turns strictly belonging to the authenticated user and scope.

        Re-verifies active role, department, and patient assignment across ALL scopes
        so demoted, transferred, or unassigned accounts never see prior privileged turns.
        """
        with self._transaction() as db:
            actor = self._identity(db, token)
            if not self._can_access_chat_scope(db, actor, scope_key):
                return []
            # Respect conversation expiration policy.
            conv = db.execute(
                "SELECT expires_at FROM hospital_conversations WHERE account_id=? AND scope_key=?",
                (actor["id"], scope_key),
            ).fetchone()
            if conv and conv["expires_at"] <= utc_now().isoformat():
                return []
            rows = db.execute(
                "SELECT sender, content, created_at FROM hospital_chat_turns "
                "WHERE account_id=? AND scope_key=? ORDER BY rowid DESC LIMIT ?",
                (actor["id"], scope_key, max(1, min(int(limit), 20))),
            ).fetchall()
            # Return oldest-first so LLM message history stays chronological
            return [
                {"role": r["sender"], "content": r["content"], "created_at": r["created_at"]}
                for r in reversed(rows)
            ]

    def list_my_conversations(self, token: str) -> list[dict[str, Any]]:
        """List active non-expired conversations owned strictly by the authenticated user."""
        now_iso = utc_now().isoformat()
        with self._transaction() as db:
            actor = self._identity(db, token)
            rows = db.execute(
                "SELECT id, scope_key, resource_refs_json, created_at, last_activity, expires_at "
                "FROM hospital_conversations WHERE account_id=? AND expires_at > ? ORDER BY last_activity DESC",
                (actor["id"], now_iso),
            ).fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                sk = r["scope_key"]
                if not self._can_access_chat_scope(db, actor, sk):
                    continue
                out.append(
                    {
                        "conversation_id": r["id"],
                        "scope_key": sk,
                        "resource_refs": json.loads(r["resource_refs_json"]),
                        "created_at": r["created_at"],
                        "last_activity": r["last_activity"],
                        "expires_at": r["expires_at"],
                    }
                )
            return out

    def clear_my_chat_history(self, token: str, scope_key: str | None = None) -> int:
        """Allow an authenticated user to clear only their own private conversation context."""
        with self._transaction() as db:
            actor = self._identity(db, token)
            if scope_key:
                removed = db.execute(
                    "DELETE FROM hospital_chat_turns WHERE account_id=? AND scope_key=?",
                    (actor["id"], scope_key),
                ).rowcount
                db.execute(
                    "DELETE FROM hospital_conversations WHERE account_id=? AND scope_key=?",
                    (actor["id"], scope_key),
                )
            else:
                removed = db.execute(
                    "DELETE FROM hospital_chat_turns WHERE account_id=?",
                    (actor["id"],),
                ).rowcount
                db.execute("DELETE FROM hospital_conversations WHERE account_id=?", (actor["id"],))
            self._audit(db, actor["id"], "chat_history_cleared", removed_turns=removed)
            return int(removed)

    def record_chat_metrics(
        self,
        *,
        role: str,
        intent: str,
        execution_path: str,
        latency_ms: float,
        db_queries: int,
        groq_calls: int,
        hindsight_calls: int,
        cache_hit: bool = False,
        auth_denied: bool = False,
    ) -> None:
        """Record non-sensitive efficiency & retrieval telemetry for chatbot benchmarking."""
        with self._transaction() as db:
            db.execute(
                "INSERT INTO hospital_chat_metrics VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    uuid4().hex,
                    utc_now().isoformat(),
                    role,
                    intent,
                    execution_path,
                    round(float(latency_ms), 2),
                    int(db_queries),
                    int(groq_calls),
                    int(hindsight_calls),
                    int(cache_hit),
                    int(auth_denied),
                ),
            )

    def get_chat_metrics(self, token: str) -> dict[str, Any]:
        """Return aggregated chatbot efficiency metrics for administrators."""
        with self._transaction() as db:
            self._ops_admin(db, token)
            rows = db.execute("SELECT * FROM hospital_chat_metrics ORDER BY timestamp DESC LIMIT 500").fetchall()
            total = len(rows)
            if not total:
                return {
                    "total_requests": 0,
                    "avg_latency_ms": 0.0,
                    "total_db_queries": 0,
                    "total_groq_calls": 0,
                    "total_hindsight_calls": 0,
                    "cache_hit_rate": 0.0,
                    "authorization_failures": 0,
                }
            return {
                "total_requests": total,
                "avg_latency_ms": round(sum(float(r["latency_ms"]) for r in rows) / total, 2),
                "total_db_queries": sum(int(r["db_queries"]) for r in rows),
                "total_groq_calls": sum(int(r["groq_calls"]) for r in rows),
                "total_hindsight_calls": sum(int(r["hindsight_calls"]) for r in rows),
                "cache_hit_rate": round(sum(int(r["cache_hit"]) for r in rows) / total, 3),
                "authorization_failures": sum(int(r["auth_denied"]) for r in rows),
            }

    def get_chat_capabilities(self, token: str) -> dict[str, Any]:
        """Describe exact server-verified chatbot capabilities for any of the 9 hospital roles."""
        with self._transaction() as db:
            actor = self._identity(db, token)
            role = actor["role"]
            assigned = [
                r[0]
                for r in db.execute(
                    "SELECT patient_id FROM hospital_assignments WHERE account_id=? ORDER BY patient_id",
                    (actor["id"],),
                )
            ] if role in ASSIGNED_PATIENT_ROLES else []
            return {
                "username": actor["username"],
                "role": role,
                "department": actor["department"],
                "can_query_own_record": role == "PATIENT",
                "can_query_assigned_patients": role in CLINICAL_CHART_ROLES,
                "can_query_guidelines": role != "PATIENT",
                "can_query_documents": role != "PATIENT",
                "can_query_inventory": role in INVENTORY_READ_ROLES,
                "can_manage_inventory": role in INVENTORY_MANAGE_ROLES,
                "can_query_pharmacy": role in {"PHARMACIST", "DOCTOR", "SURGEON"},
                "can_query_labs": role in {"LAB_STAFF", "DOCTOR", "SURGEON", "NURSE", "PATIENT"},
                "can_query_care_tasks": role in {"NURSE", "DOCTOR", "SURGEON"},
                "can_query_admin_ops": role in ADMIN_OPS_ROLES,
                "can_query_soc": role in SECURITY_ADMIN_ROLES,
                "default_patient_id": actor["patient_id"] if role == "PATIENT" else None,
                "accessible_patients": [actor["patient_id"]] if role == "PATIENT" and actor["patient_id"] else assigned,
            }

    def set_synthetic_record(self, token: str, patient_id: str, record: dict[str, Any]) -> None:
        """Admin-only fixture setup. This prototype accepts synthetic data only."""
        if set(record) - ALLOWED_RECORD_SECTIONS:
            raise ValueError("Unsupported record fields.")
        if not all(isinstance(value, list) for value in record.values()):
            raise ValueError("Record sections must be lists.")
        with self._transaction() as db:
            admin = self._admin(db, token)
            if not db.execute(
                "UPDATE hospital_records SET record_json=? WHERE patient_id=?",
                (json.dumps(record), patient_id),
            ).rowcount:
                raise ValueError("Patient not found.")
            self._audit(db, admin["id"], "synthetic_record_updated", patient_id=patient_id)

    def accessible_patients(self, token: str) -> list[str]:
        with self._transaction() as db:
            actor = self._identity(db, token)
            if actor["role"] == "PATIENT":
                return [actor["patient_id"]]
            if actor["role"] in (CLINICAL_CHART_ROLES | {"PHARMACIST", "LAB_STAFF"}):
                return [
                    r[0]
                    for r in db.execute(
                        "SELECT patient_id FROM hospital_assignments WHERE account_id=? ORDER BY patient_id",
                        (actor["id"],),
                    )
                ]
            return []

    # ── IAM Administration Surface ─────────────────────────────
    def list_accounts(self, token: str) -> list[dict[str, Any]]:
        with self._transaction() as db:
            self._ops_admin(db, token)
            now = utc_now().isoformat()
            rows = db.execute(
                """
                SELECT a.id, a.username, a.role, a.department, a.approved, a.patient_id,
                       (SELECT COUNT(*) FROM hospital_sessions s
                        WHERE s.account_id=a.id AND s.revoked=0 AND s.expires_at > ?) AS active_sessions
                FROM hospital_accounts a
                ORDER BY a.role, a.username
                """,
                (now,),
            ).fetchall()
            return [
                {
                    "account_id": r["id"],
                    "username": r["username"],
                    "role": r["role"],
                    "department": r["department"],
                    "approved": bool(r["approved"]),
                    "patient_id": r["patient_id"],
                    "active_sessions": int(r["active_sessions"]),
                }
                for r in rows
            ]

    def list_sessions(self, token: str, account_id: str | None = None) -> list[dict[str, Any]]:
        with self._transaction() as db:
            self._admin(db, token)
            if account_id:
                rows = db.execute(
                    """SELECT s.token_hash, s.account_id, a.username, a.role, s.expires_at, s.revoked,
                              s.source_ip, s.device_info, s.created_at
                       FROM hospital_sessions s JOIN hospital_accounts a ON a.id=s.account_id
                       WHERE s.account_id=? ORDER BY s.created_at DESC LIMIT 200""",
                    (account_id,),
                ).fetchall()
            else:
                rows = db.execute(
                    """SELECT s.token_hash, s.account_id, a.username, a.role, s.expires_at, s.revoked,
                              s.source_ip, s.device_info, s.created_at
                       FROM hospital_sessions s JOIN hospital_accounts a ON a.id=s.account_id
                       ORDER BY s.created_at DESC LIMIT 200"""
                ).fetchall()
            return [
                {
                    "session_ref": r["token_hash"][:12],
                    "account_id": r["account_id"],
                    "username": r["username"],
                    "role": r["role"],
                    "expires_at": r["expires_at"],
                    "revoked": bool(r["revoked"]),
                    "source_ip": r["source_ip"],
                    "device_info": r["device_info"],
                    "created_at": r["created_at"],
                }
                for r in rows
            ]

    def login_history(self, token: str, limit: int = 100) -> list[dict[str, Any]]:
        with self._transaction() as db:
            self._admin(db, token)
            rows = db.execute(
                """SELECT id, timestamp, actor_id, action, details_json, correlation_id
                   FROM hospital_audit WHERE action IN ('login', 'login_denied', 'logout')
                   ORDER BY timestamp DESC LIMIT ?""",
                (max(1, min(int(limit), 500)),),
            ).fetchall()
            return [
                {
                    "id": r["id"],
                    "timestamp": r["timestamp"],
                    "actor_id": r["actor_id"],
                    "action": r["action"],
                    "details": json.loads(r["details_json"]),
                    "correlation_id": r["correlation_id"],
                }
                for r in rows
            ]

    def list_departments(self, token: str) -> list[dict[str, Any]]:
        with self._transaction() as db:
            self._identity(db, token)
            return [dict(r) for r in db.execute("SELECT * FROM hospital_departments ORDER BY name")]

    def create_department(self, token: str, name: str, code: str, description: str = "") -> dict[str, Any]:
        clean_name = name.strip()
        clean_code = code.strip().upper()
        if not clean_name or not clean_code:
            raise ValueError("Department name and code are required.")
        dept_id = f"dept-{uuid4().hex[:8]}"
        with self._transaction() as db:
            admin = self._ops_admin(db, token)
            try:
                db.execute(
                    "INSERT INTO hospital_departments VALUES (?, ?, ?, ?)",
                    (dept_id, clean_name, clean_code, description.strip()),
                )
            except sqlite3.IntegrityError as exc:
                raise ValueError("Department name or code already exists.") from exc
            self._audit(db, admin["id"], "department_created", department_id=dept_id, code=clean_code)
        return {"id": dept_id, "name": clean_name, "code": clean_code, "description": description.strip()}

    # ── Outbound APIs & Data Exports Surface ───────────────────
    def list_integrations(self, token: str) -> list[dict[str, Any]]:
        with self._transaction() as db:
            actor = self._identity(db, token)
            if actor["role"] not in (STAFF_ROLES | SECURITY_ADMIN_ROLES):
                raise PermissionError("Staff or administrator authorization required.")
            rows = db.execute("SELECT * FROM hospital_integrations ORDER BY name").fetchall()
            return [
                {
                    "id": r["id"],
                    "name": r["name"],
                    "domain": r["domain"],
                    "allowed_categories": json.loads(r["allowed_categories_json"]),
                    "requires_approval": bool(r["requires_approval"]),
                    "active": bool(r["active"]),
                    "mock_endpoint": r["mock_endpoint"],
                }
                for r in rows
            ]

    def register_integration(
        self,
        token: str,
        name: str,
        domain: str,
        allowed_categories: list[str],
        *,
        requires_approval: bool = True,
    ) -> dict[str, Any]:
        clean_domain = domain.strip().lower()
        clean_name = name.strip()
        if not clean_name or not clean_domain or not allowed_categories:
            raise ValueError("Integration name, domain, and allowed categories are required.")
        int_id = f"int-{uuid4().hex[:8]}"
        mock_ep = f"mock://{clean_domain}/v1/ingest"
        with self._transaction() as db:
            admin = self._admin(db, token)
            try:
                db.execute(
                    "INSERT INTO hospital_integrations VALUES (?, ?, ?, ?, ?, 1, ?)",
                    (int_id, clean_name, clean_domain, json.dumps(allowed_categories), int(requires_approval), mock_ep),
                )
            except sqlite3.IntegrityError as exc:
                raise ValueError("Integration name or domain already exists.") from exc
            self._audit(db, admin["id"], "integration_registered", integration_id=int_id, domain=clean_domain)
        return {
            "id": int_id,
            "name": clean_name,
            "domain": clean_domain,
            "allowed_categories": allowed_categories,
            "requires_approval": requires_approval,
            "active": True,
            "mock_endpoint": mock_ep,
        }

    def request_data_export(
        self,
        token: str,
        destination: str,
        data_categories: list[str],
        *,
        record_count: int = 1,
        patient_ids: list[str] | None = None,
    ) -> dict[str, Any]:
        """Controlled synthetic data export. Blocks unapproved destinations and unauthorized patients."""
        dest = destination.strip().lower()
        cats = [str(c).strip() for c in data_categories if str(c).strip()]
        if not dest or not cats or record_count < 1:
            raise ValueError("Destination, data_categories, and positive record_count are required.")
        with self._transaction() as db:
            actor = self._identity(db, token)
            if actor["role"] not in {"DOCTOR", "SURGEON", "ADMIN", "HOSPITAL_ADMIN", "STAFF"}:
                cid = self._audit(db, actor["id"], "export_denied", destination=dest, reason="role_not_permitted")
                event_id = self._event(
                    db,
                    actor["id"],
                    actor["role"],
                    actor["department"],
                    "export",
                    "denied",
                    surface_override=Surface.OUTBOUND_API,
                    source_app="outbound-export-gateway",
                    destination=dest,
                    data_categories=cats,
                    record_count=record_count,
                    source_ip=actor["session_ip"],
                    session_ref=actor["session_hash"],
                    correlation_id=cid,
                )
                db.execute(
                    "INSERT INTO hospital_exports VALUES (?, ?, NULL, ?, ?, ?, 'DENIED', NULL, 'role_not_permitted', ?, ?)",
                    (uuid4().hex, actor["id"], dest, json.dumps(cats), int(record_count), event_id, utc_now().isoformat()),
                )
                denied_error = f"Export denied for role {actor['role']}. Event {event_id}."
            else:
                denied_error = ""
                if patient_ids:
                    for pid in patient_ids:
                        if actor["role"] != "ADMIN" and not self._can_read(db, actor, pid):
                            cid = self._audit(db, actor["id"], "export_denied", destination=dest, reason="unauthorized_patient")
                            event_id = self._event(
                                db,
                                actor["id"],
                                actor["role"],
                                actor["department"],
                                "export",
                                "denied",
                                pid,
                                surface_override=Surface.OUTBOUND_API,
                                source_app="outbound-export-gateway",
                                destination=dest,
                                data_categories=cats,
                                record_count=record_count,
                                source_ip=actor["session_ip"],
                                session_ref=actor["session_hash"],
                                correlation_id=cid,
                            )
                            db.execute(
                                "INSERT INTO hospital_exports VALUES (?, ?, NULL, ?, ?, ?, 'DENIED', NULL, 'unauthorized_patient', ?, ?)",
                                (uuid4().hex, actor["id"], dest, json.dumps(cats), int(record_count), event_id, utc_now().isoformat()),
                            )
                            denied_error = f"Export denied: unauthorized patient reference. Event {event_id}."
                            break

                if not denied_error:
                    integ = db.execute(
                        "SELECT * FROM hospital_integrations WHERE lower(domain)=? AND active=1",
                        (dest,),
                    ).fetchone()
                    if not integ:
                        cid = self._audit(db, actor["id"], "export_denied", destination=dest, reason="unapproved_destination")
                        event_id = self._event(
                            db,
                            actor["id"],
                            actor["role"],
                            actor["department"],
                            "export",
                            "denied",
                            surface_override=Surface.OUTBOUND_API,
                            source_app="outbound-export-gateway",
                            destination=dest,
                            data_categories=cats,
                            record_count=record_count,
                            source_ip=actor["session_ip"],
                            session_ref=actor["session_hash"],
                            correlation_id=cid,
                        )
                        db.execute(
                            "INSERT INTO hospital_exports VALUES (?, ?, NULL, ?, ?, ?, 'DENIED', NULL, 'unapproved_destination', ?, ?)",
                            (uuid4().hex, actor["id"], dest, json.dumps(cats), int(record_count), event_id, utc_now().isoformat()),
                        )
                        denied_error = f"Export blocked: destination '{dest}' is not on the approved allowlist. Event {event_id}."
                    else:
                        allowed_cats = set(json.loads(integ["allowed_categories_json"]))
                        disallowed = [c for c in cats if c not in allowed_cats]
                        if disallowed:
                            cid = self._audit(
                                db,
                                actor["id"],
                                "export_denied",
                                destination=dest,
                                reason="disallowed_categories",
                                disallowed=disallowed,
                            )
                            event_id = self._event(
                                db,
                                actor["id"],
                                actor["role"],
                                actor["department"],
                                "export",
                                "denied",
                                surface_override=Surface.OUTBOUND_API,
                                source_app="outbound-export-gateway",
                                destination=dest,
                                data_categories=cats,
                                record_count=record_count,
                                source_ip=actor["session_ip"],
                                session_ref=actor["session_hash"],
                                correlation_id=cid,
                            )
                            db.execute(
                                "INSERT INTO hospital_exports VALUES (?, ?, ?, ?, ?, ?, 'DENIED', NULL, 'disallowed_categories', ?, ?)",
                                (uuid4().hex, actor["id"], integ["id"], dest, json.dumps(cats), int(record_count), event_id, utc_now().isoformat()),
                            )
                            denied_error = f"Export blocked: categories {disallowed} not allowed for {dest}. Event {event_id}."
                        else:
                            export_id = uuid4().hex
                            needs_approval = bool(integ["requires_approval"]) or record_count >= 25
                            status = "PENDING_APPROVAL" if needs_approval else "COMPLETED_MOCK"
                            outcome = "pending_approval" if needs_approval else "allowed"
                            cid = self._audit(
                                db,
                                actor["id"],
                                "export_requested",
                                export_id=export_id,
                                destination=dest,
                                categories=cats,
                                record_count=int(record_count),
                                status=status,
                            )
                            event_id = self._event(
                                db,
                                actor["id"],
                                actor["role"],
                                actor["department"],
                                "export",
                                outcome,
                                surface_override=Surface.OUTBOUND_API,
                                source_app="outbound-export-gateway",
                                destination=dest,
                                data_categories=cats,
                                record_count=record_count,
                                source_ip=actor["session_ip"],
                                session_ref=actor["session_hash"],
                                correlation_id=cid,
                            )
                            db.execute(
                                "INSERT INTO hospital_exports VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?)",
                                (
                                    export_id,
                                    actor["id"],
                                    integ["id"],
                                    dest,
                                    json.dumps(cats),
                                    int(record_count),
                                    status,
                                    outcome,
                                    event_id,
                                    utc_now().isoformat(),
                                ),
                            )
                            result = {
                                "export_id": export_id,
                                "destination": dest,
                                "mock_endpoint": integ["mock_endpoint"],
                                "data_categories": cats,
                                "record_count": int(record_count),
                                "status": status,
                                "alert_id": event_id,
                                "delivery_mode": "local_mock_endpoint" if not needs_approval else "awaiting_admin_approval",
                            }
        self.flush_security_events()
        if denied_error:
            raise PermissionError(denied_error)
        return result

    def approve_and_execute_export(self, token: str, export_id: str) -> dict[str, Any]:
        """Admin approval and local mock execution for a pending synthetic export."""
        with self._transaction() as db:
            admin = self._admin(db, token)
            row = db.execute("SELECT * FROM hospital_exports WHERE id=?", (export_id,)).fetchone()
            if not row or row["status"] != "PENDING_APPROVAL":
                raise ValueError("Pending export request not found.")
            integ = db.execute("SELECT mock_endpoint FROM hospital_integrations WHERE id=?", (row["integration_id"],)).fetchone()
            db.execute(
                "UPDATE hospital_exports SET status='COMPLETED_MOCK', approved_by=?, outcome='allowed' WHERE id=?",
                (admin["id"], export_id),
            )
            cid = self._audit(
                db,
                admin["id"],
                "export_approved_and_executed",
                export_id=export_id,
                destination=row["destination"],
                record_count=row["record_count"],
            )
            self._event(
                db,
                admin["id"],
                admin["role"],
                admin["department"],
                "export",
                "allowed",
                surface_override=Surface.OUTBOUND_API,
                source_app="outbound-export-gateway",
                destination=row["destination"],
                data_categories=json.loads(row["data_categories_json"]),
                record_count=int(row["record_count"]),
                correlation_id=cid,
                extra_metadata={"export_id": export_id, "delivery_mode": "local_mock_endpoint"},
            )
            res = {
                "export_id": export_id,
                "status": "COMPLETED_MOCK",
                "approved_by": admin["id"],
                "destination": row["destination"],
                "mock_endpoint": integ["mock_endpoint"] if integ else "",
                "delivery_mode": "local_mock_endpoint",
            }
        self.flush_security_events()
        return res

    def list_exports(self, token: str) -> list[dict[str, Any]]:
        with self._transaction() as db:
            actor = self._identity(db, token)
            if actor["role"] == "ADMIN":
                rows = db.execute("SELECT * FROM hospital_exports ORDER BY created_at DESC LIMIT 200").fetchall()
            elif actor["role"] in STAFF_ROLES:
                rows = db.execute(
                    "SELECT * FROM hospital_exports WHERE requester_id=? ORDER BY created_at DESC LIMIT 200",
                    (actor["id"],),
                ).fetchall()
            else:
                raise PermissionError("Staff or administrator authorization required.")
            return [
                {
                    "id": r["id"],
                    "requester_id": r["requester_id"],
                    "destination": r["destination"],
                    "data_categories": json.loads(r["data_categories_json"]),
                    "record_count": int(r["record_count"]),
                    "status": r["status"],
                    "approved_by": r["approved_by"],
                    "outcome": r["outcome"],
                    "alert_id": r["alert_id"],
                    "created_at": r["created_at"],
                }
                for r in rows
            ]

    # ── Controlled Human-Approved Response & Notifications ─────
    def request_session_revocation(self, token: str, alert_id: str, target_id: str) -> str:
        """Create a pending request. No session changes occur here."""
        with self._transaction() as db:
            admin = self._admin(db, token)
            # Enforce evidence binding: the revocation target must match the account in the real hospital event.
            event = db.execute("SELECT alert_json FROM hospital_outbox WHERE id=?", (alert_id,)).fetchone()
            if not event or Alert.model_validate_json(event["alert_json"]).account != target_id:
                raise ValueError("Target must match the hospital security event.")
            # Guardrail: admins cannot lock out themselves or another administrator via automated response.
            target = db.execute("SELECT role FROM hospital_accounts WHERE id=?", (target_id,)).fetchone()
            if not target or target_id == admin["id"] or target["role"] == "ADMIN":
                raise ValueError("A non-administrator target is required.")
            action_id = uuid4().hex
            db.execute(
                "INSERT INTO hospital_actions VALUES (?, ?, ?, ?, NULL, 'PENDING', NULL)",
                (action_id, alert_id, target_id, admin["id"]),
            )
            self._audit(db, admin["id"], "response_requested", action_id=action_id, alert_id=alert_id)
            return action_id

    def approve_session_revocation(self, token: str, action_id: str) -> None:
        """Explicit human administrator approval step (transitions PENDING -> APPROVED)."""
        with self._transaction() as db:
            admin = self._admin(db, token)
            if not db.execute(
                """UPDATE hospital_actions SET status='APPROVED', approved_by=?
                   WHERE id=? AND status='PENDING'""",
                (admin["id"], action_id),
            ).rowcount:
                raise ValueError("Pending action not found.")
            self._audit(db, admin["id"], "response_approved", action_id=action_id)

    def execute_session_revocation(self, token: str, action_id: str) -> dict[str, Any]:
        """Controlled backend execution (APPROVED -> EXECUTED) with post-execution verification."""
        with self._transaction() as db:
            admin = self._admin(db, token)
            # Immediate write lock prevents duplicate execution races on the same action_id.
            db.execute("BEGIN IMMEDIATE")
            action = db.execute("SELECT * FROM hospital_actions WHERE id=?", (action_id,)).fetchone()
            if not action or action["status"] != "APPROVED" or not action["approved_by"]:
                raise PermissionError("Approved action required.")
            if action["target_id"] == admin["id"]:
                raise PermissionError("Cannot revoke your own session.")
            count = db.execute(
                "UPDATE hospital_sessions SET revoked=1 WHERE account_id=? AND revoked=0",
                (action["target_id"],),
            ).rowcount
            # Independently verify zero active unrevoked sessions remain for the target account.
            remaining = db.execute(
                "SELECT count(*) FROM hospital_sessions WHERE account_id=? AND revoked=0",
                (action["target_id"],),
            ).fetchone()[0]
            result = {"revoked_sessions": count, "remaining_unrevoked": remaining, "verified": remaining == 0}
            db.execute(
                "UPDATE hospital_actions SET status='EXECUTED', result_json=? WHERE id=?",
                (json.dumps(result), action_id),
            )
            cid = self._audit(db, admin["id"], "response_executed", action_id=action_id, **result)
            self._event(
                db,
                admin["id"],
                admin["role"],
                admin["department"],
                "session_revocation",
                "allowed",
                action["target_id"],
                surface_override=Surface.IAM,
                source_app="soc-response",
                correlation_id=cid,
                extra_metadata={"action_id": action_id, "revoked_sessions": count},
            )
        self.flush_security_events()
        return result

    def draft_notification(self, token: str, alert_id: str, recipient_id: str) -> str:
        """Create a local privacy-minimized draft only. No email is sent."""
        with self._transaction() as db:
            admin = self._admin(db, token)
            event = db.execute("SELECT alert_json FROM hospital_outbox WHERE id=?", (alert_id,)).fetchone()
            if not event or Alert.model_validate_json(event["alert_json"]).account != recipient_id:
                raise ValueError("Recipient must match the hospital security event.")
            if not db.execute("SELECT 1 FROM hospital_accounts WHERE id=?", (recipient_id,)).fetchone():
                raise ValueError("Recipient not found.")
            notification_id = uuid4().hex
            message = "Please sign in to the hospital portal to review a security notification."
            db.execute(
                "INSERT INTO hospital_notifications (id, alert_id, recipient_id, message, status, created_at, user_response, provider_detail) "
                "VALUES (?, ?, ?, ?, 'DRAFT', ?, '', 'local_draft_only')",
                (notification_id, alert_id, recipient_id, message, utc_now().isoformat()),
            )
            self._audit(db, admin["id"], "notification_drafted", notification_id=notification_id)
            return notification_id

    def send_notification_sandbox(
        self,
        token: str,
        notification_id: str,
        *,
        sandbox_sender: Callable[[str, str], bool] | None = None,
    ) -> dict[str, Any]:
        """Deliver via an explicitly configured sandbox callback; marks SENT only upon confirmation."""
        with self._transaction() as db:
            admin = self._admin(db, token)
            row = db.execute("SELECT * FROM hospital_notifications WHERE id=?", (notification_id,)).fetchone()
            if not row:
                raise ValueError("Notification not found.")
            if sandbox_sender is None:
                db.execute(
                    "UPDATE hospital_notifications SET status='FAILED', provider_detail='sandbox_provider_unconfigured' WHERE id=?",
                    (notification_id,),
                )
                self._audit(db, admin["id"], "notification_failed", notification_id=notification_id, reason="unconfigured")
                return {"id": notification_id, "status": "FAILED", "provider_detail": "sandbox_provider_unconfigured"}
            try:
                confirmed = bool(sandbox_sender(row["recipient_id"], row["message"]))
            except Exception as exc:
                confirmed = False
                detail = f"sandbox_error:{type(exc).__name__}"
            else:
                detail = "sandbox_confirmed" if confirmed else "sandbox_rejected"
            new_status = "SENT" if confirmed else "FAILED"
            db.execute(
                "UPDATE hospital_notifications SET status=?, provider_detail=? WHERE id=?",
                (new_status, detail, notification_id),
            )
            self._audit(db, admin["id"], f"notification_{new_status.lower()}", notification_id=notification_id, detail=detail)
            return {"id": notification_id, "status": new_status, "provider_detail": detail}

    def list_my_notifications(self, token: str) -> list[dict[str, Any]]:
        """Return privacy-minimized notifications belonging to the authenticated account."""
        with self._transaction() as db:
            actor = self._identity(db, token)
            rows = db.execute(
                "SELECT id, alert_id, message, status, created_at, user_response "
                "FROM hospital_notifications WHERE recipient_id=? ORDER BY created_at DESC LIMIT 50",
                (actor["id"],),
            ).fetchall()
            return [dict(r) for r in rows]

    def acknowledge_notification(self, token: str, notification_id: str, response_choice: str) -> dict[str, Any]:
        """Record an authenticated recipient's confirmation ('confirmed_me' or 'not_me')."""
        if response_choice not in {"confirmed_me", "not_me"}:
            raise ValueError("response_choice must be 'confirmed_me' or 'not_me'.")
        with self._transaction() as db:
            actor = self._identity(db, token)
            changed = db.execute(
                "UPDATE hospital_notifications SET user_response=? WHERE id=? AND recipient_id=?",
                (response_choice, notification_id, actor["id"]),
            ).rowcount
            if not changed:
                raise ValueError("Notification not found for current user.")
            self._audit(
                db,
                actor["id"],
                "notification_acknowledged",
                notification_id=notification_id,
                response_choice=response_choice,
            )
        return {"id": notification_id, "user_response": response_choice}

    # ── SOC Investigation & Audit ──────────────────────────────
    def audit_trail(self, token: str) -> list[dict[str, Any]]:
        with self._transaction() as db:
            self._admin(db, token)
            return [
                dict(r)
                for r in db.execute(
                    "SELECT * FROM hospital_audit ORDER BY timestamp DESC, id DESC LIMIT 500"
                )
            ]

    def security_events(self, token: str) -> list[dict[str, Any]]:
        with self._transaction() as db:
            self._admin(db, token)
            return [
                {"alert": json.loads(r["alert_json"]), "delivered": bool(r["delivered"])}
                for r in db.execute("SELECT * FROM hospital_outbox ORDER BY rowid DESC LIMIT 500")
            ]

    def investigate(
        self,
        token: str,
        alert_id: str,
        *,
        recall_budget: str | None = None,
        include_reflection: bool = False,
        auto_triage: bool = False,
    ) -> dict[str, Any]:
        with self._transaction() as db:
            admin = self._admin(db, token)
            if not db.execute("SELECT 1 FROM hospital_outbox WHERE id=?", (alert_id,)).fetchone():
                raise ValueError("Hospital event not found.")
            actor_id = admin["id"]
        if self.soc is None:
            raise RuntimeError("SOC service not configured.")
        delivery = self.flush_security_events()
        if delivery["error"]:
            raise RuntimeError("Security event delivery failed; retry before investigation.")
        result = self.soc.investigate_alert(
            alert_id,
            recall_budget=recall_budget,
            include_reflection=include_reflection,
            auto_triage=auto_triage,
        )
        with self._transaction() as db:
            self._audit(
                db,
                actor_id,
                "investigation_triaged_skip" if result.get("skipped") else "investigation_requested",
                alert_id=alert_id,
                recall_budget=recall_budget or "default",
                auto_triage=auto_triage,
            )
        return result

    def triage_pending_events(self, token: str, *, max_events: int = 25) -> dict[str, Any]:
        """Batch-triage recent hospital events: skip benign routine events, investigate only rule-triggered ones."""
        with self._transaction() as db:
            admin = self._admin(db, token)
            rows = db.execute(
                "SELECT id FROM hospital_outbox ORDER BY rowid DESC LIMIT ?",
                (max(1, min(int(max_events), 100)),),
            ).fetchall()
            actor_id = admin["id"]
        if self.soc is None:
            raise RuntimeError("SOC service not configured.")
        self.flush_security_events()
        investigated_ids: list[str] = []
        skipped_ids: list[str] = []
        for row in rows:
            aid = row["id"]
            if self.soc.get_dual_investigation(aid) is not None:
                continue
            res = self.soc.investigate_alert(aid, include_reflection=False, auto_triage=True)
            if res.get("skipped"):
                skipped_ids.append(aid)
            else:
                investigated_ids.append(aid)
        with self._transaction() as db:
            self._audit(
                db,
                actor_id,
                "batch_triage_completed",
                investigated=len(investigated_ids),
                skipped=len(skipped_ids),
            )
        return {
            "investigated_count": len(investigated_ids),
            "skipped_benign_count": len(skipped_ids),
            "investigated_alert_ids": investigated_ids,
            "skipped_alert_ids": skipped_ids,
        }

    def submit_verdict(self, token: str, alert_id: str, verdict: str, note: str) -> dict[str, Any]:
        with self._transaction() as db:
            admin = self._admin(db, token)
            if not db.execute("SELECT 1 FROM hospital_outbox WHERE id=?", (alert_id,)).fetchone():
                raise ValueError("Hospital event not found.")
            actor_id = admin["id"]
        if self.soc is None:
            raise RuntimeError("SOC service not configured.")
        result = self.soc.submit_analyst_verdict(alert_id, verdict, note=note, analyst_id=actor_id)
        with self._transaction() as db:
            self._audit(db, actor_id, "analyst_verdict", alert_id=alert_id, verdict=verdict)
        return result

    def response_status(self, token: str) -> dict[str, Any]:
        with self._transaction() as db:
            self._admin(db, token)
            return {
                "actions": [
                    dict(r) for r in db.execute("SELECT * FROM hospital_actions ORDER BY rowid DESC LIMIT 500")
                ],
                "notifications": [
                    dict(r) for r in db.execute("SELECT * FROM hospital_notifications ORDER BY rowid DESC LIMIT 500")
                ],
            }

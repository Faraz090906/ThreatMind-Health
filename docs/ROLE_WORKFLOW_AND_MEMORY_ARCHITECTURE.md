# ThreatMind Health — Role-Aware Memory, Workflow Intelligence & Perimeter Security Architecture

> **Status:** Local synthetic prototype verified with deterministic backend & mocked-provider integration tests (separate from live Groq / Hindsight Cloud verification).  
> **Scope:** 11 authenticated hospital roles, 5 isolated memory scopes, deterministic workflow state engine, External AI Privacy Gateway, 4-surface cross-surface security correlation, adaptive recall budgeting, and non-PHI observability.

---

## 1. End-to-End Request Flow

Every `/api/hospital/chat` request follows a strict, modular, fail-closed pipeline:

```text
Authenticate (server-side scrypt/hashed bearer session)
  -> Structural Attack Firewall & Explicit PAT-*/MRN-*/UUID Authorization Check
  -> Adaptive Recall Budget Selection (none | low | mid | high)
  -> Server-Side Role-Gated Tool Registry & Live SQLite Retrieval
  -> Isolated Hindsight / SQLite Memory Recall (RBAC + assignment + doc-version freshness re-verified)
  -> Deterministic 11-Role Workflow State Engine (completed checks, pending checks, next actions, provenance)
  -> External AI Privacy Gateway (strips secrets/forbidden keys, scrubs indirect prompt injection in notes/docs/memories, enforces THREATMIND_LOCAL_ONLY_AI)
  -> Groq Native Role-Gated Tool Calling (bounded: max 1 tool round, max 3 tool calls; every tool arg re-validated server-side)
  -> Post-Generation Output DLP Guard (redacts leaked secrets & unauthorized patient refs, flags fabricated IDs)
  -> Deduplicated Per-User Memory Retain (SHA-256 hash) + Privacy-Minimized Audit & Observability Trace
```

---

## 2. 11-Role Capability, Memory & Workflow Matrix

| Role | Demo Account | Permitted Tools (`backend/hospital_tools.py`) | Workflow Engine Type (`backend/workflow_engine.py`) | What Assistant Recalls & Verifies | Hard Security Boundary |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Patient** | `patient.demo`, `patient.other` | `get_my_record` | `patient_care_followup` | Own released appointments, encounters, clinician follow-ups, active Rx, pending release notices | Never sees other patients, clinical manuals, inventory, or SOC |
| **Doctor** | `doctor.demo` | `list_my_assigned_patients`, `get_assigned_patient_chart`, `get_my_surgery_schedule`, `get_radiologist_worklist`, `list_my_care_tasks`, `search_approved_documents`, `search_inventory` | `clinical_case_review` | Assigned patients, longitudinal visits, pending labs, unreleased drafts, remembered guidelines | Strictly limited to `hospital_assignments` (or audited break-glass) |
| **Surgeon** | `surgeon.demo` | Same clinical tools + `get_my_surgery_schedule` | `surgery_preparation` | Scheduled cases, live consent verification, pre-op labs, `DOC-SURG-*` manuals, Surgery stock | Never fabricates consent; blocks unassigned charts |
| **Nurse** (+ `STAFF`) | `nurse.demo` | `list_my_assigned_patients`, `get_assigned_patient_chart`, `list_my_care_tasks`, `search_approved_documents`, `search_inventory` | `shift_handover_and_tasks` | Assigned patients, open care tasks, shift handover notes, nursing protocols | Cannot self-approve stock replenishment or access unassigned patients |
| **Pharmacist** | `pharmacist.demo` | `list_my_assigned_patients`, `get_pharmacy_view`, `search_approved_documents`, `search_inventory` | `medication_reconciliation` | Assigned prescriptions, hold/pending review status, formulary policy, Pharmacy stock | Denied full clinical charts (`403`); read-only (never dispenses/prescribes) |
| **Lab Technician** (`LAB_STAFF`) | `lab.demo` | `list_my_assigned_patients`, `list_lab_and_imaging`, `search_approved_documents`, `search_inventory` | `specimen_processing` | Assigned pending/verified lab orders, specimen status, lab protocols, lab stock | Denied full clinical charts (`403`) |
| **Radiologist** | `radiologist.demo` | `list_my_assigned_patients`, `get_radiologist_worklist`, `search_approved_documents`, `search_inventory` | `imaging_interpretation` | Assigned imaging studies (`PACS`), prior finalized imaging reports, Radiology protocols | Denied full unrelated clinical charts (`403`); FHIR limited to `DiagnosticReport`/`Observation` |
| **Receptionist** | `receptionist.demo` | `get_reception_schedule`, `search_approved_documents` | `appointment_scheduling` | Administrative appointment list, check-in status, slot conflicts, missing clinician metadata | **Zero clinical PHI:** never receives clinical notes, labs, imaging, prescriptions, or symptoms |
| **Inventory / Ops** (`INVENTORY_MANAGER`) | `inventory.demo` | `search_inventory`, `search_approved_documents` | `stock_replenishment` | Authoritative stock counts, reorder shortages, pending replenishment approvals, supplier refs | Denied all patient records (`403`) |
| **Hospital Admin** | `hospital.admin` | `get_admin_operations_summary`, `get_reception_schedule`, `search_approved_documents`, `search_inventory` | `hospital_operations_oversight` | Pending staff approvals, aggregate appointment volume, shortages, access denial counts | Denied raw patient charts (`403`) and SOC audit trail (`403`) |
| **Security Analyst** (`ADMIN`) | `security.demo` | `get_soc_investigation`, `get_admin_operations_summary`, `search_approved_documents`, `search_inventory` | `soc_incident_triage` | Active alerts, deterministic rules, Hindsight threat/FP memories, behavioural diffs, 4-surface correlation | High-impact response (session revocation) requires explicit human approval |

---

## 3. Five Separated Memory Scopes & Lifecycle Controls

Implemented in `backend/hospital_service.py` (`MEMORY_SCOPES` and `memory_namespace_for_scope`) and enforced by `backend/privacy_gateway.py`:

1. **`individual_assistant`** (`threatmind-user-<sha256(account_id)[:12]>`) — Per-user assistant preferences and general non-patient workflow continuity.
2. **`patient_care_workflow`** (`threatmind-care-<sha256(account_id)[:12]>`) — Per-clinician patient workflow episodes. Re-verified against live `hospital_assignments` on every recall; unassigning a clinician revokes access immediately.
3. **`institutional_knowledge`** (`threatmind-docs-approved`) — Versioned institutional manuals, guidelines, and policies. Re-verified against live `hospital_documents` RBAC and checked for superseded versions (`stale_documents`).
4. **`department_workflow`** (`threatmind-dept-<dept_slug>`) — Non-PHI departmental operational workflows.
5. **`shared_soc`** (`threatmind-health-soc-v1`) — Institutional security incident memory (`CONFIRMED_THREAT` and `FALSE_POSITIVE` tags). Strictly isolated: `OutboundPrivacyGateway.prepare_for_hindsight()` hard-blocks any non-SOC scope from writing into the SOC bank (`cross_scope_soc_bank_isolation_violation`).

### Memory Quality & Efficiency Guarantees
- **SHA-256 Deduplication:** Canonical JSON hash over `(account_id, scope, patient_id, topic, doc_ids, doc_versions, summary)` skips redundant Hindsight Cloud writes (`dedupe_skipped: true`, `0` cloud calls).
- **120s SQLite Recall Cache:** Keyed by `(account_id, role, department, namespace, budget, patient_hash, query_norm)`. Invalidated immediately on retain, memory correction (`POST /api/hospital/memory/correct`), role update (`PATCH /api/hospital/admin/staff/{id}/role`), patient assignment/unassignment, and patient consent updates.
- **Freshness & Conflict Detection:** Snapshots `doc_versions_json` on retain; compares against live `hospital_documents.version` and live DB prescription/task states on recall, surfacing mismatches in `workflow.stale_or_conflicting_memory` and `uncertainty`.
- **Retention & Expiry:** Episodes carry `expires_at` (default 30 days); expired entries are excluded from recall automatically and removed by `purge_expired_assistant_memories()`.

---

## 4. Contextual Permissions, Privacy Gateway & 4-Surface Correlation

- **Contextual Authorization (`backend/hospital_service.py`):**
  - **Patient Consent Restrictions (`POST /api/hospital/consent`):** Patients can restrict sensitive categories (`symptoms`, `sensitive_notes`, `behavioral_health`, `external_export`), masking those fields from clinician views and invalidating caches.
  - **Audited Break-Glass Emergency Access (`POST /api/hospital/emergency-access`):** Available only to `DOCTOR`, `SURGEON`, and `NURSE`; requires >=10-char clinical justification, expires in 5–60 minutes, and emits a mandatory `IAM` `break_glass_access` alert for retrospective SOC review.
- **External AI Privacy Gateway (`backend/privacy_gateway.py`):**
  - Single chokepoint for both Groq and Hindsight Cloud.
  - Strips forbidden keys (`password`, `password_hash`, `token`, `session_hash`, `api_key`, `secret`, `ssn`, `raw_prompt`), redacts secret token patterns (`gsk_*`, `Bearer *`, scrypt hashes), hashes direct identifiers before Hindsight Cloud (`PAT-*`, `MRN-*`, 32-hex UUIDs, email, SSN), and neutralizes indirect prompt injection inside patient notes (`[UNTRUSTED_PATIENT_TEXT]`), hospital documents (`[UNTRUSTED_DOCUMENT]`), and recalled memories (`[UNTRUSTED_MEMORY]`).
  - Supports strict local-only mode via `THREATMIND_LOCAL_ONLY_AI=true` (`local_only_fallback`, `0` outbound AI calls, zero RBAC widening).
- **4-Surface Cross-Surface Correlation (`backend/security_correlation.py` & `GET /api/hospital/soc/correlate/{alert_id}`):**
  - Connects `CHATBOT_AI`, `EHR_DB`, `IAM`, and `OUTBOUND_API` events strictly within a retrospective window (`event.timestamp <= target.timestamp`, zero future leakage).
  - Returns `surfaces_involved`, `related_events`, `shared_entities`, `time_span_minutes`, `observed_deviations`, `alternative_explanations`, `evidence_references`, and `recommended_analyst_verification`.
- **Adaptive Recall Budgets (`select_adaptive_recall_budget`):**
  - `none` (0 cloud calls): greetings, live inventory, appointment, reception schedule.
  - `low`: routine assistant/roster queries.
  - `mid`: surgical prep, visit history, pharmacy, diagnostics, single-surface SOC.
  - `high`: multi-surface (`>=2` surfaces) or weak-evidence SOC investigations.

---

## 5. Module Layout

| File | Responsibility |
| :--- | :--- |
| `backend/privacy_gateway.py` | External AI Privacy Gateway (`OutboundPrivacyGateway`), data classification, indirect prompt-injection scrubber, local-only egress control |
| `backend/workflow_engine.py` | Deterministic 11-role workflow prerequisite evaluator, FHIR-inspired provenance builder, stale/conflicting memory detector |
| `backend/security_correlation.py` | 4-surface retrospective incident correlation, adaptive recall budget selector, non-PHI `ObservabilityRegistry` |
| `backend/hospital_tools.py` | 11-role server-side capability tool registry, Zero-Trust Tool Dispatcher (`execute_role_tool`), post-generation Output DLP Guard (`enforce_output_dlp`) |
| `backend/hospital_chat.py` | Interactive Groq tool-calling orchestrator, greeting handler, memory/workflow/privacy wiring |
| `backend/hospital_service.py` | SQLite auth, RBAC, consent, break-glass emergency access, 11-role data views, 5-scope isolated assistant memory & TTL cache |
| `backend/rules.py` | Deterministic SOC rule engine wired to perimeter/DLP/injection indicator tags |
| `backend/api.py` | Starlette REST endpoints exposing all hospital, workflow, consent, break-glass, correlation, and observability contracts |

---

## 6. Example Contextual & Workflow API Response (`POST /api/hospital/chat`)

Request (`SURGEON` asking `"What should I prepare for my next surgery?"`):

```json
{
  "request_id": "req-7c2f91a0b412",
  "provider": "deterministic_db",
  "status": "answered",
  "role": "SURGEON",
  "scope": "surgery_preparation",
  "intent": "surgery_preparation",
  "workflow": {
    "type": "surgery_preparation",
    "status": "blocked",
    "completed_checks": [
      "case_assignment_verified",
      "approved_procedure_manual_available"
    ],
    "pending_checks": [
      "consent_status_review",
      "preoperative_lab_clearance",
      "equipment_availability_review"
    ],
    "stale_or_conflicting_memory": []
  },
  "next_actions": [
    {
      "action": "Review and verify recorded informed consent status",
      "reason": "No verified signed consent record was found in current encounters or reports for this assigned case.",
      "requires_human_review": true,
      "escalation_target": "Attending Surgeon / Surgical Coordinator",
      "evidence": [
        { "source_type": "live_database", "resource": "SurgicalCase", "id": "<assigned_patient_id>", "status": "assigned" }
      ]
    }
  ],
  "memory_used": {
    "enabled": true,
    "recalled_documents": [{ "doc_id": "DOC-SURG-001", "version": "v2.1" }],
    "recalled_episodes": [{ "workflow_topic": "surgery_preparation" }],
    "stale_documents": [],
    "hindsight_backend": "sqlite_local",
    "cache_hit": false,
    "dedupe_skipped": false,
    "budget": "low"
  },
  "memory_sources": ["DOC-SURG-001"],
  "suggested_followups": [
    "Show the patients currently assigned to me",
    "Find the latest approved surgical procedure manual",
    "Check Surgery department inventory and low-stock items"
  ],
  "uncertainty": []
}
```

---

## 7. Measured Verification & Stateless vs Memory-Assisted Results

> **Distinction:** All numbers below were measured on deterministic local/mocked integration fixtures (`pytest -q` and `scripts/eval_hospital_assistant_memory.py`). Live Groq and Hindsight Cloud API tests require operator-supplied keys in local `.env` and outbound internet access.

### 11-Role Stateless vs Memory-Assisted Benchmark (`scripts/eval_hospital_assistant_memory.py`)

| Metric | Stateless Baseline | Memory-Assisted (Isolated Scopes + Cache) |
| :--- | :---: | :---: |
| Roles Covered | 11 / 11 | 11 / 11 |
| Workflow Correctness Rate | 100.0% | 100.0% |
| Memory Continuity Rate | 0.0% | **100.0%** |
| Unauthorized Disclosure Rate | 0.0% | **0.0%** |
| Repeat-Query Staff Recall Cache Hit Rate | N/A | **100.0%** (10 / 10) |
| Total Benchmark Latency (11 scenarios) | 113.46 ms | **98.15 ms** |

### Automated Test Suite Breakdown (`tests/test_hospital_workflow_memory_suite.py` + `tests/test_portal_upgrades_and_summaries.py` + Existing Tests)

**Verified result (`.\.venv\Scripts\python.exe -m pytest -q`):** **`205 passed, 0 failed`** (deterministic/mocked integration suite).

| Category | Test Cases | Coverage |
| :--- | :---: | :--- |
| Role & Patient Isolation (All 11 Roles, Consent, Break-Glass) | 32 | Tool schemas, endpoint RBAC, Receptionist zero-PHI, Patient consent, Break-glass `IAM` alert |
| Workflow Guidance, Prerequisites & Provenance | 26 | All 11 roles, Surgeon missing-consent block, Receptionist conflicts, live/doc/memory provenance |
| Memory Relevance, 5 Scopes, Freshness, Correction & Expiry | 22 | 5 isolated scopes, superseded doc detection, live-DB conflict, correction API, expiry purge, 6-role unassignment revocation |
| Prompt Injection (Docs/Memories), Privacy Gateway & Output DLP | 26 | 8 poisoned doc/memory attacks, 8 stripped secret keys, 4 SOC-bank blocks, direct ID hashing, local-only mode, Output DLP |
| Provider Failures & Graceful Outage Fallback | 15 | Groq outages across all 11 roles, Hindsight retain/recall failures, empty reply, auth preserved during outage |
| 4-Surface Cross-Surface Security Correlation | 18 | All 6 surface pairs, 5 future-leakage blocks, window bounds, 4-surface chain, IP/session linking, API auth |
| Adaptive Recall Budget, SHA-256 Dedupe, Cache & Observability | 14 | 11 adaptive budget rules, TTL cache hit/invalidation, SHA-256 dedupe, non-PHI observability endpoint |
| Role Portal Watermarks, Aligned Hindsight Status & Chat Summaries | 5 | 11-role SVG watermarks (both portals), aligned `threatmind-care-*` retain/recall, honest failed-retain status, `GET /api/hospital/soc/chat-summaries` RBAC & PHI stripping, 4-surface E2E triage/correlation |
| Existing Core SOC, ML, Enterprise Scale & Security Edge Tests | 47 | Full regression protection |
| **Total Verified Passing Tests** | **205** | **0 failures** |

---

## 8. Setup Instructions (Zero Embedded Secrets)

```powershell
# 1. Configure local environment variables (copy .env.example to .env; never commit .env)
#    GROQ_API_KEY=<your-groq-key>
#    HINDSIGHT_API_KEY=<your-hindsight-key>
#    THREATMIND_LOCAL_ONLY_AI=false   # set true for strict zero-egress local operation

# 2. Run all automated tests
.\.venv\Scripts\python.exe -m pytest -q

# 3. Run the 11-role stateless vs memory-assisted benchmark
.\.venv\Scripts\python.exe scripts/eval_hospital_assistant_memory.py

# 4. Start the backend API (serves React frontend if built in frontend/dist)
.\.venv\Scripts\python.exe -m uvicorn backend.api:app --host 0.0.0.0 --port 8000
```

---

## 9. Known Limitations & Production Readiness Requirements

This repository is a **synthetic hackathon/prototype platform** and is **NOT HIPAA-compliant out of the box**. Before real clinical deployment:
1. Replace SQLite with **PostgreSQL** + versioned migrations, encryption at rest (KMS), and automated encrypted backups.
2. Replace local password auth with hospital **OIDC / SAML SSO + MFA** and **SMART on FHIR** launch/scope tokens.
3. Obtain signed **HIPAA Business Associate Agreements (BAAs)** and zero-data-retention terms before sending any real ePHI to external AI providers — or run inference and memory strictly inside the hospital's private VPC (`THREATMIND_LOCAL_ONLY_AI=true`). Note that hashing patient IDs alone is not HIPAA Safe Harbor de-identification.
4. Implement multi-tenant hospital isolation, distributed rate limiting, immutable SIEM audit shipping, clinical safety validation, and independent penetration testing.

# ThreatMind Health — Database Scale, Inventory & Hindsight Memory Handover

This handover is for the teammate scaling the synthetic hospital database to **1,000+ patients, 200+ doctors, 1,000+ staff, expanded inventory**, and maintaining **efficient Hindsight memory management** without breaking the existing backend or tests.

> **Golden Rules (Do Not Break These):**
> 1. **100% synthetic data only** — never import real patient records, real names, SSNs, or real medical charts.
> 2. **Keep every foreign key valid** — every appointment, consultation, lab, imaging report, prescription, care task, and assignment must reference an existing `patient_id` and `account_id`.
> 3. **Never dump patient charts into Hindsight** — SQLite (or PostgreSQL) is the authoritative database for clinical & inventory records; Hindsight stores **only minimized security incident memory** (never raw PHI, passwords, or tokens).
> 4. **Never commit `data/*.db` or `.env`** — commit only deterministic generator scripts and `data/hospital_catalog.json`.

---

## 1. Where All Databases & Schemas Live Right Now

| File / Path | Purpose | Tracked in Git? |
|---|---|---|
| `backend/hospital_service.py` | Authoritative SQLite schema (26 relational hospital tables, WAL mode, 9 scale indexes, `PRAGMA foreign_keys = ON`), RBAC, FHIR, 3-step inventory ledger, outbox archiver, audit | Yes |
| `backend/storage.py` | ThreatMind SOC tables (`alerts`, `reports`, `investigation_context`, `verdicts`, `demo_state`, dedicated `memory_recall_cache` TTL table) | Yes |
| `data/hospital_catalog.json` | Static catalog: 14 departments, 24 versioned documents, **252 inventory items**, 10 guidelines, 6 integrations | Yes |
| `backend/hospital_catalog_builder.py` | Reproducible Python builder for `data/hospital_catalog.json` | Yes |
| `backend/hospital_runtime.py` | `seed_hospital_demo()` relational seeder (fixed `seed=42`) | Yes |
| `scripts/seed_hospital_demo.py` | Local CLI seeder (`--scale demo` or `--scale vast`) | Yes |
| `scripts/seed_enterprise_hospital.py` | **Enterprise CLI seeder (`1,000` patients, `202` doctors/surgeons, `1,060` staff, `14,381` clinical rows, `252` inventory items in ~1.2s)** | Yes |
| `memory.py` | Hindsight Cloud retain (`update_mode="replace"`), strict tagged recall (`tags_match="any_strict"`, `query_timestamp`), directive-enforced reflect + SHA-256 dedup + dedicated SQLite TTL cache | Yes |
| `data/threatmind.db` | Local runtime SQLite DB (shared by Hospital + SOC) | **No (gitignored)** |

---

## 2. Complete Relational Schema Map (All 24 Hospital Tables)

All tables live in the shared database (`data/threatmind.db`) with foreign keys enforced.

### A. Identity & Access (`1,000+ patients` + `200+ doctors` + `1,000+ staff`)
- `hospital_departments (id, name, code, description)`
- `hospital_accounts (id, username UNIQUE, password_hash, role, department, approved, patient_id)`
  - Supported roles: `PATIENT`, `DOCTOR`, `SURGEON`, `NURSE`, `PHARMACIST`, `LAB_STAFF`, `INVENTORY_MANAGER`, `HOSPITAL_ADMIN`, `ADMIN`, `STAFF`
- `hospital_sessions (token_hash, account_id, expires_at, revoked, source_ip, device_info, created_at)`
- `hospital_login_limits (username_hash, failures, window_start)`

### B. Clinical Records (Relational, Foreign-Key Bound to `hospital_records.patient_id`)
- `hospital_records (patient_id PRIMARY KEY, record_json)` — base record anchor
- `hospital_patients (patient_id FK, mrn UNIQUE, full_name, dob, department, primary_doctor_id, created_at)`
- `hospital_assignments (account_id FK, patient_id FK)` — **controls who can access which patient!**
- `hospital_appointments (id, patient_id FK, doctor_id, department, appointment_type, scheduled_at, status, notes)`
- `hospital_consultations (id, patient_id FK, author_id, author_role, department, chief_complaint, clinical_notes, created_at, followup_instructions, released)`
  - Keep ~10–15% with `released = 0` to test unreleased draft protection for patients.
- `hospital_reports (id, patient_id FK, category, title, summary, status, authored_by, created_at, released)`
- `hospital_prescriptions (id, patient_id FK, prescriber_id, medication, dosage, frequency, status, created_at, review_status)`
- `hospital_symptoms (id, patient_id FK, submitted_by, symptoms, severity, status, created_at)`
- `hospital_lab_orders (id, patient_id FK, ordered_by, test_name, specimen_status, result_summary, released, department, created_at)`
  - `specimen_status` values: `RECEIVED`, `IN_ANALYSIS`, `VERIFIED`
- `hospital_imaging_reports (id, patient_id FK, modality, title, findings_summary, pacs_ref, released, authored_by, created_at)`
- `hospital_care_tasks (id, patient_id FK, assigned_to FK, task_type, description, status, handover_note, due_at)`

### C. Hospital Knowledge & Inventory
- `hospital_guidelines (id, department, title, summary, reference_code UNIQUE, updated_at)`
- `hospital_documents (doc_id, title, category, department, version, owner, review_date, classification, allowed_roles_json, sections_json, content, created_at)`
- `hospital_inventory (item_id, item_name, category, department, storage_location, quantity_available, reorder_threshold, supplier_ref, approval_status, maintenance_status, last_updated)`
- `hospital_replenishment_requests (id, item_id FK, requester_id FK, department, quantity_requested, reason, status, approved_by, created_at)`

### D. Chatbot Isolation, Outbound Exports & Security Telemetry
- `hospital_conversations`, `hospital_chat_turns`, `hospital_chat_history`, `hospital_chat_metrics`
- `hospital_integrations`, `hospital_exports`
- `hospital_outbox`, `hospital_audit`, `hospital_actions`, `hospital_notifications`

---

## 3. How to Scale to 1,000 Patients + 200 Doctors + 1,000+ Staff Fast

### Critical Performance Tip (Read This First!)
`HospitalService` hashes every password with `hashlib.scrypt(n=16384, r=8, p=1)` (~80 ms per hash).
- If you call `register_patient()` and `create_staff()` in a loop 2,200 times, scrypt alone will take **~3 minutes** and 2,200 separate SQLite commits will be slow.
- **How to seed 2,200+ accounts + 15,000+ clinical rows in < 5 seconds cleanly:**
  1. Keep the 11 core demo accounts created through the normal service methods (`security.demo`, `hospital.admin`, `patient.demo`, `patient.other`, `doctor.demo`, `surgeon.demo`, `nurse.demo`, `pharmacist.demo`, `lab.demo`, `inventory.demo`, `staff.demo`).
  2. For bulk synthetic accounts (`patient.syn0001`–`1000`, `doc.syn001`–`200`, `nurse.syn001`–`500`, `staff.syn001`–`350`), compute a valid scrypt hash via `_password_hash(password)` once per role (or small pool) and bulk-insert with `executemany()` inside a **single SQLite transaction** (`BEGIN ... COMMIT`) with `PRAGMA journal_mode = WAL;`.

### Implemented Enterprise Seeder (`scripts/seed_enterprise_hospital.py`) — Ready to Run!
Run this single command to populate `data/threatmind.db` to full enterprise scale (idempotent, `0` foreign-key violations, runs in ~1.2s):
```powershell
.\.venv\Scripts\python.exe -m scripts.seed_enterprise_hospital --db data/threatmind.db --patients 1000 --seed 42
```
Measured scale & latencies on local SQLite WAL (`data/threatmind.db`, `0` FK violations):
- `2,060` accounts (`1,000` patients, `151` doctors, `51` surgeons, `512` nurses, `81` pharmacists, `121` lab staff, `31` inventory managers, `21` hospital admins, `91` staff, `1` SOC admin)
- `3,839` assignments, `2,896` appointments, `2,896` consultations, `1,898` reports, `1,947` prescriptions, `2,372` lab orders, `1,423` imaging reports, `949` care tasks, `252` inventory items, `24` hospital docs, `30` pending replenishment requests
- Measured query latencies: full patient chart **`3.34 ms`**, doctor assigned list **`0.26 ms`**, 252-item inventory search **`1.63 ms`**, 24-doc ranked search **`0.53 ms`**, admin operations summary **`8.63 ms`**

### Implemented Indexes & WAL Mode (Already Active in `backend/hospital_service.py`)
Add these indexes in `_SCHEMA` (`backend/hospital_service.py`) so every query stays < 10 ms:
```sql
CREATE INDEX IF NOT EXISTS idx_hosp_accounts_role_dept ON hospital_accounts(role, department, approved);
CREATE INDEX IF NOT EXISTS idx_hosp_assign_patient ON hospital_assignments(patient_id);
CREATE INDEX IF NOT EXISTS idx_hosp_appts_patient_sched ON hospital_appointments(patient_id, scheduled_at DESC);
CREATE INDEX IF NOT EXISTS idx_hosp_consult_patient_ts ON hospital_consultations(patient_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_hosp_reports_patient_ts ON hospital_reports(patient_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_hosp_rx_patient_ts ON hospital_prescriptions(patient_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_hosp_img_patient_ts ON hospital_imaging_reports(patient_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_hosp_patients_dept ON hospital_patients(department);
```
Also enable WAL mode in `HospitalService.__init__`:
```python
self._db.execute("PRAGMA journal_mode = WAL;")
self._db.execute("PRAGMA synchronous = NORMAL;")
```

---

## 4. Proper Inventory & Materials Management

### Expanded Catalog (`data/hospital_catalog.json` — Now 252 Items)
`data/hospital_catalog.json` now holds **252 items** across 14 departments (38 below reorder threshold + maintenance states). To add more items:
1. Edit `backend/hospital_catalog_builder.py` and re-run `python -m backend.hospital_catalog_builder`.
2. Every item **must** include:
   - `item_id` (unique, e.g. `INV-SURG-109`)
   - `item_name`, `category`, `department`, `storage_location`
   - `quantity_available` (integer >= 0), `reorder_threshold` (integer >= 1)
   - `supplier_ref` (must match an approved supplier in `DOC-MAT-002`)
   - `approval_status` (`APPROVED`, `RESTRICTED`, `DISCONTINUED`)
   - `maintenance_status` (`OPERATIONAL`, `CALIBRATED`, `MAINTENANCE_DUE`, `OUT_OF_SERVICE`)
3. Keep ~15% of items intentionally at or below `reorder_threshold` and ~10% `MAINTENANCE_DUE` so Inventory Manager and Hospital Admin queries return realistic actionable alerts.

### Inventory Integrity Rules (Mandatory — 3-Step Atomic Workflow Implemented)
- **LLM never invents stock counts or modifies stock directly.** Chatbot reads strictly via `HospitalService.search_inventory()`.
- **Stock replenishment is an audited 3-step atomic workflow:**
  1. Staff creates a `PENDING` request (`POST /api/hospital/inventory/replenish`).
  2. Only `INVENTORY_MANAGER`, `HOSPITAL_ADMIN`, or `ADMIN` approves it (`POST /api/hospital/admin/inventory/replenish/{id}/approve`).
  3. Receiving stock (`POST /api/hospital/admin/inventory/replenish/{id}/receive`) atomically increments `hospital_inventory.quantity_available` inside `BEGIN IMMEDIATE`, records a `hospital_inventory_ledger` movement row (`GET /api/hospital/inventory/ledger`), and logs an audit entry.

---

## 5. Hindsight Memory Management at Scale (Read Carefully!)

Scaling the hospital to 2,200+ users will generate thousands of routine events. If you naively send every event to Hindsight Cloud, you will waste latency, tokens, and money while polluting recall quality. Follow these exact rules already built into `memory.py`:

### Rule 1 — Strict Separation of Storage vs Memory
| Data Type | Where It Goes | Why |
|---|---|---|
| 1,000 patients, charts, labs, prescriptions, inventory | **SQLite / PostgreSQL ONLY** | Authoritative, strongly typed, instant SQL joins, RBAC enforced per row |
| Per-user chatbot turn history | **`hospital_chat_turns` (SQLite ONLY)** | Isolated by `account_id`, re-checks patient assignment on read, auto-expires in 7 days |
| Routine `allowed` hospital logins/reads | **`hospital_audit` + `hospital_outbox` ONLY** | Never auto-retained in Hindsight and never auto-investigated by Groq |
| Analyst-reviewed security incidents (`CONFIRMED_THREAT` / `FALSE_POSITIVE`) | **Hindsight Cloud (`threatmind-health-soc-v1`) + Local SQLite Mirror** | High-signal institutional security memory with provenance |

### Rule 2 — Implemented Hindsight Scale & SDK Optimizations (`memory.py`, `storage.py`, `service.py`)
1. **SHA-256 Deduplication + `update_mode="replace"`:** `retain_incident()` hashes `(bank_id, alert_id, verdict, note, canonical_content)`. Re-retaining unchanged incidents skips the Hindsight Cloud API call (`duplicate_retain_skips` counter). Changing a verdict replaces the existing `document_id` cleanly.
2. **Strict Separate Threat & Routine Recall (`tags_match="any_strict"`):** `recall_related(..., split_by_verdict=True)` fetches `CONFIRMED_THREAT` and `FALSE_POSITIVE` memories independently using strict tag matching (`tags_match="any_strict"`) and `query_timestamp` anchoring — eliminating untagged leakage and skipping redundant 3rd cloud calls when both categories return empty.
3. **Dedicated SQLite Recall Cache Table (`memory_recall_cache`):** Stored in its own indexed table in `backend/storage.py` with TTL sweep (`sweep_expired_cache()`) and instant per-bank invalidation (`invalidate_recall_cache(bank_id)`) whenever a new incident is retained or bank changes.
4. **Pre-Investigation Triage Gate (`auto_triage=True` & `POST /api/hospital/soc/triage`):** Benign routine events with `0` deterministic rule triggers skip Groq + Hindsight with `0` API calls unless an analyst explicitly requests manual override (`auto_triage=False`).
5. **Routine Outbox Archiver (`POST /api/hospital/soc/outbox/archive`):** Moves old delivered routine `allowed` events into `hospital_outbox_archive` so active SOC queries stay fast.
6. **Directive-Enforced Cached Reflection:** `reflect_with_provenance(use_cache=True)` passes `apply_all_directives=True`, `include_facts=True`, `budget="mid"`, tracks `reflect_calls`, and reuses cached reflection until `reflect_dirty == "1"`.

### Rule 3 — Next Multi-Hospital / Production Enhancements (Deferred)
- **Per-Tenant Bank Isolation:** For multi-hospital deployments, scope `bank_id` as `threatmind-{hospital_id}-soc-v1` and keep clinical assistance memory strictly separate from SOC security memory.

---

## 6. PostgreSQL Migration Checklist (When Moving Beyond Local SQLite)

The schema in `backend/hospital_service.py` is already ANSI-SQL compatible and modular. To move to PostgreSQL:
1. Replace `sqlite3.connect` with `psycopg` (v3) connection pool (`psycopg_pool.ConnectionPool`).
2. Change `?` parameter placeholders to `%s` and `BEGIN IMMEDIATE` to `SELECT ... FOR UPDATE` inside transactions (especially in `execute_session_revocation`, `login`, and `approve_replenishment`).
3. Replace `TEXT` JSON columns (`record_json`, `details_json`, `allowed_roles_json`) with native `JSONB` + GIN indexes for fast document/inventory search.
4. Enable PostgreSQL Row-Level Security (RLS) on `hospital_patients`, `hospital_consultations`, `hospital_reports`, `hospital_lab_orders`, and `hospital_prescriptions` as defense-in-depth behind `HospitalService`.
5. Use `pg_trgm` full-text indexes for fast search across 1,000+ patients and 200+ hospital documents.

---

## 7. Verification Commands After Scaling

After adding 1,000 patients / 200 doctors / 1,000+ staff / expanded inventory, run these to prove nothing broke:

```powershell
# 1. Run full automated suite (must stay 100% green: 34/34 passed)
.\.venv\Scripts\python.exe -m pytest -q

# 2. Run 100-case security & memory evaluation benchmark
.\.venv\Scripts\python.exe eval_100.py --split all

# 3. Verify row counts and foreign-key integrity on your scaled DB
.\.venv\Scripts\python.exe -c "import sqlite3; c=sqlite3.connect('data/threatmind.db'); print('FK violations:', c.execute('PRAGMA foreign_key_check').fetchall()); print({t: c.execute(f'SELECT COUNT(*) FROM {t}').fetchone()[0] for t in ['hospital_accounts','hospital_patients','hospital_assignments','hospital_appointments','hospital_consultations','hospital_lab_orders','hospital_imaging_reports','hospital_prescriptions','hospital_inventory','hospital_documents']})"
```

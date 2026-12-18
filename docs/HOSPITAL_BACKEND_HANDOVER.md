# ThreatMind Health — Backend, Database & API Handover

Synthetic hospital backend + integrated ThreatMind SOC (Hindsight persistent memory + Groq dual-mode investigator). All identities, patients, records, and endpoints in this prototype are **100% synthetic**.

---

## 1. Architecture

```mermaid
flowchart LR
    UI["Frontend (Hospital Portal & SOC)"] --> API["Starlette ASGI API (backend/api.py)"]
    API --> AUTH["HospitalService: Auth, RBAC & Ownership (backend/hospital_service.py)"]
    API --> CHAT["Controlled Chatbot (backend/hospital_chat.py)"]
    CHAT --> AUTH
    CHAT --> GROQ["Groq Inference (opt-in synthetic only)"]
    AUTH --> DB[("Shared SQLite DB: data/threatmind.db\nRelational Hospital + SOC Tables")]
    AUTH --> OUTBOX["Durable Outbox (retryable, deduped)"]
    OUTBOX --> SOC["ThreatMindService (backend/service.py)"]
    SOC --> RULES["Deterministic Rules (backend/rules.py)"]
    SOC --> HS["Hindsight Memory (memory.py)\nRetain / Split Recall / Reflect / Cache"]
    SOC --> AGENT["Groq Dual Investigator (agent.py)\nStateless vs Memory-Assisted"]
    SOC --> RESP["Human-Approved Response\nRequest -> Approve -> Execute -> Verify -> Audit"]
```

---

## 2. Setup & Startup (Windows PowerShell & WSL)

### Prerequisites
- Python 3.10+ (tested on Python 3.13.1 in `.venv`)
- Never commit `.env` or API keys to Git. Copy `.env.example` to `.env` locally or export env vars per session.

### Windows PowerShell
```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
# One-time local synthetic database seed (prompts for 12+ char password):
.\.venv\Scripts\python.exe -m scripts.seed_hospital_demo --db data/threatmind.db --seed 42
# Optional larger dataset:
# .\.venv\Scripts\python.exe -m scripts.seed_hospital_demo --db data/threatmind.db --seed 42 --extra-patients 20
# Start ASGI Backend API (serves /api/* and built frontend/dist if present):
.\.venv\Scripts\python.exe -m uvicorn backend.api:app --host 127.0.0.1 --port 8000
```

### WSL / Linux
```bash
python3 -m venv .venv_linux
source .venv_linux/bin/activate
pip install -r requirements.txt
python3 -m scripts.seed_hospital_demo --db data/threatmind.db --seed 42
uvicorn backend.api:app --host 127.0.0.1 --port 8000
```

### Seeded Synthetic Accounts (All 9 Roles)
`security.demo` (`ADMIN` / SOC Analyst), `hospital.admin` (`HOSPITAL_ADMIN`), `patient.demo` (`PATIENT`), `patient.other` (`PATIENT`), `doctor.demo` (`DOCTOR`, Radiology), `surgeon.demo` (`SURGEON`, Surgery), `nurse.demo` (`NURSE`, Radiology), `pharmacist.demo` (`PHARMACIST`, Pharmacy), `lab.demo` (`LAB_STAFF`, Laboratory), `inventory.demo` (`INVENTORY_MANAGER`, Materials Management), `staff.demo` (`STAFF`), plus `pending.nurse` (unapproved).

---

## 3. HTTP API Reference (`backend/api.py`)

All protected endpoints require `Authorization: Bearer <token>`. Client-supplied roles are never trusted. Setup/bootstrap is local CLI only (`scripts/seed_hospital_demo.py`) and is never exposed over HTTP.

### Error Codes
- `400`: Invalid JSON or Pydantic validation error
- `401`: Missing, invalid, expired, or revoked session token
- `403`: Authenticated user lacks role/ownership/assignment permission
- `404`: Alert or resource not found
- `503`: External provider (Groq/SOC) unavailable

### Hospital Endpoints
| Surface | Method & Path | Access | Purpose |
|---|---|---|---|
| Auth | `POST /api/hospital/auth/register` | Public | Register new synthetic patient with empty record |
| Auth | `POST /api/hospital/auth/login` | Public | Authenticate (scrypt + 5-fail/15m throttle) |
| Auth | `POST /api/hospital/auth/logout` | Any auth | Revoke current session |
| Auth | `GET /api/hospital/auth/me` | Any auth | Current verified identity & role |
| EHR/FHIR | `GET /api/hospital/patients?q=` | Patient/Staff | Search permitted patients only |
| EHR/FHIR | `GET /api/hospital/patients/{patient_id}` | Owner/Assigned | Full synthetic relational chart (`EHR_DB` event) |
| EHR/FHIR | `GET /api/hospital/fhir/{Patient\|Appointment\|Encounter\|Observation\|DiagnosticReport\|MedicationRequest}/{patient_id}` | Role/Owner/Assigned | 6 documented FHIR R4-style synthetic resources (`EHR_DB` event) |
| EHR/FHIR | `POST /api/hospital/symptoms` | Patient | Submit own symptoms |
| EHR/FHIR | `POST /api/hospital/patients/{patient_id}/consultations` | Assigned Doctor/Surgeon/Nurse | Record consultation note + follow-up instructions + `released` flag |
| Docs | `GET /api/hospital/guidelines?department=` | Staff/Admin | View clinical guidelines |
| Docs | `GET /api/hospital/documents?q=&category=&department=` | Role-classified | Search approved versioned manuals, protocols, formulary, anonymized cases |
| Docs | `GET /api/hospital/documents/{doc_id}` | Role-classified | Fetch single approved document (denials emit `EHR_DB` alert) |
| Inventory | `GET /api/hospital/inventory?q=&department=&low_stock=` | Staff/Admin | Authoritative synthetic equipment & materials stock (never LLM-invented) |
| Inventory | `POST /api/hospital/inventory/replenish` | Staff/Admin | Submit `PENDING` replenishment request |
| Inventory | `POST /api/hospital/admin/inventory/replenish/{request_id}/approve` | Inventory Mgr / Hospital Admin | Approve replenishment request |
| Specialty | `GET /api/hospital/care-tasks` | Nurse/Doctor/Surgeon | Authorized care tasks & shift handovers |
| Specialty | `GET /api/hospital/pharmacy` | Pharmacist/Doctor/Surgeon | Least-privilege prescriptions, review status & pharmacy stock |
| Specialty | `GET /api/hospital/diagnostics` | Lab Staff/Clinicians/Patient | Lab orders, specimen status & imaging reports |
| Ops Admin | `GET /api/hospital/admin/operations` | Hospital Admin / Admin | Pending approvals, staffing, appointment volume, shortages (zero PHI) |
| Chatbot | `POST /api/hospital/chat` | Any auth | Role-aware, source-grounded Groq / deterministic-first assistant (`CHATBOT_AI` event) |
| Chatbot | `GET /api/hospital/chat/capabilities` | Any auth | Server-verified chatbot scopes and accessible patients for caller |
| Chatbot | `GET /api/hospital/chat/conversations` | Any auth | Isolated active user conversations (re-checks patient assignment) |
| Chatbot | `GET /api/hospital/chat/history` | Any auth | Per-user isolated turn metadata & private conversation turns |
| Chatbot | `DELETE /api/hospital/chat/history` | Any auth | Clear caller's own isolated conversation turns |
| Metrics | `GET /api/hospital/soc/chat-metrics` | Hospital Admin / Admin | Latency, DB queries, Groq/Hindsight calls, cache hit rate, auth failures |
| IAM | `GET /api/hospital/departments` | Any auth | List hospital departments |
| IAM | `POST /api/hospital/admin/departments` | Admin | Create department |
| IAM | `GET /api/hospital/admin/accounts` | Admin | Account status + active session counts |
| IAM | `POST /api/hospital/admin/staff` | Admin | Create pending staff account |
| IAM | `POST /api/hospital/admin/staff/{account_id}/approve` | Admin | Approve staff (`IAM` event) |
| IAM | `PATCH /api/hospital/admin/staff/{account_id}/role` | Admin | Update staff role/department (`IAM` event) |
| IAM | `POST /api/hospital/admin/assignments` | Admin | Assign patient to approved doctor/nurse/staff |
| IAM | `GET /api/hospital/admin/sessions` | Admin | Inspect active/revoked sessions (masked hashes) |
| IAM | `GET /api/hospital/admin/login-history` | Admin | Login success/failure/logout log |
| Outbound | `GET /api/hospital/integrations` | Staff/Admin | Approved partner allowlist |
| Outbound | `POST /api/hospital/admin/integrations` | Admin | Register approved integration |
| Outbound | `POST /api/hospital/exports` | Doctor/Staff/Admin | Request allowlisted synthetic export (`OUTBOUND_API` event) |
| Outbound | `POST /api/hospital/admin/exports/{export_id}/approve` | Admin | Approve & run local mock export |
| Outbound | `GET /api/hospital/exports` | Staff/Admin | Export request & outcome history |
| SOC | `GET /api/hospital/soc/monitoring` | Admin | Continuous monitoring & outbox health |
| SOC | `GET /api/hospital/soc/events` | Admin | Live hospital security events |
| SOC | `POST /api/hospital/soc/events/{alert_id}/investigate` | Admin | Stateless vs Hindsight dual investigation (`low`/`mid`/`high` budget) |
| SOC | `POST /api/hospital/soc/events/{alert_id}/verdict` | Admin | Record verdict & retain into Hindsight |
| SOC | `POST /api/hospital/soc/responses/revoke-session` | Admin | Create `PENDING` session revocation request |
| SOC | `POST /api/hospital/soc/responses/{action_id}/approve` | Admin | Explicitly approve response action |
| SOC | `POST /api/hospital/soc/responses/{action_id}/execute` | Admin | Execute & verify session revocation |
| SOC | `GET /api/hospital/soc/responses` | Admin | Response actions & notification statuses |
| SOC | `POST /api/hospital/soc/notifications/draft` | Admin | Create privacy-minimized `DRAFT` notification |
| Notify | `GET /api/hospital/notifications` | Any auth | View own notifications |
| Notify | `POST /api/hospital/notifications/{notification_id}/acknowledge` | Recipient | Record `confirmed_me` or `not_me` |
| Audit | `GET /api/hospital/soc/audit` | Admin | Correlated audit trail |

Existing SOC routes (`/api/health`, `/api/dashboard`, `/api/alerts`, `/api/investigations/*`, `/api/memory/*`, `/api/eval*`, `/api/settings`) remain preserved and share `data/threatmind.db`.

---

## 4. Testing, Vast Database & 100-Case Evaluation

### Where the Hospital Databases & Catalog Live
- **Tracked Vast Synthetic Catalog:** [data/hospital_catalog.json](file:///c:/Users/pshar/Documents/Hackathon/ThreatMind-Health/data/hospital_catalog.json) (14 departments, 24 versioned role-classified hospital documents, 42 authoritative synthetic inventory items, 10 guidelines, 6 partner integrations; automatically loaded into SQLite on startup by `HospitalService`).
- **Synthetic SOC Security Dataset:** [data/incidents.json](file:///c:/Users/pshar/Documents/Hackathon/ThreatMind-Health/data/incidents.json) (500 validated alerts).
- **100-Case Evaluation Manifest & Results:** [data/eval_100_manifest.json](file:///c:/Users/pshar/Documents/Hackathon/ThreatMind-Health/data/eval_100_manifest.json) (40 earlier historical seeds + 60 dev + 40 held-out cases) and [data/eval_100_results.json](file:///c:/Users/pshar/Documents/Hackathon/ThreatMind-Health/data/eval_100_results.json).
- **Live Relational SQLite Runtime DB (gitignored):** `data/threatmind.db` — shared by `HospitalService` (24 relational hospital tables with foreign keys) and `ThreatMindService` (SOC alerts, reports, verdicts, Hindsight local mirror & versioned recall cache).

```powershell
# Seed vast synthetic hospital DB (50+ patients, all 9 roles, 14 depts, 24 docs, 42 inventory items):
.\.venv\Scripts\python.exe -m scripts.seed_hospital_demo --db data/threatmind.db --scale vast --seed 42

# Automated offline test suite (27 tests, external APIs mocked):
.\.venv\Scripts\python.exe -m pytest -v

# 100-case deterministic evaluation (dev / held_out / all):
.\.venv\Scripts\python.exe eval_100.py --split all

# Opt-in live Groq + Hindsight Cloud evaluation & smoke test (temporary env vars only):
$env:HINDSIGHT_API_KEY="..."; $env:GROQ_API_KEY="..."
.\.venv\Scripts\python.exe -m scripts.verify_live_integrations --live
.\.venv\Scripts\python.exe eval_100.py --live --live-limit 6
```

---

## 5. Connected Demo Walkthrough

1. `patient.demo` logs in and reads own chart + upcoming appointment + asks chatbot.
2. `doctor.demo` logs in, opens assigned `patient.demo` chart and FHIR `Encounter`/`Observation`.
3. `patient.other` attempts to read `patient.demo`'s chart -> `403` + `EHR_DB` security event.
4. `doctor.demo` attempts export to `evil-exfil.example` -> `403` + `OUTBOUND_API` security event.
5. `security.demo` opens SOC events, runs dual investigation (Stateless vs Hindsight with recall metadata & attribution breakdown), records verdict (retained into Hindsight).
6. Subsequent similar event compares against prior workflow without auto-whitelisting.
7. `security.demo` requests -> approves -> executes session revocation for `patient.other`; verifies old token returns `401`; drafts privacy-minimized notification; inspects full correlated audit trail.

---

## 6. Known Limitations & Production Release Requirements

- Prototype only: local SQLite (modular schema ready for PostgreSQL migration), no real EHR/HL7/FHIR hospital network integration, local mock outbound endpoint, and local `DRAFT` notifications unless a sandbox sender callback is wired.
- Production release requires: TLS termination, HttpOnly/SameSite cookies + CSRF tokens (if cookie sessions are used), MFA & enterprise OIDC/SAML IdP, HSM/KMS secret management, PostgreSQL with row-level security & encrypted-at-rest volumes, HIPAA BAA & clinical safety validation, distributed rate limiting, and independent penetration testing.

# ThreatMind Health

Healthcare cybersecurity investigation platform paired with a standalone **MetroHealth Clinical Portal**. ThreatMind unites an **11-role authenticated hospital application**, **Hindsight persistent cognitive memory** (`retain`, split `recall`, `reflect`, **SOC Mental Models**, and a **24-document Hospital Knowledge Bank**), **Groq role-gated tool calling & dual-mode AI investigations** (Stateless vs. Memory-Assisted), and **human-in-the-loop SOC governance**.

> **Scope & Safety Notice:** All patient data, accounts, alerts, and incidents in this repository are **100% synthetic**. ThreatMind is strictly advisory — it never auto-locks accounts, auto-approves clinical actions, blocks live traffic, or modifies EHR records without explicit human authorization. This repository is a **proof-of-concept**, not a HIPAA-hardened production deployment.

---

## Architecture

Two independent web servers share a local SQLite database (`data/threatmind.db`, WAL-enabled, 1,000 synthetic patients / 1,060 staff / 2,060 accounts / 252 inventory items) so hospital activity across all **four security surfaces** flows continuously into ThreatMind SOC while preserving strict UI and memory boundaries:

```mermaid
flowchart LR
    HUI["MetroHealth Hospital Portal\nhttp://127.0.0.1:8001\n(11-Role SVG Watermarks · Photos · AI Chat)"] --> HAPI["Hospital Backend\n(hospital_app/backend/main.py)\nscrypt · 11-Role RBAC · 6 FHIR · Workflow Engine"]
    HAPI --> PG["External AI Privacy Gateway\n& Output DLP\n(backend/privacy_gateway.py)"]
    HAPI --> DB[("SQLite: data/threatmind.db\nHospital Tables · Chat Summaries · SOC Outbox")]
    DB --> TAPI["ThreatMind SOC API\nhttp://127.0.0.1:8000\n(backend/api.py)"]
    TAPI --> TUI["ThreatMind SOC HUD\n(frontend/dist)\nCommand Center · Investigations · Memory · Timeline · Eval"]
    TAPI --> RULES["Deterministic Rules &\n4-Surface Correlation\n(backend/rules.py · security_correlation.py)"]
    PG --> MEM["Hindsight Cloud Cognitive Memory\n(memory.py)\n5 Isolated Scopes · 3 SOC Mental Models\n24-Doc Knowledge Bank · Reflect · SQLite Fallback"]
    TAPI --> MEM
    PG --> AGENT["Groq AI Engine\n(agent.py · hospital_chat.py)\nStateless vs. Hindsight-Assisted · Role-Gated Tools"]
    TAPI --> AGENT
```

---

## Core Capabilities

### 1. Hindsight Persistent Memory (Full Native Feature Stack)
- **5 Strictly Isolated Memory Scopes** (enforced at `backend/privacy_gateway.py` — non-SOC scopes can never write to `threatmind-health-soc-v1`):
  1. `shared_soc` (`threatmind-health-soc-v1`): Structured SOC incidents, analyst verdicts, explicit graph entities (`incident`, `account`, `application`, `external_domain`, `department`, `patient_cohort`), split `CONFIRMED_THREAT` / `FALSE_POSITIVE` recall, behavioural deviation comparison, and automatic cached `reflect()`.
  2. `institutional_knowledge` (**Hindsight Knowledge Bank** `threatmind-hospital-knowledge`): 24 approved non-PHI hospital documents (`DOC-*` surgical manuals, clinical guidelines, nursing/lab/imaging/pharmacy/inventory SOPs) ingested via `create_knowledge_bank` + `ingest_knowledge_texts` and strictly filtered by local RBAC on every `search_knowledge_bank` query.
  3. `patient_care_workflow` (`threatmind-care-<sha256[:12]>`): De-identified case workflow continuity (hashed `pat:...` refs, consulted `DOC-*`, bank mission & directive) with live RBAC/assignment re-verification and stale-document version checks on every recall.
  4. `individual_assistant` (`threatmind-user-<sha256[:12]>`): Per-user role workflow continuity, entity-linked episodes, and multi-turn `reflect()`.
  5. `department_workflow` (`threatmind-dept-<slug>`): Department-scoped operational continuity.
- **3 Persistent SOC Mental Models** (`GET /api/memory/mental-models`, `POST /api/memory/sync-knowledge`):
  - `soc_threat_patterns` — recurring multi-surface attack chains, prompt injection, and egress anomalies.
  - `soc_verified_routines` — analyst-verified legitimate hospital workflows (radiology PACS archives, ER shift handovers) so behavioural deviations stand out without auto-whitelisting.
  - `soc_actor_risk_profiles` — recurring account, app, and external domain relationships.
- **Thread/Loop-Safe Async Cloud Execution (`memory.py:run_cloud_op`):** Uses isolated async `Hindsight` sessions + `aclose()` so cloud `retain`, `recall`, `reflect`, Mental Models, and Knowledge Bank ops run reliably under Python 3.13 + Starlette worker threads without `aiohttp` loop-affinity errors, degrading honestly to `sqlite_local` / `local_fallback` when offline.

### 2. 11-Role Hospital Platform & Subtle SVG Watermarks
All 11 supported roles share backend-enforced RBAC, deterministic workflow prerequisite checking (`workflow_engine.py`), role-gated Groq tool calling (`hospital_tools.py`), per-account profile photo upload, and lightweight role-matched SVG hero watermarks in both `hospital_app/frontend/*` and `frontend/src/pages/HospitalPortalPage.tsx`:

| Role | Watermark Motif | Authorized Workflow Scope |
|---|---|---|
| `PATIENT` | Heart + health shield | Own appointments, encounters, released reports/labs, prescriptions, follow-ups |
| `DOCTOR` | Stethoscope, cross, pill | Assigned patients, charts, labs/imaging, guidelines, audited break-glass access |
| `SURGEON` | Surgical instruments + OR light | Assigned cases, consent/pre-op checks, surgical manuals, OR equipment stock |
| `NURSE` *(+ `STAFF`)* | Heartbeat, kit, nursing cap | Assigned patients, shift handovers, care tasks, observations, nursing protocols |
| `PHARMACIST` | Pill bottle + capsules | Authorized prescriptions, holds/reconciliation, formulary docs, pharmacy stock |
| `LAB_STAFF` | Microscope + test tubes | Pending lab orders, specimen status, authorized results, lab protocols |
| `RADIOLOGIST` | X-ray + imaging monitor | Imaging worklist, authorized prior reports, imaging protocols |
| `RECEPTIONIST` | Calendar + clipboard | Scheduling, conflict resolution, registration/check-in (zero clinical PHI) |
| `HOSPITAL_ADMIN` | Hospital building + dashboard | Staff approvals, staffing/volume aggregates, stock shortages, operational SOPs |
| `ADMIN` | Shield + security radar | SOC overview, incident queue, Hindsight investigations, `chat-summaries`, verdicts |
| `INVENTORY_MANAGER` | Inventory boxes + equipment | Department stock, reorder thresholds, replenishment requests/approvals, suppliers |

### 3. Four Monitored Security Surfaces & Privacy-Safe Monitoring
- **`CHATBOT_AI`**: Prompt-injection defense, explicit patient-ID probe blocking (`PAT-*`/`MRN-*`), Output DLP, and sanitized Security-`ADMIN`-only interaction summaries (`GET /api/hospital/soc/chat-summaries`, separated from private `hospital_chat_turns` with zero raw prompts or PHI).
- **`EHR_DB`**: Authorized assigned chart & 6 FHIR R4 resources (`Patient`, `Appointment`, `Encounter`, `Observation`, `DiagnosticReport`, `MedicationRequest`) vs. IDOR/cross-department access blocks.
- **`IAM`**: `scrypt` authentication, login throttling, staff approvals, session revocation, and audited break-glass emergency access.
- **`OUTBOUND_API`**: Destination allowlist (`*.hospital.internal`) vs. blocked external PHI exports.

---

## Repository Organization

| Path | Responsibility |
|---|---|
| `backend/` | ThreatMind SOC API (`api.py`), deterministic rules (`rules.py`), schemas (`schemas.py`), service (`service.py`), SQLite storage (`storage.py`), External AI Privacy Gateway (`privacy_gateway.py`), 4-surface correlation & adaptive recall budgeting (`security_correlation.py`), lightweight developer test console (`static/hospital_test.html`). |
| `hospital_app/backend/` | Standalone MetroHealth server (`main.py`), 11-role service & isolated Hindsight integration (`hospital_service.py`), role-aware Groq chatbot (`hospital_chat.py`), role-gated tool registry (`hospital_tools.py`), deterministic workflow engine (`workflow_engine.py`), schemas (`hospital_schemas.py`), bootstrap/seeding (`hospital_runtime.py`, `hospital_catalog_builder.py`). |
| `hospital_app/frontend/` | Standalone MetroHealth Clinical Portal UI (blue hero banner + 11-role SVG watermarks, profile photo upload, quick-switch role menu, clinical forms, floating AI assistant). |
| `frontend/` | ThreatMind Health React + TypeScript + Tailwind SOC HUD (`Command Center`, `Investigations` with `ANOMALIES` filter & Risk-Delta Meter, `Memory Intelligence` Cytoscape graph, `Attack Timeline`, `Evaluation`, `Settings`, plus integrated `HospitalPortalPage` with `RoleWatermark.tsx`). |
| `memory.py` | Hindsight Cloud engine (`run_cloud_op`, entity-graph `retain`, split `recall`, `reflect_with_provenance`, 3 SOC Mental Models, 24-doc Hospital Knowledge Bank, SQLite `local_fallback`). |
| `agent.py`, `chatbot_proxy.py` | Dual-mode Groq investigator (Stateless vs. Hindsight-Assisted) and clinical chatbot security proxy. |
| `scripts/` | `seed_hospital_demo.py`, `seed_enterprise_hospital.py` (1,000-patient generator), `sync_hindsight_live.py` (live Hindsight Cloud + Groq populator), `demo_band_hermes_hindsight.py` (Band 3-agent + Hermes read-only + Hindsight demo), `eval_autonomous_conversations.py` (7,200+ turn autonomous evaluator), `verify_live_integrations.py`, `eval_hospital_assistant_memory.py`, `check_groq.py`. |
| `tests/` | 209 automated unit & integration tests across 9 test modules (SOC pipeline, 11-role RBAC, workflow/memory isolation, privacy gateway, DLP, security edge cases, portal watermarks, chat summaries, Mental Models & Knowledge Bank, Band/Hermes bridge). |
| `docs/` | Architecture & team handover docs — see [ROLE_WORKFLOW_AND_MEMORY_ARCHITECTURE.md](docs/ROLE_WORKFLOW_AND_MEMORY_ARCHITECTURE.md), [BAND_HERMES_HINDSIGHT_INTEGRATION.md](docs/BAND_HERMES_HINDSIGHT_INTEGRATION.md), [FRONTEND_TEAM_HANDOVER.md](docs/FRONTEND_TEAM_HANDOVER.md), [DATABASE_AND_MEMORY_HANDOVER.md](docs/DATABASE_AND_MEMORY_HANDOVER.md), [HOSPITAL_BACKEND_HANDOVER.md](docs/HOSPITAL_BACKEND_HANDOVER.md), [SYNTHETIC_DATA_AND_API_SETUP.md](docs/SYNTHETIC_DATA_AND_API_SETUP.md). |

---

## Quickstart (Cross-Platform)

### 1. Setup (One-Time)

**Windows (PowerShell)**
```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
Copy-Item .env.example .env   # set GROQ_API_KEY and HINDSIGHT_API_KEY (optional for offline mode)
.\.venv\Scripts\python.exe -m scripts.seed_hospital_demo --db data/threatmind.db --seed 42
```

**macOS / Linux / WSL**
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # set GROQ_API_KEY and HINDSIGHT_API_KEY (optional for offline mode)
python -m scripts.seed_hospital_demo --db data/threatmind.db --seed 42
```

*(Optional: seed 1,000-patient enterprise dataset with `python -m scripts.seed_enterprise_hospital --db data/threatmind.db --seed 42`, and rebuild React UI via `cd frontend && npm install && npm run build`.)*

### 2. Sync Live Hindsight Cloud (Knowledge Bank, Mental Models & Role Memories)
When `GROQ_API_KEY` and `HINDSIGHT_API_KEY` are configured in `.env`:
```powershell
.\.venv\Scripts\python.exe scripts/sync_hindsight_live.py --live
```
This populates the SOC bank (`threatmind-health-soc-v1`), creates/refreshes all **3 SOC Mental Models**, runs live SOC `reflect()`, ingests all **24 approved hospital manuals** into the **Hindsight Knowledge Bank** (`threatmind-hospital-knowledge`), and verifies live cross-session Groq + Hindsight workflows across hospital roles.

### 3. Run Both Websites Side by Side

**Terminal 1 — ThreatMind Health SOC (`http://127.0.0.1:8000`)**
```powershell
.\.venv\Scripts\python.exe -m uvicorn backend.api:app --host 127.0.0.1 --port 8000
```

**Terminal 2 — MetroHealth Hospital Portal (`http://127.0.0.1:8001`)**
```powershell
.\.venv\Scripts\python.exe -m uvicorn hospital_app.backend.main:app --host 127.0.0.1 --port 8001
```

---

## Verified Evaluation & Test Results

### 1. SOC Dual-Mode Evaluation (`data/eval_results.json`)
Stratified synthetic sample (`sample_size = 16`, `seed_count = 5`, `9` scored alerts: `5` confirmed threats, `4` benign routines):

| Metric | Stateless | Hindsight-Assisted |
|---|---|---|
| Threat Detection / Recall | `0.60` (`3/5`) | **`1.00`** (`5/5`) |
| Precision | `1.00` | `1.00` |
| False-Positive Rate | `0.00` (`0/4`) | `0.00` (`0/4`) |
| Memory Relevance (chain-linked) | — | **`1.00`** (`8/8`) |
| Evidence Consistency | — | **`1.00`** (`16/16`) |
| Experimental MCS *(project metric)* | — | `0.835` |

### 2. 11-Role Assistant Memory Benchmark (`scripts/eval_hospital_assistant_memory.py`)
Deterministic/mocked integration benchmark covering all `11/11` roles:

| Metric | Stateless | Memory-Assisted |
|---|---|---|
| Workflow Correctness | `100.0%` | `100.0%` |
| Memory Continuity | `0.0%` | **`100.0%`** |
| Unauthorized Disclosure | `0.0%` | **`0.0%`** |
| Repeat-Query Staff Recall Cache Hit Rate | N/A | **`100.0%`** |
| Total Latency (11 scenarios) | `113.46 ms` | **`98.15 ms`** |

### 3. Live Cloud Verification (`scripts/verify_live_integrations.py --live` & `scripts/sync_hindsight_live.py --live`)
Verified against live **Hindsight Cloud** (`api.hindsight.vectorize.io`) and **Groq** (`openai/gpt-oss-120b` / `openai/gpt-oss-20b`):
- Smoke test: `retain=hindsight_cloud`, `recall=hindsight_cloud (baseline_found=True)`, `reflect_live=True`, `groq_stateless=OK`, `groq_assisted=OK`.
- Live deep sync: `3/3` SOC Mental Models refreshed on `hindsight_cloud`, live SOC reflection succeeded (`based_on_directives=7`), live dual-mode investigation (`INC-024`) elevated `MEDIUM -> HIGH` with live reflection, `24/24` approved hospital docs ingested into `threatmind-hospital-knowledge`, and live role chats (`SURGEON`, `NURSE`, `PHARMACIST`, `LAB_STAFF`, `INVENTORY_MANAGER`, `PATIENT`) verified cloud retention, recall, Knowledge Bank retrieval, and assistant `reflect()` (e.g. `NURSE` Turn 2: `recall_status=success`, `retention_status=retained`, `reflection_used=true`, `knowledge_bank_hits=4`).

### 4. Automated Test Suite & CI
```powershell
.\.venv\Scripts\python.exe -m pytest -q
npm --prefix frontend run build
```
- **Backend pytest (offline CI mode):** `206 passed, 0 failed`.
- **Frontend build (`tsc -b && vite build`):** `0` TypeScript errors, production bundle generated cleanly.
- **GitHub Actions (`.github/workflows/ci.yml`):** Automatically runs `pytest -v` (with empty API keys) and `npm run build` on every push and PR to `main`.

---

## Known Limitations & Production Requirements
- **Synthetic dataset only:** All patients, staff, alerts, and incidents are fictional; real clinical deployment requires clinical safety validation.
- **Database & Auth hardening:** Local prototype uses SQLite and `scrypt` password auth; production requires PostgreSQL + KMS encryption at rest, OIDC/SAML SSO + MFA, SMART on FHIR scopes, and authenticated SOC admin endpoints (currently local loopback `127.0.0.1`).
- **External AI compliance:** Sending real ePHI to external AI services requires signed HIPAA BAAs and Safe Harbor/Expert Determination de-identification — or setting `THREATMIND_LOCAL_ONLY_AI=true` for zero-egress local operation.

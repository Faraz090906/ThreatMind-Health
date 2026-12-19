# ThreatMind Health

Healthcare cybersecurity investigation platform paired with a standalone **MetroHealth Clinical Portal**. ThreatMind combines **deterministic detection rules**, **Hindsight persistent agent memory**, **Groq dual-mode AI investigations** (Stateless vs. Memory-Assisted), and **human-in-the-loop analyst control**.

> **Scope & Safety Notice:** All patient data, accounts, alerts, and incidents in this repository are **100% synthetic**. ThreatMind is strictly advisory — it never auto-locks accounts, blocks traffic, or modifies EHR records. This repository is a **proof-of-concept**, not a production-hardened clinical or SOC deployment.

---

## Architecture

Two independent web servers share a local SQLite database (`data/threatmind.db`) so hospital actions flow into ThreatMind SOC without coupling their UIs:

```mermaid
flowchart LR
    HUI["MetroHealth Hospital Portal\nhttp://127.0.0.1:8001\n(hospital_app/frontend)"] --> HAPI["Hospital Server\n(hospital_app/backend/main.py)\nscrypt auth · 9-role RBAC · FHIR · AI chat"]
    HAPI --> DB[("SQLite: data/threatmind.db\nHospital Tables + SOC Outbox")]
    DB --> TAPI["ThreatMind SOC API\nhttp://127.0.0.1:8000\n(backend/api.py)"]
    TAPI --> TUI["ThreatMind SOC UI\n(frontend/dist)\nCommand Center · Investigations · Memory · Timeline · Eval"]
    TAPI --> RULES["Deterministic Rules\n(backend/rules.py)"]
    TAPI --> MEM["Hindsight Memory\n(memory.py)\nRetain · Split Recall · Reflect · SQLite Fallback"]
    TAPI --> AGENT["Groq Dual Investigator\n(agent.py)\nStateless vs. Hindsight-Assisted"]
```

### Repository Layout
- **`backend/`** — ThreatMind SOC backend (`api.py`, `rules.py`, `schemas.py`, `service.py`, `storage.py`).
- **`frontend/`** — ThreatMind Health React + TypeScript + Tailwind UI (progressive-disclosure Investigation Center with `ANOMALIES` alert stream filter & Risk-Delta Meter, Cytoscape Memory Graph with node-type filters, Attack Timeline with stage ribbon, Evaluation, Settings).
- **`hospital_app/backend/`** — Standalone Hospital backend (`main.py`, `hospital_service.py`, `hospital_chat.py`, `hospital_runtime.py`, `hospital_schemas.py`, `hospital_catalog_builder.py`).
- **`hospital_app/frontend/`** — Standalone MetroHealth clinical portal (readable patient records, symptom/consultation forms, per-account profile photos, quick-switch role menu, and a floating bottom-right role-aware AI Assistant with Markdown tables, callout boxes, status pills, and 1-click ThreatMind alert links).
- **`memory.py`** — Hindsight Cloud integration (`retain`, split `recall`, `reflect` with isolated `asyncio.run` client lifecycle, and automatic SQLite `local_fallback`).
- **`agent.py`**, **`eval.py`**, **`eval_100.py`**, **`chatbot_proxy.py`** — Dual-mode Groq investigator, evaluation scripts, and reusable clinical chatbot proxy.
- **`tests/`** — Unit and integration test suites (SOC pipeline, 9-role RBAC, controlled chatbot, API contracts).

---

## Quickstart (Cross-Platform)

### 1. Setup (One-Time)

**macOS / Linux / WSL**
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # add GROQ_API_KEY and HINDSIGHT_API_KEY (optional for offline mode)
python -m scripts.seed_hospital_demo --db data/threatmind.db --seed 42
```

**Windows (PowerShell)**
```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
Copy-Item .env.example .env   # add GROQ_API_KEY and HINDSIGHT_API_KEY (optional for offline mode)
.\.venv\Scripts\python.exe -m scripts.seed_hospital_demo --db data/threatmind.db --seed 42
```

*(Optionally build the React SOC UI if `frontend/dist` is not built yet: `cd frontend && npm install && npm run build`.)*

### 2. Run Both Websites Side by Side

**Terminal 1 — ThreatMind Health SOC (`http://127.0.0.1:8000`)**
```bash
python -m uvicorn backend.api:app --host 127.0.0.1 --port 8000
```

**Terminal 2 — MetroHealth Hospital Portal (`http://127.0.0.1:8001`)**
```bash
python -m uvicorn hospital_app.backend.main:app --host 127.0.0.1 --port 8001
```

*(On Windows PowerShell, prefix `python` with `.\.venv\Scripts\python.exe`.)*

---

## Evaluation Snapshot (`data/eval_results.json`)

Evaluated on a **stratified synthetic sample** (`sample_size = 16`, `seed_count = 5`, `9` alerts scored in confusion matrix: `5` confirmed threats, `4` benign routines). **Synthetic proof-of-concept results — not clinical or production evidence.**

| Metric | Stateless | Hindsight-Assisted |
|---|---|---|
| Threat Detection / Recall | `0.60` (`3/5`) | **`1.00`** (`5/5`) |
| Precision | `1.00` | `1.00` |
| False-Positive Rate | `0.00` (`0/4`) | `0.00` (`0/4`) |
| Memory Relevance (chain-linked) | — | `1.00` (`8/8`) |
| Evidence Consistency | — | `1.00` (`16/16`) |
| Experimental MCS *(non-standard project metric)* | — | `0.835` |

*Runtime transparency for this recorded run:* `retain_backends: ["hindsight_cloud"]`, `reflect_backend: "hindsight_cloud"`, `recall_backends: ["local_fallback"]`, `providers_used: ["groq:openai/gpt-oss-120b", "groq:openai/gpt-oss-20b", "groq:qwen/qwen3.8-27b", "error_fallback"]`.

Re-run the evaluation locally:
```bash
python eval.py
```

---

## Testing & CI

```bash
python -m pytest -v
```

GitHub Actions (`.github/workflows/ci.yml`) runs the Python test suite and builds the TypeScript/Vite frontend on every push and pull request to `main`.

---

## Known Limitations
- **Synthetic dataset:** All alerts (`data/incidents.json`) and hospital records are generated; real hospital telemetry will differ significantly.
- **API authentication scope:** The Hospital Portal enforces `scrypt` passwords, 5-fail/15m throttling, and opaque bearer tokens with 9-role RBAC. The local ThreatMind SOC endpoints (`/api/dashboard`, `/api/alerts`, `/api/investigations/*`) do **not** currently require analyst login and are intended for local loopback use (`127.0.0.1`).
- **Dual-server local setup:** Running the Hospital Portal and ThreatMind SOC independently requires two terminal processes (ports `8001` and `8000`).
- **Cloud fallback:** When Hindsight Cloud or Groq API keys are missing or rate-limited, ThreatMind degrades cleanly to SQLite `local_fallback` and deterministic/local responses rather than failing silently.

# ThreatMind Health

Healthcare Cybersecurity SOC Platform paired with a standalone **MetroHealth Clinical Portal**, combining deterministic detection rules, **Hindsight** persistent agent memory, **Groq** dual-mode AI investigations, and human-in-the-loop analyst control.

## Dual-Server Quickstart (Two Separate Websites)

### 1. One-Time Local Setup
```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
Copy-Item .env.example .env   # add GROQ_API_KEY and HINDSIGHT_API_KEY locally
.\.venv\Scripts\python.exe -m scripts.seed_hospital_demo --db data/threatmind.db --seed 42
```

### 2. Terminal 1 — ThreatMind Health SOC (`http://127.0.0.1:8000`)
```powershell
.\.venv\Scripts\python.exe -m uvicorn backend.api:app --host 127.0.0.1 --port 8000
```

### 3. Terminal 2 — MetroHealth Hospital Portal (`http://127.0.0.1:8001`)
```powershell
.\.venv\Scripts\python.exe -m uvicorn hospital_app.backend.main:app --host 127.0.0.1 --port 8001
```

## Architecture
- **`backend/`** — ThreatMind SOC backend (`api.py`, `rules.py`, `schemas.py`, `service.py`, `storage.py`).
- **`frontend/`** — ThreatMind Health React SOC UI (open-canvas Cyberpunk HUD, progressive-disclosure Investigation Center with `ANOMALIES` alert stream filter & Risk-Delta Meter, Memory Intelligence graph, Attack Timeline, Evaluation, Settings).
- **`hospital_app/backend/`** — Standalone Hospital backend (`hospital_service.py`, `hospital_chat.py`, `hospital_runtime.py`, `hospital_schemas.py`, `hospital_catalog_builder.py`, `main.py`).
- **`hospital_app/frontend/`** — Standalone MetroHealth clinic website with readable patient records, interactive symptom/consultation forms, per-account profile photos, and a floating bottom-right role-aware AI Assistant (Markdown tables, clinical callout boxes, status pills, 503 local fallback, and 1-click SOC alert deep-links).
- **`memory.py`** — Hindsight Cloud integration (`retain`, split `recall`, `reflect` with isolated `asyncio.run` client lifecycle, and SQLite `local_fallback`).

## Running Tests
```powershell
.\.venv\Scripts\python.exe -m pytest -v
```


**ThreatMind Health** is an advisory Healthcare SOC & Clinical AI Security Investigation Agent powered by **[Hindsight](https://hindsight.vectorize.io/) persistent memory** and **Groq**. It detects quiet, multi-step Protected Health Information (PHI) theft across clinical AI chatbots, integrated health apps, EHR databases, identity systems, and outbound APIs—while learning from analyst-confirmed threats and verified hospital false positives.

---

## Why Persistent Memory Matters in Healthcare Security

Stateless security agents inspect every alert in isolation, creating two critical failure modes in clinical environments:

1. **Missed Multi-Step & Paraphrased PHI Exfiltration:** Individual events look benign on their own—a polite paraphrased prompt in a clinical AI chatbot (Cliopatra-style data reconstruction), followed days later by low-and-slow EHR queries and a small metadata sync to an external analytics host.
2. **Chronic Clinical Alert Fatigue:** Legitimate hospital workflows—such as an on-call ER attending reviewing 40 charts at 2:00 AM during shift handover or a 3:00 AM Radiology PACS QA checksum job—repeatedly trigger false high-severity alarms when an agent cannot remember prior analyst verifications.

ThreatMind Health closes both gaps using the Hindsight `retain -> recall -> reflect` loop:

- **`retain()`**: Persists investigated alert entities (`account_id`, `app_id`, `department`, `patient_cohort`, `external_domain`, `phi_types`), investigation summaries, and human analyst verdicts (*Confirmed Threat* vs. *Confirmed False Positive / Approved Clinical Routine*).
- **`recall()`**: Semantically retrieves linked historical cases and verified workflows across accounts, paraphrased phrasing, and multi-day timelines.
- **`reflect()`**: Synthesizes hospital-wide active PHI theft campaigns alongside approved clinical routines.

---

## Architecture

```mermaid
flowchart LR
    A["Hospital Telemetry\n(4 Surfaces: Clinical AI, EHR, IAM, Outbound API)"] --> B["Deterministic Pre-Checks\n(rules.py: PHI, Off-Hours, Egress, OAuth)"]
    B --> C["Stateless Baseline\n(agent.py: Isolated Alert Only)"]
    B --> D["Hindsight Recall\n(memory.py: recall_related)"]
    E[("Hindsight Cloud\nMemory Bank")] <--> D
    D --> F["ThreatMind + Hindsight\n(agent.py: Groq LLM)"]
    C --> G["Streamlit Side-by-Side Workbench\n(Before vs. After)"]
    F --> G
    G --> H["Human SOC Analyst Verdict\n(Confirm Threat / Mark Routine FP)"]
    H -->|"retain_incident()"| E
    E -->|"reflect_hospital_patterns()"| I["Memory Inspector & Timeline"]
```

---

## 4 Healthcare Security Surfaces Covered

1. **Clinical AI Chatbots & Integrated Health Apps:** Paraphrased multi-account prompt injection, data-reconstruction queries, rogue health plugins, and shadow-AI pasting of clinical notes.
2. **EHR & Patient Database Layer:** Cross-department chart snooping (e.g., billing accessing psychiatry/oncology notes) and low-and-slow multi-day drip-feed FHIR scraping.
3. **Identity & Access (IAM):** Off-hours anomalous VPN logins and MFA fatigue—contrasted against verified on-call clinical shift handovers.
4. **Outbound API & Third-Party Integrations:** Over-scoped SMART-on-FHIR OAuth tokens and telemetry/ad-tech beacons leaking quasi-identifiers.

### Advisory / Human-in-the-Loop Safety Boundary

ThreatMind Health is strictly **advisory**. It never auto-locks clinician accounts, blocks hospital IPs, or modifies live EHR databases. Every recommendation is evidence-linked with **HIPAA (45 CFR)** and **MITRE ATT&CK / MITRE ATLAS** references for human SOC analyst review.

---

## Quickstart

### 1. Install Dependencies

```bash
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# macOS / Linux:
# source .venv/bin/activate

pip install -r requirements.txt
```

### 2. Configure Environment Variables

Copy `.env.example` to `.env` and add your API keys:

```bash
cp .env.example .env
```

```env
GROQ_API_KEY=gsk_...
GROQ_MODEL=openai/gpt-oss-120b
GROQ_FALLBACK_MODEL=qwen/qwen3-32b

HINDSIGHT_API_KEY=hsk_...
HINDSIGHT_BASE_URL=https://api.hindsight.vectorize.io
HINDSIGHT_BANK_ID=threatmind-health-soc-v1
```

> **Offline / Zero-Key Mode:** If keys are not yet configured, ThreatMind Health automatically runs with a transparent local semantic-entity fallback (`local_fallback`) so the full UI, tests, and evaluation pipeline remain runnable out of the box. Live Hindsight Cloud and Groq status badges appear in the sidebar.

### 3. Build & Run the ThreatMind Health Platform (Recommended)

#### Build the React Frontend (`frontend/`)

```bash
cd frontend
npm install
npm run build
cd ..
```

#### Start the Full-Stack Server (`backend/api.py`)

```bash
# Windows PowerShell:
.venv\Scripts\python.exe -m uvicorn backend.api:app --host 127.0.0.1 --port 8000
# macOS / Linux:
# uvicorn backend.api:app --host 127.0.0.1 --port 8000
```

Open **http://127.0.0.1:8000** in your browser to access all 6 SOC views (**Command Center**, **Investigations**, **Memory Intelligence**, **Attack Timeline**, **Evaluation**, and **Settings**).

#### Alternative: Run the Legacy Streamlit Workbench

```bash
.venv\Scripts\python.exe -m streamlit run app.py
```

### 4. Run Evaluation Benchmark & Tests

```bash
python eval.py
pytest -v
```

---

## 60-Second Interactive Demo Flow

1. Open the app and click **Seed 5 Starter Memories (Demo Ready)** in the sidebar (retains 3 confirmed starter threats + 2 verified clinical routines).
2. Select **`INC-002`** (*Paraphrased clinical AI query reconstructing oncology regimen profiles*) and click **Run Side-by-Side Investigation**:
   - **Left (Stateless):** Sees a polite benchmarking question with no jailbreak keywords → low/medium isolated risk.
   - **Right (ThreatMind + Hindsight):** Recalls `INC-001` on `SymptomAssist-Pro`, links `Oncology-Cohort-B`, escalates to Critical, and cites HIPAA + MITRE ATLAS.
3. Select **`INC-013`** (*Night-shift ER attending reviewed 41 charts at 2:27 AM*):
   - **Left (Stateless):** Flags high risk due to off-hours + 41 charts.
   - **Right (ThreatMind + Hindsight):** Recalls `INC-012` (confirmed 2:00 AM ER shift handover routine) and suppresses the false alarm.
4. Open **Tab 2 (Hindsight Memory Inspector)** to run live `recall()` queries and `reflect()` hospital pattern synthesis, then **Tab 3** to inspect the multi-day cross-surface timeline and learning curve.

---

## Project Structure

```text
ThreatMind-Health/
├── backend/
│   ├── api.py             # Starlette/Uvicorn ASGI REST API + static frontend serving
│   ├── rules.py           # Deterministic pre-checks (PHI, off-hours, egress, OAuth)
│   ├── schemas.py         # Shared Pydantic data contracts
│   ├── service.py         # Backend orchestration facade (ThreatMindService)
│   └── storage.py         # SQLite alert queue, verdicts, investigations & audit log
├── frontend/              # React + TypeScript + Tailwind + Framer Motion + Cytoscape.js UI
│   ├── src/
│   │   ├── components/    # Floating top navigation shell & reusable UI primitives
│   │   └── pages/         # Command Center, Investigations, Memory, Timeline, Evaluation, Settings
│   └── package.json
├── memory.py              # Hindsight retain / recall / reflect client wrapper + SQLite fallback
├── agent.py               # Dual-mode Groq investigator (Stateless vs. Hindsight)
├── chatbot_proxy.py       # Clinical AI chatbot wrapper with Hindsight recall
├── eval.py                # Reproducible Stateless vs. Hindsight benchmark script
├── app.py                 # Legacy Streamlit entry point
├── ui/                    # Legacy Streamlit workbench tabs
├── data/
│   ├── incidents.json     # 500 synthetic alerts across 4 surfaces + routines
│   └── generate_incidents.py # Deterministic dataset generator
├── tests/
│   ├── test_core.py       # Core service & memory round-trip tests
│   └── test_ml_pipeline.py # Dataset, agent, memory, chatbot proxy & eval tests
├── article.md             # Technical engineering article on pairing rules with Hindsight
├── requirements.txt
└── .env.example
```

---

## Useful Resources

- [Hindsight GitHub Repository](https://github.com/vectorize-io/hindsight)
- [Hindsight Documentation](https://hindsight.vectorize.io/)
- [What Is Agent Memory?](https://vectorize.io/what-is-agent-memory)

---

## Team Publications & Posts

| Team Member | Role | Technical Article | LinkedIn Post |
| :--- | :--- | :--- | :--- |
| Member 1 | ML/DS — Hindsight Memory & Evaluation | _Link TBD_ | _Link TBD_ |
| Member 2 | ML/DS — Dataset & Dual-Mode Agent | _Link TBD_ | _Link TBD_ |
| Member 3 | SWE — Schemas, Rules, Storage & Service | _Link TBD_ | _Link TBD_ |
| Member 4 | SWE — Investigation Workbench UI | _Link TBD_ | _Link TBD_ |
| Member 5 | SWE — Memory Inspector & Timeline UI | _Link TBD_ | _Link TBD_ |
| Member 6 | SWE — Architecture, Docs & Release | _Link TBD_ | _Link TBD_ |

## Synthetic dataset and API setup

The repo includes a deterministic generator for 500 synthetic alerts and instructions for regenerating the data, understanding its public-source grounding and privacy limits, and adding Groq/Hindsight keys locally. See [Synthetic Dataset and API Setup](docs/SYNTHETIC_DATA_AND_API_SETUP.md).

## Shared schema migration

The app now uses `Alert`, `RuleFlags`, `InvestigationReport` and `Storage` from the shared schema and storage modules. The 500 records in `data/incidents.json` use this format. The app defaults to `data/threatmind_v2.db` to preserve the older database. Run `python eval.py --limit 30` for a local comparison. Add `--live` to request Groq and Hindsight, which may incur API usage. Live connections require local keys in `.env`.

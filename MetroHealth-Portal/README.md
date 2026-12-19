# MetroHealth Clinical Portal (Synthetic Demo)

Standalone bright clinical portal built with **React + TypeScript + Vite + Tailwind CSS v4 + lucide-react** that talks exclusively to the real ThreatMind Health hospital and SOC backend routes.

> **Synthetic data only.** Do not enter real PHI or commit real secrets/passwords.

## Run Steps

1. Start the backend API from the repository root (port `8000`):
   ```powershell
   .\.venv\Scripts\python.exe -m uvicorn backend.api:app --host 127.0.0.1 --port 8000
   ```
   *(If the local SQLite database has not been seeded yet, run `.\.venv\Scripts\python.exe -m scripts.seed_hospital_demo --db data/threatmind.db --seed 42` first.)*

2. Install dependencies and run the portal on port `5174`:
   ```powershell
   cd MetroHealth-Portal
   npm install
   npm run dev
   ```
   Open **http://localhost:5174**.

3. Production build check:
   ```powershell
   npm run build
   ```

## Environment Variables

Copy `.env.example` to `.env` to override defaults:

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `VITE_HOSPITAL_API` | `/api/hospital` | Base URL for hospital routes. To point at a standalone hospital server on port `8001`, set `http://127.0.0.1:8001/api/hospital`. |
| `VITE_SOC_API` | `/api` | Base URL for ThreatMind SOC routes (`/health`, `/alerts`, `/investigations/{id}/run`). |
| `VITE_SOC_DASHBOARD_URL` | `http://127.0.0.1:8000` | Link target for the "Open SOC Dashboard" action inside the Live Telemetry Drawer. |

All `/api` requests are proxied to `http://127.0.0.1:8000` during `npm run dev` and `npm run preview`.

## API Routes Used by Each Screen

All HTTP calls live in `src/api.ts`. Ground-truth fields (`expected_label`, `expected_verdict`, `attack_chain_id`) are stripped and never displayed or sent.

| Screen | Routes Called |
| :--- | :--- |
| **Header & Health Badge** | `GET {VITE_SOC_API}/health`, `GET {VITE_HOSPITAL_API}/auth/me` |
| **Login / Register** | `POST /auth/login`, `POST /auth/register`, `POST /auth/logout` |
| **Dashboard** | `GET /patients`, `GET /departments`, `GET /chat/capabilities`, `GET /documents`, `GET /inventory`, `GET /care-tasks`, `GET /diagnostics`, `GET /admin/operations`, `GET /notifications`, `POST /notifications/{id}/acknowledge` |
| **Patient EMR / FHIR** | `GET /patients?q=`, `GET /patients/{patient_id}`, `GET /fhir/{Patient\|Appointment\|Encounter\|Observation\|DiagnosticReport\|MedicationRequest}/{patient_id}`, `POST /symptoms` |
| **Clinical AI Assistant** | `POST /chat`, `DELETE /chat/history`, `GET /patients` |
| **Staff & IAM** | `GET /admin/accounts`, `GET /admin/operations`, `POST /admin/staff/{account_id}/approve`, `PATCH /admin/staff/{account_id}/role`, `GET /admin/sessions`, `GET /admin/login-history?limit=`, `GET /soc/monitoring` |
| **Labs & Exports** | `GET /diagnostics`, `GET /integrations`, `GET /exports`, `POST /exports`, `POST /admin/exports/{export_id}/approve` |
| **Live Telemetry Drawer** | `GET {VITE_SOC_API}/alerts` (polled every 3s, filtered to `HOSP-*`), `POST {VITE_SOC_API}/investigations/{alert_id}/run` |

## Windows Build Note

`package.json` aliases `"rollup": "npm:@rollup/wasm-node@^4.34.0"` in both `devDependencies` and `overrides` for reliable Windows Vite builds.

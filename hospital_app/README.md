# MetroHealth Clinical Portal (Standalone Hospital App)

Runs independently on `http://127.0.0.1:8001` while sharing `data/threatmind.db` with **ThreatMind Health SOC** (`http://127.0.0.1:8000`) so every hospital action across all 4 surfaces (`CHATBOT_AI`, `EHR_DB`, `IAM`, `OUTBOUND_API`) flows directly into the SOC alert queue and Hindsight memory pipeline.

## Highlights
- **11-Role Authenticated Portals & Subtle SVG Watermarks:** `PATIENT`, `DOCTOR`, `SURGEON`, `NURSE` (`STAFF`), `PHARMACIST`, `LAB_STAFF`, `RADIOLOGIST`, `RECEPTIONIST`, `HOSPITAL_ADMIN`, `ADMIN` (Security Analyst), and `INVENTORY_MANAGER` — each with role-specific inline SVG hero watermarks, per-account profile photo uploads, and deny-by-default backend RBAC.
- **Role-Gated Groq Clinical Assistant + Hindsight Persistent Memory:** Uses Groq tool calling, a deterministic 11-role workflow prerequisite engine (`workflow_engine.py`), an External AI Privacy Gateway (`backend/privacy_gateway.py`), Output DLP, isolated per-user/care Hindsight Cloud banks (`retain`, `recall`, `reflect`), and the RBAC-filtered Hospital Knowledge Bank (`threatmind-hospital-knowledge`).
- **Four Monitored Security Surfaces:**
  - **`CHATBOT_AI`**: Prompt-injection defense, patient-ID probe blocking, Output DLP, and sanitized SOC interaction summaries (`GET /api/hospital/soc/chat-summaries`).
  - **`EHR_DB`**: Authorized assigned chart & 6 FHIR R4 resources vs. IDOR/cross-department access blocks.
  - **`IAM`**: `scrypt` authentication, login throttling, staff approvals, session revocation, and audited break-glass emergency access.
  - **`OUTBOUND_API`**: Allowlisted internal transfers (`*.hospital.internal`) vs. blocked external PHI exports.

## Run Both Websites Side by Side

### Terminal 1 — ThreatMind Health SOC (`http://127.0.0.1:8000`)
```powershell
.\.venv\Scripts\python.exe -m uvicorn backend.api:app --host 127.0.0.1 --port 8000
```

### Terminal 2 — MetroHealth Hospital Portal (`http://127.0.0.1:8001`)
```powershell
.\.venv\Scripts\python.exe -m uvicorn hospital_app.backend.main:app --host 127.0.0.1 --port 8001
```

# Band AI & Hermes + Hindsight Shared SOC Memory Integration

ThreatMind Health connects **Band AI** (multi-agent room collaboration) and **Hermes** (read-only cross-agent analyst queries) through **Hindsight** (`threatmind-health-soc-v1`) while strictly enforcing healthcare privacy and PHI isolation boundaries.

```mermaid
flowchart LR
    TM["ThreatMind SOC Pipeline\n(Groq + Deterministic Rules)"] -->|Analyst-Confirmed Verdicts| HS[("Hindsight Shared SOC Bank\nthreatmind-health-soc-v1")]
    TM -->|Sanitized 3-Agent Handoffs\nvia Privacy Gateway| BAND["Band AI Room\nInvestigation · Memory · Verification Agents"]
    HS -->|Read-Only Recall & Reflect\nauto_retain = false| HERMES["Hermes Read-Only Analyst Bridge\nPOST /api/integrations/hermes/query"]
    BAND -->|Human Approval Required| SOC["Human SOC Analyst"]
    HOSP["Private Hospital Chatbot Banks\nthreatmind-user-* · threatmind-care-*"] -.->|Strictly Isolated\nNo Cross-Bank Access| HS
```

---

## 1. Band AI Desktop & CLI Setup (3 SOC Agents)

1. Install **Band AI Desktop** (`https://www.band.ai`). On Windows this installs `band.exe` under `%LOCALAPPDATA%\Programs\jam\bin\band.exe`.
2. Open Band AI Desktop (or start the daemon) and authenticate:
   ```powershell
   band daemon run
   band init
   band preflight --json
   ```
3. List or create a room for SOC triage:
   ```powershell
   band room list
   ```
4. Optionally set `BAND_ROOM_ID=<CHAT_ID>` in `.env` (or pass `room_id` per request).
5. Trigger sanitized 3-agent handoffs for any alert:
   ```powershell
   curl -X POST http://127.0.0.1:8000/api/integrations/band/handoff/INC-024 ^
     -H "Content-Type: application/json" ^
     -d "{\"live_send\": true, \"room_id\": \"<CHAT_ID>\"}"
   ```

The 3 Band agent identities are:
- **Investigation Agent**: Deterministic rule hits + Stateless vs. Hindsight-Assisted risk delta.
- **Memory Agent**: Hindsight recalled incident IDs, behavioural deviations (*"Why Is This Different?"*), and reflection summary.
- **Verification Agent**: Advisory-only boundary check, prior-FP auto-suppression block flag, and human verification steps.

All messages pass through `backend/privacy_gateway.py` before leaving ThreatMind — raw patient charts, credentials, and tokens are never posted to Band rooms. If Band Desktop/daemon is offline, `GET /api/integrations/status` honestly reports `daemon_offline` and `delivery_status: "band_not_ready"`.

---

## 2. Hermes Read-Only SOC Memory Bridge (`auto_retain=false`)

Hermes connects strictly **read-only** to ThreatMind's shared Hindsight SOC bank (`threatmind-health-soc-v1`):
- **Endpoint:** `POST /api/integrations/hermes/query`
- **Hard Invariants:** `auto_retain` is permanently `false` (Hermes queries never write or pollute Hindsight memory), and queries never touch private patient charts (`hospital_records`), private chat turns (`hospital_chat_turns`), or isolated assistant banks (`threatmind-user-*`, `threatmind-care-*`).

Example query:
```powershell
curl -X POST http://127.0.0.1:8000/api/integrations/hermes/query ^
  -H "Content-Type: application/json" ^
  -d "{\"question\": \"Why was the Radiology backup alert flagged when an earlier backup was marked false positive?\"}"
```

---

## 3. Repeatable End-to-End Demo Command

Run the complete **Legitimate Backup -> Changed Destination -> Band 3-Agent Handoff -> Hermes Read-Only Query** story in one command:
```powershell
# Offline deterministic verification
.\.venv\Scripts\python.exe scripts/demo_band_hermes_hindsight.py

# Live Groq + Hindsight Cloud (add --band-room <CHAT_ID> once signed into Band Desktop)
.\.venv\Scripts\python.exe scripts/demo_band_hermes_hindsight.py --live
```

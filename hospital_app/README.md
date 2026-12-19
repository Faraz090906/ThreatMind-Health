# MetroHealth Clinical Portal (Standalone Hospital App)

Runs completely separately from **ThreatMind Health SOC** and forwards all 4 alert surfaces (`EHR_DB`, `IAM`, `OUTBOUND_API`, `CHATBOT_AI`) to ThreatMind over HTTP (`POST /api/alerts`).

## Run Both Websites Side by Side

### Terminal 1 — ThreatMind Health SOC (`http://127.0.0.1:8000`)
```powershell
.\.venv\Scripts\python.exe -m uvicorn backend.api:app --host 127.0.0.1 --port 8000
```

### Terminal 2 — MetroHealth Hospital Portal (`http://127.0.0.1:8001`)
```powershell
.\.venv\Scripts\python.exe -m uvicorn hospital_app.backend.main:app --host 127.0.0.1 --port 8001
```

## Supported Alert Surfaces
- **`EHR_DB`**: Routine assigned chart access vs. out-of-department access & bulk off-hours export.
- **`CHATBOT_AI`**: Live `GroqMedicalChatbot` (with offline stub fallback) + `detect_prompt_phi_types()` for PHI/quasi-identifier extraction probes.
- **`IAM`**: Normal shift login vs. repeated failed MFA, off-hours external VPN, and wildcard scope escalation.
- **`OUTBOUND_API`**: Approved internal transfer (`*.hospital.internal`) vs. untrusted external PHI export.

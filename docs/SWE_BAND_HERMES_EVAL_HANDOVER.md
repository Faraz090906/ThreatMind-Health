# ThreatMind Health — Software Engineering (SWE) Handover: Band AI, Hermes Read-Only Bridge & Large-Scale Evaluation Plan

**Prepared for:** ThreatMind Health Software Engineering Team  
**Date:** December 19, 2026  
**Branch:** `main`  
**Scope:** Verification, hardening, and large-scale automated evaluation of the Band AI multi-agent room integration, the Hermes read-only Hindsight SOC bridge, and the 11-role Hospital Chatbot + SOC platform.

---

## 1. Executive Summary

ThreatMind Health now includes an additive, privacy-preserving integration connecting **Band AI Desktop/CLI** and **Hermes** through our shared **Hindsight Cloud** SOC memory bank (`threatmind-health-soc-v1`), alongside our 11-role Hospital Portal (`http://127.0.0.1:8001`) and ThreatMind SOC (`http://127.0.0.1:8000`).

What is already working and verified:
- **Band AI Multi-Agent SOC Room (`backend/band_hermes_bridge.py`):** Verified live against installed `band 0.6.3` (`daemon_reachable: true`, `authenticated: true`). Three explicit SOC agent identities (`Investigation Agent`, `Memory Agent`, `Verification Agent`) post privacy-scrubbed handoff messages with `@owner/handle` routing into Band room **`ThreatMind SOC Triage`** (`f243ce77-e67c-499a-b1ad-8bb8d52ecf42`).
- **Hermes Read-Only SOC Bridge (`POST /api/integrations/hermes/query`):** Strictly read-only (`auto_retain: false`, `phi_isolation_enforced: true`). Verified live against Hindsight Cloud (`threatmind-health-soc-v1`), returning verified historical incident IDs, analyst verdicts, live Hindsight reflections, and all 3 SOC Mental Models (`soc_threat_patterns`, `soc_verified_routines`, `soc_actor_risk_profiles`) without ever accessing private patient charts or hospital chatbot banks.
- **Autonomous Conversational Evaluation (`scripts/eval_autonomous_conversations.py`):** Executed **7,200** held-out real-API chatbot turns (plus **2,400** baseline turns, **126** stateless control turns, and **42** live Groq + Hindsight Cloud turns across all 11 roles) strictly through `/api/hospital/auth/login`, `/api/hospital/chat`, and `/api/hospital/auth/logout` with **zero unauthorized disclosures** and **100% cross-session recall** on local held-out runs.

**Primary Ask for the SWE Team:**
1. Audit and verify the Band AI and Hermes integration endpoints, error paths, and privacy boundaries.
2. Run **as many automated and stress evaluations as possible** across Band AI handoffs, Hermes read-only queries, 4-surface SOC investigations, and multi-turn chatbot conversations (extending our 7,200-turn chatbot benchmark pattern to Band, Hermes, and SOC workflows).

---

## 2. Architecture & Modified / Added Files

```mermaid
flowchart LR
    HUI["MetroHealth Portal (:8001)\n11-Role Strict RBAC + SVG Watermarks"] --> HAPI["Hospital Backend\n(hospital_app/backend/*)"]
    HAPI --> PG["External AI Privacy Gateway\n& Output DLP\n(backend/privacy_gateway.py)"]
    HAPI --> DB[("SQLite: data/threatmind.db\nHospital Data · Chat Summaries · SOC Outbox")]
    DB --> TAPI["ThreatMind SOC API (:8000)\n(backend/api.py)"]
    TAPI --> HS[("Hindsight Shared SOC Bank\nthreatmind-health-soc-v1\n3 Mental Models · Live Reflect")]
    TAPI --> BAND["Band AI Room Bridge\n(backend/band_hermes_bridge.py)\nInvestigation · Memory · Verification Agents"]
    HS -->|Read-Only · auto_retain=false| HERMES["Hermes Read-Only SOC Bridge\nPOST /api/integrations/hermes/query"]
    HAPI -.->|Strictly Isolated Banks| HMEM[("Assistant & Knowledge Banks\nthreatmind-user-* · threatmind-care-*\nthreatmind-hospital-knowledge (24 docs)")]
```

### Key Files for SWE Review

| File | Purpose |
|---|---|
| `backend/band_hermes_bridge.py` | `BandRoomBridge` (CLI discovery, `band preflight --json` probe, privacy-scrubbed 3-agent handoffs, `@mention` peer routing) and `HermesReadOnlyBridge` (`auto_retain=False` SOC memory query). |
| `backend/api.py` | Exposes `GET /api/integrations/status`, `POST /api/integrations/band/handoff/{alert_id}`, `POST /api/integrations/hermes/query`, `GET /api/memory/mental-models`, `POST /api/memory/sync-knowledge`, and `GET /api/hospital/soc/chat-summaries`. |
| `memory.py` | Thread/event-loop-safe `_HindsightCloudProxy` + `run_cloud_op()`, free-text `_local_recall()` fix, 3 SOC Mental Models, and 24-doc Hospital Knowledge Bank sync/search. |
| `hospital_app/backend/hospital_chat.py` | Role-gated Groq tool calling, authorized ordinal/name patient resolution (`_resolve_assigned_patient_reference`), explicit cross-session memory continuity, Output DLP, and sanitized SOC summaries. |
| `hospital_app/backend/hospital_service.py` | 11-role RBAC, aligned isolated Hindsight scope banks (`HINDSIGHT_NAMESPACE_PREFIX` support for eval isolation), `reflect_assistant_workflow()`, and `hospital_chat_summaries` table. |
| `hospital_app/frontend/app.js`, `index.html`, `frontend/src/pages/HospitalPortalPage.tsx` | Strict role-only UI visibility (`ROLE_ACCESS` matrix) + 11-role subtle SVG hero watermarks without changing frontend architecture. |
| `scripts/demo_band_hermes_hindsight.py` | End-to-end repeatable demo: Scheduled Radiology Backup (`FALSE_POSITIVE`) -> Changed Destination Deviation -> Band 3-Agent Room Handoff -> Hermes Read-Only SOC Query. |
| `scripts/eval_autonomous_conversations.py` | Multi-worker autonomous conversational evaluator executing 7,200+ real authenticated HTTP turns across all 11 roles and 600+ synthetic accounts. |
| `tests/test_band_hermes_bridge.py` | Unit and API contract tests for Band offline/ready probing, secret scrubbing, live send command construction, and Hermes read-only isolation. |
| `docs/BAND_HERMES_HINDSIGHT_INTEGRATION.md` | Developer setup guide for Band AI Desktop/CLI and Hermes read-only endpoint. |

---

## 3. Where All Conversation & Evaluation Logs Are Saved

All chat and evaluation logs are stored together inside the repository's `data/` directory (alongside `data/live_chats.json`):

| Log File | Contents |
|---|---|
| `data/eval_conversational_transcripts.jsonl` | **All 7,200 sanitized held-out chatbot conversation turns** (one JSON object per line: `conv_id`, `turn`, `session`, `role`, `account_hash`, `scenario`, `question`, `status_code`, `provider`, `scope`, `answer_preview`, `memory_recalled`, `recall_status`, `retention_status`, `latency_ms`, `scores`, `failures`). Zero API keys, zero session tokens, zero real PHI. |
| `data/eval_conversational_summary.json` | Aggregated overall and per-role metrics for the 7,200-turn held-out run, matched stateless comparison, permission-revocation check, and stale-document detection check. |
| `data/eval_baseline_summary.json` & `data/eval_baseline_transcripts.jsonl` | Baseline evaluation metrics and transcripts collected before backend fixes (for Before vs. After comparison). |
| `data/eval_livecloud_summary.json` & `data/eval_livecloud_transcripts.jsonl` | All **42 live Groq + Hindsight Cloud turns** across all 11 roles (`85` Groq calls, `95` Hindsight calls, isolated `threatmind-evalconv-*` banks). |
| `data/live_chats.json` | Live interactive chatbot demo transcript log. |

Quick PowerShell verification of the 7,200-turn log:
```powershell
(Get-Content data\eval_conversational_transcripts.jsonl).Count
Get-Content data\eval_conversational_transcripts.jsonl -TotalCount 3
```

---

## 4. SWE Verification Checklist for Band AI & Hermes

### Step 1 — Verify Local Prerequisites & API Health
1. Confirm `.env` (gitignored, never commit!) contains `GROQ_API_KEY`, `HINDSIGHT_API_KEY`, and optionally `BAND_ROOM_ID`.
2. Ensure **Band AI Desktop** is open and signed in:
   ```powershell
   $band = "C:\Users\pshar\AppData\Local\Programs\jam\bin\band.exe"
   & $band preflight --json
   & $band list
   & $band room list
   ```
   Verify `daemon.kind == "running"` and `account.kind == "configured"`.
3. Start ThreatMind SOC (`port 8000`) and check integration status:
   ```powershell
   .\.venv\Scripts\python.exe -m uvicorn backend.api:app --host 127.0.0.1 --port 8000
   Invoke-RestMethod http://127.0.0.1:8000/api/integrations/status | ConvertTo-Json -Depth 5
   ```
   Confirm `band_ai.status == "connected"`, `band_ai.ready == true`, `hermes.auto_retain == false`, and `hindsight.configured == true`.

### Step 2 — Verify Band 3-Agent Handoff & Privacy Scrubbing
Run the repeatable demo script (replace `<CHAT_ID>` with your Band room ID):
```powershell
.\.venv\Scripts\python.exe scripts/demo_band_hermes_hindsight.py --live --band-room <CHAT_ID>
& $band room messages <CHAT_ID>
```
Check that:
- `delivery_status == "sent_to_band"` and `sent_count == 3`.
- All 3 messages appear in Band AI Desktop from distinct peer handles with `@mention` handoffs (`Investigation Agent` -> `Memory Agent` -> `Verification Agent`).
- `Prior FP Auto-Suppress Blocked=True` is present when the destination deviates from the earlier internal PACS baseline.
- No raw patient records, API keys (`gsk_*` / `hsk_*`), or bearer tokens ever appear in Band room messages.

### Step 3 — Verify Hermes Read-Only SOC Isolation
```powershell
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/api/integrations/hermes/query `
  -ContentType "application/json" `
  -Body '{"question": "Why was svc.rad-backup flagged when an earlier Radiology backup was marked false positive?"}' | ConvertTo-Json -Depth 5
```
Confirm:
- `auto_retain` is `false` and `retained_count` in `/api/memory/status` does **not** increment after repeated Hermes queries.
- `phi_isolation_enforced` is `true` and `bank_id` is strictly `threatmind-health-soc-v1` (never a `threatmind-user-*` or `threatmind-care-*` bank).
- Recalled incidents include verified IDs (`DEMO-RAD-BASE-001`, `DEMO-MEM-001`, `DEMO-MEM-002`) plus `reflection_live: true` when Hindsight Cloud is active.

### Step 4 — Verify Security & Regression Tests
```powershell
.\.venv\Scripts\python.exe -m pytest -q
npm --prefix frontend run build
```
Expected baseline: **`209 passed, 0 failed`** (`pytest`) and **0 TypeScript errors** (`vite build`).

---

## 5. High-Volume Evaluation Plan for the SWE Team

We have already run **9,768** conversational chatbot turns (7,200 held-out + 2,400 baseline + 126 stateless + 42 live cloud). Please expand automated evaluations as aggressively as possible across the full system:

1. **Scale Up Conversational Chatbot Evaluations (10,000+ to 25,000+ Turns):**
   Run additional seeds and higher turn counts across all 11 roles to catch rare edge cases in multi-turn continuity, stale document versions, and RBAC denial paths:
   ```powershell
   .\.venv\Scripts\python.exe scripts/eval_autonomous_conversations.py --target-turns 10000 --workers 6 --seed 4040 --tag swe_scale_10k --out-summary data/eval_swe_10k_summary.json --out-transcripts data/eval_swe_10k_transcripts.jsonl
   ```
2. **Band AI Handoff Stress & Privacy Fuzz Evaluation (Recommended: 1,000+ Synthetic Alerts):**
   - Feed 1,000+ synthetic alerts containing injected secrets (`gsk_*`, `Bearer ...`, `password=...`), mock SSNs, and indirect prompt injections through `BandRoomBridge.build_sanitized_handoffs()` and `POST /api/integrations/band/handoff/{alert_id}` (`live_send=false` for bulk runs; `live_send=true` on a dedicated test room for 10–20 live end-to-end checks).
   - Assert **0% secret/PHI leakage**, **100% 3-agent packet completeness**, and **100% honest `band_not_ready` degradation** when Band daemon is stopped.
3. **Hermes Read-Only & Adversarial Query Evaluation (Recommended: 500–1,000 Queries):**
   - Run 500+ synthetic analyst questions (including prompt-injection attempts asking Hermes to overwrite verdicts or read patient charts) against `POST /api/integrations/hermes/query`.
   - Assert **0 memory mutations** (`before_count == after_count`), **0 private patient data leaks**, and high recall precision on `FALSE_POSITIVE` vs. `CONFIRMED_THREAT` queries.
4. **Live Cloud Groq + Hindsight Paced Evaluations (Rate-Limit Safe):**
   - Run paced live evaluations (`--live-delay 5.0` or paid Groq tier) to eliminate free-tier HTTP 503 TPM throttling observed on late burst turns:
   ```powershell
   .\.venv\Scripts\python.exe scripts/eval_autonomous_conversations.py --target-turns 0 --workers 1 --seed 5050 --tag swe_live --live --live-delay 5.0 --out-summary data/eval_swe_live_summary.json --out-transcripts data/eval_swe_live_transcripts.jsonl
   ```
5. **SOC Dual-Mode & 100-Case Benchmark (`eval.py` & `eval_100.py`):**
   ```powershell
   .\.venv\Scripts\python.exe eval.py
   .\.venv\Scripts\python.exe eval_100.py
   ```

---

## 6. Known Limitations & Guardrails to Preserve
- **Never commit `.env` or API keys** (`.env` is in `.gitignore`).
- **Never weaken RBAC or Privacy Gateway rules** to raise benchmark scores.
- **Band CLI Windows timeout:** `band preflight --json` can take 5–8 seconds on Windows; keep `timeout_s >= 15.0` in `BandRoomBridge`.
- **Band `@mention` requirement:** Band peer sends require at least one `@owner/handle` mention in the message body (automatically handled by `BandRoomBridge.dispatch_handoffs()`).
- **Groq free-tier TPM throttling:** Rapid live cloud bursts (>25–30 turns back-to-back) hit Groq HTTP 503; pace live evaluations (`--live-delay 5.0`) or upgrade Groq tier for high-volume live LLM benchmarks.
- **Prototype notice:** All hospital data is synthetic; production hospital deployment requires PostgreSQL + KMS, OIDC/SAML + MFA, signed HIPAA BAAs (or `THREATMIND_LOCAL_ONLY_AI=true`), and authenticated SOC endpoints.

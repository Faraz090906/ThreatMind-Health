# ThreatMind Health — Team Handover

## Goal

Build and demo an advisory healthcare security investigation agent. It compares an alert-only investigation with an investigation that also uses historical Hindsight memories. Human analysts make all final decisions.

## Team ownership

- **ML2 — Agentic Investigator:** Own the investigator behavior and model output. The agent receives an alert, deterministic rule results, and (in memory mode) recalled memories. It returns risk, evidence-based reasoning, linked incidents, advisory checks, and relevant framework mappings.
- **ML1 — Hindsight Memory:** Own memory behavior. Retain investigated incidents and analyst verdicts; recall relevant prior incidents and routines for later alerts. Explain whether the result used Hindsight Cloud or local fallback.
- **SWE / Antigravity:** Own repository implementation and integration unless the team assigns a different code owner. Coordinate before editing a file another person is changing.

**Interface:** ML1 returns recalled context. ML2 uses it to produce the memory-aware investigation. Memory is supporting evidence, not proof. Keep all actions advisory and human-reviewed.

## Current repo state

- `agent.py`, `memory.py`, `service.py`, `storage.py`, `rules.py`, `app.py`, and the UI implement the investigation flow.
- `data/incidents.json` contains 500 alerts: 18 curated synthetic starters plus 482 generated alerts.
- There are 125 alerts per surface and 250 threat / 250 benign labels.
- `data/generate_incidents.py` regenerates the dataset deterministically. It preserves curated rows and replaces only rows tagged `synthetic_generated_v1`.
- `docs/SYNTHETIC_DATA_AND_API_SETUP.md` explains data provenance, privacy limits, setup, and API keys.
- Runtime packages are installed in the repo-local `.venv`. The `.venv` and `.env` files are ignored by Git.

## Dataset notes

The generator creates fictional accounts, cohorts, sessions, event descriptions, and labels. It uses patterns informed by public healthcare workflow and cybersecurity references; it does not import patient records or breach records. Synthea and HHS cybersecurity goals are listed in the dataset guide.

Generated examples are template-based and are not 482 independent real-world observations. Use them to exercise the app and memory flow. Do not claim real-world accuracy from their benchmark results.

Regenerate from the repository root:

```powershell
python data/generate_incidents.py
```

Restart the app after regeneration. Startup loads missing alert IDs into SQLite.

## Local API configuration

The data generator needs no API keys. Live investigations need Groq; live retain/recall needs Hindsight Cloud.

1. In PowerShell, create `.env` from the example only if `.env` does not already exist, then open it:

   ```powershell
   if (-not (Test-Path .env)) { Copy-Item .env.example .env }
   notepad .env
   ```

2. Replace placeholders locally. Keep the variable names unchanged:

   ```dotenv
   GROQ_API_KEY=your_groq_key
   GROQ_MODEL=openai/gpt-oss-120b
   GROQ_FALLBACK_MODEL=qwen/qwen3-32b

   HINDSIGHT_API_KEY=your_hindsight_key
   HINDSIGHT_BASE_URL=https://api.hindsight.vectorize.io
   HINDSIGHT_BANK_ID=threatmind-health-soc-v1

   THREATMIND_DB_PATH=data/threatmind.db
   ```

3. Never paste or commit `.env`. Commit `.env.example` with placeholders only. Do not send keys in screenshots or chat.

4. Start the app:

   ```powershell
   .\.venv\Scripts\python.exe -m streamlit run app.py
   ```

5. Check the sidebar for live Groq and Hindsight status. Each investigation also reports the provider and memory backend actually used. A configured model name alone does not prove a live model answered; local fallback may run when a key is absent or a service call fails.

## Suggested demo

1. Start the app and seed its five starter memories.
2. Investigate `INC-017`. Check whether memory links it to related clinical-AI threat `INC-001` and explains the evidence behind that link.
3. Investigate `INC-013`. Check whether memory links it to routine handover `INC-012` while still asking for human verification.
4. Record the actual provider/backend and what changed between the two reports. Do not invent metrics.

## Benchmark caution

Do not run `python eval.py --live` across the full 500-alert set as a first check. The current learning-curve evaluation repeats investigations as it adds seed memories and can issue thousands of Groq and Hindsight calls. Use the interactive demo first; add a sample limit before a full live benchmark.

## Completion checklist

- [ ] Groq status is live, or the demo clearly says it uses local fallback.
- [ ] Hindsight status is live, or the demo clearly says it uses local fallback.
- [ ] One threat follow-up recalls a related prior threat with an evidence-based explanation.
- [ ] One benign workflow recalls a verified routine but still requires analyst review.
- [ ] No real PHI or API secrets entered the repo.
- [ ] Any metric shown is labeled with sample size and live/offline mode.

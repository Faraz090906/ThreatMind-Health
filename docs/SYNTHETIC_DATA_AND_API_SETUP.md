# Synthetic Dataset and API Setup

## What the dataset contains

`data/incidents.json` contains 500 alerts:

- 18 curated synthetic starter alerts preserved from the project.
- 482 reproducibly generated synthetic alerts.
- 125 alerts for each surface: clinical AI, EHR, identity/access, and outbound APIs.
- 250 template-labeled threat scenarios and 250 template-labeled benign/routine scenarios.

Generated alert IDs run from `INC-019` through `INC-500`. Generated records have the `synthetic_generated_v1` tag and `demo_role: generated_eval`. Related generated records share synthetic campaign or routine identifiers, allowing the memory workflow to test recall across related events.

## How generation works

Run this from the repository root:

```powershell
python data/generate_incidents.py
```

The script uses only Python's standard library. It reads `data/incidents.json`, preserves all records that it did not generate, removes its prior generated rows, and deterministically recreates the generated portion using seed `20261217`. It writes 500 total alerts with unique IDs and balanced counts across the four surfaces and two verdict labels. Re-running it produces the same generated scenarios.

The generator does not need Groq, Hindsight, network access, or API keys. After generation, restart Streamlit so `storage.py` loads the new alert rows into the local SQLite database. Existing rows are inserted with `INSERT OR IGNORE`, so restarting adds missing IDs without deleting existing verdicts or investigations. Use the app's reset control only if you intentionally want to clear local demo state.

## Real-world grounding and privacy boundary

These are **reference-informed synthetic security scenarios**, not copied real incidents or patient records. The scenario vocabulary and workflow shapes are informed by:

- [Synthea](https://synthetichealth.github.io/synthea/), which documents realistic but fictional healthcare records and common clinical workflows.
- [HHS Healthcare and Public Health Cybersecurity Performance Goals](https://hhscyber.hhs.gov/cornerstone.html), which describe high-impact security practices for healthcare organizations.

The generator uses those public references to shape categories such as synthetic FHIR reads, clinical workflow access, identity events, and outbound data movement. It does not download Synthea records or HHS incident records. Names, accounts, cohorts, sessions, event narratives, and labels in the generated alerts are fictional. The external domains use the reserved `.example` namespace; threat-source IPs use documentation-only ranges. No real PHI or credentials belong in this dataset.

These 500 rows are template-generated examples, not 500 independent observed incidents. Their labels are scenario labels assigned by the generator. They support a repeatable demo and pipeline exercise; they do not establish real-world detection accuracy or generalization. Do not present synthetic benchmark scores as clinical or operational performance claims.

## Install the app dependencies

The generator itself uses only Python's standard library. Running the app needs the packages in `requirements.txt`. In Windows PowerShell, create a project-local environment and install those packages:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

This keeps the app's packages inside the ignored `.venv` folder. Use that environment's Python when you launch Streamlit:

```powershell
.\.venv\Scripts\python.exe -m streamlit run app.py
```
## Add API keys locally

The data generator needs no keys. The app needs keys only for live Groq generation and Hindsight Cloud memory. Without them, the project uses its local fallback behavior.

1. Create a local `.env` file only if one does not already exist. In PowerShell:

   ```powershell
   if (-not (Test-Path .env)) { Copy-Item .env.example .env }
   notepad .env
   ```

2. In Notepad, replace the placeholder values with your own keys. Keep the variable names exactly as shown:

   ```dotenv
   GROQ_API_KEY=your_groq_key
   GROQ_MODEL=openai/gpt-oss-120b
   GROQ_FALLBACK_MODEL=qwen/qwen3-32b

   HINDSIGHT_API_KEY=your_hindsight_key
   HINDSIGHT_BASE_URL=https://api.hindsight.vectorize.io
   HINDSIGHT_BANK_ID=threatmind-health-soc-v1

   THREATMIND_DB_PATH=data/threatmind.db
   ```

   Get a Groq key from [Groq API Keys](https://console.groq.com/keys); Groq recommends environment variables and warns against hard-coding keys in its [security guide](https://console.groq.com/docs/production-readiness/security-onboarding). Create a Hindsight Cloud key in the Hindsight dashboard. Hindsight uses a bearer API key, as shown in its [Cloud API reference](https://docs.hindsight.vectorize.io/api-reference/hindsight-cloud-api/). The Groq key lets `agent.py` request investigations; the Hindsight key lets `memory.py` retain and recall incident memories. The model names choose the primary and fallback Groq models. The bank ID names the Hindsight memory bank. The database path selects local SQLite storage.

3. Save `.env`, then restart the app from the repository root:

   ```powershell
   .\.venv\Scripts\python.exe -m streamlit run app.py
   ```

   `python-dotenv` loads `.env` when the app starts. Check the sidebar connection badges: Groq and Hindsight should show live connections. Each investigation result also shows the provider and memory backend actually used. A configured model name alone does not prove that the live model handled a request; a failed API call can use a local fallback.

4. Keep `.env` private. `.gitignore` excludes it. Never commit it, paste its contents into chat, or include keys in screenshots. Commit `.env.example` only; its values must remain placeholders.

For the app's current default model settings and SDK behavior, see `.env.example` and the investigation result's `llm_provider` field. Do not run `python eval.py --live` over all 500 alerts as a first check. With 495 held-out alerts and five seed memories, the current learning-curve benchmark can make about 3,465 Groq investigation calls plus thousands of Hindsight recalls. Use the app for the demo; add a small-sample limit before running a live benchmark.




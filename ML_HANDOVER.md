# ThreatMind Health — ML handover (60-minute sprint)

## Goal

Get one honest, end-to-end demo working in one hour: investigate a synthetic alert without memory, record an analyst verdict, then investigate a related alert with recalled memory. This is a prompted LLM agent, not a newly trained or fine-tuned model. Do not claim improved detection without measured results.

## Current repo state

The repo already contains `schemas.py`, `data/incidents.json`, `agent.py`, `memory.py`, `service.py`, `app.py`, `eval.py`, and UI modules. Some files have existing local changes. Check `git status` before editing, coordinate with their current owners, and do not overwrite their work. Treat `schemas.py` as the shared contract.

## Ownership

- **You — agentic investigator:** Own `agent.py`. Verify the Groq call, JSON parsing, and error fallback. Compare stateless and memory-aware results for the same related-alert scenario. Accept recalled memories from the service/memory layer; do not add Hindsight SDK calls to this file. Keep all recommendations advisory and human-reviewed.
- **Other ML member — Hindsight memory:** Own `memory.py`. Verify the configured Hindsight client, retain one synthetic incident and verdict, and recall it for a related alert. If Cloud access fails, make the local fallback visible in the demo; do not describe it as a live Hindsight result.
- **SWE/integrator:** Own `service.py` and `app.py` integration. Connect the two ML modules without changing their files unless the owners agree. Launch the demo and report the exact outcome.
- **Dataset:** Use existing synthetic alerts in `data/incidents.json`. Do not add real patient data or spend this hour expanding the dataset.

## Schedule

### Minutes 0–5: agree and check setup

1. You and the other ML member read `schemas.py` and agree on function inputs and outputs.
2. Check that local `.env` has the needed Groq and Hindsight keys. Never paste keys into chat, screenshots, source files, or Git.
3. If keys are missing, choose a clearly labeled mock/fallback demo immediately. Do not spend the hour on OAuth or account setup.

### Minutes 5–25: work in parallel

- You check one stateless and one memory-aware investigation in `agent.py`.
- The other ML member checks one retain and recall cycle in `memory.py`.
- SWE checks that `service.py` calls both modules and the UI can display both results.

### Minutes 25–40: connect one scenario

Use an existing multi-stage threat chain in `data/incidents.json`. Run its first alert, record a confirmed-threat verdict, then investigate a later related alert. Confirm the memory result shows which prior incident was recalled and what evidence changed the reasoning.

### Minutes 40–52: show one benign case

Run an existing routine-workflow alert, such as the ER handover or radiology job. Show that the agent still asks for analyst review and does not treat memory as proof.

### Minutes 52–60: prepare demo handoff

Write down which services were live, which fallbacks were used, and what the demo actually showed. Do not invent accuracy or false-positive-reduction numbers. Keep the demo to the threat chain and one benign case.

## Done means

- The app or agreed demo command runs.
- The same alert has a stateless result and a memory-aware result.
- A prior synthetic incident and analyst verdict can be recalled, or fallback use is clearly disclosed.
- The report shows evidence, advisory next steps, and requires human review.
- No secrets or real PHI entered the repo.

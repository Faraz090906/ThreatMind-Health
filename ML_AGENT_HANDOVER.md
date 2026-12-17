# Your task: Agentic Investigator (`agent.py`)

## One-hour goal

Make the existing investigator compare one alert in two modes: stateless, then with recalled Hindsight context. This is an LLM-powered agent using Groq; it is not a newly trained or fine-tuned model.

## You own

- `agent.py` only. Check `git status` first because this file may have local edits.
- `investigate_stateless(alert, rule_hits)`.
- `investigate_with_hindsight(alert, memories, reflection, rule_hits)`.
- Groq call, JSON parsing, fallback on API or parse errors.
- Return the shared `InvestigationResult` schema from `schemas.py`.

## Do not own

- Hindsight SDK calls or changes to `memory.py`.
- Changes to shared schemas without agreement.
- Real patient data, API keys in source, or unsupported performance claims.

## One-hour schedule

- **0–5 min:** Read `schemas.py`; agree with the memory owner on function inputs and outputs.
- **5–25 min:** Verify both investigation modes and robust JSON/error fallback.
- **25–40 min:** Pair with the service/UI owner to run one related alert with recalled memory.
- **40–52 min:** Check one benign workflow alert; keep recommendations advisory.
- **52–60 min:** Record which calls were live, any fallbacks, and what the demo showed.

## Done means

One synthetic alert produces a valid stateless result and a valid memory-aware result. The latter explains which recalled facts affected its reasoning. Every recommendation leaves action to a human analyst. Report failures honestly; do not invent metrics.

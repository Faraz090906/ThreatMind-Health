# Your task: Hindsight Memory (`memory.py`)

## One-hour goal

Make the existing memory layer retain one synthetic incident and analyst verdict, then recall it for a related alert. The agent should visibly receive this context.

## You own

- `memory.py` only. Check `git status` first because this file may have local edits.
- Hindsight client setup using the current SDK and local environment variables.
- Retaining alert context, investigation summary, and analyst verdict.
- Recalling related incidents and returning the shared `RecalledMemory` schema from `schemas.py`.
- Clearly reporting whether results came from Hindsight Cloud or the local fallback.

## Do not own

- Groq prompts or changes to `agent.py`.
- Changes to shared schemas without agreement.
- Real patient data or API keys in source, chat, screenshots, or Git.
- Claims that memory improves detection unless measured.

## One-hour schedule

- **0–5 min:** Read `schemas.py`; agree with the agent owner on function inputs and outputs.
- **5–25 min:** Verify one retain and recall cycle with a synthetic alert and verdict.
- **25–40 min:** Pair with the service/UI owner to pass recalled memories into the investigator.
- **40–52 min:** Check that a routine-workflow memory is shown as context, not proof.
- **52–60 min:** Record whether Cloud or fallback was used and what the demo showed.

## Done means

A synthetic incident and verdict can be retained and recalled for a related alert, and the memory-aware agent can display the recalled evidence. If Cloud access fails, label fallback use clearly. Do not spend the hour on OAuth or account setup; never share API keys.

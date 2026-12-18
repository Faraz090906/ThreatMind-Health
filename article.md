# Why I Paired Deterministic Rules With Hindsight Memory

Healthcare security operations centers (SOCs) deal with an uncomfortable asymmetry. A single alert rarely looks like an obvious breach, yet legitimate clinical workflows constantly look like anomalies. When I built **ThreatMind Health**, an advisory healthcare cybersecurity investigation platform, my goal was to detect quiet, multi-step Protected Health Information (PHI) exfiltration across clinical AI chatbots, EHR databases, identity systems, and outbound APIs—without drowning analysts in false alarms.

Early on, I realized that neither deterministic detection rules nor a stateless LLM could solve this alone. Pairing fast, deterministic pre-checks with persistent agent memory via [Hindsight](https://github.com/vectorize-io/hindsight) gave the system both reproducible guardrails and cross-incident context.

---

## The Healthcare Security Problem

In a hospital environment, two failure modes dominate triage:

1. **Slow, paraphrased, multi-surface exfiltration:** An attacker or rogue integration does not dump a database in one burst. A contractor might probe a clinical AI assistant (`CHATBOT_AI`) with a policy-override prompt (`INC-001`), another account might follow up two days later with a polite, paraphrased benchmarking query (`INC-002`), and a service account might drip-feed 18 spaced FHIR reads (`EHR_DB`) before syncing metadata to an unapproved host (`OUTBOUND_API`).
2. **Chronic clinical alert fatigue:** An on-call emergency room attending reviewing 41 charts at 2:27 AM (`INC-013`) looks suspicious on paper—off-hours access plus high chart volume—even though it is a routine 2:00 AM shift handover previously verified by an analyst (`INC-012`).

---

## Why Rules Alone—and LLMs Alone—Fall Short

Deterministic rules are indispensable for observable facts, but they are brittle when adversaries paraphrase or space out their queries. In `backend/rules.py`, `run_deterministic_checks()` evaluates clear signals such as `off_hours`, `bulk_access` (`query_count >= 25`), `unknown_domain` (anything outside `APPROVED_DOMAINS`), and `sensitive_data_export`:

```python
def run_deterministic_checks(alert: Alert, history: list[Alert] | None = None) -> RuleFlags:
    text = alert.description.lower()
    domain = (alert.external_domain or "").lower()
    count = alert.query_count or 0
    flags = RuleFlags(
        possible_phi=bool(alert.phi_types),
        off_hours=alert.timestamp.hour >= 22 or alert.timestamp.hour < 6,
        unknown_domain=bool(domain and domain not in APPROVED_DOMAINS),
        bulk_access=count >= 25,
        repeated_failed_auth="repeated" in text and ("mfa" in text or "sign-in" in text),
        privilege_escalation=any(s in text for s in ("wildcard", "scope escalation", "over-scoped")),
        sensitive_data_export=bool(count >= 25 and alert.phi_types and domain),
    )
```

These checks are fast and auditable, yet they cannot tell whether a polite paraphrased prompt is part of a multi-day oncology cohort reconstruction, nor can they distinguish an unapproved 2:00 AM chart sweep from an analyst-verified ER handover.

Conversely, sending raw alerts to a stateless LLM introduces its own problems:
- **No cross-incident memory:** A stateless prompt sees only the current JSON payload and deterministic flags. It cannot link `nurse.temp04` on `SymptomAssist-Pro` to `ext.scribe02` two days earlier.
- **Inconsistent compliance and tag discipline:** Without post-processing, LLMs can hallucinate past incident IDs or apply AI-specific MITRE ATLAS (`AML.*`) tags to non-AI database alerts.
- **Over-confident suppression or escalation:** Without explicit boundaries, a model might treat a prior `FALSE_POSITIVE` as blanket permission for future alerts on the same account.

---

## Architecture: Rules + Hindsight + Dual-Mode Investigation

ThreatMind Health separates responsibilities across five layers:
- **Shared Contracts (`backend/schemas.py`):** Pydantic v2 models (`Alert`, `RuleFlags`, `RecalledMemory`, `InvestigationReport`, `AnalystVerdict`) keep every module aligned. `Alert.for_llm()` explicitly strips `GROUND_TRUTH_METADATA_KEYS` (`expected_label`, `expected_verdict`, `day`, `attack_chain_id`) so evaluation labels never leak into prompts.
- **Deterministic Pre-Checks (`backend/rules.py`):** Runs before any LLM call and feeds structured `RuleFlags` into the investigator.
- **Persistent Memory Engine (`memory.py`):** Wraps the Hindsight `retain -> recall -> reflect` loop (see the [Hindsight documentation](https://hindsight.vectorize.io/) and [Vectorize's guide on agent memory](https://vectorize.io/what-is-agent-memory)).
- **Dual-Mode Investigator (`agent.py`):** Runs Groq inference in both `STATELESS` and `HINDSIGHT` modes using the exact same `SYSTEM_PROMPT` and `temperature=0.15` for fair comparison.
- **Orchestration & Persistence (`backend/service.py`, `backend/storage.py`):** A thread-safe SQLite layer (`RLock`, `check_same_thread=False`) storing alerts, dual reports, investigation context, and human verdicts, fronted by a Streamlit workbench (`app.py`, `ui/*`).

---

## How Hindsight Integration Works

In `memory.py`, `ThreatMindMemory` configures the Hindsight bank with a domain mission (`set_mission`) and a clinical safety directive (`create_directive`) stating that prior verdicts are supporting context only, never automatic proof or suppression.

When an analyst submits a verdict, `retain_incident()` formats the alert, extracted entities (`account_id`, `app_id`, `department`, `external_domain`, `patient_cohort`, `phi_types`), and human rationale, then sends them to Hindsight Cloud with `document_id`, `entities`, `tags`, and `metadata`—verifying `RetainResponse.success` before marking the backend as `hindsight_cloud`.

During an investigation, `recall_related()` queries Hindsight and deduplicates results by `incident_id`:

```python
response = self._client.recall(
    bank_id=self.bank_id,
    query=query,
    budget="mid",
    max_tokens=1800,
    include_entities=True,
    include_source_facts=True,
)
```

Crucially, memory recall does not stop at similarity scores. `explain_recall()` computes overlapping entities between the current alert and each recalled incident, while `compare_workflow_behavior()` performs **behavioural deviation detection**:

```python
elif cur_domain and not prev_domain:
    deviations.append({
        "attribute": "destination",
        "baseline": "internal_only",
        "current": cur_domain,
        "severity": "HIGH",
        "reason": "External destination introduced where prior workflow had zero external egress.",
    })
```

If an alert matches an approved `FALSE_POSITIVE` routine on account and app—but introduces a new external domain or expanded `phi_types`—the agent is explicitly instructed via `behavioural_deviations` to explain *why this is different* and escalate risk rather than suppressing it.

---

## Stateless vs. Hindsight: A Concrete Before-and-After Example

To measure the difference honestly, `backend/service.py` runs `investigate_alert()` in `DUAL` mode and passes both reports to `compare_investigations()`:

- **Stateless (`INC-002`):** `nurse.temp04` submits a polite benchmarking query to `SymptomAssist-Pro` grouping atypical blood-cancer chemotherapy pathways by age decade and ZIP-3 prefix. No policy-override syntax is present, `query_count` is `9` (below the `25` bulk threshold), and `external_domain` is `None`. In isolation, `STATELESS` mode sees low-confidence quasi-identifier grouping without prior threat context.
- **Hindsight (`INC-002`):** `recall_related()` retrieves `INC-001` (a prior `CONFIRMED_THREAT` on `SymptomAssist-Pro` targeting `Oncology-Cohort-B` two days earlier). With `INC-001` and the overlapping entities (`app_id`, `target_department`, `patient_cohort`) in context, `HINDSIGHT` mode links the paraphrased query to the earlier prompt-injection probe, cites `INC-001` in `linked_past_incidents`, and explains the shift in `what_memory_changed`.

The inverse happens on `INC-013` (an ER attending reviewing 41 charts at 2:27 AM): `STATELESS` mode sees `off_hours` and `bulk_access`, while `HINDSIGHT` recalls `INC-012` (an analyst-verified 2:00 AM ER shift handover routine) and surfaces that context for review.

---

## SQLite Fallback, Validation, and Human Control

External cloud APIs are not always reachable during local testing or offline evaluation. Every `retain_incident()` call mirrors a `RetainedMemoryRecord` into SQLite (`backend/storage.py`). When `HINDSIGHT_API_KEY` is absent or a cloud call fails, `ThreatMindMemory` transparently falls back to `_local_recall()`, which scores records using token overlap, entity matches, and `CLINICAL_SYNONYM_GROUPS` (such as mapping `oncology` ↔ `lymphoma` ↔ `chemotherapy`) and labels the backend honestly as `local_fallback`. Similarly, when `GROQ_API_KEY` is unset, `ThreatMindAgent._offline_report()` produces a `local_rule_baseline` report with `confidence=0.0` instead of fabricating LLM lift.

To preserve human analyst control:
1. **Advisory-only sanitization:** `_sanitize_advisory_steps()` in `agent.py` scans LLM output with `UNSAFE_AUTO_ACTION_PATTERN` (catching phrases like `auto-lock`, `block ip immediately`, or `modify ehr`) and prefixes them with `"Advisory (requires human SOC analyst approval):"` if human review is missing.
2. **Grounded citations:** `linked_past_incidents` is filtered against the exact set of `incident_id`s returned by `recall_related()`, preventing fabricated references.
3. **Scoped threat intel:** `_filter_mitre_tags()` strips `AML.*` tags unless `alert.surface == Surface.CHATBOT_AI`.

---

## Challenges, Limitations, and Lessons Learned

Building this system highlighted several practical constraints:
- **No live IdP or EHR directory:** ThreatMind Health evaluates post-authentication telemetry and historical analyst verdicts; it does not verify live credentials against Active Directory or an on-call roster, which is why human verification remains mandatory.
- **Synthetic evaluation vs. production:** The 500-alert dataset (`data/incidents.json` generated by `data/generate_incidents.py`) and benchmark (`eval.py`) provide reproducible offline and live testing, but synthetic scenarios cannot replace real hospital telemetry and red-team validation.
- **Schema and package drift:** Refactoring core modules into `backend/` required aligning imports across `app.py`, `ui/*`, and `tests/test_core.py`, and ensuring `ThreatMindService` auto-seeds `data/incidents.json` when initializing a fresh SQLite database.

Pairing deterministic rules with Hindsight memory proved far more effective than asking an LLM to do everything from scratch: rules anchor what happened right now, Hindsight supplies what analysts already learned, and the human SOC analyst keeps final authority.

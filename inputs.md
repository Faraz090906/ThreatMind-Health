# ThreatMind Health model inputs

## Current Groq payload

The investigator in `agent.py` sends a system prompt and a JSON user message.
The default model is `openai/gpt-oss-120b`, configurable with `GROQ_MODEL`.
The actual model can vary when a fallback is used. Without a configured key,
the agent runs a local rule assessment.

| Field | Content |
| --- | --- |
| `mode` | `STATELESS` or `HINDSIGHT` |
| `current_alert` | Surface, timestamp, account, description, source IP, app ID, destination, PHI categories and query count |
| `rule_flags` | Deterministic checks and their explanations |
| `historical_memories` | Up to four recalled incidents, verdicts, entities, relevance scores and shortened summaries |
| `memory_match_explanations` | Optional incident IDs, previous verdicts, overlapping entities, relevance explanations and analyst notes |
| `reflection` | Optional historical summary, limited to 650 characters |

The investigator removes alert metadata and the alert ID from current evidence.
Stateless mode receives no historical memories or reflection. The current service
passes recalled memories to the investigator. It still needs to pass the optional
match explanations and reflection to use them in the main workflow.

### Example current input

This example uses the synthetic radiology alert `INC-014`. Some rule flags are
omitted for readability.

```json
{
  "mode": "STATELESS",
  "current_alert": {
    "surface": "EHR_DB",
    "timestamp": "2026-12-13T03:00:00Z",
    "account": "svc-pacs-qa",
    "description": "Scheduled radiology checksum verification on an internal imaging VLAN.",
    "source_ip": "10.20.8.5",
    "app_id": "PACS-QA-Worker",
    "external_domain": null,
    "phi_types": ["Imaging Metadata"],
    "query_count": 120
  },
  "rule_flags": {
    "possible_phi": true,
    "off_hours": true,
    "bulk_access": true,
    "unknown_domain": false
  },
  "historical_memories": [],
  "memory_match_explanations": [],
  "reflection": ""
}
```

The report contains risk level, confidence, summary, evidence, linked past
incidents, HIPAA and MITRE references, advisory steps and what memory changed.
These are model outputs requiring human review.

## Proposed interface data

Keep the following sources separate so analysts can trace each conclusion.

1. **Live Alerts** shows the current alert, timestamp, account, app, destination,
   surface and investigation status.
2. **Evidence** shows raw event details and deterministic rule flags.
3. **Hospital Memory** shows retrieved incident IDs, verdicts, analyst notes,
   matching entities and the actual retrieval backend. Build graph edges from
   observed relationships and label their source.
4. **Behavioural Differences** shows matched attributes, previous values,
   current values, deviations and uncertainty.
5. **Investigation Comparison** shows both reports, linked incidents, evidence
   and changes in recommendations.
6. **Analyst Feedback** captures a verdict and explanation for later retention.

### Proposed addition to the assisted payload

The memory module has a `compare_workflow_behavior()` helper. The service and
agent need to agree on how to pass its results before the model receives them.
The following example is illustrative.

```json
{
  "workflow_comparisons": [
    {
      "incident_id": "INC-014",
      "previous_verdict": "FALSE_POSITIVE",
      "matched_attributes": ["app:PACS-QA-Worker"],
      "deviations": [
        {
          "attribute": "destination",
          "baseline": "internal_only",
          "current": "external-storage.example",
          "severity": "HIGH",
          "reason": "An external destination was introduced."
        }
      ],
      "prior_verdict_cannot_auto_apply": true
    }
  ]
}
```

Compare a new event against an appropriate retrieved workflow. Missing
destination data alone cannot establish that prior traffic was internal.
Treat prior verdicts as context and ask an analyst to verify differences.

## Integration checklist

- Connect recall explanations and workflow comparisons through `service.py`
  and `agent.py` using agreed function signatures.
- Show the actual retrieval backend and model provider for each report.
- Display only graph relationships backed by retained or retrieved evidence.
- Compare the same alert in both modes with identical current evidence.
- Evaluate retrieval relevance, deviation detection and evidence grounding on
  held-out synthetic scenarios. Report sample size and fallback usage.

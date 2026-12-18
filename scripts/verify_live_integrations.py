"""Live synthetic smoke test. Reads keys from environment; never writes them to disk."""
from __future__ import annotations

import os
import sys
from uuid import uuid4

from backend.rules import run_deterministic_checks
from backend.schemas import Alert, AnalystVerdict, Surface, VerdictType, utc_now
from backend.storage import Storage
from agent import ThreatMindAgent
from memory import ThreatMindMemory


def main() -> int:
    if "--live" not in sys.argv:
        print("Pass --live to authorize external synthetic test calls.")
        return 2
    if not os.getenv("HINDSIGHT_API_KEY") or not os.getenv("GROQ_API_KEY"):
        print("Both API keys are required in the process environment.")
        return 2
    from hindsight_client import Hindsight

    bank = "threatmind-smoke-" + uuid4().hex
    client = Hindsight(base_url=os.getenv("HINDSIGHT_BASE_URL", "https://api.hindsight.vectorize.io"),
                       api_key=os.environ["HINDSIGHT_API_KEY"], timeout=60.0, max_attempts=1)
    created = False
    success = False
    try:
        client.create_bank(bank_id=bank, name="ThreatMind temporary synthetic smoke test")
        created = True
        with Storage(":memory:") as storage:
            memory = ThreatMindMemory(storage, bank_id=bank)
            baseline = Alert(alert_id="SMOKE-BASE", timestamp=utc_now(), surface=Surface.EHR_DB,
                             account="synthetic-rad-backup", app_id="synthetic-pacs",
                             external_domain="pacs.hospital.internal", phi_types=["imaging_metadata"],
                             description="Scheduled radiology archive to internal PACS.", query_count=40,
                             metadata={"department": "Radiology"})
            current = baseline.model_copy(update={"alert_id": "SMOKE-CURRENT",
                "external_domain": "unapproved.example", "description": "Archive destination changed."})
            record = memory.retain_incident(baseline, AnalystVerdict(
                alert_id=baseline.alert_id, verdict=VerdictType.FALSE_POSITIVE,
                note="Verified scheduled internal archive."))
            print("Hindsight retain:", record.backend)
            recalled, backend = memory.recall_related(current)
            found = any(m.incident_id == baseline.alert_id for m in recalled)
            print("Hindsight recall:", backend, "baseline_found:", found)
            reflection = memory.reflect_with_provenance()
            print("Hindsight reflect live:", reflection.get("is_cloud_reflection", False))
            agent = ThreatMindAgent()
            flags = run_deterministic_checks(current)
            plain = agent.investigate_stateless(current, flags)
            plain_provider = agent.last_provider
            assisted = agent.investigate_with_hindsight(current, flags, recalled,
                recall_explanations=memory.explain_recall(current, recalled),
                workflow_comparisons=memory.compare_workflow_behavior(current, recalled))
            print("Groq stateless:", plain_provider, "error:", bool(plain.error))
            print("Groq assisted:", agent.last_provider, "error:", bool(assisted.error))
            success = (record.backend == "hindsight_cloud" and backend == "hindsight_cloud"
                       and found and reflection.get("is_cloud_reflection", False)
                       and plain_provider.startswith("groq:") and agent.last_provider.startswith("groq:")
                       and not plain.error and not assisted.error)
            memory.close()
    except Exception as exc:
        detail = str(exc)
        for name in ("HINDSIGHT_API_KEY", "GROQ_API_KEY"):
            key = os.getenv(name, "")
            if key:
                detail = detail.replace(key, "[redacted]")
        print("Live test failed:", type(exc).__name__, detail[:400])
    finally:
        if created:
            try:
                client.delete_bank(bank_id=bank)
                print("Temporary bank removed.")
            except Exception as exc:
                print("Temporary bank cleanup failed:", bank, type(exc).__name__)
                success = False
        close = getattr(client, "close", None)
        if close:
            close()
    return 0 if success else 1


if __name__ == "__main__":
    raise SystemExit(main())

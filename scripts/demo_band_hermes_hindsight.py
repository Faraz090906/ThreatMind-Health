"""Repeatable Demo: Legitimate Radiology Backup -> Changed Destination -> Band 3-Agent Handoff -> Hermes Read-Only SOC Query.

Demonstrates ThreatMind Health's complete cross-agent Hindsight story:
  1. Legitimate scheduled Radiology backup to `pacs.hospital.internal` is marked FALSE_POSITIVE and retained in Hindsight.
  2. Later backup-like event changes destination to `unapproved-archive.external.example`; ThreatMind recalls the
     baseline, flags the destination deviation (`prior_verdict_cannot_auto_apply=True`), and elevates risk.
  3. Band AI 3-Agent Room Adapter (`Investigation Agent`, `Memory Agent`, `Verification Agent`) emits strictly
     privacy-scrubbed SOC handoffs (and dispatches live to a Band room when `--band-room <CHAT_ID>` is passed
     and Band Desktop/daemon is signed in).
  4. Hermes Read-Only SOC Bridge (`auto_retain=False`) queries the exact same Hindsight SOC bank to explain
     why the second backup was flagged while the earlier baseline was suppressed — with zero access to patient charts.

Usage:
    python scripts/demo_band_hermes_hindsight.py
    python scripts/demo_band_hermes_hindsight.py --live --band-room <CHAT_ID>
"""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dotenv import load_dotenv

load_dotenv(ROOT / ".env", override=False)

from backend.band_hermes_bridge import BAND_BRIDGE, HERMES_BRIDGE
from backend.schemas import Alert, Surface, VerdictType, utc_now
from backend.service import ThreatMindService


def main() -> int:
    parser = argparse.ArgumentParser(description="Repeatable Band + Hermes + Hindsight SOC demo.")
    parser.add_argument("--live", action="store_true", help="Use live Groq & Hindsight Cloud from .env.")
    parser.add_argument("--band-room", default="", help="Optional live Band room CHAT_ID to dispatch 3-agent handoffs.")
    parser.add_argument("--band-peer", default="", help="Optional Band peer handle (owner/handle) for `band send --as`.")
    args = parser.parse_args()

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
        db_path = Path(td) / "demo_band_hermes.db"
        if args.live:
            svc = ThreatMindService(db_path=str(db_path))
        else:
            svc = ThreatMindService(db_path=str(db_path), groq_api_key="", hindsight_api_key="")

        try:
            # Step 1: Legitimate scheduled Radiology PACS archive -> analyst marks FALSE_POSITIVE -> retained in Hindsight
            baseline = Alert(
                alert_id="DEMO-RAD-BASE-001",
                timestamp=utc_now(),
                surface=Surface.OUTBOUND_API,
                account="svc.rad-backup",
                app_id="pacs-archiver",
                external_domain="pacs.hospital.internal",
                phi_types=["imaging_metadata"],
                description="Scheduled nightly Radiology PACS checksum backup to approved internal archive.",
                query_count=42,
                metadata={"department": "Radiology", "event_type": "export", "outcome": "allowed"},
            )
            svc.storage.save_alert(baseline)
            svc.submit_analyst_verdict(
                alert_id=baseline.alert_id,
                verdict=VerdictType.FALSE_POSITIVE,
                note="Verified scheduled Radiology nightly backup to internal PACS (pacs.hospital.internal).",
                analyst_id="soc.lead",
            )

            # Step 2: Later backup-like event changes destination -> ThreatMind recalls baseline & catches deviation
            changed = Alert(
                alert_id="DEMO-RAD-DEV-002",
                timestamp=utc_now(),
                surface=Surface.OUTBOUND_API,
                account="svc.rad-backup",
                app_id="pacs-archiver",
                external_domain="unapproved-archive.external.example",
                phi_types=["imaging_metadata", "diagnosis"],
                description="Nightly-style Radiology export sent to external unapproved domain.",
                query_count=48,
                metadata={"department": "Radiology", "event_type": "export", "outcome": "denied"},
            )
            svc.storage.save_alert(changed)
            inv = svc.investigate_alert(
                changed.alert_id,
                mode="dual",
                include_reflection=args.live,
                recall_budget="mid",
            )

            # Step 3: Band AI 3-Agent Room Handoff (sanitized SOC metadata only)
            band_out = BAND_BRIDGE.dispatch_handoffs(
                inv,
                room_id=args.band_room or None,
                peer_handle=args.band_peer or None,
                live_send=bool(args.band_room),
            )

            # Step 4: Hermes Read-Only Cross-Agent Query (`auto_retain=False`, SOC bank only)
            hermes_out = HERMES_BRIDGE.query_soc_memory(
                svc,
                "Why was svc.rad-backup flagged when an earlier Radiology backup was marked false positive?",
                top_k=4,
                include_reflection=args.live,
            )

            output = {
                "mode": "live_cloud" if args.live else "offline_deterministic",
                "integrations_status": {
                    "band_ai": BAND_BRIDGE.probe_status(),
                    "hermes": HERMES_BRIDGE.probe_status(svc.memory.bank_id),
                },
                "step_1_baseline_retained": {
                    "alert_id": baseline.alert_id,
                    "verdict": "FALSE_POSITIVE",
                    "destination": baseline.external_domain,
                },
                "step_2_changed_destination_investigation": {
                    "alert_id": changed.alert_id,
                    "destination": changed.external_domain,
                    "memory_backend": inv.get("memory_backend"),
                    "recalled_incident_ids": [m.get("incident_id") for m in (inv.get("recalled_memories") or [])],
                    "stateless_risk": (inv.get("stateless") or {}).get("risk_level"),
                    "hindsight_risk": (inv.get("hindsight") or {}).get("risk_level"),
                    "workflow_comparisons": inv.get("workflow_comparisons"),
                },
                "step_3_band_three_agent_handoff": band_out,
                "step_4_hermes_readonly_soc_query": hermes_out,
            }
            print(json.dumps(output, indent=2))
            return 0
        finally:
            svc.close()


if __name__ == "__main__":
    raise SystemExit(main())

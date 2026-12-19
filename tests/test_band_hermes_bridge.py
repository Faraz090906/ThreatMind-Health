"""Unit & API integration tests for the additive Band AI & Hermes Read-Only SOC Bridge."""
from __future__ import annotations

import json

import pytest
from starlette.testclient import TestClient

from backend import api as api_module
from backend.band_hermes_bridge import BandRoomBridge, HermesReadOnlyBridge
from backend.schemas import Alert, Surface, VerdictType, utc_now
from backend.service import ThreatMindService
from hospital_app.backend.hospital_runtime import seed_hospital_demo
from hospital_app.backend.hospital_service import HospitalService


@pytest.fixture
def bridge_env(tmp_path):
    db_path = tmp_path / "bridge_test.db"
    soc = ThreatMindService(db_path=str(db_path), groq_api_key="", hindsight_api_key="")
    hosp = HospitalService(db_path, soc=soc, owns_soc=False)
    seed_hospital_demo(hosp, "synthetic-test-password", seed=42, include_all_roles=True)
    api_module.configure_services(soc, hosp)
    client = TestClient(api_module.app)
    yield {"soc": soc, "hosp": hosp, "client": client}
    api_module.configure_services(None, None)
    hosp.close()
    soc.close()


def test_band_probe_honestly_reports_daemon_offline_and_ready():
    """BandRoomBridge must honestly distinguish daemon_offline vs connected via `band preflight --json`."""
    def fake_offline(args, timeout_s=5.0):
        if "--version" in args:
            return 0, "band 0.6.3", ""
        return 1, json.dumps({"ready": False, "daemon": "unreachable"}), "daemon unreachable"

    offline_bridge = BandRoomBridge(cli_path="band.exe", runner=fake_offline)
    st_off = offline_bridge.probe_status()
    assert st_off["installed"] is True
    assert st_off["version"] == "band 0.6.3"
    assert st_off["ready"] is False
    assert st_off["status"] == "daemon_offline"

    def fake_ready(args, timeout_s=5.0):
        if "--version" in args:
            return 0, "band 0.6.3", ""
        if "preflight" in args:
            return 0, json.dumps({"ready": True}), ""
        return 0, "sent", ""

    ready_bridge = BandRoomBridge(cli_path="band.exe", runner=fake_ready)
    st_on = ready_bridge.probe_status()
    assert st_on["ready"] is True
    assert st_on["status"] == "connected"


def test_band_three_agent_handoffs_scrub_secrets_and_dispatch_only_when_ready():
    """Verify all 3 Band SOC agents scrub secrets and never fake live delivery when daemon is offline."""
    inv = {
        "alert_id": "ALT-BAND-001",
        "alert": {"alert_id": "ALT-BAND-001", "surface": "OUTBOUND_API"},
        "hindsight_rule_flags": {"triggered": ["unknown_domain", "sensitive_data_export"]},
        "stateless": {"risk_level": "MEDIUM"},
        "hindsight": {
            "risk_level": "HIGH",
            "summary": "Destination changed; leaked key gsk_SECRETTOKEN1234567890 must be scrubbed.",
            "what_memory_changed": "Deviates from prior internal PACS archive.",
            "recommended_actions": ["Verify destination with Radiology supervisor"],
            "uncertainty": ["Confirm whether maintenance window changed"],
        },
        "memory_backend": "local_fallback",
        "recalled_memories": [{"incident_id": "DEMO-RAD-BASE-001"}],
        "workflow_comparisons": [
            {
                "incident_id": "DEMO-RAD-BASE-001",
                "prior_verdict_cannot_auto_apply": True,
                "deviations": [{"attribute": "destination", "baseline": "pacs.hospital.internal", "current": "evil.example"}],
            }
        ],
    }

    # Offline daemon -> honest band_not_ready, 0 sent, secrets still scrubbed
    off_bridge = BandRoomBridge(
        cli_path="band.exe",
        runner=lambda args, timeout_s=5.0: (0, "band 0.6.3", "") if "--version" in args else (1, '{"ready": false}', "down"),
    )
    res_off = off_bridge.dispatch_handoffs(inv, room_id="room-soc-1", live_send=True)
    assert res_off["delivery_status"] == "band_not_ready"
    assert res_off["sent_count"] == 0
    assert len(res_off["handoffs"]) == 3
    assert "gsk_SECRETTOKEN1234567890" not in json.dumps(res_off["handoffs"])

    # Ready daemon -> invokes real `band room send` 3 times (once per SOC agent)
    sent_cmds: list[list[str]] = []

    def ready_runner(args, timeout_s=5.0):
        if "--version" in args:
            return 0, "band 0.6.3", ""
        if "preflight" in args:
            return 0, '{"ready": true}', ""
        if "list" in args:
            return 0, "", ""
        sent_cmds.append(args)
        return 0, "ok", ""

    on_bridge = BandRoomBridge(cli_path="band.exe", runner=ready_runner)
    res_on = on_bridge.dispatch_handoffs(inv, room_id="room-soc-1", live_send=True)
    assert res_on["delivery_status"] == "sent_to_band"
    assert res_on["sent_count"] == 3
    assert len(sent_cmds) == 3
    assert all("room" in c and "send" in c and "room-soc-1" in c for c in sent_cmds)


def test_hermes_readonly_soc_bridge_never_retains_and_recalls_verified_verdicts(bridge_env):
    """Hermes bridge must enforce auto_retain=False, never mutate memory count, and surface verified verdicts."""
    soc: ThreatMindService = bridge_env["soc"]
    client: TestClient = bridge_env["client"]

    base = Alert(
        alert_id="HERMES-RAD-001",
        timestamp=utc_now(),
        surface=Surface.OUTBOUND_API,
        account="svc.rad-backup",
        app_id="pacs-archiver",
        external_domain="pacs.hospital.internal",
        phi_types=["imaging_metadata"],
        description="Scheduled nightly Radiology PACS checksum backup.",
        query_count=40,
        metadata={"department": "Radiology"},
    )
    soc.storage.save_alert(base)
    soc.submit_analyst_verdict(base.alert_id, VerdictType.FALSE_POSITIVE, "Verified nightly PACS backup.", analyst_id="soc.lead")
    before_count = len(soc.memory.records())

    # Query via HTTP API endpoint
    q_resp = client.post(
        "/api/integrations/hermes/query",
        json={"question": "Why was svc.rad-backup nightly Radiology PACS backup marked false positive?"},
    )
    assert q_resp.status_code == 200
    data = q_resp.json()
    assert data["auto_retain"] is False
    assert data["phi_isolation_enforced"] is True
    assert data["advisory_only"] is True
    assert "HERMES-RAD-001" in data["incident_ids"]
    # Strictly read-only: retained count unchanged!
    assert len(soc.memory.records()) == before_count

    # Status endpoint reports all 4 subsystems honestly
    st_resp = client.get("/api/integrations/status")
    assert st_resp.status_code == 200
    st = st_resp.json()
    assert {"hindsight", "groq", "band_ai", "hermes"} <= set(st.keys())
    assert st["hermes"]["auto_retain"] is False

    # Band handoff API endpoint returns 3 sanitized agent packets
    ho_resp = client.post(
        f"/api/integrations/band/handoff/{base.alert_id}",
        json={"live_send": False},
    )
    assert ho_resp.status_code == 200
    ho = ho_resp.json()
    assert ho["delivery_status"] == "prepared_only"
    assert [h["agent_id"] for h in ho["handoffs"]] == [
        "investigation-agent",
        "memory-agent",
        "verification-agent",
    ]

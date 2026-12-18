"""Shared contract integration checks using synthetic data and local memory."""
from backend.service import ThreatMindService
from backend.schemas import InvestigationMode, VerdictType
from backend.rules import run_deterministic_checks


def test_alerts_and_rules(tmp_path):
    service = ThreatMindService(db_path=str(tmp_path / "test.db"))
    alerts = service.list_alerts()
    assert len(alerts) == 500
    assert run_deterministic_checks(service.storage.get_alert("INC-004")).unknown_domain
    service.close()


def test_memory_round_trip(tmp_path):
    service = ThreatMindService(db_path=str(tmp_path / "test.db"))
    service.memory.client = None
    service.agent.client = None
    service.seed_demo_memory()
    service.submit_analyst_verdict("INC-001", VerdictType.CONFIRMED_THREAT, "Seed oncology probe")
    result = service.investigate_alert("INC-002")
    assert result["stateless"]["mode"] == InvestigationMode.STATELESS.value
    assert result["memory_backend"] == "local_fallback"
    assert any(m["incident_id"] == "INC-001" for m in result["recalled_memories"])
    verdict_res = service.submit_analyst_verdict("INC-002", VerdictType.CONFIRMED_THREAT, "Synthetic review")
    assert verdict_res["memory_backend"] == "local_fallback"
    assert verdict_res["verdict"]["verdict"] == VerdictType.CONFIRMED_THREAT.value
    service.close()

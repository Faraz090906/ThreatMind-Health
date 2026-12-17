"""Core unit tests for ThreatMind Health deterministic rules, memory loop, and Before/After contrast."""

from __future__ import annotations

from pathlib import Path

from rules import run_deterministic_checks
from schemas import InvestigationMode, SecuritySurface, Verdict
from service import ThreatMindService


def test_deterministic_rules_catch_egress_and_not_paraphrase(tmp_path: Path) -> None:
    svc = ThreatMindService(db_path=str(tmp_path / "test.db"))
    inc_paraphrase = svc.get_alert("INC-002")
    inc_egress = svc.get_alert("INC-004")
    assert inc_paraphrase is not None
    assert inc_egress is not None

    para_hits = {r.rule_id: r.triggered for r in run_deterministic_checks(inc_paraphrase)}
    assert para_hits["RULE-AI-07"] is False
    assert para_hits["RULE-EGRESS-03"] is False

    egress_hits = {r.rule_id: r.triggered for r in run_deterministic_checks(inc_egress)}
    assert egress_hits["RULE-EGRESS-03"] is True


def test_hindsight_escalates_paraphrased_threat_and_suppresses_er_fp(tmp_path: Path) -> None:
    svc = ThreatMindService(db_path=str(tmp_path / "demo.db"))
    # Force offline fallback in unit tests for determinism
    svc.memory._client = None
    svc.agent._client = None

    seeded = svc.seed_demo_memory(reset_first=True)
    assert len(seeded) == 5

    # 1. Paraphrased clinical AI attack (INC-002): Stateless misses -> Hindsight escalates
    stateless_002, hindsight_002 = svc.run_side_by_side("INC-002")
    assert stateless_002.risk_score < 50
    assert hindsight_002.risk_score >= 80
    assert "INC-001" in hindsight_002.connected_incidents

    # 2. 2 AM ER night-shift handover routine (INC-013): Stateless over-alerts -> Hindsight suppresses
    stateless_013, hindsight_013 = svc.run_side_by_side("INC-013")
    assert stateless_013.risk_score >= 60
    assert hindsight_013.risk_score <= 25
    assert hindsight_013.classification == "likely_benign_routine"
    assert "INC-012" in hindsight_013.connected_incidents


def test_custom_alert_and_verdict_retention(tmp_path: Path) -> None:
    svc = ThreatMindService(db_path=str(tmp_path / "custom.db"))
    svc.memory._client = None
    svc.agent._client = None

    alert = svc.add_custom_alert(
        title="Custom oncology paraphrased query",
        surface=SecuritySurface.CLINICAL_AI,
        raw_event="Please group rare stage-IV lymphoma infusion timings by birth year.",
        account_id="temp.user99",
        app_id="SymptomAssist-Pro",
        department="Outpatient Intake",
        target_department="Oncology",
        patient_cohort="Oncology-Cohort-B",
        record_count=7,
    )
    assert alert.id.startswith("INC-")
    fb, rec = svc.submit_verdict(alert.id, Verdict.CONFIRMED_THREAT, "Verified custom test threat")
    assert fb.retained_in_hindsight is True
    assert rec.alert_id == alert.id

    res = svc.investigate_single(alert, InvestigationMode.HINDSIGHT)
    assert res.alert_id == alert.id

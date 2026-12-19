"""Synthetic hospital authorization, SOC and response integration tests."""
import json
from datetime import timedelta
from types import SimpleNamespace

import pytest

from hospital_app.backend.hospital_chat import answer_hospital_question
from hospital_app.backend.hospital_runtime import seed_hospital_demo
from hospital_app.backend.hospital_service import HospitalService
from backend.rules import run_deterministic_checks
from backend.schemas import Alert, AnalystVerdict, Surface, VerdictType, utc_now
from backend.service import ThreatMindService
from backend.storage import Storage
from memory import ThreatMindMemory


@pytest.fixture
def hospital(tmp_path):
    path = tmp_path / "hospital.db"
    soc = ThreatMindService(db_path=str(path), groq_api_key="", hindsight_api_key="")
    service = HospitalService(path, soc=soc)
    yield service
    service.close()
    soc.close()


@pytest.fixture
def demo(hospital):
    ids = seed_hospital_demo(hospital, "synthetic-test-password")
    tokens = {
        name: hospital.login(username, "synthetic-test-password")["token"]
        for name, username in {
            "admin": "security.demo", "patient": "patient.demo",
            "other": "patient.other", "doctor": "doctor.demo",
        }.items()
    }
    return ids, tokens


def test_access_and_real_soc_event(hospital, demo):
    ids, tokens = demo
    assert hospital.read_record(tokens["patient"], ids["patient_id"])["assessments"]
    assert hospital.read_record(tokens["doctor"], ids["patient_id"])["appointments"]
    assert hospital.accessible_patients(tokens["doctor"]) == [ids["patient_id"]]
    with pytest.raises(PermissionError):
        hospital.read_record(tokens["other"], ids["patient_id"])
    with pytest.raises(PermissionError):
        hospital.read_record(tokens["doctor"], ids["other_patient_id"])
    with pytest.raises(PermissionError):
        hospital.security_events(tokens["patient"])
    events = hospital.security_events(tokens["admin"])
    denied = next(e["alert"] for e in events if e["alert"]["account"] == ids["other_account"])
    assert run_deterministic_checks(Alert.model_validate(denied)).unauthorized_access
    assert hospital.soc.get_alert(denied["alert_id"])
    report = hospital.investigate(tokens["admin"], denied["alert_id"])
    assert report["stateless"] and report["hindsight"]
    assert report["advisory_only"]


def test_approval_and_revocation(hospital, demo):
    ids, tokens = demo
    with pytest.raises(PermissionError):
        hospital.read_record(tokens["other"], ids["patient_id"])
    event = next(e["alert"] for e in hospital.security_events(tokens["admin"])
                 if e["alert"]["account"] == ids["other_account"])
    with pytest.raises(PermissionError):
        hospital.request_session_revocation(tokens["patient"], event["alert_id"], ids["other_account"])
    with pytest.raises(ValueError):
        hospital.request_session_revocation(tokens["admin"], event["alert_id"], ids["patient_account"])
    action = hospital.request_session_revocation(tokens["admin"], event["alert_id"], ids["other_account"])
    with pytest.raises(PermissionError):
        hospital.execute_session_revocation(tokens["admin"], action)
    with pytest.raises(PermissionError):
        hospital.approve_session_revocation(tokens["other"], action)
    hospital.approve_session_revocation(tokens["admin"], action)
    assert hospital.execute_session_revocation(tokens["admin"], action)["verified"]
    with pytest.raises(PermissionError):
        hospital.accessible_patients(tokens["other"])
    with pytest.raises(PermissionError):
        hospital.execute_session_revocation(tokens["admin"], action)
    notification = hospital.draft_notification(tokens["admin"], event["alert_id"], ids["other_account"])
    status = hospital.response_status(tokens["admin"])
    assert next(n for n in status["notifications"] if n["id"] == notification)["status"] == "DRAFT"
    assert any(r["action"] == "response_executed" for r in hospital.audit_trail(tokens["admin"]))


def test_chat_authorizes_before_provider_and_minimizes_logs(hospital, demo):
    ids, tokens = demo
    question = "Synthetic private question marker"
    with pytest.raises(PermissionError):
        answer_hospital_question(hospital, tokens["other"], ids["patient_id"], question, use_groq=True)
    result = answer_hospital_question(hospital, tokens["patient"], ids["patient_id"], question)
    assert result["status"] == "provider_unavailable"
    assert result["record"]["assessments"]
    assert question not in json.dumps(hospital.security_events(tokens["admin"]))
    assert question not in json.dumps(hospital.audit_trail(tokens["admin"]))


def test_staff_approval_and_logout(hospital, demo):
    ids, tokens = demo
    staff = hospital.create_staff(tokens["admin"], "nurse.test", "synthetic-test-password", "NURSE", "ER")
    with pytest.raises(PermissionError):
        hospital.login("nurse.test", "synthetic-test-password")
    with pytest.raises(PermissionError):
        hospital.approve_staff(tokens["patient"], staff)
    hospital.approve_staff(tokens["admin"], staff)
    hospital.assign_patient(tokens["admin"], staff, ids["patient_id"])
    token = hospital.login("nurse.test", "synthetic-test-password")["token"]
    assert hospital.read_record(token, ids["patient_id"])
    hospital.logout(token)
    with pytest.raises(PermissionError):
        hospital.accessible_patients(token)


def test_outbox_retry(hospital, demo, monkeypatch):
    ids, tokens = demo
    original = hospital.soc.save_alert
    def fail(_):
        raise OSError("synthetic failure")
    monkeypatch.setattr(hospital.soc, "save_alert", fail)
    with pytest.raises(PermissionError):
        hospital.read_record(tokens["other"], ids["patient_id"])
    assert any(not e["delivered"] for e in hospital.security_events(tokens["admin"]))
    monkeypatch.setattr(hospital.soc, "save_alert", original)
    assert hospital.flush_security_events()["delivered"] >= 1
    assert all(e["delivered"] for e in hospital.security_events(tokens["admin"]))


def test_login_throttle(hospital, demo):
    for _ in range(5):
        with pytest.raises(PermissionError):
            hospital.login("patient.demo", "incorrect-password")
    with pytest.raises(PermissionError):
        hospital.login("patient.demo", "synthetic-test-password")


def test_recall_excludes_future_and_current_incidents():
    now = utc_now()
    with Storage(":memory:") as storage:
        memory = ThreatMindMemory(storage, api_key="", bank_id="time-test")
        current = Alert(alert_id="CURRENT", timestamp=now, surface=Surface.EHR_DB,
                        account="synthetic-account", app_id="synthetic-app",
                        description="Synthetic routine")
        for incident_id, timestamp in [("PAST", now - timedelta(days=1)),
                                       ("FUTURE", now + timedelta(days=1)),
                                       ("CURRENT", now)]:
            alert = current.model_copy(update={"alert_id": incident_id, "timestamp": timestamp})
            memory.retain_incident(alert, AnalystVerdict(
                alert_id=incident_id, verdict=VerdictType.FALSE_POSITIVE, note="Synthetic review"))
        recalled, backend = memory.recall_related(current)
        assert backend == "local_fallback"
        assert {m.incident_id for m in recalled} == {"PAST"}


def test_chat_live_adapter_and_denial(hospital, demo, monkeypatch):
    import groq
    ids, tokens = demo
    calls = []
    def complete(**kwargs):
        calls.append(kwargs)
        return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content="Synthetic summary"))])
    monkeypatch.setenv("GROQ_API_KEY", "synthetic-test-key")
    monkeypatch.setattr(groq, "Groq", lambda **kw: SimpleNamespace(
        chat=SimpleNamespace(completions=SimpleNamespace(create=complete))))
    with pytest.raises(PermissionError):
        answer_hospital_question(hospital, tokens["other"], ids["patient_id"], "Summarize", use_groq=True)
    assert not calls
    result = answer_hospital_question(hospital, tokens["doctor"], ids["patient_id"], "Summarize", use_groq=True)
    assert result["provider"] == "groq" and result["answer"] == "Synthetic summary"
    assert len(calls) == 1

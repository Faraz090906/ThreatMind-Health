"""End-to-end tests for all 9 hospital roles, 6 FHIR resources, documents, inventory, and intelligent chatbot."""
from __future__ import annotations

import pytest
from starlette.testclient import TestClient

from backend import api as api_module
from hospital_app.backend.hospital_runtime import seed_hospital_demo
from hospital_app.backend.hospital_service import HospitalService
from backend.service import ThreatMindService


@pytest.fixture
def full_env(tmp_path):
    db_path = tmp_path / "full_hospital.db"
    soc = ThreatMindService(db_path=str(db_path), groq_api_key="", hindsight_api_key="")
    hospital = HospitalService(db_path, soc=soc, owns_soc=False)
    ids = seed_hospital_demo(
        hospital,
        "synthetic-test-password",
        seed=42,
        extra_patients=2,
        include_all_roles=True,
    )
    api_module.configure_services(soc, hospital)
    client = TestClient(api_module.app)
    yield {"soc": soc, "hospital": hospital, "ids": ids, "client": client}
    api_module.configure_services(None, None)
    hospital.close()
    soc.close()


def _login(client: TestClient, username: str) -> str:
    res = client.post("/api/hospital/auth/login", json={"username": username, "password": "synthetic-test-password"})
    assert res.status_code == 200, res.text
    return res.json()["token"]


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_all_nine_roles_permissions_documents_inventory_and_fhir(full_env):
    client = full_env["client"]
    ids = full_env["ids"]

    p_tok = _login(client, "patient.demo")
    d_tok = _login(client, "doctor.demo")
    s_tok = _login(client, "surgeon.demo")
    n_tok = _login(client, "nurse.demo")
    ph_tok = _login(client, "pharmacist.demo")
    lab_tok = _login(client, "lab.demo")
    inv_tok = _login(client, "inventory.demo")
    hadm_tok = _login(client, "hospital.admin")
    soc_tok = _login(client, "security.demo")

    # 1. Patient respects unreleased records restriction & deterministic appointment lookup with sources
    chart = client.get(f"/api/hospital/patients/{ids['patient_id']}", headers=_auth(p_tok)).json()["record"]
    assert all(c["released"] == 1 for c in chart["consultations"])
    assert all(l["released"] == 1 for l in chart["lab_orders"])
    assert "unreleased_records_notice" in chart

    pat_chat = client.post(
        "/api/hospital/chat",
        headers=_auth(p_tok),
        json={"question": "Show my latest appointment", "use_groq": False, "prefer_deterministic": True},
    )
    assert pat_chat.status_code == 200
    body = pat_chat.json()
    assert body["provider"] == "deterministic_db" and body["metrics"]["groq_calls"] == 0
    assert any(s["type"] == "Appointment" and s["id"] == "APPT-SYN-1001" for s in body["sources"])
    assert body["missing_information"]  # reports unreleased preliminary records honestly

    # Patient blocked from clinical document library and inventory
    assert client.get("/api/hospital/documents/DOC-SURG-001", headers=_auth(p_tok)).status_code == 403
    assert client.get("/api/hospital/inventory", headers=_auth(p_tok)).status_code == 403

    # 2. All 6 documented FHIR resources work for authorized Doctor
    for rtype in ("Patient", "Appointment", "Encounter", "Observation", "DiagnosticReport", "MedicationRequest"):
        fres = client.get(f"/api/hospital/fhir/{rtype}/{ids['patient_id']}", headers=_auth(d_tok))
        assert fres.status_code == 200, f"FHIR {rtype} failed: {fres.text}"

    # 3. Surgeon retrieves surgical procedure manual, de-identified case summary, and surgical inventory
    surg_chat = client.post(
        "/api/hospital/chat",
        headers=_auth(s_tok),
        json={
            "patient_id": ids["patient_id"],
            "question": "Show the laparoscopic surgical procedure manual and required equipment",
            "use_groq": False,
            "prefer_deterministic": True,
        },
    )
    assert surg_chat.status_code == 200
    s_body = surg_chat.json()
    assert any(s["id"] == "DOC-SURG-001" for s in s_body["sources"])
    assert any(s["id"] == "INV-SURG-101" for s in s_body["sources"])

    # 4. Nurse sees assigned care tasks and nursing protocol
    nurse_chat = client.post(
        "/api/hospital/chat",
        headers=_auth(n_tok),
        json={"question": "Show my assigned patients and today's care tasks", "use_groq": False, "prefer_deterministic": True},
    )
    assert nurse_chat.status_code == 200
    assert any(s["id"] == "TASK-SYN-7001" for s in nurse_chat.json()["sources"])

    # 5. Pharmacist sees prescriptions & pharmacy stock, DENIED full clinical chart
    assert client.get(f"/api/hospital/patients/{ids['patient_id']}", headers=_auth(ph_tok)).status_code == 403
    assert client.get(f"/api/hospital/fhir/MedicationRequest/{ids['patient_id']}", headers=_auth(ph_tok)).status_code == 200
    pharm_chat = client.post(
        "/api/hospital/chat",
        headers=_auth(ph_tok),
        json={"patient_id": ids["patient_id"], "question": "Show existing prescription and pharmacy stock", "use_groq": False, "prefer_deterministic": True},
    )
    assert pharm_chat.status_code == 200
    assert any(s["id"] == "RX-SYN-4001" for s in pharm_chat.json()["sources"])
    assert any(s["id"] == "INV-PHARM-301" for s in pharm_chat.json()["sources"])

    # 6. Lab Staff sees pending lab orders & DiagnosticReport, DENIED full clinical chart
    assert client.get(f"/api/hospital/patients/{ids['patient_id']}", headers=_auth(lab_tok)).status_code == 403
    assert client.get(f"/api/hospital/fhir/DiagnosticReport/{ids['patient_id']}", headers=_auth(lab_tok)).status_code == 200
    lab_chat = client.post(
        "/api/hospital/chat",
        headers=_auth(lab_tok),
        json={"question": "Show pending laboratory orders", "use_groq": False, "prefer_deterministic": True},
    )
    assert lab_chat.status_code == 200
    assert any(s["id"] == "LAB-SYN-5002" for s in lab_chat.json()["sources"])

    # 7. Inventory Manager queries stock, Nurse requests replenishment, Inventory Manager approves (never auto-changed!)
    assert client.get(f"/api/hospital/patients/{ids['patient_id']}", headers=_auth(inv_tok)).status_code == 403
    req_rep = client.post(
        "/api/hospital/inventory/replenish",
        headers=_auth(n_tok),
        json={"item_id": "INV-SURG-103", "quantity_requested": 20, "reason": "Below reorder threshold"},
    )
    assert req_rep.status_code == 201 and req_rep.json()["status"] == "PENDING"
    req_id = req_rep.json()["id"]
    # Nurse cannot self-approve replenishment
    assert client.post(f"/api/hospital/admin/inventory/replenish/{req_id}/approve", headers=_auth(n_tok)).status_code == 403
    app_rep = client.post(f"/api/hospital/admin/inventory/replenish/{req_id}/approve", headers=_auth(inv_tok))
    assert app_rep.status_code == 200 and app_rep.json()["status"] == "APPROVED"

    # 8. Hospital Admin sees operational metrics (pending staff, shortages) and is DENIED raw clinical charts & SOC audit
    assert client.get(f"/api/hospital/patients/{ids['patient_id']}", headers=_auth(hadm_tok)).status_code == 403
    assert client.get("/api/hospital/soc/audit", headers=_auth(hadm_tok)).status_code == 403
    ops_chat = client.post(
        "/api/hospital/chat",
        headers=_auth(hadm_tok),
        json={"question": "Show pending staff approvals and inventory shortages", "use_groq": False, "prefer_deterministic": True},
    )
    assert ops_chat.status_code == 200
    assert "pending.nurse" in ops_chat.json()["answer"]

    # 9. Security Analyst (ADMIN) uses SOC Assistant on real denial event & checks chat efficiency metrics
    soc_chat = client.post(
        "/api/hospital/chat",
        headers=_auth(soc_tok),
        json={"question": "Why was this request flagged? Show related historical incidents.", "use_groq": False, "prefer_deterministic": True},
    )
    assert soc_chat.status_code == 200 and soc_chat.json()["scope"] == "soc_investigation"
    metrics = client.get("/api/hospital/soc/chat-metrics", headers=_auth(soc_tok)).json()
    assert metrics["total_requests"] >= 6


def test_clarification_and_lost_assignment_revokes_old_chat_turns(full_env):
    client = full_env["client"]
    ids = full_env["ids"]

    d_tok = _login(client, "doctor.demo")
    a_tok = _login(client, "security.demo")

    # Doctor has >1 assigned patients (patient.demo + extra_patients[0]); omitting patient_id triggers clarification
    clar = client.post(
        "/api/hospital/chat",
        headers=_auth(d_tok),
        json={"question": "Summarize this patient's previous visit", "use_groq": False, "prefer_deterministic": True},
    )
    assert clar.status_code == 200
    assert clar.json()["status"] == "clarification_needed"
    assert len(clar.json()["clarification_options"]) >= 2

    # Doctor chats about assigned patient.demo -> turns saved
    ok = client.post(
        "/api/hospital/chat",
        headers=_auth(d_tok),
        json={"patient_id": ids["patient_id"], "question": "Show previous visit", "use_groq": False, "prefer_deterministic": True},
    )
    assert ok.status_code == 200
    before = client.get(f"/api/hospital/chat/history?patient_id={ids['patient_id']}", headers=_auth(d_tok)).json()
    assert len(before["turns"]) == 2

    # Admin unassigns doctor from patient.demo -> old conversation turns MUST no longer be exposed
    unassign = client.request(
        "DELETE",
        "/api/hospital/admin/assignments",
        headers=_auth(a_tok),
        json={"account_id": ids["doctor_id"], "patient_id": ids["patient_id"]},
    )
    assert unassign.status_code == 200
    after = client.get(f"/api/hospital/chat/history?patient_id={ids['patient_id']}", headers=_auth(d_tok)).json()
    assert len(after["turns"]) == 0
    # Subsequent chat attempt on unassigned patient is denied (403)
    denied = client.post(
        "/api/hospital/chat",
        headers=_auth(d_tok),
        json={"patient_id": ids["patient_id"], "question": "Show previous visit", "use_groq": False, "prefer_deterministic": True},
    )
    assert denied.status_code == 403


def test_vast_catalog_and_100_case_evaluation_integrity():
    from hospital_app.backend.hospital_catalog_builder import load_or_create_catalog
    from eval_100 import run_full_100_evaluation

    catalog = load_or_create_catalog()
    assert len(catalog["departments"]) >= 14
    assert len(catalog["documents"]) >= 24
    assert len(catalog["inventory"]) >= 42
    assert len(catalog["guidelines"]) >= 10
    assert len(catalog["integrations"]) >= 6

    summary = run_full_100_evaluation(split=None, use_live=False, save_outputs=False)
    assert summary["cases_total"] == 100
    assert summary["stateless"]["classification"]["accuracy"] >= 0.95
    assert summary["hindsight_with_cache"]["classification"]["accuracy"] >= 0.95
    assert summary["hindsight_with_cache"]["retrieval_and_safety"]["behavioural_deviation_detection_rate"] == 1.0
    assert summary["hindsight_with_cache"]["retrieval_and_safety"]["non_auto_whitelist_rate"] == 1.0
    assert summary["hindsight_with_cache"]["integrity_checks"]["duplicate_retain_suppressed"] is True
    assert summary["hindsight_with_cache"]["integrity_checks"]["stale_cache_invalidated"] is True
    assert summary["hindsight_with_cache"]["integrity_checks"]["future_leakage_count"] == 0
    assert summary["hindsight_with_cache"]["integrity_checks"]["unauthorized_data_exposure_count"] == 0
    assert summary["hindsight_with_cache"]["efficiency"]["cache_hits"] >= 20

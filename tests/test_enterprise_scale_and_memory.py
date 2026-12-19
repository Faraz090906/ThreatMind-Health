"""Tests for 252-item atomic inventory ledger, dedicated recall cache, triage gate, and 1,000-patient enterprise scale."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

import pytest
from starlette.testclient import TestClient

from backend import api as api_module
from hospital_app.backend.hospital_runtime import seed_hospital_demo
from hospital_app.backend.hospital_service import HospitalService
from backend.schemas import Alert, AnalystVerdict, Surface, VerdictType, utc_now
from backend.service import ThreatMindService
from backend.storage import Storage
from memory import ThreatMindMemory
from scripts.seed_enterprise_hospital import seed_enterprise_scale


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_atomic_inventory_3step_ledger_and_outbox_archive(tmp_path):
    db_path = tmp_path / "ledger.db"
    soc = ThreatMindService(db_path=str(db_path), groq_api_key="", hindsight_api_key="")
    hospital = HospitalService(db_path, soc=soc, owns_soc=False)
    seed_hospital_demo(hospital, "synthetic-test-password", include_all_roles=True)
    api_module.configure_services(soc, hospital)
    client = TestClient(api_module.app)
    try:
        n_tok = client.post("/api/hospital/auth/login", json={"username": "nurse.demo", "password": "synthetic-test-password"}).json()["token"]
        inv_tok = client.post("/api/hospital/auth/login", json={"username": "inventory.demo", "password": "synthetic-test-password"}).json()["token"]
        adm_tok = client.post("/api/hospital/auth/login", json={"username": "security.demo", "password": "synthetic-test-password"}).json()["token"]

        # Verify 252 authoritative catalog items loaded
        inv_list = client.get("/api/hospital/inventory", headers=_auth(inv_tok))
        assert inv_list.status_code == 200 and inv_list.json()["total"] >= 250
        before_item = next(i for i in inv_list.json()["items"] if i["item_id"] == "INV-SURG-103")
        before_qty = before_item["quantity_available"]

        # Step 1: Nurse requests replenishment
        req = client.post(
            "/api/hospital/inventory/replenish",
            headers=_auth(n_tok),
            json={"item_id": "INV-SURG-103", "quantity_requested": 25, "reason": "Threshold restock"},
        )
        assert req.status_code == 201
        req_id = req.json()["id"]

        # Cannot receive before approval
        assert client.post(f"/api/hospital/admin/inventory/replenish/{req_id}/receive", headers=_auth(inv_tok)).status_code == 400

        # Step 2: Inventory Manager approves
        assert client.post(f"/api/hospital/admin/inventory/replenish/{req_id}/approve", headers=_auth(inv_tok)).status_code == 200

        # Nurse cannot receive stock (403)
        assert client.post(f"/api/hospital/admin/inventory/replenish/{req_id}/receive", headers=_auth(n_tok)).status_code == 403

        # Step 3: Inventory Manager receives -> atomic increment + ledger row
        rec = client.post(f"/api/hospital/admin/inventory/replenish/{req_id}/receive", headers=_auth(inv_tok))
        assert rec.status_code == 200
        assert rec.json()["status"] == "RECEIVED"
        assert rec.json()["delta"] == 25
        assert rec.json()["quantity_after"] == before_qty + 25

        # Double receive blocked (400)
        assert client.post(f"/api/hospital/admin/inventory/replenish/{req_id}/receive", headers=_auth(inv_tok)).status_code == 400

        # Ledger recorded movement
        ledger = client.get("/api/hospital/inventory/ledger?item_id=INV-SURG-103", headers=_auth(inv_tok))
        assert ledger.status_code == 200 and ledger.json()["total"] == 1
        assert ledger.json()["ledger"][0]["delta"] == 25

        # Routine outbox archiver runs cleanly (older_than_days=0 archives delivered allowed events)
        arch = client.post("/api/hospital/soc/outbox/archive?older_than_days=0", headers=_auth(adm_tok))
        assert arch.status_code == 200 and "archived_count" in arch.json()
    finally:
        api_module.configure_services(None, None)
        hospital.close()
        soc.close()


def test_dedicated_recall_cache_ttl_sweep_and_invalidation():
    now = utc_now()
    with Storage(":memory:") as storage:
        mem = ThreatMindMemory(storage, api_key="", bank_id="cache-table-test")
        base = Alert(
            alert_id="C-BASE-1",
            timestamp=now - timedelta(days=2),
            surface=Surface.OUTBOUND_API,
            account="svc.cache",
            app_id="pacs-sync",
            external_domain="pacs.hospital.internal",
            description="Scheduled archive.",
        )
        cur = base.model_copy(update={"alert_id": "C-CUR-1", "timestamp": now, "external_domain": "evil.example"})
        mem.retain_incident(base, AnalystVerdict(alert_id="C-BASE-1", verdict=VerdictType.FALSE_POSITIVE, note="Verified"))

        # Cold recall populates dedicated SQLite memory_recall_cache table
        mem.recall_related(cur, use_cache=True)
        assert storage.count_recall_cache("cache-table-test") == 1
        assert mem.efficiency_stats()["cache_misses"] == 1

        # Warm recall hits dedicated cache table
        mem.recall_related(cur, use_cache=True)
        assert mem.efficiency_stats()["cache_hits"] == 1

        # TTL sweep removes expired entries
        with storage._lock, storage._conn:
            storage._conn.execute("UPDATE memory_recall_cache SET expires_at = ?", (time.time() - 10,))
        swept = mem.sweep_expired_cache()
        assert swept == 1 and storage.count_recall_cache("cache-table-test") == 0

        # Repopulate cache then verify retain_incident instantly invalidates bank cache rows
        mem.recall_related(cur, use_cache=True)
        assert storage.count_recall_cache("cache-table-test") == 1
        mem.retain_incident(base, AnalystVerdict(alert_id="C-BASE-1", verdict=VerdictType.CONFIRMED_THREAT, note="Reclassified"))
        assert storage.count_recall_cache("cache-table-test") == 0


def test_pre_investigation_triage_gate_and_batch_triage(tmp_path):
    db_path = tmp_path / "triage.db"
    soc = ThreatMindService(db_path=str(db_path), groq_api_key="", hindsight_api_key="")
    hospital = HospitalService(db_path, soc=soc, owns_soc=False)
    ids = seed_hospital_demo(hospital, "synthetic-test-password", include_all_roles=False)
    try:
        p_tok = hospital.login("patient.demo", "synthetic-test-password")["token"]
        o_tok = hospital.login("patient.other", "synthetic-test-password")["token"]
        a_tok = hospital.login("security.demo", "synthetic-test-password")["token"]

        # Create one benign routine event (daytime allowed chat) and one denied BOLA event
        benign_alert = Alert(
            alert_id="HOSP-BENIGN-1",
            surface=Surface.CHATBOT_AI,
            timestamp=datetime(2026, 11, 10, 11, 0, tzinfo=timezone.utc),
            account=ids["patient_account"],
            app_id="clinical-chatbot",
            description="Hospital chat: allowed.",
            metadata={"event_type": "chat", "outcome": "allowed"},
        )
        with hospital._transaction() as db:
            db.execute("INSERT INTO hospital_outbox VALUES (?, ?, 0)", (benign_alert.alert_id, benign_alert.model_dump_json()))

        with pytest.raises(PermissionError):
            hospital.read_record(o_tok, ids["patient_id"])

        # Auto-triage skips benign routine event with 0 Groq/Hindsight calls
        skipped = hospital.investigate(a_tok, "HOSP-BENIGN-1", auto_triage=True)
        assert skipped["skipped"] is True and skipped["groq_calls"] == 0 and skipped["hindsight_calls"] == 0

        # Manual analyst override (auto_triage=False) still investigates the benign event
        forced = hospital.investigate(a_tok, "HOSP-BENIGN-1", auto_triage=False)
        assert forced.get("skipped") is not True and forced["hindsight"] is not None

        # Batch triage investigates denied events and skips benign ones
        batch = hospital.triage_pending_events(a_tok, max_events=25)
        assert batch["investigated_count"] >= 1
    finally:
        hospital.close()
        soc.close()


def test_enterprise_1000_patient_seeder_integrity_and_latency(tmp_path):
    db_path = tmp_path / "enterprise.db"
    soc = ThreatMindService(db_path=str(db_path), groq_api_key="", hindsight_api_key="")
    hospital = HospitalService(db_path, soc=soc, owns_soc=False)
    try:
        summary = seed_enterprise_scale(hospital, "synthetic-test-password", seed=42, target_patients=1000)
        assert summary["foreign_key_violations"] == 0
        assert summary["counts"]["hospital_patients"] == 1000
        assert summary["role_counts"]["DOCTOR"] + summary["role_counts"]["SURGEON"] >= 200
        assert summary["counts"]["hospital_accounts"] >= 2050
        assert summary["counts"]["hospital_inventory"] >= 250

        # Idempotent second run keeps exact counts and 0 FK violations
        summary2 = seed_enterprise_scale(hospital, "synthetic-test-password", seed=42, target_patients=1000)
        assert summary2["foreign_key_violations"] == 0
        assert summary2["counts"]["hospital_patients"] == 1000

        # Real login & strict patient isolation on enterprise accounts
        p1 = hospital.login("patient.ent0001", "synthetic-test-password")
        p2 = hospital.login("patient.ent0002", "synthetic-test-password")
        doc = hospital.login("doc.ent0001", "synthetic-test-password")

        t0 = time.perf_counter()
        chart = hospital.read_record(p1["token"], p1["patient_id"])
        chart_ms = (time.perf_counter() - t0) * 1000.0
        assert len(chart["appointments"]) >= 3 and len(chart["consultations"]) >= 2
        assert chart_ms < 250.0  # fast indexed query on 1,000-patient DB

        # Cross-patient BOLA denied
        with pytest.raises(PermissionError):
            hospital.read_record(p2["token"], p1["patient_id"])

        # Doctor sees only assigned subset (not all 1,000 patients!)
        doc_patients = hospital.accessible_patients(doc["token"])
        assert 1 <= len(doc_patients) < 50
    finally:
        hospital.close()
        soc.close()


def test_chatbot_intent_filtered_sources_no_clutter(tmp_path):
    """Verify focused patient queries return ONLY the requested chart section (zero clutter)."""
    from hospital_app.backend.hospital_chat import answer_hospital_question

    db_path = tmp_path / "chat_filter.db"
    soc = ThreatMindService(db_path=str(db_path), groq_api_key="", hindsight_api_key="")
    hospital = HospitalService(db_path, soc=soc, owns_soc=False)
    seed_hospital_demo(hospital, "synthetic-test-password", include_all_roles=False)
    try:
        p_tok = hospital.login("patient.demo", "synthetic-test-password")["token"]

        # Focused appointment question -> ONLY Appointment sources & facts
        appt_res = answer_hospital_question(
            hospital, p_tok, None, "Show my latest appointment", use_groq=False, prefer_deterministic=True
        )
        appt_types = {s["type"] for s in appt_res["sources"]}
        assert appt_types == {"Appointment"}
        assert all("Appointment" in f for f in appt_res["recorded_facts"])

        # Multi-topic question -> ONLY Appointment + Prescription (no labs/imaging/encounters)
        multi_res = answer_hospital_question(
            hospital, p_tok, None, "Show my latest appointment and prescriptions", use_groq=False, prefer_deterministic=True
        )
        multi_types = {s["type"] for s in multi_res["sources"]}
        assert multi_types == {"Appointment", "Prescription"}
    finally:
        hospital.close()
        soc.close()


def test_hindsight_strict_sdk_contract_and_no_redundant_recall(tmp_path):
    """Verify Hindsight retain/recall/reflect pass strict SDK parameters and avoid wasted 3rd recalls."""
    from types import SimpleNamespace

    calls = {"retain": [], "recall": [], "reflect": []}

    class StrictMockHindsight:
        def set_mission(self, bank_id, mission):
            return {"ok": True}

        def create_directive(self, bank_id, name, content, priority=0, is_active=True):
            return {"ok": True}

        def retain(
            self,
            bank_id,
            content,
            timestamp=None,
            context=None,
            document_id=None,
            metadata=None,
            entities=None,
            tags=None,
            update_mode=None,
        ):
            calls["retain"].append(
                {"document_id": document_id, "tags": tags, "update_mode": update_mode, "entities": entities}
            )
            return SimpleNamespace(success=True)

        def recall(
            self,
            bank_id,
            query,
            budget="mid",
            max_tokens=1800,
            query_timestamp=None,
            include_entities=False,
            include_source_facts=False,
            tags=None,
            tags_match="any",
        ):
            calls["recall"].append(
                {"tags": tags, "tags_match": tags_match, "query_timestamp": query_timestamp, "budget": budget}
            )
            return SimpleNamespace(results=[])

        def reflect(self, bank_id, query, budget="low", include_facts=False, apply_all_directives=False):
            calls["reflect"].append(
                {"budget": budget, "include_facts": include_facts, "apply_all_directives": apply_all_directives}
            )
            return SimpleNamespace(text="Synthesized clinical security pattern.", based_on=None)

    with Storage(tmp_path / "strict_hs.db") as storage:
        mem = ThreatMindMemory(storage=storage, api_key="", bank_id="strict-sdk-bank")
        mem.client = StrictMockHindsight()

        now = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)
        base = Alert(
            alert_id="HS-STRICT-1",
            timestamp=now - timedelta(days=1),
            surface=Surface.OUTBOUND_API,
            account="svc.backup",
            app_id="pacs-sync",
            external_domain="pacs.hospital.internal",
            description="Scheduled archive.",
        )
        cur = base.model_copy(update={"alert_id": "HS-STRICT-2", "timestamp": now, "external_domain": "evil.example"})

        rec = mem.retain_incident(base, AnalystVerdict(alert_id="HS-STRICT-1", verdict=VerdictType.FALSE_POSITIVE, note="Verified"))
        assert rec.backend == "hindsight_cloud"
        assert calls["retain"][-1]["update_mode"] == "replace"
        assert calls["retain"][-1]["document_id"] == "HS-STRICT-1"
        assert "FALSE_POSITIVE" in calls["retain"][-1]["tags"]

        # Split-by-verdict recall should pass tags_match="any_strict" + query_timestamp and make ONLY 2 calls (not 3)
        mem.recall_related(cur, top_k=4, budget="mid", split_by_verdict=True, use_cache=False)
        assert len(calls["recall"]) == 2
        assert all(c["tags_match"] == "any_strict" for c in calls["recall"])
        assert all(c["query_timestamp"] == now.isoformat() for c in calls["recall"])
        assert [c["tags"][0] for c in calls["recall"]] == ["CONFIRMED_THREAT", "FALSE_POSITIVE"]

        # Reflect passes apply_all_directives=True and increments reflect_calls counter
        refl = mem.reflect_with_provenance(use_cache=False)
        assert refl["is_cloud_reflection"] is True
        assert calls["reflect"][-1]["apply_all_directives"] is True
        assert calls["reflect"][-1]["include_facts"] is True
        assert mem.efficiency_stats()["reflect_calls"] == 1


def test_agent_compact_payload_and_dual_usage_accounting(tmp_path):
    """Verify ThreatMindAgent sends unified compact JSON and ThreatMindService tracks both modes' usage."""
    import json
    from types import SimpleNamespace
    from agent import ThreatMindAgent

    captured_payloads = []

    class FakeGroqClient:
        class _Completions:
            @staticmethod
            def create(**kwargs):
                captured_payloads.append(json.loads(kwargs["messages"][1]["content"]))
                body = {
                    "risk_level": "high",  # lowercase intentionally to test normalization
                    "confidence": 0.88,
                    "summary": "Deviation from approved routine.",
                    "evidence": ["External destination introduced."],
                    "linked_past_incidents": ["HS-BASE-1", "HALLUCINATED-999"],
                    "hipaa_tags": ["164.312(e)(1)"],
                    "mitre_tags": ["T1041", "AML.T0024"],  # AML should be stripped on OUTBOUND_API
                    "advisory_steps": ["Analyst to verify destination before action."],
                    "what_memory_changed": "Compared against HS-BASE-1 and detected new external destination.",
                    "reasoning_summary": "Evidence indicates deviation; human review needed.",
                }
                return SimpleNamespace(
                    choices=[SimpleNamespace(message=SimpleNamespace(content=json.dumps(body)))],
                    usage=SimpleNamespace(prompt_tokens=210, completion_tokens=95),
                )

        def __init__(self):
            self.chat = SimpleNamespace(completions=self._Completions())

    with Storage(tmp_path / "agent_compact.db") as storage:
        agent = ThreatMindAgent(api_key="", model="openai/gpt-oss-120b")
        agent.client = FakeGroqClient()
        mem = ThreatMindMemory(storage=storage, api_key="", bank_id="agent-compact-bank")
        svc = ThreatMindService(storage=storage, agent=agent, memory=mem)

        now = datetime(2026, 12, 18, 14, 0, tzinfo=timezone.utc)
        base = Alert(
            alert_id="HS-BASE-1",
            timestamp=now - timedelta(days=2),
            surface=Surface.OUTBOUND_API,
            account="svc.rad",
            app_id="pacs-sync",
            external_domain="pacs.hospital.internal",
            description="Routine backup.",
        )
        cur = base.model_copy(
            update={
                "alert_id": "HS-CUR-2",
                "timestamp": now,
                "external_domain": "untrusted-drop.example",
                "description": "Backup sent externally.",
            }
        )
        mem.retain_incident(base, AnalystVerdict(alert_id="HS-BASE-1", verdict=VerdictType.FALSE_POSITIVE, note="Approved internal PACS"))

        res = svc.investigate_alert(cur, mode="DUAL", persist=False)
        assert len(captured_payloads) == 2
        stateless_p, hindsight_p = captured_payloads
        # Unified compact schema: no redundant memory_match_explanations / behavioural_deviations top-level arrays
        assert "memory_match_explanations" not in hindsight_p
        assert "behavioural_deviations" not in hindsight_p
        assert hindsight_p["historical_memories"][0]["incident_id"] == "HS-BASE-1"
        assert hindsight_p["historical_memories"][0]["deviations"]
        assert "triggered" in stateless_p["rule_flags"]

        # Hallucinated ID stripped, lowercase risk normalized, ATLAS tag stripped on OUTBOUND_API
        assert res["hindsight"]["risk_level"] == "HIGH"
        assert res["hindsight"]["linked_past_incidents"] == ["HS-BASE-1"]
        assert "AML.T0024" not in res["hindsight"]["mitre_tags"]

        # Dual usage tracks BOTH stateless + hindsight calls & tokens
        usage = res["agent_usage"]
        assert usage["total_groq_calls"] == 2
        assert usage["total_input_tokens"] == 420
        assert usage["total_output_tokens"] == 190
        assert usage["stateless"]["groq_calls"] == 1
        assert usage["hindsight"]["groq_calls"] == 1

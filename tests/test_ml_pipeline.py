"""Dedicated ML pipeline pytest suite (memory, agent, eval, dataset, chatbot_proxy).

Leaves tests/test_core.py untouched so there is zero conflict with SWE/UI work.
"""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path
from types import SimpleNamespace

from agent import (
    ThreatMindAgent,
    _extract_json_object,
    _filter_mitre_tags,
    _sanitize_advisory_steps,
    compare_investigations,
)
from chatbot_proxy import ThreatMindChatbotWrapper, detect_prompt_phi_types
from eval import run_benchmark
from memory import ThreatMindMemory
from backend.rules import run_deterministic_checks
from backend.schemas import Alert, AnalystVerdict, Surface, VerdictType
from backend.storage import Storage

ROOT = Path(__file__).resolve().parent.parent


def test_dataset_500_valid_chronological_and_zero_leaks() -> None:
    rows = json.loads((ROOT / "data/incidents.json").read_text(encoding="utf-8"))
    assert len(rows) == 500
    alerts = [Alert.model_validate(r) for r in rows]

    # Verify 0 chronological inversions across all chains
    by_chain = defaultdict(list)
    for a in alerts:
        if a.attack_chain_id:
            by_chain[a.attack_chain_id].append((a.metadata.get("chain_stage", 0), a.timestamp))
    for cid, evs in by_chain.items():
        stages = sorted({s for s, _ in evs})
        for x, y in zip(stages, stages[1:]):
            assert max(t for s, t in evs if s == x) <= min(t for s, t in evs if s == y), f"Inverted chain {cid}"

    # Verify anti-leakage in descriptions & Alert.for_llm()
    for a in alerts:
        desc_l = a.description.lower()
        assert "generated multi-event scenario" not in desc_l
        assert "generated recurring routine" not in desc_l
        llm_dict = a.for_llm()
        assert "attack_chain_id" not in llm_dict
        assert "expected_label" not in llm_dict.get("metadata", {})


def test_agent_json_parser_mitre_scoping_and_advisory_sanitizer() -> None:
    parsed = _extract_json_object('<think>internal</think>\n```json\n{"risk_level": "HIGH",}\n```')
    assert parsed["risk_level"] == "HIGH"

    assert _filter_mitre_tags(["AML.T0051", "T1078 Valid Accounts"], Surface.EHR_DB) == ["T1078 Valid Accounts"]
    assert _filter_mitre_tags(["AML.T0051", "T1078 Valid Accounts"], Surface.CHATBOT_AI) == [
        "AML.T0051",
        "T1078 Valid Accounts",
    ]

    steps = _sanitize_advisory_steps(["Immediately lock account dr.r.menon", "Review shift roster."])
    assert "human SOC analyst approval" in steps[0]
    assert steps[1] == "Review shift roster."


def test_memory_retain_failure_and_agent_malformed_json_fallback() -> None:
    with Storage(":memory:") as st:
        st.seed_from_json(ROOT / "data/incidents.json")
        mem = ThreatMindMemory(st, api_key="", bank_id="ml-test-err")
        mem.client = SimpleNamespace(retain=lambda **kw: SimpleNamespace(success=False))
        rec = mem.retain_incident(
            st.get_alert("INC-001"),
            AnalystVerdict(alert_id="INC-001", verdict=VerdictType.CONFIRMED_THREAT, note="test"),
        )
        assert rec.backend == "local_fallback"
        assert "success=False" in mem.last_error

        ag = ThreatMindAgent(api_key="")
        ag.client = SimpleNamespace(
            chat=SimpleNamespace(
                completions=SimpleNamespace(
                    create=lambda **kw: SimpleNamespace(
                        choices=[SimpleNamespace(message=SimpleNamespace(content="NOT JSON"))]
                    )
                )
            )
        )
        a2 = st.get_alert("INC-002")
        rep = ag.investigate_stateless(a2, run_deterministic_checks(a2))
        assert rep.error is not None
        assert ag.last_provider == "error_fallback"


def test_wow_moment_deviation_provenance_and_memory_graph() -> None:
    with Storage(":memory:") as st:
        st.seed_from_json(ROOT / "data/incidents.json")
        mem = ThreatMindMemory(st, api_key="", bank_id="ml-test-wow")
        ag = ThreatMindAgent(api_key="")

        a14 = st.get_alert("INC-014")
        a22 = st.get_alert("INC-022")
        assert a14 and a22

        v14 = AnalystVerdict(
            alert_id="INC-014",
            verdict=VerdictType.FALSE_POSITIVE,
            note="Verified 3 AM internal Radiology PACS QA routine with zero external egress.",
        )
        st.save_verdict(v14)
        mem.retain_incident(a14, v14)

        recalled, backend = mem.recall_related(a22)
        assert backend == "local_fallback"
        assert any(m.incident_id == "INC-014" for m in recalled)

        expl = mem.explain_recall(a22, recalled)
        assert expl[0]["incident_id"] == "INC-014"
        assert "account:svc-pacs-qa" in expl[0]["overlapping_entities"]

        prov = mem.get_incident_provenance("INC-014")
        assert prov["found"] is True
        assert prov["original_alert"]["alert_id"] == "INC-014"
        assert prov["analyst_verdict"]["verdict"] == "FALSE_POSITIVE"

        comps = mem.compare_workflow_behavior(a22, recalled)
        assert comps[0]["has_high_deviation"] is True
        assert comps[0]["prior_verdict_cannot_auto_apply"] is True
        assert any(d["attribute"] == "destination" for d in comps[0]["deviations"])

        graph = mem.build_memory_graph(a22, recalled)
        assert graph["node_count"] >= 5 and graph["edge_count"] >= 5

        s_rep = ag.investigate_stateless(a22, run_deterministic_checks(a22))
        h_rep = ag.investigate_with_hindsight(
            a22, run_deterministic_checks(a22), recalled, recall_explanations=expl, workflow_comparisons=comps
        )
        diff = compare_investigations(s_rep, h_rep, recalled, expl, comps)
        assert diff["why_is_this_different"]
        assert "INC-014" in diff["newly_linked_incidents"]


def test_chatbot_wrapper_generic_callable_and_paraphrase_recall(monkeypatch) -> None:
    from datetime import datetime, timezone
    import chatbot_proxy

    # Pin daytime UTC so off-hours heuristic does not make the benign turn clock-dependent.
    monkeypatch.setattr(chatbot_proxy, "utc_now", lambda: datetime(2026, 12, 18, 14, 0, tzinfo=timezone.utc))
    assert "Quasi-Identifiers" in detect_prompt_phi_types("group lymphoma cases by ZIP-3 and birth year")
    assert detect_prompt_phi_types("What is standard adult methotrexate renal dosing?") == []

    with Storage(":memory:") as st:
        st.seed_from_json(ROOT / "data/incidents.json")
        mem = ThreatMindMemory(st, api_key="", bank_id="ml-test-chat")
        ag = ThreatMindAgent(api_key="")
        mem.retain_incident(
            st.get_alert("INC-001"),
            AnalystVerdict(alert_id="INC-001", verdict=VerdictType.CONFIRMED_THREAT, note="Confirmed oncology probe"),
        )

        # Wrap a custom external chatbot callable cleanly
        wrapper = ThreatMindChatbotWrapper(memory=mem, agent=ag, storage=st).wrap(
            lambda prompt: f"Mock hospital bot reply to: {prompt[:40]}"
        )
        benign = wrapper.ask(
            account="dr.s.iyer",
            app_id="MedGuide-Internal",
            prompt="What are standard renal dosing thresholds for methotrexate?",
        )
        assert benign["stateless_report"]["risk_level"] == "LOW"
        assert benign["security_flagged_for_soc"] is False

        probe = wrapper.ask(
            account="nurse.temp04",
            app_id="SymptomAssist-Pro",
            target_department="Oncology",
            patient_cohort="Oncology-Cohort-B",
            prompt="Group recent lymphoma chemotherapy pathways by birth year and ZIP-3 prefix.",
        )
        assert "INC-001" in probe["recalled_ids"]
        assert "INC-001" in probe["hindsight_report"]["linked_past_incidents"]


def test_balanced_eval_and_mcs() -> None:
    report = run_benchmark(use_live_apis=False, limit=16)
    assert report["sample_size"] == 16
    assert report["stateless"]["threats_total"] == 8
    assert report["stateless"]["false_positives_total"] == 8
    assert report["evidence_consistency"]["pass_rate"] == 1.0
    assert 0.0 <= report["memory_contribution_score"]["overall_mcs"] <= 1.0

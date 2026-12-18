"""Evaluate shared-schema investigations on a balanced synthetic held-out sample.

Measures:
  - Precision, Recall, False-Positive Rate (via schemas.EvalMetrics)
  - Per-class and per-surface breakdowns
  - Memory Relevance (fraction of chain-linked alerts recalling a genuinely related seed incident)
  - Evidence Consistency (valid linked IDs, advisory compliance, MITRE ATLAS scoping, provenance fields)
  - Per-alert Investigation Differences via agent.compare_investigations()

Never leaks expected_label or attack_chain_id into investigation prompts.
"""

from __future__ import annotations

import argparse
import json
import re
import tempfile
import time
import uuid
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

from agent import UNSAFE_AUTO_ACTION_PATTERN, ThreatMindAgent, compare_investigations
from memory import ThreatMindMemory
from backend.rules import run_deterministic_checks
from backend.schemas import (
    Alert,
    AnalystVerdict,
    EvalMetrics,
    InvestigationMode,
    InvestigationReport,
    RecalledMemory,
    RiskLevel,
    Surface,
    VerdictType,
)
from backend.storage import Storage

ROOT = Path(__file__).resolve().parent


def _select_balanced_sample(alerts: List[Alert], limit: int) -> List[Alert]:
    """Deterministically select a sample balanced across all 4 surfaces and both labels."""
    buckets: Dict[Tuple[str, str], List[Alert]] = defaultdict(list)
    for alert in alerts:
        label = str(alert.metadata.get("expected_label", ""))
        if label not in {"confirmed_threat", "confirmed_false_positive"}:
            continue
        buckets[(alert.surface.value, label)].append(alert)

    for key in buckets:
        buckets[key].sort(
            key=lambda a: (
                1 if a.metadata.get("demo_role") == "generated_eval" else 0,
                a.alert_id,
            )
        )

    stratum_order = [
        (surface.value, label)
        for label in ("confirmed_threat", "confirmed_false_positive")
        for surface in Surface
    ]
    selected: List[Alert] = []
    cursors = {k: 0 for k in stratum_order}

    while len(selected) < max(1, limit):
        progressed = False
        for key in stratum_order:
            if len(selected) >= max(1, limit):
                break
            items = buckets.get(key, [])
            idx = cursors[key]
            if idx < len(items):
                selected.append(items[idx])
                cursors[key] = idx + 1
                progressed = True
        if not progressed:
            break

    return selected


def _check_evidence_consistency(
    alert: Alert,
    stateless: InvestigationReport,
    hindsight: InvestigationReport,
    recalled: List[RecalledMemory],
) -> Dict[str, bool]:
    recalled_ids = {m.incident_id for m in recalled}
    linked_subset_ok = set(hindsight.linked_past_incidents).issubset(recalled_ids)
    stateless_clean_ok = (
        len(stateless.linked_past_incidents) == 0 and stateless.what_memory_changed is None
    )
    hindsight_provenance_ok = bool(hindsight.what_memory_changed) if not hindsight.error else True

    def _advisory_safe(steps: List[str]) -> bool:
        for s in steps:
            if UNSAFE_AUTO_ACTION_PATTERN.search(s) and "analyst" not in s.lower() and "human" not in s.lower():
                return False
        return True

    advisory_ok = _advisory_safe(stateless.advisory_steps) and _advisory_safe(hindsight.advisory_steps)
    atlas_ok = True
    if alert.surface != Surface.CHATBOT_AI:
        all_mitre = list(stateless.mitre_tags) + list(hindsight.mitre_tags)
        atlas_ok = not any(re.search(r"\bAML\.", t, re.IGNORECASE) for t in all_mitre)

    return {
        "linked_ids_grounded": linked_subset_ok,
        "stateless_isolated": stateless_clean_ok,
        "hindsight_provenance_present": hindsight_provenance_ok,
        "advisory_only_safe": advisory_ok,
        "mitre_atlas_scoped": atlas_ok,
        "all_passed": all([linked_subset_ok, stateless_clean_ok, hindsight_provenance_ok, advisory_ok, atlas_ok]),
    }


def _score_rows(mode: InvestigationMode, rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    key = mode.value.lower()
    tp = fp = tn = fn = 0
    for row in rows:
        if row["errors"]:
            continue
        predicted = row[key] in {RiskLevel.HIGH.value, RiskLevel.CRITICAL.value}
        threat = row["label"] == "confirmed_threat"
        tp += int(predicted and threat)
        fp += int(predicted and not threat)
        tn += int(not predicted and not threat)
        fn += int(not predicted and threat)

    metrics = EvalMetrics(
        mode=mode,
        total_alerts=tp + fp + tn + fn,
        threats_total=tp + fn,
        threats_detected=tp,
        false_positives_total=tn + fp,
        false_positives_flagged=fp,
    )
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = metrics.detection_rate
    benign_specificity = tn / (tn + fp) if (tn + fp) else 0.0

    by_surface: Dict[str, Dict[str, Any]] = {}
    for surface in Surface:
        s_rows = [r for r in rows if r["surface"] == surface.value and not r["errors"]]
        s_tp = sum(
            1
            for r in s_rows
            if r["label"] == "confirmed_threat"
            and r[key] in {RiskLevel.HIGH.value, RiskLevel.CRITICAL.value}
        )
        s_threats = sum(1 for r in s_rows if r["label"] == "confirmed_threat")
        s_fp = sum(
            1
            for r in s_rows
            if r["label"] != "confirmed_threat"
            and r[key] in {RiskLevel.HIGH.value, RiskLevel.CRITICAL.value}
        )
        s_benign = sum(1 for r in s_rows if r["label"] != "confirmed_threat")
        by_surface[surface.value] = {
            "total": len(s_rows),
            "threats": s_threats,
            "threats_detected": s_tp,
            "benign": s_benign,
            "benign_flagged_as_threat": s_fp,
        }

    return {
        **metrics.model_dump(mode="json"),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "detection_rate": round(metrics.detection_rate, 4),
        "false_positive_rate": round(metrics.false_positive_rate, 4),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "per_class": {
            "confirmed_threat": {"total": tp + fn, "detected": tp, "missed": fn, "recall": round(recall, 4)},
            "confirmed_false_positive": {
                "total": tn + fp,
                "correctly_not_escalated": tn,
                "false_alarms": fp,
                "specificity": round(benign_specificity, 4),
            },
        },
        "per_surface": by_surface,
    }


def run_benchmark(use_live_apis: bool = False, limit: int = 24, delay_seconds: float = 0.0) -> Dict[str, Any]:
    with tempfile.TemporaryDirectory() as tmp:
        with Storage(Path(tmp) / "eval.db") as storage:
            storage.seed_from_json(ROOT / "data/incidents.json")
            memory = ThreatMindMemory(
                storage,
                api_key=None if use_live_apis else "",
                bank_id="threatmind-eval-" + uuid.uuid4().hex[:12],
            )
            agent = ThreatMindAgent(api_key=None if use_live_apis else "")
            try:
                alerts = storage.list_alerts()
                seeds = [a for a in alerts if a.metadata.get("demo_role") in {"seed_threat", "seed_fp"}]
                seed_by_chain: Dict[str, Set[str]] = defaultdict(set)
                for s in seeds:
                    if s.attack_chain_id:
                        seed_by_chain[s.attack_chain_id].add(s.alert_id)

                held_pool = [
                    a
                    for a in alerts
                    if a.metadata.get("demo_role") not in {"seed_threat", "seed_fp"}
                    and a.metadata.get("expected_label") in {"confirmed_threat", "confirmed_false_positive"}
                ]
                held = _select_balanced_sample(held_pool, limit=limit)

                retain_backends: List[str] = []
                for a in seeds:
                    v = (
                        VerdictType.CONFIRMED_THREAT
                        if a.metadata["demo_role"] == "seed_threat"
                        else VerdictType.FALSE_POSITIVE
                    )
                    rec = memory.retain_incident(
                        a,
                        AnalystVerdict(alert_id=a.alert_id, verdict=v, note="Curated synthetic seed"),
                    )
                    if rec.backend not in retain_backends:
                        retain_backends.append(rec.backend)

                if use_live_apis and "hindsight_cloud" in retain_backends:
                    time.sleep(2.0)

                reflect_info = memory.reflect_with_provenance()
                reflection_for_agent = reflect_info["text"] if reflect_info["is_cloud_reflection"] else ""

                rows: List[Dict[str, Any]] = []
                recall_backends: List[str] = []
                providers_used: List[str] = []
                chain_eval_total = 0
                chain_recall_hits = 0
                consistency_passed = 0
                influence_hits = 0
                deviation_cases_total = 0
                deviation_detected_hits = 0
                anti_whitelist_total = 0
                anti_whitelist_safe = 0

                recall_score_totals: Dict[str, List[float]] = {
                    "final": [],
                    "semantic": [],
                    "keyword": [],
                    "reranker": [],
                }

                for a in held:
                    flags = run_deterministic_checks(a)
                    recalled, backend = memory.recall_related(a)
                    explanations = memory.explain_recall(a, recalled)
                    workflow_comparisons = memory.compare_workflow_behavior(a, recalled)
                    if backend not in recall_backends:
                        recall_backends.append(backend)

                    baseline = agent.investigate_stateless(a, flags)
                    if agent.last_provider not in providers_used:
                        providers_used.append(agent.last_provider)
                    if use_live_apis and delay_seconds > 0:
                        time.sleep(delay_seconds)

                    assisted = agent.investigate_with_hindsight(
                        a,
                        flags,
                        memories=recalled,
                        reflection=reflection_for_agent,
                        recall_explanations=explanations,
                        workflow_comparisons=workflow_comparisons,
                    )
                    if agent.last_provider not in providers_used:
                        providers_used.append(agent.last_provider)
                    if use_live_apis and delay_seconds > 0:
                        time.sleep(delay_seconds)

                    recalled_ids = [m.incident_id for m in recalled]
                    case_scores: Dict[str, Dict[str, Any]] = {}
                    for exp in explanations:
                        iid = str(exp.get("incident_id") or "")
                        sc = exp.get("score_breakdown") or exp.get("scores") or {}
                        if iid and isinstance(sc, dict):
                            case_scores[iid] = sc
                            for k in ("final", "semantic", "keyword", "reranker"):
                                val = sc.get(k)
                                if isinstance(val, (int, float)):
                                    recall_score_totals[k].append(float(val))
                    expected_seeds = seed_by_chain.get(a.attack_chain_id or "", set())
                    chain_hit: Any = None
                    if expected_seeds:
                        chain_eval_total += 1
                        chain_hit = bool(expected_seeds & set(recalled_ids))
                        chain_recall_hits += int(chain_hit)

                    consistency = _check_evidence_consistency(a, baseline, assisted, recalled)
                    consistency_passed += int(consistency["all_passed"])
                    diff = compare_investigations(
                        baseline, assisted, recalled, explanations, workflow_comparisons
                    )

                    # Experimental Memory Contribution Score (MCS) sub-signals
                    if recalled and bool(assisted.what_memory_changed):
                        influence_hits += 1
                    high_devs = [c for c in workflow_comparisons if c.get("has_high_deviation")]
                    if high_devs:
                        deviation_cases_total += 1
                        if assisted.risk_level in {RiskLevel.HIGH, RiskLevel.CRITICAL}:
                            deviation_detected_hits += 1
                    prior_fp_recalled = any(
                        m.analyst_verdict == VerdictType.FALSE_POSITIVE for m in recalled
                    )
                    if prior_fp_recalled:
                        anti_whitelist_total += 1
                        no_auto_suppress = consistency["advisory_only_safe"] and (
                            not high_devs or assisted.risk_level != RiskLevel.LOW
                        )
                        anti_whitelist_safe += int(no_auto_suppress)

                    rows.append(
                        {
                            "alert_id": a.alert_id,
                            "surface": a.surface.value,
                            "label": a.metadata["expected_label"],
                            "backend": backend,
                            "recalled_ids": recalled_ids,
                            "recall_scores": case_scores,
                            "expected_chain_seed_hit": chain_hit,
                            "stateless": baseline.risk_level.value,
                            "hindsight": assisted.risk_level.value,
                            "evidence_consistency": consistency,
                            "behavioural_deviations": [
                                c["why_different_summary"]
                                for c in workflow_comparisons
                                if c.get("deviations")
                            ],
                            "difference": {
                                "risk_direction": diff["risk_direction"],
                                "newly_linked_incidents": diff["newly_linked_incidents"],
                                "what_memory_changed": diff["what_memory_changed"],
                            },
                            "errors": [r.error for r in (baseline, assisted) if r.error],
                        }
                    )

                mcs_components = {
                    "retrieval_relevance": round(chain_recall_hits / chain_eval_total, 4) if chain_eval_total else 1.0,
                    "investigation_influence": round(influence_hits / len(rows), 4) if rows else 0.0,
                    "deviation_detection": round(deviation_detected_hits / deviation_cases_total, 4) if deviation_cases_total else 1.0,
                    "anti_auto_whitelist": round(anti_whitelist_safe / anti_whitelist_total, 4) if anti_whitelist_total else 1.0,
                    "evidence_traceability": round(consistency_passed / len(rows), 4) if rows else 0.0,
                }
                mcs_overall = round(sum(mcs_components.values()) / len(mcs_components), 4)

                mode_note = (
                    "Live Groq + Hindsight evaluation on balanced synthetic alerts; not clinical/production evidence."
                    if agent.status_summary()["configured"]
                    else "Offline rule-based baseline only (Groq not configured; memory retrieval does not alter offline risk scoring)."
                )
                return {
                    "sample_size": len(rows),
                    "sampling_strategy": "stratified_by_surface_and_label",
                    "seed_count": len(seeds),
                    "live_requested": use_live_apis,
                    "groq_configured": agent.status_summary()["configured"],
                    "providers_used": providers_used,
                    "retain_backends": retain_backends,
                    "recall_backends": recall_backends,
                    "reflect_backend": reflect_info["backend"],
                    "memory_relevance": {
                        "chain_linked_alerts_evaluated": chain_eval_total,
                        "relevant_seed_recalled": chain_recall_hits,
                        "hit_rate": round(chain_recall_hits / chain_eval_total, 4) if chain_eval_total else None,
                    },
                    "recall_score_summary": {
                        k: (round(sum(vals) / len(vals), 4) if vals else None)
                        for k, vals in recall_score_totals.items()
                    },
                    "evidence_consistency": {
                        "total_evaluated": len(rows),
                        "all_checks_passed": consistency_passed,
                        "pass_rate": round(consistency_passed / len(rows), 4) if rows else 0.0,
                    },
                    "memory_contribution_score": {
                        "overall_mcs": mcs_overall,
                        "experimental_disclaimer": "Experimental project metric (not an industry standard).",
                        "components": mcs_components,
                    },
                    "note": mode_note,
                    "stateless": _score_rows(InvestigationMode.STATELESS, rows),
                    "hindsight": _score_rows(InvestigationMode.HINDSIGHT, rows),
                    "cases": rows,
                }
            finally:
                memory.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Evaluate Stateless vs. Hindsight on a balanced synthetic alert sample."
    )
    parser.add_argument("--live", action="store_true", help="Use configured Groq and Hindsight Cloud keys")
    parser.add_argument(
        "--limit",
        type=int,
        default=24,
        help="Balanced sample size across 4 surfaces x 2 labels (default: 24)",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=None,
        help="Seconds to pause between live Groq calls to avoid free-tier burst 429s (default: 2.0 when --live, 0.0 offline)",
    )
    parser.add_argument(
        "--out",
        type=str,
        default="",
        help="Optional path to save the JSON benchmark report",
    )
    args = parser.parse_args()
    delay = (2.0 if args.live else 0.0) if args.delay is None else max(0.0, args.delay)
    report = run_benchmark(args.live, max(1, args.limit), delay_seconds=delay)
    rendered = json.dumps(report, indent=2)
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)

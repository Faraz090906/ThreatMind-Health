"""Reproducible Stateless vs. Hindsight benchmark evaluation for ThreatMind Health.

Usage:
    python eval.py            # Offline fast deterministic benchmark
    python eval.py --live     # Uses configured Hindsight Cloud + Groq keys
"""

from __future__ import annotations

import argparse
import json
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from agent import ThreatMindAgent
from memory import ThreatMindMemory
from rules import run_deterministic_checks
from schemas import (
    EvalModeSummary,
    InvestigationMode,
    InvestigationResult,
    SecurityAlert,
    Verdict,
)
from service import SEED_ANALYST_NOTES
from storage import ThreatMindStorage


OUTPUT_PATH = Path(__file__).resolve().parent / "data" / "eval_results.json"


def _predicted_threat(res: InvestigationResult) -> bool:
    return res.classification == "likely_threat" or res.risk_score >= 60


def _score_predictions(
    mode: str,
    alerts: List[SecurityAlert],
    results: List[InvestigationResult],
) -> EvalModeSummary:
    tp = fp = tn = fn = 0
    threat_scores: List[int] = []
    benign_scores: List[int] = []

    for alert, res in zip(alerts, results):
        is_threat = alert.ground_truth_label == Verdict.CONFIRMED_THREAT
        pred_threat = _predicted_threat(res)
        if is_threat:
            threat_scores.append(res.risk_score)
            if pred_threat:
                tp += 1
            else:
                fn += 1
        else:
            benign_scores.append(res.risk_score)
            if pred_threat:
                fp += 1
            else:
                tn += 1

    threat_count = tp + fn
    benign_count = tn + fp
    recall = tp / threat_count if threat_count else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    fp_suppression = tn / benign_count if benign_count else 0.0

    return EvalModeSummary(
        mode=mode,
        total_evaluated=len(alerts),
        threat_count=threat_count,
        benign_count=benign_count,
        true_positives=tp,
        false_positives=fp,
        true_negatives=tn,
        false_negatives=fn,
        threat_detection_rate=round(recall, 4),
        fp_suppression_rate=round(fp_suppression, 4),
        precision=round(precision, 4),
        recall=round(recall, 4),
        f1_score=round(f1, 4),
        avg_threat_risk_score=round(sum(threat_scores) / max(len(threat_scores), 1), 1),
        avg_benign_risk_score=round(sum(benign_scores) / max(len(benign_scores), 1), 1),
    )


def run_benchmark(use_live_apis: bool = False) -> Dict[str, Any]:
    """Run Stateless vs. Hindsight evaluation + incremental learning curve."""
    with tempfile.TemporaryDirectory() as tmpdir:
        db_file = str(Path(tmpdir) / "eval.db")
        storage = ThreatMindStorage(db_path=db_file)
        memory = ThreatMindMemory(
            storage=storage,
            api_key=None if use_live_apis else "",
            bank_id="threatmind-eval-bank",
        )
        agent = ThreatMindAgent(api_key=None if use_live_apis else "")

        all_alerts = storage.list_alerts()
        seed_alerts = [a for a in all_alerts if a.demo_role in {"seed_threat", "seed_fp"}]
        eval_alerts = [
            a
            for a in all_alerts
            if a.demo_role not in {"seed_threat", "seed_fp"}
            and a.ground_truth_label in {Verdict.CONFIRMED_THREAT, Verdict.CONFIRMED_FALSE_POSITIVE}
        ]

        # 1. Stateless baseline across all held-out alerts
        stateless_results = [
            agent.investigate(
                alert=a,
                rule_hits=run_deterministic_checks(a),
                mode=InvestigationMode.STATELESS,
            )
            for a in eval_alerts
        ]
        stateless_summary = _score_predictions("stateless", eval_alerts, stateless_results)

        # 2. Incremental learning curve (0 -> 1 -> 2 -> 3 -> 4 -> 5 retained seed memories)
        learning_curve: List[Dict[str, Any]] = []
        ordered_seeds = sorted(seed_alerts, key=lambda x: x.id)

        # Capture per-case before/after deltas for articles and demo proof
        final_hindsight_results: List[InvestigationResult] = []

        def _eval_hindsight_now(retained_n: int) -> EvalModeSummary:
            nonlocal final_hindsight_results
            hs_res = []
            for a in eval_alerts:
                recalled, backend = memory.recall_related(a, top_k=6)
                hs_res.append(
                    agent.investigate(
                        alert=a,
                        rule_hits=run_deterministic_checks(a),
                        mode=InvestigationMode.HINDSIGHT,
                        recalled_memories=recalled,
                        memory_backend=backend,
                    )
                )
            final_hindsight_results = hs_res
            summary = _score_predictions(f"hindsight_{retained_n}", eval_alerts, hs_res)
            learning_curve.append(
                {
                    "retained_memories": retained_n,
                    "threat_detection_rate": summary.threat_detection_rate,
                    "fp_suppression_rate": summary.fp_suppression_rate,
                    "f1_score": summary.f1_score,
                    "avg_threat_risk_score": summary.avg_threat_risk_score,
                    "avg_benign_risk_score": summary.avg_benign_risk_score,
                }
            )
            return summary

        _eval_hindsight_now(0)
        final_hindsight_summary = stateless_summary
        for idx, seed_alert in enumerate(ordered_seeds, start=1):
            verdict = (
                Verdict.CONFIRMED_THREAT
                if seed_alert.demo_role == "seed_threat"
                else Verdict.CONFIRMED_FALSE_POSITIVE
            )
            memory.retain_incident(
                alert=seed_alert,
                verdict=verdict,
                analyst_note=SEED_ANALYST_NOTES.get(seed_alert.id, ""),
            )
            final_hindsight_summary = _eval_hindsight_now(idx)

        per_alert_deltas = [
            {
                "alert_id": a.id,
                "surface": a.surface.value,
                "ground_truth": a.ground_truth_label.value,
                "stateless_risk": s_r.risk_score,
                "hindsight_risk": h_r.risk_score,
                "delta": h_r.risk_score - s_r.risk_score,
                "stateless_classification": s_r.classification,
                "hindsight_classification": h_r.classification,
                "connected_incidents": h_r.connected_incidents,
            }
            for a, s_r, h_r in zip(eval_alerts, stateless_results, final_hindsight_results)
        ]

        payload = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "live_apis_used": use_live_apis,
            "seed_count": len(ordered_seeds),
            "stateless": stateless_summary.model_dump(),
            "hindsight": final_hindsight_summary.model_dump(),
            "learning_curve": learning_curve,
            "per_alert_deltas": per_alert_deltas,
        }
        OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
        OUTPUT_PATH.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return payload


def main() -> None:
    parser = argparse.ArgumentParser(description="Benchmark Stateless vs. Hindsight on ThreatMind Health.")
    parser.add_argument("--live", action="store_true", help="Use live Hindsight Cloud + Groq keys from .env")
    args = parser.parse_args()

    result = run_benchmark(use_live_apis=args.live)
    s = result["stateless"]
    h = result["hindsight"]
    print("\n=== ThreatMind Health Evaluation (Held-Out Alerts) ===")
    print(f"Alerts Evaluated      : {s['total_evaluated']} ({s['threat_count']} threats, {s['benign_count']} benign routines)")
    print(f"Stateless Detection   : {s['threat_detection_rate']*100:.1f}% | FP Suppression: {s['fp_suppression_rate']*100:.1f}% | F1: {s['f1_score']:.3f}")
    print(f"Hindsight Detection   : {h['threat_detection_rate']*100:.1f}% | FP Suppression: {h['fp_suppression_rate']*100:.1f}% | F1: {h['f1_score']:.3f}")
    print(f"Saved detailed report : {OUTPUT_PATH}\n")


if __name__ == "__main__":
    main()

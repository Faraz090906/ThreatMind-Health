"""Evaluate shared-schema investigations on held-out synthetic alerts.

Uses EvalMetrics from schemas.py and reports sample size, live/offline mode,
and actual backends honestly. Synthetic datasets are demonstration benchmarks,
not clinical or production accuracy claims.
"""

from __future__ import annotations

import argparse
import json
import tempfile
import uuid
from pathlib import Path
from typing import Any, Dict, List

from agent import ThreatMindAgent
from memory import ThreatMindMemory
from rules import run_deterministic_checks
from schemas import (
    AnalystVerdict,
    EvalMetrics,
    InvestigationMode,
    RiskLevel,
    VerdictType,
)
from storage import Storage

ROOT = Path(__file__).resolve().parent


def _build_mode_summary(mode: InvestigationMode, rows: List[Dict[str, Any]]) -> Dict[str, Any]:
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
    }


def run_benchmark(use_live_apis: bool = False, limit: int = 30) -> Dict[str, Any]:
    with tempfile.TemporaryDirectory() as tmp:
        with Storage(Path(tmp) / "eval.db") as storage:
            storage.seed_from_json(ROOT / "data/incidents.json")
            memory = ThreatMindMemory(
                storage,
                api_key=None if use_live_apis else "",
                bank_id="threatmind-eval-" + uuid.uuid4().hex[:12],
            )
            agent = ThreatMindAgent(api_key=None if use_live_apis else "")
            alerts = storage.list_alerts()
            seeds = [a for a in alerts if a.metadata.get("demo_role") in {"seed_threat", "seed_fp"}]
            held = [
                a
                for a in alerts
                if a.metadata.get("demo_role") not in {"seed_threat", "seed_fp"}
                and a.metadata.get("expected_label") in {"confirmed_threat", "confirmed_false_positive"}
            ]
            held = sorted(held, key=lambda a: a.alert_id)[: max(1, limit)]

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

            rows: List[Dict[str, Any]] = []
            recall_backends: List[str] = []
            for a in held:
                flags = run_deterministic_checks(a)
                recalled, backend = memory.recall_related(a)
                if backend not in recall_backends:
                    recall_backends.append(backend)
                baseline = agent.investigate_stateless(a, flags)
                assisted = agent.investigate_with_hindsight(a, flags, recalled)
                rows.append(
                    {
                        "alert_id": a.alert_id,
                        "label": a.metadata["expected_label"],
                        "backend": backend,
                        "recalled_ids": [m.incident_id for m in recalled],
                        "stateless": baseline.risk_level.value,
                        "hindsight": assisted.risk_level.value,
                        "errors": [r.error for r in (baseline, assisted) if r.error],
                    }
                )

            return {
                "sample_size": len(rows),
                "seed_count": len(seeds),
                "live_requested": use_live_apis,
                "groq_configured": agent.status_summary()["configured"],
                "retain_backends": retain_backends,
                "recall_backends": recall_backends,
                "note": "Synthetic benchmark only; does not establish clinical or real-world accuracy.",
                "stateless": _build_mode_summary(InvestigationMode.STATELESS, rows),
                "hindsight": _build_mode_summary(InvestigationMode.HINDSIGHT, rows),
                "cases": rows,
            }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Evaluate Stateless vs. Hindsight on synthetic alerts.")
    parser.add_argument("--live", action="store_true", help="Use configured Groq and Hindsight Cloud keys")
    parser.add_argument("--limit", type=int, default=30, help="Max held-out alerts to evaluate (default: 30)")
    args = parser.parse_args()
    print(json.dumps(run_benchmark(args.live, max(1, args.limit)), indent=2))

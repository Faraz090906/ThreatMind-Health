"""Tab 3: Cross-Surface Attack Timeline & Stateless vs. Hindsight Learning Curve."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from schemas import SURFACE_LABELS, Verdict
from service import ThreatMindService


EVAL_RESULTS_PATH = Path(__file__).resolve().parent.parent / "data" / "eval_results.json"

CHAIN_DESCRIPTIONS = {
    "CHAIN-CLIOPATRA-PHI": "Chain A — Cliopatra-Style Paraphrased Clinical AI Oncology PHI Theft (SymptomAssist-Pro)",
    "CHAIN-DRIP-EHR": "Chain B — Billing Insider / Compromised Credential → Psychiatry Drip-Feed → Shadow AI → Webhook",
    "CHAIN-SHADOW-OAUTH": "Chain C — Rogue Third-Party Wellness App Over-Scoped FHIR OAuth → Ad-Tech PHI Beacons",
    "ROUTINE-ER-HANDOVER": "Routine 1 — Approved 2:00 AM Emergency Medicine Night-Shift Handover (False Positive Family)",
    "ROUTINE-PACS-QA": "Routine 2 — Approved 3:00 AM Radiology PACS Nightly Checksum QA (False Positive Family)",
}


def _load_eval_json() -> Dict[str, Any] | None:
    if not EVAL_RESULTS_PATH.exists():
        return None
    try:
        return json.loads(EVAL_RESULTS_PATH.read_text(encoding="utf-8"))
    except Exception:
        return None


def render_timeline_and_metrics(service: ThreatMindService) -> None:
    """Render Tab 3: Cross-Surface Attack Timeline and Learning Curve Benchmark."""
    alerts = service.list_alerts()
    verdicts = service.get_verdicts()

    st.markdown("### 🕸️ Cross-Surface Multi-Day Hospital Attack Timeline")
    st.caption(
        "Visualizes how quiet, multi-day PHI theft spans Clinical AI Chatbots, EHR Databases, "
        "Identity & Access, and Outbound APIs — invisible to single-event stateless detectors."
    )

    available_chains = sorted({a.chain_id for a in alerts if a.chain_id})
    selected_chain = st.selectbox(
        "Focus on Attack Chain or Hospital Routine",
        options=["ALL"] + available_chains,
        format_func=lambda c: "All Hospital Alerts (4 Surfaces)" if c == "ALL" else CHAIN_DESCRIPTIONS.get(c, c),
    )

    rows: List[Dict[str, Any]] = []
    for a in alerts:
        if selected_chain != "ALL" and a.chain_id != selected_chain:
            continue
        fb = verdicts.get(a.id)
        rows.append(
            {
                "Alert ID": a.id,
                "Timestamp": pd.to_datetime(a.timestamp),
                "Surface": SURFACE_LABELS[a.surface.value],
                "Chain": a.chain_id or "Standalone",
                "Stage": a.chain_stage or 0,
                "Title": a.title,
                "Account": a.entities.account_id or "—",
                "App": a.entities.app_id or "—",
                "Records": max(a.entities.record_count, 2),
                "Ground Truth": (
                    "Threat"
                    if a.ground_truth_label == Verdict.CONFIRMED_THREAT
                    else "Benign Routine (FP)"
                    if a.ground_truth_label == Verdict.CONFIRMED_FALSE_POSITIVE
                    else "Custom"
                ),
                "Analyst Status": fb.verdict.value if fb else "unreviewed",
            }
        )

    df = pd.DataFrame(rows)
    if not df.empty:
        fig = px.scatter(
            df,
            x="Timestamp",
            y="Surface",
            color="Ground Truth",
            size="Records",
            hover_data=["Alert ID", "Chain", "Stage", "Account", "App", "Title"],
            text="Alert ID",
            color_discrete_map={
                "Threat": "#ef4444",
                "Benign Routine (FP)": "#22c55e",
                "Custom": "#38bdf8",
            },
            height=360,
        )
        fig.update_traces(textposition="top center", marker=dict(line=dict(width=1.5, color="#f8fafc")))
        fig.update_layout(
            paper_bgcolor="#0f172a",
            plot_bgcolor="#0f172a",
            font=dict(color="#e2e8f0"),
            xaxis=dict(gridcolor="#1e293b"),
            yaxis=dict(gridcolor="#1e293b"),
            margin=dict(l=10, r=10, t=25, b=10),
        )
        st.plotly_chart(fig, use_container_width=True)

        st.dataframe(
            df[["Alert ID", "Timestamp", "Surface", "Chain", "Stage", "Account", "App", "Ground Truth", "Analyst Status"]],
            use_container_width=True,
            hide_index=True,
        )

    st.markdown("---")
    st.markdown("### 📈 Stateless vs. Hindsight Benchmark & Learning Curve")

    c_btn, c_info = st.columns([1.4, 2.6])
    if c_btn.button("🧪 Run Live Benchmark Evaluation", type="primary", use_container_width=True):
        with st.spinner("Evaluating Stateless vs. Hindsight across held-out hospital alerts..."):
            from eval import run_benchmark

            run_benchmark(use_live_apis=False)
        st.success("Benchmark complete and saved to `data/eval_results.json`.")
        st.rerun()

    eval_data = _load_eval_json()
    if not eval_data:
        c_info.info(
            "Click **Run Live Benchmark Evaluation** (or run `python eval.py`) to compute "
            "Stateless vs. Hindsight precision, recall, F1, and false-positive suppression."
        )
        return

    c_info.caption(
        f"Evaluated on `{eval_data['stateless']['total_evaluated']}` held-out hospital alerts "
        f"(multi-day paraphrased attacks + routine night-shift false positives) · "
        f"Generated: `{eval_data.get('generated_at', '')}`"
    )

    s_met = eval_data["stateless"]
    h_met = eval_data["hindsight"]

    m1, m2, m3, m4 = st.columns(4)
    m1.metric(
        "Threat Detection (Recall)",
        f"{h_met['threat_detection_rate']*100:.0f}%",
        f"+{(h_met['threat_detection_rate'] - s_met['threat_detection_rate'])*100:.0f}% vs Stateless",
    )
    m2.metric(
        "False-Positive Suppression",
        f"{h_met['fp_suppression_rate']*100:.0f}%",
        f"+{(h_met['fp_suppression_rate'] - s_met['fp_suppression_rate'])*100:.0f}% vs Stateless",
    )
    m3.metric(
        "F1 Score",
        f"{h_met['f1_score']:.2f}",
        f"+{(h_met['f1_score'] - s_met['f1_score']):.2f} vs Stateless",
    )
    m4.metric(
        "Avg Benign Risk Score",
        f"{h_met['avg_benign_risk_score']:.0f}/100",
        f"{(h_met['avg_benign_risk_score'] - s_met['avg_benign_risk_score']):.0f} (lower is better)",
        delta_color="inverse",
    )

    g1, g2 = st.columns(2)
    with g1:
        comp_df = pd.DataFrame(
            [
                {"Metric": "Threat Detection Rate", "Mode": "Stateless Baseline", "Score (%)": s_met["threat_detection_rate"] * 100},
                {"Metric": "Threat Detection Rate", "Mode": "ThreatMind + Hindsight", "Score (%)": h_met["threat_detection_rate"] * 100},
                {"Metric": "FP Suppression Rate", "Mode": "Stateless Baseline", "Score (%)": s_met["fp_suppression_rate"] * 100},
                {"Metric": "FP Suppression Rate", "Mode": "ThreatMind + Hindsight", "Score (%)": h_met["fp_suppression_rate"] * 100},
                {"Metric": "F1 Score", "Mode": "Stateless Baseline", "Score (%)": s_met["f1_score"] * 100},
                {"Metric": "F1 Score", "Mode": "ThreatMind + Hindsight", "Score (%)": h_met["f1_score"] * 100},
            ]
        )
        bar_fig = px.bar(
            comp_df,
            x="Metric",
            y="Score (%)",
            color="Mode",
            barmode="group",
            color_discrete_map={
                "Stateless Baseline": "#64748b",
                "ThreatMind + Hindsight": "#0ea5e9",
            },
            range_y=[0, 108],
            title="Before vs. After Performance (%)",
            height=340,
        )
        bar_fig.update_layout(
            paper_bgcolor="#0f172a",
            plot_bgcolor="#0f172a",
            font=dict(color="#e2e8f0"),
            yaxis=dict(gridcolor="#1e293b"),
        )
        st.plotly_chart(bar_fig, use_container_width=True)

    with g2:
        curve = eval_data.get("learning_curve", [])
        if curve:
            cdf = pd.DataFrame(curve)
            line_fig = go.Figure()
            line_fig.add_trace(
                go.Scatter(
                    x=cdf["retained_memories"],
                    y=cdf["threat_detection_rate"] * 100,
                    mode="lines+markers",
                    name="Threat Detection Rate (%)",
                    line=dict(color="#ef4444", width=3),
                )
            )
            line_fig.add_trace(
                go.Scatter(
                    x=cdf["retained_memories"],
                    y=cdf["fp_suppression_rate"] * 100,
                    mode="lines+markers",
                    name="FP Suppression Rate (%)",
                    line=dict(color="#22c55e", width=3),
                )
            )
            line_fig.add_trace(
                go.Scatter(
                    x=cdf["retained_memories"],
                    y=cdf["f1_score"] * 100,
                    mode="lines+markers",
                    name="Overall F1 (%)",
                    line=dict(color="#0ea5e9", width=3, dash="dot"),
                )
            )
            line_fig.update_layout(
                title="Hindsight Learning Curve (as Analyst Verdicts Accumulate)",
                xaxis_title="Retained Analyst Verdicts in Hindsight",
                yaxis_title="Score (%)",
                yaxis=dict(range=[0, 108], gridcolor="#1e293b"),
                xaxis=dict(gridcolor="#1e293b"),
                paper_bgcolor="#0f172a",
                plot_bgcolor="#0f172a",
                font=dict(color="#e2e8f0"),
                height=340,
            )
            st.plotly_chart(line_fig, use_container_width=True)

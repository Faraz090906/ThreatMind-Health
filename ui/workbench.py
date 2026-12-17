"""Tab 1: Side-by-Side Stateless vs. Hindsight Investigation Workbench."""

from __future__ import annotations

from typing import List, Optional

import streamlit as st

from rules import run_deterministic_checks
from schemas import (
    InvestigationMode,
    InvestigationResult,
    SURFACE_LABELS,
    SecurityAlert,
    SecuritySurface,
    Severity,
    Verdict,
)
from service import ThreatMindService


SEVERITY_COLORS = {
    Severity.CRITICAL.value: "#ef4444",
    Severity.HIGH.value: "#f97316",
    Severity.MEDIUM.value: "#eab308",
    Severity.LOW.value: "#22c55e",
}

CLASSIFICATION_LABELS = {
    "likely_threat": ("Likely PHI / Security Threat", "#ef4444"),
    "suspicious_needs_review": ("Suspicious — Needs Triage", "#eab308"),
    "likely_benign_routine": ("Likely Benign Hospital Routine", "#22c55e"),
}


def _verdict_badge(verdict: Optional[Verdict]) -> str:
    if verdict == Verdict.CONFIRMED_THREAT:
        return "🔴 Threat Confirmed"
    if verdict == Verdict.CONFIRMED_FALSE_POSITIVE:
        return "🟢 Routine / FP Confirmed"
    return "⚪ Unreviewed"


def _render_result_card(
    title: str,
    subtitle: str,
    result: InvestigationResult,
    delta_score: Optional[int] = None,
    accent_color: str = "#38bdf8",
) -> None:
    sev_color = SEVERITY_COLORS.get(result.severity.value, "#94a3b8")
    cls_label, cls_color = CLASSIFICATION_LABELS.get(
        result.classification, (result.classification, "#94a3b8")
    )

    delta_html = ""
    if delta_score is not None and delta_score != 0:
        sign = "+" if delta_score > 0 else ""
        d_color = "#ef4444" if delta_score > 0 else "#22c55e"
        delta_html = (
            f"<span style='background:{d_color}22;color:{d_color};border:1px solid {d_color}66;"
            f"padding:2px 8px;border-radius:999px;font-size:0.8rem;font-weight:700;margin-left:8px;'>"
            f"{sign}{delta_score} vs Stateless</span>"
        )

    st.markdown(
        f"""
        <div style="border:1px solid {accent_color}55;border-top:4px solid {accent_color};
                    border-radius:12px;padding:16px 18px;background:#0f172a;margin-bottom:12px;">
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;">
                <div>
                    <div style="font-size:1.05rem;font-weight:700;color:#f8fafc;">{title}</div>
                    <div style="font-size:0.8rem;color:#94a3b8;">{subtitle}</div>
                </div>
                <div style="text-align:right;">
                    <span style="font-size:1.7rem;font-weight:800;color:{sev_color};">{result.risk_score}</span>
                    <span style="font-size:0.85rem;color:#94a3b8;">/100</span>
                    {delta_html}
                </div>
            </div>
            <div style="display:flex;gap:8px;flex-wrap:wrap;margin:10px 0 12px 0;">
                <span style="background:{sev_color}22;color:{sev_color};border:1px solid {sev_color}66;
                             padding:3px 10px;border-radius:999px;font-size:0.78rem;font-weight:700;">
                    SEVERITY: {result.severity.value.upper()}
                </span>
                <span style="background:{cls_color}22;color:{cls_color};border:1px solid {cls_color}66;
                             padding:3px 10px;border-radius:999px;font-size:0.78rem;font-weight:700;">
                    {cls_label}
                </span>
                <span style="background:#1e293b;color:#cbd5e1;padding:3px 10px;border-radius:999px;font-size:0.75rem;">
                    {result.llm_provider} · {result.latency_ms}ms
                </span>
            </div>
            <div style="font-size:0.94rem;color:#e2e8f0;line-height:1.5;margin-bottom:10px;">
                <b>Executive Summary:</b> {result.executive_summary}
            </div>
            <div style="font-size:0.86rem;color:#cbd5e1;line-height:1.5;margin-bottom:10px;">
                <b>Investigation Reasoning:</b> {result.reasoning}
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if result.memory_influence:
        if result.mode.value == "hindsight":
            st.info(f"**Hindsight Memory Impact ({result.memory_backend}):** {result.memory_influence}")
        else:
            st.caption(f"Baseline context: {result.memory_influence}")

    if result.connected_incidents:
        st.markdown(
            "**Linked Historical Cases:** "
            + " ".join(f"`{inc}`" for inc in result.connected_incidents)
        )

    with st.expander("Compliance Tags (HIPAA / MITRE) & Advisory Next Steps", expanded=True):
        c1, c2 = st.columns(2)
        with c1:
            st.markdown("**HIPAA References**")
            for ref in result.hipaa_references:
                st.markdown(f"- `{ref}`")
        with c2:
            st.markdown("**MITRE ATT&CK / ATLAS**")
            for tag in result.mitre_tags:
                st.markdown(f"- `{tag}`")
        st.markdown("**Advisory Recommended Actions (Human Review Required)**")
        for idx, act in enumerate(result.recommended_actions, start=1):
            st.markdown(f"{idx}. {act}")
        st.caption(f"🛡️ {result.advisory_boundary_note}")

    if result.mode.value == "hindsight":
        with st.expander(
            f"Recalled Hindsight Memories ({len(result.recalled_memories)} retrieved)",
            expanded=bool(result.recalled_memories),
        ):
            if not result.recalled_memories:
                st.caption(
                    "No related memories were found in the active Hindsight bank yet. "
                    "Use 'Seed Starter Memories' in the sidebar or confirm a prior alert verdict below."
                )
            for idx, mem in enumerate(result.recalled_memories, start=1):
                score_txt = f" · relevance `{mem.score:.2f}`" if mem.score is not None else ""
                st.markdown(f"**#{idx} [{mem.memory_type}]**{score_txt}")
                st.code(mem.text, language="text")


def _render_custom_alert_composer(service: ThreatMindService) -> None:
    with st.expander("➕ Inject Custom Hospital Alert or Paraphrased AI Prompt", expanded=False):
        with st.form("custom_alert_form", clear_on_submit=True):
            c1, c2 = st.columns([2, 1])
            title = c1.text_input(
                "Alert Title",
                placeholder="e.g., Paraphrased oncology treatment query from new intake account",
            )
            surface_val = c2.selectbox(
                "Security Surface",
                options=[s.value for s in SecuritySurface],
                format_func=lambda v: SURFACE_LABELS[v],
            )
            raw_event = st.text_area(
                "Raw Event / Prompt / Proxy Log",
                height=100,
                placeholder="Paste clinical AI prompt, EHR audit snippet, VPN event, or API egress log...",
            )
            e1, e2, e3, e4 = st.columns(4)
            account_id = e1.text_input("Account ID", placeholder="coord.temp09")
            app_id = e2.text_input("App / Tool ID", placeholder="SymptomAssist-Pro")
            department = e3.text_input("Source Dept", placeholder="Outpatient Intake")
            target_dept = e4.text_input("Target Dept", placeholder="Oncology")

            e5, e6, e7, e8 = st.columns(4)
            user_role = e5.text_input("User Role", placeholder="Temp Coordinator")
            external_domain = e6.text_input("External Domain", placeholder="optional")
            patient_cohort = e7.text_input("Patient Cohort", placeholder="Oncology-Cohort-B")
            record_count = e8.number_input("Record Count", min_value=0, max_value=10000, value=8)

            submitted = st.form_submit_button("Add Alert to Queue & Select", use_container_width=True)
            if submitted:
                if not title.strip() or not raw_event.strip():
                    st.error("Alert Title and Raw Event are required.")
                else:
                    created = service.add_custom_alert(
                        title=title,
                        surface=SecuritySurface(surface_val),
                        raw_event=raw_event,
                        account_id=account_id,
                        user_role=user_role,
                        department=department,
                        target_department=target_dept,
                        app_id=app_id,
                        external_domain=external_domain,
                        patient_cohort=patient_cohort,
                        record_count=int(record_count),
                    )
                    st.session_state["selected_alert_id"] = created.id
                    st.success(f"Added custom alert `{created.id}` to the queue.")
                    st.rerun()


def render_workbench(service: ThreatMindService) -> None:
    """Render Tab 1: Alert Queue, Before/After Comparison, and Verdict Retention."""
    alerts: List[SecurityAlert] = service.list_alerts()
    verdicts = service.get_verdicts()

    _render_custom_alert_composer(service)

    f1, f2, f3 = st.columns([1.2, 1.2, 2.4])
    surface_filter = f1.selectbox(
        "Filter by Security Surface",
        options=["all"] + [s.value for s in SecuritySurface],
        format_func=lambda v: "All 4 Surfaces" if v == "all" else SURFACE_LABELS[v],
    )
    role_filter = f2.selectbox(
        "Filter by Queue View",
        options=["all", "demo_test", "seed", "custom"],
        format_func=lambda v: {
            "all": "All Alerts (18+)",
            "demo_test": "🎯 Key Before/After Demo Alerts",
            "seed": "🌱 Starter Memory Seed Cases",
            "custom": "✏️ Custom Alerts",
        }[v],
    )

    filtered = alerts
    if surface_filter != "all":
        filtered = [a for a in filtered if a.surface.value == surface_filter]
    if role_filter == "demo_test":
        filtered = [a for a in filtered if a.demo_role == "demo_test"]
    elif role_filter == "seed":
        filtered = [a for a in filtered if a.demo_role in {"seed_threat", "seed_fp"}]
    elif role_filter == "custom":
        filtered = [a for a in filtered if a.is_custom]

    if not filtered:
        st.warning("No alerts match this filter. Switch filters above.")
        return

    alert_ids = [a.id for a in filtered]
    current_selected = st.session_state.get("selected_alert_id")
    if current_selected not in alert_ids:
        # Default to primary hero demo alert INC-002 if present
        default_id = "INC-002" if "INC-002" in alert_ids else alert_ids[0]
        st.session_state["selected_alert_id"] = default_id
        current_selected = default_id

    alert_map = {a.id: a for a in filtered}
    selected_id = f3.selectbox(
        "Select Hospital Security Alert",
        options=alert_ids,
        index=alert_ids.index(current_selected),
        format_func=lambda aid: (
            f"{aid} · {_verdict_badge(verdicts[aid].verdict if aid in verdicts else None)} · "
            f"{alert_map[aid].title}"
        ),
    )
    st.session_state["selected_alert_id"] = selected_id
    alert = alert_map[selected_id]
    current_feedback = verdicts.get(alert.id)

    # Alert Evidence Panel
    ent = alert.entities
    chain_pill = f" · Chain: `{alert.chain_id}` (Stage {alert.chain_stage})" if alert.chain_id else ""
    st.markdown(
        f"""
        <div style="border:1px solid #334155;border-radius:12px;padding:14px 18px;background:#111827;margin:10px 0;">
            <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;">
                <div style="font-size:1.1rem;font-weight:700;color:#f8fafc;">
                    {alert.id}: {alert.title}
                </div>
                <div style="font-size:0.82rem;color:#94a3b8;">
                    {SURFACE_LABELS[alert.surface.value]} · {alert.timestamp}
                </div>
            </div>
            <div style="margin-top:8px;font-size:0.92rem;color:#e2e8f0;line-height:1.5;">
                {alert.raw_event}
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    m1, m2, m3, m4, m5 = st.columns(5)
    m1.metric("Account", ent.account_id or "—", ent.user_role or None)
    m2.metric("App / System", ent.app_id or "—")
    m3.metric("Dept → Target", f"{ent.department or '—'} → {ent.target_department or '—'}")
    m4.metric("External Domain", ent.external_domain or "Internal Only")
    m5.metric("Records / Verdict", str(ent.record_count), _verdict_badge(current_feedback.verdict if current_feedback else None))

    if chain_pill:
        st.caption(f"Dataset metadata{chain_pill} · Tags: {', '.join(alert.tags)}")

    # Deterministic pre-check pills
    rule_hits = run_deterministic_checks(alert)
    triggered = [r for r in rule_hits if r.triggered]
    with st.expander(
        f"Deterministic Pre-Check Signals ({len(triggered)}/{len(rule_hits)} triggered)",
        expanded=False,
    ):
        for r in rule_hits:
            icon = "⚠️" if r.triggered else "✅"
            st.markdown(f"{icon} **`{r.rule_id}` {r.name}** — {r.detail}")

    # Run Comparison CTA
    btn_col1, btn_col2 = st.columns([2, 1])
    run_clicked = btn_col1.button(
        "⚡ Run Side-by-Side Investigation (Stateless vs. Hindsight Memory)",
        type="primary",
        use_container_width=True,
    )
    if btn_col2.button(
        "🔄 Re-run Hindsight Only",
        use_container_width=True,
        help="Re-run with latest Hindsight memory after retaining a verdict.",
    ):
        with st.spinner("Recalling Hindsight memory & investigating..."):
            service.investigate_single(alert, mode=InvestigationMode.HINDSIGHT)
        st.rerun()

    if run_clicked:
        with st.spinner("Running Stateless baseline & Hindsight persistent-memory investigation..."):
            service.run_side_by_side(alert.id)
        st.rerun()

    stateless_res, hindsight_res = service.get_cached_comparison(alert.id)

    if stateless_res or hindsight_res:
        st.markdown("### Before vs. After Investigation Comparison")
        left, right = st.columns(2, gap="medium")
        with left:
            if stateless_res:
                _render_result_card(
                    title="❌ BEFORE: Stateless Baseline",
                    subtitle="Single isolated event only · Zero memory across sessions/days",
                    result=stateless_res,
                    accent_color="#64748b",
                )
            else:
                st.info("Run side-by-side investigation to populate Stateless Baseline.")

        with right:
            if hindsight_res:
                delta = (
                    hindsight_res.risk_score - stateless_res.risk_score
                    if stateless_res
                    else None
                )
                _render_result_card(
                    title="🧠 AFTER: ThreatMind + Hindsight Memory",
                    subtitle=f"Recalls cross-surface entities, paraphrased attacks & clinical routines ({hindsight_res.memory_backend})",
                    result=hindsight_res,
                    delta_score=delta,
                    accent_color="#0ea5e9",
                )
            else:
                st.info("Run side-by-side investigation to populate Hindsight Memory output.")
    else:
        st.info(
            "Click **Run Side-by-Side Investigation** above to compare Stateless Mode (left) "
            "against ThreatMind + Hindsight Persistent Memory (right)."
        )

    # Human-in-the-Loop Analyst Verdict Section
    st.markdown("---")
    st.markdown("### 👩‍⚕️ Human-in-the-Loop Analyst Verdict → `retain()` into Hindsight")
    st.caption(
        "Confirming a threat or routine false positive immediately calls Hindsight `retain()` "
        "so future paraphrased prompts, cross-surface steps, or night-shift routines benefit automatically."
    )

    note_default = current_feedback.analyst_note if current_feedback else ""
    analyst_note = st.text_input(
        "SOC Analyst Verification Note (retained alongside entities & verdict)",
        value=note_default,
        placeholder="e.g., Confirmed paraphrased oncology PHI probing tied to SymptomAssist-Pro — OR — Verified 2 AM ER shift handover on roster.",
        key=f"note_input_{alert.id}",
    )

    v1, v2 = st.columns(2)
    if v1.button(
        "🚨 Confirm Threat & Retain in Hindsight",
        use_container_width=True,
        type="primary",
    ):
        with st.spinner("Saving verdict & retaining confirmed threat in Hindsight..."):
            fb, rec = service.submit_verdict(
                alert_id=alert.id,
                verdict=Verdict.CONFIRMED_THREAT,
                analyst_note=analyst_note,
            )
        st.success(
            f"Retained `{alert.id}` as **Confirmed Threat** into `{rec.bank_id}` ({fb.memory_backend}). "
            f"Now select a follow-up alert (e.g., `INC-002`, `INC-004`, or `INC-017`) to see Hindsight recall it!"
        )
        st.rerun()

    if v2.button(
        "✅ Mark False Positive (Approved Routine) & Retain",
        use_container_width=True,
    ):
        with st.spinner("Saving verdict & retaining approved clinical routine in Hindsight..."):
            fb, rec = service.submit_verdict(
                alert_id=alert.id,
                verdict=Verdict.CONFIRMED_FALSE_POSITIVE,
                analyst_note=analyst_note,
            )
        st.success(
            f"Retained `{alert.id}` as **Approved Clinical Routine / False Positive** into `{rec.bank_id}` ({fb.memory_backend}). "
            f"Now test `INC-013` or `INC-015` to see false alarms suppressed!"
        )
        st.rerun()

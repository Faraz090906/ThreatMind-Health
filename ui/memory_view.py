"""Tab 2: Hindsight Memory Inspector (retain / recall / reflect)."""

from __future__ import annotations

import streamlit as st

from schemas import Verdict
from service import ThreatMindService


PRESET_RECALL_QUERIES = [
    "SymptomAssist-Pro oncology lymphoma paraphrased queries and external telemetry",
    "Billing clerk b.verma Psychiatry cross-department access and VPN login",
    "Emergency Medicine 2 AM night-shift handover chart lookups approved routine",
    "WellTrack-Bot over-scoped FHIR DiagnosticReport OAuth tokens",
]


def render_memory_inspector(service: ThreatMindService) -> None:
    """Render Tab 2: Live Hindsight recall sandbox, reflect synthesis, and retained memory log."""
    mem_status = service.memory.status_summary()
    retained = service.list_retained_memories()
    threat_count = sum(1 for r in retained if r.verdict == Verdict.CONFIRMED_THREAT.value)
    fp_count = sum(1 for r in retained if r.verdict == Verdict.CONFIRMED_FALSE_POSITIVE.value)

    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Memory Backend", "Hindsight Cloud" if mem_status["live_hindsight"] else "Local Fallback")
    k2.metric("Active Bank ID", mem_status["bank_id"])
    k3.metric("Confirmed Threats Retained", threat_count)
    k4.metric("Approved Routines (FP) Retained", fp_count)

    if mem_status["last_error"]:
        st.warning(f"Latest Hindsight notice: `{mem_status['last_error']}`")

    col_recall, col_reflect = st.columns(2, gap="large")

    # Left: Live recall() sandbox
    with col_recall:
        st.markdown("### 🔍 Live `recall()` Semantic & Entity Search")
        st.caption(
            "Query the Hindsight memory bank directly to inspect how ThreatMind links "
            "paraphrased prompts, accounts, apps, and hospital routines."
        )
        preset = st.selectbox(
            "Preset SOC Recall Queries",
            options=["(Custom query)"] + PRESET_RECALL_QUERIES,
        )
        default_q = "" if preset == "(Custom query)" else preset
        query_text = st.text_input(
            "Recall Query",
            value=default_q,
            placeholder="Ask about an app, account, oncology cohort, or night-shift routine...",
        )
        if st.button("Run Hindsight recall()", type="primary", use_container_width=True):
            if not query_text.strip():
                st.warning("Enter a recall query first.")
            else:
                with st.spinner("Calling Hindsight recall()..."):
                    memories, backend = service.recall_inspector(query=query_text, top_k=6)
                st.session_state["last_recall_results"] = (memories, backend, query_text)

        if "last_recall_results" in st.session_state:
            memories, backend, q_used = st.session_state["last_recall_results"]
            st.caption(f"Backend: `{backend}` · Returned `{len(memories)}` memories for: *{q_used}*")
            if not memories:
                st.info("No memories matched yet. Seed starter memories or confirm an alert in Tab 1.")
            for idx, m in enumerate(memories, start=1):
                score_s = f" (score `{m.score:.2f}`)" if m.score is not None else ""
                with st.expander(f"Memory #{idx} [{m.memory_type}]{score_s}", expanded=(idx <= 2)):
                    st.write(m.text)
                    if m.metadata:
                        st.json(m.metadata)

    # Right: Live reflect() hospital-wide pattern synthesis
    with col_reflect:
        st.markdown("### 🧭 Live `reflect()` Hospital Pattern Synthesis")
        st.caption(
            "Calls Hindsight `reflect()` to synthesize active multi-day PHI threat campaigns "
            "and verified hospital routines across the entire memory bank."
        )
        reflect_prompt = st.text_area(
            "Optional Custom Reflection Prompt",
            value=(
                "Summarize active multi-step PHI exfiltration campaigns across clinical AI, EHR, IAM, "
                "and outbound APIs, and list verified routine clinical workflows that should suppress false alarms."
            ),
            height=96,
        )
        if st.button("Run Hindsight reflect()", use_container_width=True):
            with st.spinner("Synthesizing hospital patterns via Hindsight reflect()..."):
                synthesis, backend = service.reflect_patterns(custom_query=reflect_prompt)
            st.session_state["last_reflect_output"] = (synthesis, backend)

        if "last_reflect_output" in st.session_state:
            synthesis, backend = st.session_state["last_reflect_output"]
            st.caption(f"Backend: `{backend}`")
            st.markdown(
                f"""
                <div style="border:1px solid #0ea5e955;border-radius:10px;padding:14px 16px;
                            background:#0f172a;color:#e2e8f0;line-height:1.55;">
                """,
                unsafe_allow_html=True,
            )
            st.markdown(synthesis)
            st.markdown("</div>", unsafe_allow_html=True)

    # Bottom: Retained Memory Audit Log
    st.markdown("---")
    st.markdown(f"### 🗂️ Retained Memory Audit Log ({len(retained)} items in `{mem_status['bank_id']}`)")
    if not retained:
        st.info(
            "No incidents have been retained in the active memory bank yet. "
            "Click **Seed 5 Starter Memories** in the sidebar or submit a verdict in Tab 1."
        )
        return

    for rec in retained:
        badge = "🔴 Confirmed Threat" if rec.verdict == Verdict.CONFIRMED_THREAT.value else "🟢 Approved Routine (FP)"
        header = (
            f"{badge} · `{rec.alert_id}` · App: `{rec.metadata.get('app_id') or 'N/A'}` · "
            f"Account: `{rec.metadata.get('account_id') or 'N/A'}` · `{rec.backend}`"
        )
        with st.expander(header, expanded=False):
            st.caption(f"Context: `{rec.context}` · Retained at: `{rec.created_at}`")
            st.code(rec.content, language="text")
            if rec.metadata:
                st.json(rec.metadata)

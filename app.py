"""ThreatMind Health — Persistent-Memory Healthcare SOC & Clinical AI Security Agent."""

from __future__ import annotations

import streamlit as st
from dotenv import load_dotenv

from service import ThreatMindService
from ui.memory_view import render_memory_inspector
from ui.timeline_view import render_timeline_and_metrics
from ui.workbench import render_workbench

load_dotenv()

st.set_page_config(
    page_title="ThreatMind Health | Persistent-Memory Clinical SOC",
    page_icon="🩺",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(
    """
    <style>
    .stApp {
        background-color: #020617;
        color: #f8fafc;
    }
    section[data-testid="stSidebar"] {
        background-color: #0b1120;
        border-right: 1px solid #1e293b;
    }
    div[data-testid="stMetric"] {
        background-color: #0f172a;
        border: 1px solid #1e293b;
        border-radius: 10px;
        padding: 10px 14px;
    }
    .advisory-banner {
        background: linear-gradient(90deg, #0c4a6e55 0%, #0f172a 100%);
        border: 1px solid #0284c766;
        border-left: 5px solid #38bdf8;
        border-radius: 10px;
        padding: 10px 16px;
        margin-bottom: 14px;
        font-size: 0.88rem;
        color: #e0f2fe;
    }
    </style>
    """,
    unsafe_allow_html=True,
)


@st.cache_resource
def get_service() -> ThreatMindService:
    return ThreatMindService()


def _render_sidebar(service: ThreatMindService) -> None:
    status = service.system_status()
    mem = status["memory"]
    ag = status["agent"]

    with st.sidebar:
        st.markdown("## 🩺 ThreatMind Health")
        st.caption("Advisory Clinical AI & Healthcare SOC Agent powered by **Hindsight Memory** + **Groq**")

        st.markdown("### Live Connections")
        hs_badge = "🟢 Hindsight Cloud" if mem["live_hindsight"] else "🟡 Local Fallback (Add `HINDSIGHT_API_KEY`)"
        groq_badge = f"🟢 Groq (`{ag['model']}`)" if ag["live_groq"] else "🟡 Local Fallback (Add `GROQ_API_KEY`)"
        st.markdown(f"- **Memory:** {hs_badge}")
        st.markdown(f"- **LLM:** {groq_badge}")
        st.markdown(f"- **Bank ID:** `{mem['bank_id']}`")
        st.markdown(f"- **Retained Cases:** `{mem['retained_count']}`")

        st.markdown("---")
        st.markdown("### ⚡ Demo Memory Controls")
        if st.button("🌱 Seed 5 Starter Memories (Demo Ready)", type="primary", use_container_width=True):
            with st.spinner("Seeding starter threats & approved clinical routines into Hindsight..."):
                recs = service.seed_demo_memory(reset_first=True)
            st.success(f"Seeded {len(recs)} cases into `{service.memory.bank_id}`.")
            st.rerun()

        if st.button("🧹 Reset to Blank Memory Bank", use_container_width=True):
            new_bank = service.reset_memory_only()
            st.info(f"Switched to empty bank `{new_bank}`.")
            st.rerun()

        st.markdown("---")
        st.markdown("### 🎯 60-Second Walkthrough Jumps")
        st.caption("Jump directly to key Before/After scenarios:")
        if st.button("1. Paraphrased Clinical AI Attack (INC-002)", use_container_width=True):
            st.session_state["selected_alert_id"] = "INC-002"
            st.rerun()
        if st.button("2. Hero Paraphrased Follow-Up (INC-017)", use_container_width=True):
            st.session_state["selected_alert_id"] = "INC-017"
            st.rerun()
        if st.button("3. Cross-Surface Telemetry Egress (INC-004)", use_container_width=True):
            st.session_state["selected_alert_id"] = "INC-004"
            st.rerun()
        if st.button("4. 2 AM ER Night-Shift Routine FP (INC-013)", use_container_width=True):
            st.session_state["selected_alert_id"] = "INC-013"
            st.rerun()

        st.markdown("---")
        st.caption(
            "4 Covered Surfaces: Clinical AI Chatbots · EHR Databases · Identity & Access · Outbound APIs"
        )


def main() -> None:
    service = get_service()
    _render_sidebar(service)

    st.markdown(
        """
        <div style="display:flex;justify-content:space-between;align-items:flex-end;margin-bottom:6px;">
            <div>
                <h1 style="margin:0;padding:0;font-size:1.95rem;color:#f8fafc;">
                    🩺 ThreatMind Health
                </h1>
                <div style="color:#94a3b8;font-size:0.95rem;">
                    Persistent-Memory Healthcare SOC & Clinical AI Security Investigation Agent
                </div>
            </div>
        </div>
        <div class="advisory-banner">
            🛡️ <b>Advisory / Human-in-the-Loop Safety Boundary:</b> ThreatMind Health never auto-locks
            clinician accounts, blocks hospital IPs, or modifies live EHR records. Every finding is
            evidence-linked with <b>HIPAA (45 CFR)</b> and <b>MITRE ATT&amp;CK / ATLAS</b> tags for SOC analyst review.
        </div>
        """,
        unsafe_allow_html=True,
    )

    tab1, tab2, tab3 = st.tabs(
        [
            "⚖️ Investigation Workbench (Before vs. After)",
            "🧠 Hindsight Memory Inspector",
            "🕸️ Cross-Surface Timeline & Learning Curve",
        ]
    )

    with tab1:
        render_workbench(service)
    with tab2:
        render_memory_inspector(service)
    with tab3:
        render_timeline_and_metrics(service)


if __name__ == "__main__":
    main()

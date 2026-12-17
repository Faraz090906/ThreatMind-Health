"""ThreatMind Health Streamlit application."""
import streamlit as st
from backend.service import ThreatMindService
from ui.workbench import render_workbench
from ui.memory_view import render_memory_inspector
from ui.timeline_view import render_timeline_and_metrics

st.set_page_config(page_title="ThreatMind Health", layout="wide")


@st.cache_resource
def get_service():
    return ThreatMindService()


def main():
    service = get_service()
    st.title("ThreatMind Health")
    st.caption("Synthetic healthcare security investigation · Human review required")
    status = service.system_status()
    with st.sidebar:
        st.write("Groq configured", status["agent"]["configured"])
        st.write("Model", status["agent"]["model"])
        st.write("Hindsight configured", status["memory"]["live_hindsight"])
        st.write("Bank", status["memory"]["bank_id"])
        if st.button("Seed curated memories"):
            with st.spinner("Retaining synthetic seed cases"):
                service.seed_demo_memory()
            st.rerun()
    work, memory, timeline = st.tabs(["Investigation", "Memory", "Timeline"])
    with work:
        render_workbench(service)
    with memory:
        render_memory_inspector(service)
    with timeline:
        render_timeline_and_metrics(service)


if __name__ == "__main__":
    main()

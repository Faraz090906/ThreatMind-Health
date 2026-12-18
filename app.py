"""ThreatMind Health Streamlit application."""
from dotenv import load_dotenv
import streamlit as st

load_dotenv(override=True)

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
    agent_status = service.get_agent_status()
    memory_status = service.get_memory_status()
    with st.sidebar:
        st.write("Groq configured", agent_status["configured"])
        st.write("Model", agent_status["model"])
        st.write("Hindsight configured", memory_status["live_hindsight"])
        st.write("Bank", memory_status["bank_id"])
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

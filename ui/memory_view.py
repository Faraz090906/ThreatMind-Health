"""Inspect retained and recalled memories."""
import streamlit as st


def render_memory_inspector(service):
    st.subheader("Memory inspector")
    status = service.memory.status_summary()
    st.write("Bank", status["bank_id"], "Retained locally", status["retained_count"])
    if status["last_error"]:
        st.warning(status["last_error"])
    query = st.text_input("Recall query")
    if st.button("Recall") and query.strip():
        memories, backend = service.memory.recall_by_query(query)
        st.caption(backend)
        for memory in memories:
            st.json(memory.model_dump(mode="json"))
    if st.button("Reflect on retained patterns"):
        text, backend = service.memory.reflect_hospital_patterns()
        st.caption(backend)
        st.write(text)
    with st.expander("Local retention log"):
        for record in service.memory.records():
            st.json(record)

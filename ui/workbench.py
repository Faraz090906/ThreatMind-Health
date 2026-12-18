"""Investigation workbench for the shared schema."""
import uuid
import streamlit as st
from backend.schemas import Surface, VerdictType, utc_now
from backend.rules import run_deterministic_checks


def render_workbench(service):
    alerts = service.storage.list_alerts()
    surface = st.selectbox("Surface", ["All"] + [s.value for s in Surface])
    available = [a for a in alerts if surface == "All" or a.surface.value == surface]
    if not available:
        st.info("No alerts for this surface.")
        return
    ids = [a.alert_id for a in available]
    selected = st.session_state.pop("jump_alert", None)
    index = ids.index(selected) if selected in ids else 0
    aid = st.selectbox("Alert", ids, index=index)
    alert = service.storage.get_alert(aid)
    st.subheader(alert.metadata.get("title", aid))
    st.write(alert.description)
    st.caption(f"{alert.surface.value} · {alert.timestamp.isoformat()} · {alert.account}")
    st.json({"app": alert.app_id, "domain": alert.external_domain, "phi_types": alert.phi_types, "count": alert.query_count})
    flags = run_deterministic_checks(alert)
    with st.expander("Rule evidence"):
        st.write(flags.suspicious_patterns)
    if st.button("Run side-by-side investigation", type="primary"):
        with st.spinner("Investigating"):
            service.investigate_alert(aid)
    result = service.storage.get_dual_result(aid)
    if result:
        for col, report in zip(st.columns(2), (result.stateless, result.hindsight)):
            with col:
                st.subheader(report.mode.value)
                st.write(report.risk_level.value, "Confidence", report.confidence)
                st.write(report.summary)
                st.write(report.reasoning_summary)
                st.write("Evidence", report.evidence)
                st.write("Linked cases", report.linked_past_incidents)
                st.write("Memory impact", report.what_memory_changed or "None")
                st.write("HIPAA", report.hipaa_tags, "MITRE", report.mitre_tags)
                st.write("Human verification", report.advisory_steps)
                if report.error:
                    st.warning(report.error)
        with st.expander("Recalled memories"):
            for memory in result.recalled_memories:
                st.write(memory.model_dump(mode="json"))
    note = st.text_input("Analyst verification note", key="note_" + aid)
    for col, verdict in zip(st.columns(2), VerdictType):
        if col.button("Record " + verdict.value):
            res = service.submit_analyst_verdict(aid, verdict, note)
            st.success("Saved to " + res["memory_backend"])
    with st.expander("Add synthetic alert"):
        with st.form("custom"):
            s = st.selectbox("Surface", list(Surface), format_func=lambda v: v.value)
            account = st.text_input("Synthetic account")
            description = st.text_area("Synthetic event description")
            if st.form_submit_button("Add alert") and account.strip() and description.strip():
                new_id = "CUSTOM-" + uuid.uuid4().hex[:10]
                service.save_alert({
                    "alert_id": new_id,
                    "surface": s.value,
                    "account": account.strip(),
                    "description": description.strip(),
                    "timestamp": utc_now().isoformat(),
                    "metadata": {"is_custom": True},
                })
                st.session_state["jump_alert"] = new_id
                st.rerun()

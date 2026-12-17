"""Explore synthetic alert timelines."""
import pandas as pd
import plotly.express as px
import streamlit as st
from backend.schemas import Alert


def render_timeline_and_metrics(service):
    alerts = [Alert.model_validate(a) if isinstance(a, dict) else a for a in service.list_alerts()]
    chains = sorted({a.attack_chain_id for a in alerts if a.attack_chain_id})
    selected = st.selectbox("Scenario", ["Curated scenarios"] + chains + ["All alerts"])
    rows = []
    for a in alerts:
        if selected == "Curated scenarios" and a.metadata.get("demo_role") == "generated_eval":
            continue
        if selected not in {"Curated scenarios", "All alerts"} and a.attack_chain_id != selected:
            continue
        rows.append({"Alert": a.alert_id, "Time": a.timestamp, "Surface": a.surface.value,
                     "Account": a.account, "Scenario": a.attack_chain_id or "Standalone",
                     "Records": max(a.query_count or 0, 1)})
    if rows:
        df = pd.DataFrame(rows)
        st.plotly_chart(px.scatter(df, x="Time", y="Surface", size="Records", hover_name="Alert",
                                   hover_data=["Account", "Scenario"]), use_container_width=True)
        st.dataframe(df, hide_index=True)
    st.caption("Synthetic scenario timeline. Benchmark results can be generated with eval.py.")

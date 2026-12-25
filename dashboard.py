
import streamlit as st
import pandas as pd
import plotly.express as px
import json
from cti.exports import FIELDS, csv_cell
from cti.db import get_events
from cti.analyzer import analyze_events

st.set_page_config(page_title="Cyber Threat Intelligence", page_icon="🛡️", layout="wide")
st.title("🛡️ SSH Honeypot Threat Intelligence Dashboard")
st.caption("Cowrie log analysis • attacker behaviour profiling • IOC extraction • heuristic risk scoring")

events = get_events()
if not events:
    st.warning("No events in the database yet. Run `python main.py demo` or import a Cowrie JSON log.")
    st.stop()

df = pd.DataFrame(events)
profiles = pd.DataFrame(analyze_events(events))
if profiles.empty:
    st.info("No attacker profiles could be created from the current events.")
    st.stop()

c1, c2, c3, c4 = st.columns(4)
c1.metric("Total events", f"{len(df):,}")
c2.metric("Unique source IPs", f"{profiles.src_ip.nunique():,}")
c3.metric("Failed logins", f"{int(profiles.failed_logins.sum()):,}")
c4.metric("High / Critical sources", int(profiles.risk_level.isin(["High","Critical"]).sum()))

st.divider()
left, right = st.columns(2)
with left:
    st.subheader("Risk distribution")
    risk = profiles.groupby("risk_level", as_index=False).size()
    order = ["Critical", "High", "Medium", "Low"]
    risk["risk_level"] = pd.Categorical(risk["risk_level"], order, ordered=True)
    risk = risk.sort_values("risk_level")
    st.plotly_chart(px.bar(risk, x="risk_level", y="size", labels={"size":"Source IPs","risk_level":"Risk level"}), width="stretch")
with right:
    st.subheader("Event types")
    event_counts = df["eventid"].fillna("unknown").value_counts().head(10).rename_axis("event").reset_index(name="count")
    st.plotly_chart(px.bar(event_counts, x="count", y="event", orientation="h"), width="stretch")

st.subheader("Attacker risk ranking")
minimum = st.slider("Minimum risk score", 0, 100, 0)
shown = profiles[profiles.risk_score >= minimum].copy()
display_cols = ["src_ip","risk_score","risk_level","events","failed_logins","successful_logins","commands","downloads","unique_usernames"]
st.dataframe(shown[display_cols], width="stretch", hide_index=True)

st.subheader("Attacker profile details")
selected = st.selectbox("Select source IP", profiles.src_ip.tolist())
p = profiles.loc[profiles.src_ip == selected].iloc[0]
a,b,c = st.columns(3)
a.metric("Risk score", f'{p["risk_score"]}/100')
b.metric("Commands observed", p["commands"])
c.metric("Downloads", p["downloads"])
st.text("Usernames attempted: " + (", ".join(p["usernames"]) or "None recorded"))
st.text("URLs extracted: " + (", ".join(p["urls"]) or "None recorded"))
if p["commands_seen"]:
    st.write("**Recent commands**")
    for cmd in p["commands_seen"]:
        st.code(cmd, language="bash")

st.subheader("Raw event log")
st.dataframe(df[["timestamp","eventid","src_ip","username","input","url"]], width="stretch", hide_index=True)

csv = df[list(FIELDS)].map(csv_cell).to_csv(index=False).encode("utf-8")
st.download_button("Download events as CSV", csv, file_name="cowrie_events.csv", mime="text/csv")
st.caption("Risk scores are explainable heuristics for academic demonstration, not verified threat intelligence or attribution.")
st.divider()

st.subheader("Risk Factors and Suspicious Behaviour")

risk_detail_cols = [
    "src_ip",
    "risk_score",
    "risk_level",
    "behaviour_categories",
    "risk_factors",
    "suspicious_commands"
]

st.dataframe(
    profiles[risk_detail_cols],
    width="stretch",
    hide_index=True
)


st.divider()

st.subheader("🕒 Attacker Behaviour Timeline")

timeline_df = df.copy()

timeline_df["timestamp"] = pd.to_datetime(
    timeline_df["timestamp"],
    errors="coerce",
    utc=True
)

timeline_df = timeline_df.dropna(subset=["timestamp"])

timeline_ip = st.selectbox(
    "Select attacker for timeline",
    sorted(timeline_df["src_ip"].dropna().unique()),
    key="timeline_ip"
)

attacker_timeline = timeline_df[
    timeline_df["src_ip"] == timeline_ip
].sort_values("timestamp")

if attacker_timeline.empty:
    st.info("No timeline events available.")
else:
    timeline_display = attacker_timeline[
        ["timestamp", "eventid", "input", "username"]
    ].copy()

    timeline_display["timestamp"] = (
        timeline_display["timestamp"].dt.strftime(
            "%Y-%m-%d %H:%M:%S UTC"
        )
    )

    timeline_display.columns = [
        "Time",
        "Activity",
        "Command Executed",
        "Username"
    ]

    st.dataframe(
        timeline_display,
        width="stretch",
        hide_index=True
    )

    st.caption(
        "Events are displayed in chronological order using Cowrie timestamps."
    )

st.divider()

st.subheader("📄 Threat Intelligence Report")

st.write(
    "Generate and download an updated JSON report "
    "containing attacker profiles and threat analysis."
)

if st.button("Generate JSON Threat Report"):
    from cti.report import build_report

    report_data = build_report()

    report_json = json.dumps(
        report_data,
        indent=4,
        ensure_ascii=False
    )

    st.download_button(
        label="Download JSON Report",
        data=report_json,
        file_name="threat_intelligence_report.json",
        mime="application/json"
    )

st.divider()

st.subheader("📕 PDF Threat Intelligence Report")

st.write(
    "Generate a professional PDF report containing "
    "attacker profiles, risk analysis and event statistics."
)

if st.button("Generate PDF Threat Report"):

    from cti.pdf_report import generate_pdf

    pdf_path = generate_pdf()

    with open(pdf_path, "rb") as pdf_file:
        pdf_data = pdf_file.read()

    st.download_button(
        label="Download PDF Report",
        data=pdf_data,
        file_name="threat_intelligence_report.pdf",
        mime="application/pdf"
    )
# ==========================================
# IOC INTELLIGENCE MODULE
# ==========================================
# ==========================================
# IOC INTELLIGENCE ANALYSIS
# ==========================================

st.divider()

st.header("IOC Intelligence Analysis")

st.write(
    "Extracted and classified indicators "
    "from captured Cowrie activity."
)

from cti.ioc import build_ioc_report

ioc_records = build_ioc_report()

if ioc_records:

    ioc_df = pd.DataFrame(ioc_records)

    st.metric("Total IOC Records", len(ioc_df))

    st.subheader("Extracted Indicators")

    st.dataframe(
        ioc_df[
            [
                "type",
                "value",
                "source_ip",
                "classification",
                "reason"
            ]
        ],
        width="stretch",
        hide_index=True
    )

    st.subheader("IOC Classification Distribution")

    classification_counts = (
        ioc_df["classification"]
        .value_counts()
        .reset_index()
    )

    classification_counts.columns = [
        "Classification",
        "Count"
    ]

    st.bar_chart(
        classification_counts,
        x="Classification",
        y="Count"
    )

    st.subheader("IOC Type Distribution")

    ioc_counts = (
        ioc_df["type"]
        .value_counts()
        .reset_index()
    )

    ioc_counts.columns = ["IOC Type", "Count"]

    st.bar_chart(
        ioc_counts,
        x="IOC Type",
        y="Count"
    )

    csv_data = ioc_df.map(csv_cell).to_csv(index=False).encode("utf-8")

    st.download_button(
        label="Download IOC Report (CSV)",
        data=csv_data,
        file_name="ioc_intelligence_report.csv",
        mime="text/csv"
    )

else:
    st.info("No IOC records found in the database.")


# ==========================================
# MITRE ATT&CK THREAT MAPPING
# ==========================================

from cti.mitre import map_mitre_events

st.divider()

st.header("🎯 MITRE ATT&CK Threat Mapping")

st.write(
    "Rule-based mapping of observed honeypot "
    "activity to MITRE ATT&CK techniques."
)

mitre_records = map_mitre_events(events)

if mitre_records:

    mitre_df = pd.DataFrame(mitre_records)

    m1, m2, m3, m4 = st.columns(4)

    m1.metric(
        "Unique Techniques",
        mitre_df["Technique ID"].nunique()
    )

    m2.metric(
        "MITRE Tactics",
        mitre_df["Tactic"].nunique()
    )

    m3.metric(
        "Total Matches",
        int(mitre_df["Matches"].sum())
    )

    m4.metric(
        "Mapped Sources",
        mitre_df["Source IP"].nunique()
    )

    st.subheader("MITRE ATT&CK Technique Mapping")

    mitre_source = st.selectbox(
        "Filter by source IP",
        ["All Sources"] +
        sorted(mitre_df["Source IP"].unique()),
        key="mitre_source_filter"
    )

    if mitre_source == "All Sources":
        filtered_mitre = mitre_df.copy()
    else:
        filtered_mitre = mitre_df[
            mitre_df["Source IP"] == mitre_source
        ].copy()

    st.dataframe(
        filtered_mitre,
        hide_index=True,
        width="stretch",
        column_config={
            "Reference": st.column_config.LinkColumn(
                "MITRE Reference",
                display_text="View Technique"
            )
        }
    )

    chart1, chart2 = st.columns(2)

    with chart1:

        st.subheader("Technique Frequency")

        technique_counts = (
            filtered_mitre.groupby(
                "Technique ID",
                as_index=False
            )["Matches"].sum()
        )

        fig = px.bar(
            technique_counts,
            x="Technique ID",
            y="Matches",
            color="Technique ID",
            text_auto=True
        )

        fig.update_layout(showlegend=False)

        st.plotly_chart(
            fig,
            width="stretch"
        )

    with chart2:

        st.subheader("Tactic Distribution")

        tactic_counts = (
            filtered_mitre.groupby(
                "Tactic",
                as_index=False
            )["Matches"].sum()
        )

        fig = px.pie(
            tactic_counts,
            names="Tactic",
            values="Matches",
            hole=0.45
        )

        st.plotly_chart(
            fig,
            width="stretch"
        )

    st.download_button(
        label="Download MITRE ATT&CK Report (CSV)",
        data=filtered_mitre.map(csv_cell).to_csv(
            index=False
        ).encode("utf-8"),
        file_name="mitre_attack_report.csv",
        mime="text/csv"
    )

    st.caption(
        "Mappings are heuristic behavioural matches. "
        "They do not establish malicious intent, "
        "successful execution or attacker attribution. "
        "Local and sample events are included."
    )

else:

    st.info(
        "No MITRE ATT&CK technique matches "
        "found in the current dataset."
    )

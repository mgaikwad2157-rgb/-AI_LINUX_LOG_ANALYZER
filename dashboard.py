
import json
from pathlib import Path

import pandas as pd
import streamlit as st

# =====================================================
# STEP 1: CONFIGURATION
# =====================================================

REPORT_FILE = Path("reports/incident_report.json")

st.set_page_config(
    page_title="AI Linux Incident Dashboard",
    page_icon="🖥️",
    layout="wide"
)

# =====================================================
# STEP 2: LOAD JSON REPORT
# =====================================================

@st.cache_data
def load_report(file_path, modified_time):

    with open(file_path, "r", encoding="utf-8") as file:
        return json.load(file)


st.title("🖥️ AI Linux Incident Monitoring Dashboard")

st.caption(
    "Linux Log Analysis | Incident Management | "
    "Automated RCA | AI-Assisted Troubleshooting"
)

if not REPORT_FILE.exists():

    st.error(
        "Incident report not found. "
        "Run log_analyzer_fixed.py first."
    )

    st.stop()

try:

    report = load_report(
        str(REPORT_FILE),
        REPORT_FILE.stat().st_mtime
    )

except (json.JSONDecodeError, OSError) as error:

    st.error(f"Unable to load incident report: {error}")
    st.stop()

# =====================================================
# STEP 3: EXTRACT REPORT DATA
# =====================================================

severity = report.get("severity_summary", {})

summary = report.get("incident_summary", {})

incidents = report.get("incidents", [])

time_data = report.get("time_window_errors", [])

patterns = report.get("error_patterns", {})

unknown_errors = report.get("unknown_errors", {})

ai_analysis = report.get(
    "ai_analysis",
    "AI analysis unavailable."
)

# =====================================================
# STEP 4: SIDEBAR
# =====================================================

st.sidebar.title("Dashboard Controls")

st.sidebar.write("Report Information")

st.sidebar.write(
    "Generated:",
    report.get("report_generated_at", "Unknown")
)

st.sidebar.write(
    "Source:",
    report.get("source_log_file", "Unknown")
)

if st.sidebar.button("Refresh Dashboard"):

    st.cache_data.clear()
    st.rerun()

st.sidebar.divider()

st.sidebar.info(
    "Dashboard data is loaded from the latest "
    "incident_report.json file."
)

# =====================================================
# STEP 5: TOP LEVEL METRICS
# =====================================================

st.subheader("Incident Overview")

total_occurrences = sum(
    item.get("occurrences", 0)
    for item in incidents
)

unique_incident_types = len(incidents)

col1, col2, col3, col4, col5 = st.columns(5)

col1.metric(
    "Log Events",
    sum(severity.values())
)

col2.metric(
    "Unique Incident Types",
    unique_incident_types
)

col3.metric(
    "P1 Occurrences",
    summary.get("P1", 0)
)

col4.metric(
    "P2 Occurrences",
    summary.get("P2", 0)
)

col5.metric(
    "P3 Occurrences",
    summary.get("P3", 0)
)

status = summary.get("overall_status", "UNKNOWN")

if status == "CRITICAL":

    st.error("Overall System Status: CRITICAL")

elif status == "WARNING":

    st.warning("Overall System Status: WARNING")

else:

    st.success("Overall System Status: NORMAL")

st.caption(
    f"Total classified incident occurrences: "
    f"{total_occurrences}"
)

# =====================================================
# STEP 6: SEVERITY AND PRIORITY CHARTS
# =====================================================

st.divider()

st.subheader("Severity and Priority Analysis")

chart1, chart2 = st.columns(2)

with chart1:

    st.write("Log Severity Distribution")

    severity_df = pd.DataFrame({

        "Count": severity

    })

    st.bar_chart(severity_df)

with chart2:

    st.write("Incident Priority Distribution")

    priority_df = pd.DataFrame({

        "Occurrences": {

            "P1": summary.get("P1", 0),

            "P2": summary.get("P2", 0),

            "P3": summary.get("P3", 0)

        }

    })

    st.bar_chart(priority_df)

# =====================================================
# STEP 7: INCIDENT LIST
# =====================================================

st.divider()

st.subheader("Detected Incidents")

if incidents:

    incident_rows = []

    for incident in incidents:

        incident_rows.append({

            "Incident ID": incident.get("incident_id"),

            "Description": incident.get("description"),

            "Priority": incident.get("priority"),

            "Severity": incident.get("log_severity"),

            "Occurrences": incident.get("occurrences"),

            "RCA Status": incident.get("root_cause_status")

        })

    incident_df = pd.DataFrame(incident_rows)

    st.dataframe(
        incident_df,
        use_container_width=True,
        hide_index=True
    )

else:

    st.info("No classified incidents found.")

# =====================================================
# STEP 8: INCIDENT DETAILS
# =====================================================

st.divider()

st.subheader("Incident Investigation")

if incidents:

    incident_options = {

        f"{item.get('incident_id')} - "
        f"{item.get('description')}": item

        for item in incidents

    }

    selected_name = st.selectbox(

        "Select an incident",

        list(incident_options.keys())

    )

    selected = incident_options[selected_name]

    detail1, detail2, detail3 = st.columns(3)

    detail1.metric(
        "Priority",
        selected.get("priority", "N/A")
    )

    detail2.metric(
        "Occurrences",
        selected.get("occurrences", 0)
    )

    detail3.metric(
        "Severity",
        selected.get("log_severity", "N/A")
    )

    st.write("**Incident Description**")

    st.write(selected.get("description"))

    st.write("**Possible Root Causes**")

    for cause in selected.get("possible_root_causes", []):

        st.write("- " + cause)

    st.write("**Root Cause Status**")

    st.write(selected.get("root_cause_status"))

    st.write("**RCA Confidence**")

    st.write(selected.get("rca_confidence"))

    st.write("**Recommended Action**")

    st.info(
        selected.get(
            "recommended_action",
            "No recommendation available."
        )
    )

    st.write("**Diagnostic Commands**")

    commands = selected.get("diagnostic_commands", [])

    if commands:

        for command in commands:

            st.code(command, language="bash")

    else:

        st.write("No diagnostic commands available.")

    st.write("**Log Evidence**")

    evidence = selected.get("evidence", [])

    if evidence:

        st.dataframe(
            pd.DataFrame(evidence),
            use_container_width=True,
            hide_index=True
        )

    else:

        st.warning(
            "No timestamped ERROR/CRITICAL evidence "
            "is attached to this incident in the current JSON report."
        )

# =====================================================
# STEP 9: TIME-BASED ERROR TREND
# =====================================================

st.divider()

st.subheader("Time-Based Error Trend")

if time_data:

    time_df = pd.DataFrame(time_data)

    time_df["time"] = pd.to_datetime(
        time_df["time"]
    )

    time_df = time_df.sort_values("time")

    time_df = time_df.set_index("time")

    st.line_chart(
        time_df["errors"]
    )

    st.dataframe(
        time_df,
        use_container_width=True
    )

else:

    st.info("No timestamped error information available.")

# =====================================================
# STEP 10: ERROR PATTERN ANALYSIS
# =====================================================

st.divider()

st.subheader("Error Pattern Analysis")

if patterns:

    pattern_rows = []

    for pattern, details in patterns.items():

        pattern_rows.append({

            "Error Pattern": pattern,

            "Occurrences": details.get("occurrences", 0),

            "Different Messages": details.get(
                "different_messages", 0
            )

        })

    pattern_df = pd.DataFrame(pattern_rows)

    st.dataframe(
        pattern_df,
        use_container_width=True,
        hide_index=True
    )

else:

    st.info("No error patterns found.")

# =====================================================
# STEP 11: UNKNOWN ERRORS
# =====================================================

st.divider()

st.subheader("Unknown Error Detection")

if unknown_errors:

    for message, count in unknown_errors.items():

        st.warning(
            f"{message} | Occurrences: {count}"
        )

else:

    st.success("No unknown errors detected.")

# =====================================================
# STEP 12: AI ANALYSIS
# =====================================================

st.divider()

st.subheader("AI-Based Incident Analysis")

st.caption(
    "AI-generated suggestions are hypotheses, "
    "not verified root causes."
)

st.markdown(ai_analysis)

# =====================================================
# STEP 13: DOWNLOAD JSON REPORT
# =====================================================

st.divider()

st.subheader("Export Incident Report")

with open(
    REPORT_FILE,
    "r",
    encoding="utf-8"
) as file:

    json_content = file.read()

st.download_button(

    label="Download JSON Incident Report",

    data=json_content,

    file_name="incident_report.json",

    mime="application/json"

)

st.success("Dashboard loaded successfully.")

"""Streamlit dashboard. Run: streamlit run src/dashboard.py"""

import os
import sys

# Make the project root importable when this file is run directly.
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import pandas as pd
import streamlit as st

from src import db, drift


# ----------------------------------------------------------------
# Page configuration
# ----------------------------------------------------------------

st.set_page_config(
    page_title="SBOM Vulnerability Scanner",
    page_icon="🛡️",
    layout="wide",
)


BAND_COLORS = {
    "Critical": "#b3261e",
    "High": "#e8710a",
    "Medium": "#f2c200",
    "Low": "#3c9d59",
}


def color_severity(val):
    """Return CSS styling for a severity value."""
    color = BAND_COLORS.get(val)

    if color is None:
        return ""

    return f"background-color: {color}; color: white;"


# ----------------------------------------------------------------
# Database
# ----------------------------------------------------------------

db.init_db()

st.title("SBOM & Dependency Vulnerability Scanner")

st.caption(
    "CycloneDX SBOM generation, OSV.dev/NVD correlation, "
    "EPSS-weighted risk scoring, VEX export, and drift detection"
)


scans = db.list_scans()

if not scans:
    st.warning(
        "No scans yet. Run: "
        "python main.py scan "
        "samples/vulnerable-requirements.txt --project demo"
    )
    st.stop()


# ----------------------------------------------------------------
# Sidebar - scan selection
# ----------------------------------------------------------------

st.sidebar.header("Scan selection")

labels = {
    f"#{s['scan_id']} - {s['project_name']} ({s['scan_date']})":
    s["scan_id"]
    for s in scans
}

chosen = st.sidebar.selectbox(
    "Scan",
    list(labels.keys()),
)

scan_id = labels[chosen]

scan = next(
    s for s in scans
    if s["scan_id"] == scan_id
)

if scan.get("coverage") != "osv_complete":
    st.warning("Legacy scan: vulnerability lookup completeness was not recorded. Rescan before relying on these findings.")

findings = db.get_scan_findings(scan_id)
components = db.get_scan_components(scan_id)

df = pd.DataFrame(findings)


# ----------------------------------------------------------------
# Sidebar - filters
# ----------------------------------------------------------------

st.sidebar.header("Filters")

sev_filter = st.sidebar.multiselect(
    "Severity",
    ["Critical", "High", "Medium", "Low"],
    default=["Critical", "High", "Medium", "Low"],
)

dep_filter = st.sidebar.radio(
    "Dependency type",
    ["All", "Direct only", "Transitive only"],
)

min_risk = st.sidebar.slider(
    "Minimum risk score",
    min_value=0,
    max_value=100,
    value=0,
)


# ----------------------------------------------------------------
# Metrics
# ----------------------------------------------------------------

c1, c2, c3, c4, c5 = st.columns(5)

c1.metric(
    "Components",
    scan["total_components"],
)

c2.metric(
    "Vulnerabilities",
    len(findings),
)

if not df.empty:

    c3.metric(
        "Critical",
        int((df["severity"] == "Critical").sum()),
    )

    c4.metric(
        "High",
        int((df["severity"] == "High").sum()),
    )

    risk_values = pd.to_numeric(
        df["risk_score"],
        errors="coerce",
    ).dropna()

    max_risk = (
        f"{risk_values.max():.1f}"
        if not risk_values.empty
        else "N/A"
    )

    c5.metric(
        "Max risk",
        max_risk,
    )

else:

    c3.metric("Critical", 0)
    c4.metric("High", 0)
    c5.metric("Max risk", "N/A")


st.divider()


# ----------------------------------------------------------------
# No vulnerabilities
# ----------------------------------------------------------------

if df.empty:
    st.success("No known vulnerabilities reported in this scan.")
    df = pd.DataFrame(columns=["severity", "risk_score", "cvss_score", "epss_score", "is_direct"])


# Make numeric columns safe for filtering and charts.
if "risk_score" in df.columns:
    df["risk_score"] = pd.to_numeric(
        df["risk_score"],
        errors="coerce",
    ).fillna(0)

if "cvss_score" in df.columns:
    df["cvss_score"] = pd.to_numeric(
        df["cvss_score"],
        errors="coerce",
    )

if "epss_score" in df.columns:
    df["epss_score"] = pd.to_numeric(
        df["epss_score"],
        errors="coerce",
    )


# ----------------------------------------------------------------
# Charts
# ----------------------------------------------------------------

left, right = st.columns(2)


with left:

    st.subheader("Risk distribution")

    counts = (
        df["severity"]
        .value_counts()
        .reindex(
            ["Critical", "High", "Medium", "Low"],
            fill_value=0,
        )
    )

    st.bar_chart(counts)


with right:

    st.subheader("CVSS vs EPSS")

    st.caption(
        "Top-right = high technical severity and estimated exploitation probability. "
        "This is the quadrant a plain CVSS-sorted list cannot show you."
    )

    plot_df = df.dropna(subset=["cvss_score", "epss_score"]).copy()

    if "epss_score" in plot_df.columns:
        pass  # Unknown EPSS values are excluded, not plotted as zero.
    else:
        plot_df["epss_score"] = 0

    if not plot_df.empty:

        st.scatter_chart(
            plot_df,
            x="cvss_score",
            y="epss_score",
            color="severity",
            size="risk_score",
        )

    else:

        st.info("No findings with both CVSS and EPSS data available.")


st.divider()


# ----------------------------------------------------------------
# Findings table
# ----------------------------------------------------------------

st.subheader("Findings")

view = df[
    df["severity"].isin(sev_filter)
].copy()

view = view[
    view["risk_score"] >= min_risk
]


if dep_filter == "Direct only":

    view = view[
        view["is_direct"] == 1
    ]

elif dep_filter == "Transitive only":

    view = view[
        view["is_direct"] == 0
    ]


st.caption(f"{len(view)} of {len(df)} findings shown. Missing CVSS or EPSS uses conservative risk bounds in new scans.")


cols = [
    "severity",
    "risk_score",
    "cve_id",
    "package_name",
    "version",
    "cvss_score",
    "epss_score",
    "fix_version",
    "vex_status",
    "summary",
]

# Only display columns that actually exist.
available_cols = [
    col for col in cols
    if col in view.columns
]

if view.empty:

    st.info("No findings match the selected filters.")

else:

    st.dataframe(
        view[available_cols].style.map(
            color_severity,
            subset=[
                "severity"
            ] if "severity" in available_cols else [],
        ),
        use_container_width=True,
        height=420,
    )


# ----------------------------------------------------------------
# Components
# ----------------------------------------------------------------

with st.expander("All components in this scan"):

    if components:

        components_df = pd.DataFrame(components)

        component_cols = [
            "package_name",
            "version",
            "ecosystem",
            "is_direct",
            "purl",
        ]

        available_component_cols = [
            col for col in component_cols
            if col in components_df.columns
        ]

        st.dataframe(
            components_df[available_component_cols],
            use_container_width=True,
        )

    else:

        st.info("No components found for this scan.")


# ----------------------------------------------------------------
# Drift
# ----------------------------------------------------------------

st.divider()

st.subheader(
    "Drift - what changed since the previous scan"
)


old_id, new_id = drift.latest_two_scans(
    scan["project_name"], selected_scan_id=scan_id,
)


if scan.get("coverage") != "osv_complete":
    st.info("Drift is unavailable for legacy scans with unverified coverage.")
elif not old_id:

    st.info(
        "Run a second scan of this project "
        "to enable drift detection."
    )

else:

    diff = drift.compare_scans(
        old_id,
        new_id,
    )

    st.caption(
        f"Comparing scan #{old_id} to #{new_id} - "
        f"{drift.summarize_drift(diff)}"
    )

    d1, d2 = st.columns(2)


    with d1:

        st.markdown("**New vulnerabilities**")

        if diff.get("new_vulns"):

            for v in diff["new_vulns"][:12]:

                st.error(
                    f"{v.get('severity', 'Unknown')} - "
                    f"{v.get('cve_id') or v.get('osv_id', 'Unknown')} "
                    f"in {v.get('package_name', 'Unknown')}"
                    f"@{v.get('version', 'Unknown')} "
                    f"(risk {v.get('risk_score', 'N/A')})"
                )

        else:

            st.success("None introduced.")


    with d2:

        st.markdown("**Findings no longer reported**")

        if diff.get("resolved_vulns"):

            for v in diff["resolved_vulns"][:12]:

                st.success(
                    f"{v.get('cve_id') or v.get('osv_id', 'Unknown')} "
                    f"in {v.get('package_name', 'Unknown')} - no longer reported"
                )

        else:

            st.info("None removed from the findings.")


    if diff.get("version_changes"):

        st.markdown("**Version changes**")

        st.dataframe(
            pd.DataFrame(
                diff["version_changes"],
            ),
            use_container_width=True,
        )


    if diff.get("added_components"):

        st.markdown("**Added dependencies**")

        added_df = pd.DataFrame(
            diff["added_components"],
        )

        added_cols = [
            "package_name",
            "version",
            "ecosystem",
        ]

        available_added_cols = [
            col for col in added_cols
            if col in added_df.columns
        ]

        st.dataframe(
            added_df[available_added_cols],
            use_container_width=True,
        )


# ----------------------------------------------------------------
# Exports
# ----------------------------------------------------------------

st.divider()

st.subheader("Exports")

e1, e2 = st.columns(2)

project = scan["project_name"]


for col, suffix, label in (
    (
        e1,
        "sbom",
        "CycloneDX SBOM",
    ),
    (
        e2,
        "vex",
        "VEX document",
    ),
):

    path = db.artifact_path(scan_id, suffix)

    if os.path.exists(path):

        with open(path, "rb") as fh:

            col.download_button(
                f"Download {label}",
                fh,
                file_name=os.path.basename(path),
                mime="application/json",
            )

    else:

        col.info(f"{label} not available for scan #{scan_id}. Legacy project-level exports cannot be matched reliably.")

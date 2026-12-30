"""Dashboard page: live SQLite API quality metrics, release readiness, and recent activity."""
from __future__ import annotations

import html
from datetime import date, timedelta

import pandas as pd
import streamlit as st

from frontend.api_client import APIClient, BackendError
from frontend.bootstrap import (
    APP_SUBTITLE,
    APP_TAGLINE,
    APP_TITLE,
    ensure_standalone_page,
    get_logo_data_uri,
    navigate_to,
)
from frontend.components.cards import kpi_card, page_header, release_gate_banner
from frontend.components.charts import build_decision_bar_chart, build_health_trend_chart


def render(client: APIClient) -> None:
    logo_uri = get_logo_data_uri()
    logo_img = f'<img class="dg-hero-logo" src="{logo_uri}" alt="DeployGuard Logo" />' if logo_uri else ""
    st.markdown(
        f'<div class="dg-hero-brand">{logo_img}'
        f'<div><div class="dg-hero-title">{html.escape(APP_TITLE)}</div>'
        f'<div class="dg-hero-meta"><span class="dg-hero-tagline">{html.escape(APP_TAGLINE)}</span>'
        f' &nbsp;&middot;&nbsp;{html.escape(APP_SUBTITLE)}</div></div></div>',
        unsafe_allow_html=True,
    )
    page_header(
        "Dashboard",
        "Real-time API quality metrics, release readiness, and recent audit activity from SQLite storage.",
    )

    try:
        projects = client.list_projects(include_demo=True)
    except BackendError as exc:
        st.error(str(exc))
        st.info("Start the FastAPI backend with: `uvicorn app.main:app --host 127.0.0.1 --port 8000`")
        return

    with st.expander("Filters", expanded=True):
        c1, c2, c3, c4, c5 = st.columns([1.4, 1.1, 1.0, 1.2, 0.9])
        proj_options: dict[str, int | None] = {"All Projects": None}
        for p in projects:
            label = f"{p['name']}" + (" [DEMO]" if p.get("is_demo") else "")
            proj_options[label] = p["id"]

        sel_proj = c1.selectbox("Project", list(proj_options.keys()), key="dash_proj")
        sel_mode = c2.selectbox(
            "Testing Mode",
            ["all", "contract_based", "contract_free", "defect_lab"],
            format_func=lambda m: {
                "all": "All Modes",
                "contract_based": "Contract-Based",
                "contract_free": "Contract-Free",
                "defect_lab": "Defect Lab",
            }[m],
            key="dash_mode",
        )
        sel_dec = c3.selectbox(
            "Audit Result",
            ["all", "PASS", "WARN", "BLOCK", "ERROR"],
            format_func=lambda d: "All Results" if d == "all" else d,
            key="dash_dec",
        )
        use_date_filter = c4.checkbox("Filter by date range", value=False, key="dash_use_dt")
        include_demo = c5.checkbox("Include Lab/Demo", value=True, key="dash_demo")

        date_from = None
        date_to = None
        if use_date_filter:
            d1, d2 = st.columns(2)
            start_d = d1.date_input("From date", value=date.today() - timedelta(days=30), key="dash_df")
            end_d = d2.date_input("To date", value=date.today(), key="dash_dt")
            date_from = f"{start_d.isoformat()}T00:00:00+00:00"
            date_to = f"{end_d.isoformat()}T23:59:59+00:00"

    params = {
        "project_id": proj_options[sel_proj],
        "mode": sel_mode,
        "decision": sel_dec,
        "include_demo": include_demo,
    }
    if date_from:
        params["date_from"] = date_from
    if date_to:
        params["date_to"] = date_to

    try:
        metrics = client.get_dashboard_metrics(params)
    except BackendError as exc:
        st.error(str(exc))
        return

    # KPI Row
    k1, k2, k3, k4, k5, k6 = st.columns(6)
    with k1:
        kpi_card("Total Projects", metrics["total_projects"], "Stored workspaces")
    with k2:
        kpi_card("Total Audits", metrics["total_audits"], "Matching filters")
    with k3:
        score_disp = metrics["latest_health_score_display"]
        sc = metrics["latest_health_score"]
        score_col = "#64748b" if sc is None else ("#16a34a" if sc >= 100.0 else "#dc2626")
        kpi_card("Latest Health", score_disp, "Mandatory pass rate", score_col)
    with k4:
        kpi_card(
            "PASS / WARN / BLOCK",
            f"{metrics['passed_audits']} / {metrics['warn_audits']} / {metrics['blocked_audits']}",
            "Audit outcomes",
        )
    with k5:
        crit_col = "#dc2626" if metrics["critical_defects_total"] > 0 else "#16a34a"
        kpi_card("Critical Defects", metrics["critical_defects_total"], "Across filtered runs", crit_col)
    with k6:
        ld = metrics["latest_decision"]
        dec_col = (
            "#16a34a" if ld == "PASS"
            else "#d97706" if ld == "WARN"
            else "#dc2626" if ld in ("BLOCK", "ERROR")
            else "#64748b"
        )
        kpi_card("Latest Decision", ld, f"Risk: {metrics['latest_risk_level']}", dec_col)

    recent = metrics.get("recent_audits") or []
    if recent:
        latest = recent[0]
        if latest.get("is_demo"):
            st.markdown(
                '<span class="qa-demo-pill">DEMO / LAB DATA — latest run is from the Defect Simulation Lab</span>',
                unsafe_allow_html=True,
            )
        release_gate_banner(
            latest["release_decision"],
            latest["health_score_display"],
            latest["risk_level"],
            latest.get("decision_reasons"),
        )
    else:
        st.info(
            "No audits recorded yet for the selected filters. Start a test from **New Audit**, "
            "or visit **Overview** for a guided walkthrough."
        )
        q1, q2, q3 = st.columns(3)
        if q1.button("Go to Projects", width="stretch"):
            navigate_to("Projects")
        if q2.button("Run New Audit", type="primary", width="stretch"):
            navigate_to("New Audit")
        if q3.button("Compare Contracts", width="stretch"):
            navigate_to("Contract Compare")

    # Charts
    ch1, ch2 = st.columns([1.5, 1.0])
    with ch1:
        st.plotly_chart(build_health_trend_chart(recent), width="stretch")
    with ch2:
        st.plotly_chart(build_decision_bar_chart(recent), width="stretch")

    # Recent Audit Activity
    st.markdown('<div class="qa-section-title">Recent Audit Activity</div>', unsafe_allow_html=True)
    if recent:
        df = pd.DataFrame(
            [
                {
                    "ID": a["id"],
                    "Project": a["project_name"],
                    "Source": "Controlled Demo" if a.get("is_demo") else "Live API",
                    "Mode": a["mode"],
                    "Target URL": a["target_url"],
                    "Health": a["health_score_display"],
                    "Passed": a["passed_tests"],
                    "Failed": a["failed_tests"],
                    "Warnings": a.get("optional_warnings", 0),
                    "Blocked": a["blocked_tests"],
                    "Critical": a["critical_defects"],
                    "Risk": a["risk_level"],
                    "Decision": a["release_decision"],
                    "Date": (a["started_at"] or "")[:19].replace("T", " "),
                }
                for a in recent
            ]
        )
        st.dataframe(df, width="stretch", hide_index=True)

        open_col1, open_col2 = st.columns([2, 1])
        chosen_id = open_col1.selectbox(
            "Select an audit to inspect in Test Results",
            [a["id"] for a in recent],
            format_func=lambda aid: next(
                (f"#{a['id']} — {a['project_name']} ({a['mode']}, {a['release_decision']})" for a in recent if a["id"] == aid),
                str(aid),
            ),
            key="dash_open_audit_id",
        )
        if open_col2.button("Open Audit Results", type="primary", width="stretch"):
            navigate_to("Test Results", audit_id=chosen_id)


if __name__ == "__main__":
    render(ensure_standalone_page("Dashboard"))

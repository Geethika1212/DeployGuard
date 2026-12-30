"""Reports & History page: filter by project/date, download JSON/CSV/PDF, and compare runs."""
from __future__ import annotations

from datetime import date, timedelta

import pandas as pd
import streamlit as st

from frontend.api_client import APIClient, BackendError
from frontend.bootstrap import ensure_standalone_page, navigate_to
from frontend.components.cards import page_header


def render(client: APIClient) -> None:
    page_header(
        "Reports History",
        "Review persistent audit history, filter by project and date, download JSON/CSV/PDF reports, "
        "and compare two previous audit runs.",
    )

    try:
        projects = client.list_projects(include_demo=True)
    except BackendError as exc:
        st.error(str(exc))
        st.info("Start the FastAPI backend with: `uvicorn app.main:app --host 127.0.0.1 --port 8000`")
        return

    with st.expander("Filter History", expanded=True):
        f1, f2, f3 = st.columns([1.6, 1.0, 1.0])
        proj_map: dict[str, int | None] = {"All Projects": None}
        for p in projects:
            proj_map[f"#{p['id']} — {p['name']}"] = p["id"]
        sel_proj_lbl = f1.selectbox("Project", list(proj_map.keys()), key="hist_proj_filter")
        include_demo = f2.checkbox("Include Lab/Demo runs", value=True, key="hist_inc_demo")
        use_dates = f3.checkbox("Filter by date range", value=False, key="hist_use_dates")

        params: dict = {
            "project_id": proj_map[sel_proj_lbl],
            "include_demo": include_demo,
            "limit": 200,
        }
        if use_dates:
            d1, d2 = st.columns(2)
            start_d = d1.date_input("From date", value=date.today() - timedelta(days=30), key="hist_df")
            end_d = d2.date_input("To date", value=date.today(), key="hist_dt")
            params["date_from"] = f"{start_d.isoformat()}T00:00:00+00:00"
            params["date_to"] = f"{end_d.isoformat()}T23:59:59+00:00"

    try:
        audits = client.list_audits(params)
    except BackendError as exc:
        st.error(str(exc))
        return

    if not audits:
        st.info("No audit runs match your current filters. Run an audit from **New Audit** to populate history.")
        if st.button("Go to New Audit", type="primary"):
            navigate_to("New Audit")
        return

    df = pd.DataFrame(
        [
            {
                "ID": a["id"],
                "Project": a["project_name"],
                "Source": "Controlled Demo" if a.get("is_demo") else "Live API",
                "Mode": a["mode"],
                "Target URL": a["target_url"],
                "Health": a["health_score_display"],
                "Pass/Fail/Warn": f"{a['passed_tests']}/{a['failed_tests']}/{a.get('optional_warnings', 0)}",
                "Critical": a["critical_defects"],
                "Risk": a["risk_level"],
                "Decision": a["release_decision"],
                "Date": (a["started_at"] or "")[:19].replace("T", " "),
            }
            for a in audits
        ]
    )
    st.dataframe(df, width="stretch", hide_index=True)

    tab_export, tab_compare, tab_delete = st.tabs(
        ["Download Reports", "Compare Two Audit Runs", "Delete Audit"]
    )

    id_options = [a["id"] for a in audits]
    id_fmt = lambda aid: next(
        (
            f"#{a['id']} — {a['project_name']} ({a['mode']}, {a['release_decision']}, {a['health_score_display']})"
            for a in audits
            if a["id"] == aid
        ),
        str(aid),
    )

    with tab_export:
        exp_id = st.selectbox("Select Audit Report", id_options, format_func=id_fmt, key="hist_exp_id")
        exp_obj = next((a for a in audits if a["id"] == exp_id), {})
        c1, c2, c3, c4, c5 = st.columns(5)
        try:
            c1.download_button(
                "Download JSON",
                data=client.download_report(exp_id, "json"),
                file_name=f"api_audit_{exp_id}.json",
                mime="application/json",
                width="stretch",
            )
            c2.download_button(
                "Download CSV",
                data=client.download_report(exp_id, "csv"),
                file_name=f"api_audit_{exp_id}.csv",
                mime="text/csv",
                width="stretch",
            )
            c3.download_button(
                "Download PDF",
                data=client.download_report(exp_id, "pdf"),
                file_name=f"api_audit_{exp_id}.pdf",
                mime="application/pdf",
                width="stretch",
            )
            if c4.button("Re-run Audit", width="stretch", disabled=not exp_obj.get("can_rerun", False), key="hist_rerun_btn"):
                with st.spinner(f"Re-running Audit #{exp_id}..."):
                    rerun = client.rerun_audit(exp_id)
                st.session_state["selected_audit_id"] = rerun["audit"]["id"]
                st.session_state["last_rerun_comparison"] = rerun["comparison"]
                navigate_to("Test Results", audit_id=rerun["audit"]["id"])
            if c5.button("Open Report", type="primary", width="stretch", key="hist_open_res"):
                navigate_to("Test Results", audit_id=exp_id)
        except BackendError as exc:
            st.error(str(exc))

    with tab_compare:
        if len(audits) < 2:
            st.info("Run at least two audits to compare results.")
        else:
            cc1, cc2 = st.columns(2)
            run_a = cc1.selectbox("Baseline Run (A)", id_options, index=1, format_func=id_fmt, key="hist_cmp_a")
            run_b = cc2.selectbox("Comparison Run (B)", id_options, index=0, format_func=id_fmt, key="hist_cmp_b")
            if st.button("Compare Runs", type="primary", key="hist_cmp_btn"):
                try:
                    cmp = client.compare_audits(run_a, run_b)
                    st.session_state["hist_last_cmp"] = cmp
                except BackendError as exc:
                    st.error(str(exc))

            cmp = st.session_state.get("hist_last_cmp")
            if cmp:
                delta_str = (
                    f"{cmp['health_score_delta']:+.1f}%"
                    if cmp.get("health_score_delta") is not None
                    else "N/A"
                )
                m1, m2, m3, m4 = st.columns(4)
                m1.metric("Health Score Delta", delta_str)
                m2.metric("Critical Defect Delta", f"{cmp['critical_defects_delta']:+d}")
                m3.metric("Regressions (PASS → FAIL)", len(cmp["regressions"]))
                m4.metric("Fixes (FAIL → PASS)", len(cmp["fixes"]))

                if cmp["regressions"]:
                    st.error("New Regressions Detected")
                    st.dataframe(pd.DataFrame(cmp["regressions"]), width="stretch", hide_index=True)
                if cmp["fixes"]:
                    st.success("Resolved Failures")
                    st.dataframe(pd.DataFrame(cmp["fixes"]), width="stretch", hide_index=True)
                if cmp["unchanged_failures"]:
                    st.warning("Unchanged Failures")
                    st.dataframe(pd.DataFrame(cmp["unchanged_failures"]), width="stretch", hide_index=True)

    with tab_delete:
        del_id = st.selectbox("Select Audit to Delete", id_options, format_func=id_fmt, key="hist_del_id")
        confirm = st.checkbox(f"Confirm deleting Audit #{del_id}", key="hist_del_confirm")
        if st.button("Delete Audit Run", disabled=not confirm, key="hist_del_btn"):
            try:
                client.delete_audit(del_id)
                st.success(f"Deleted Audit #{del_id}.")
                st.rerun()
            except BackendError as exc:
                st.error(str(exc))


if __name__ == "__main__":
    render(ensure_standalone_page("Reports History"))

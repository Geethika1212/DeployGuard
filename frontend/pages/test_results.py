"""Test Results page: detailed audit outcomes, classifications, Re-run Audit, and fix suggestions."""
from __future__ import annotations

import pandas as pd
import streamlit as st

from frontend.api_client import APIClient, BackendError
from frontend.bootstrap import ensure_standalone_page, navigate_to
from frontend.components.cards import kpi_card, page_header, release_gate_banner, status_badge_html
from frontend.components.charts import build_latency_chart, build_status_donut


def _render_rerun_comparison(cmp_data: dict) -> None:
    st.markdown("---")
    st.markdown(
        f"### Re-run Comparison: Audit #{cmp_data['run_a']['id']} → Audit #{cmp_data['run_b']['id']}"
    )
    delta_str = (
        f"{cmp_data['health_score_delta']:+.1f}%"
        if cmp_data.get("health_score_delta") is not None
        else "N/A"
    )
    c1, c2, c3, c4 = st.columns([1.1, 1.3, 1.1, 1.0])
    c1.metric("Health Score Change", delta_str, delta=cmp_data.get("health_score_delta"))
    dec_a = cmp_data["run_a"]["release_decision"]
    dec_b = cmp_data["run_b"]["release_decision"]
    c2.markdown(
        f"""
        <div class="qa-kpi-card" style="padding:0.65rem 0.9rem;">
            <div class="qa-kpi-label">Decision Change</div>
            <div style="font-size:1.15rem;font-weight:700;color:#0f172a;white-space:nowrap;">
                {dec_a} &rarr; {dec_b}
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    c3.metric("Resolved Defects (Fixes)", len(cmp_data.get("fixes") or []))
    c4.metric("New Regressions", len(cmp_data.get("regressions") or []))

    if cmp_data.get("fixes"):
        st.success("Defects Resolved in Latest Run")
        st.dataframe(pd.DataFrame(cmp_data["fixes"]), width="stretch", hide_index=True)
    if cmp_data.get("regressions"):
        st.error("New Regressions Detected")
        st.dataframe(pd.DataFrame(cmp_data["regressions"]), width="stretch", hide_index=True)
    if not cmp_data.get("fixes") and not cmp_data.get("regressions"):
        st.info("No status changes between the previous run and this re-run.")


def render(client: APIClient) -> None:
    page_header(
        "Test Results",
        "Inspect mandatory/optional/warning/not-applicable checks, exact release-gate reasons, "
        "actionable fix suggestions, latency metrics, and Re-run Audit comparisons.",
    )

    try:
        audits = client.list_audits({"include_demo": True, "limit": 150})
    except BackendError as exc:
        st.error(str(exc))
        st.info("Start the FastAPI backend with: `uvicorn app.main:app --host 127.0.0.1 --port 8000`")
        return

    if not audits:
        st.info("No audits have been executed yet. Run your first audit to see real test results here.")
        if st.button("Go to New Audit", type="primary"):
            navigate_to("New Audit")
        return

    ids = [a["id"] for a in audits]
    default_id = st.session_state.get("selected_audit_id")
    default_idx = ids.index(default_id) if default_id in ids else 0

    sel_id = st.selectbox(
        "Select Audit Run",
        ids,
        index=default_idx,
        format_func=lambda aid: next(
            (
                f"#{a['id']} — {a['project_name']} | "
                f"{'DEMO' if a.get('is_demo') else 'LIVE'} | {a['mode']} | {a['release_decision']} | "
                f"{a['health_score_display']} | {(a['started_at'] or '')[:19].replace('T', ' ')}"
                for a in audits
                if a["id"] == aid
            ),
            str(aid),
        ),
        key="res_audit_select",
    )
    st.session_state["selected_audit_id"] = sel_id

    try:
        detail = client.get_audit(sel_id)
    except BackendError as exc:
        st.error(str(exc))
        return

    # Clear source badge: Controlled Offline Demo vs Live Public/Staging API
    if detail.get("is_demo"):
        st.markdown(
            '<span class="qa-demo-pill">CONTROLLED OFFLINE DEMO API (No Internet Required)</span>',
            unsafe_allow_html=True,
        )
    else:
        st.markdown(
            '<span class="qa-badge badge-neutral">LIVE PUBLIC / STAGING API</span>',
            unsafe_allow_html=True,
        )

    release_gate_banner(
        detail["release_decision"],
        detail["health_score_display"],
        detail["risk_level"],
        detail.get("decision_reasons"),
    )

    # Action bar: Re-run Audit & (for defective lab runs) Re-run on Corrected API
    r_col1, r_col2, r_col3 = st.columns([1.2, 1.4, 2.0])
    if r_col1.button("Re-run Audit", type="primary", width="stretch", disabled=not detail.get("can_rerun", False), key="res_rerun_btn"):
        try:
            with st.spinner(f"Re-running Audit #{sel_id} with original configuration..."):
                rerun = client.rerun_audit(sel_id)
            st.session_state["selected_audit_id"] = rerun["audit"]["id"]
            st.session_state["last_rerun_comparison"] = rerun["comparison"]
            st.success(f"Re-run completed as Audit #{rerun['audit']['id']}.")
            st.rerun()
        except BackendError as exc:
            st.error(f"Re-run failed: {exc}")

    if detail.get("mode") == "defect_lab" and detail["release_decision"] == "BLOCK":
        if r_col2.button("Verify Fix (Re-run on Corrected API)", width="stretch", key="res_rerun_corrected_btn"):
            try:
                with st.spinner("Re-running same test configuration on Corrected API..."):
                    rerun = client.rerun_audit(sel_id, {"lab_variant_override": "corrected"})
                st.session_state["selected_audit_id"] = rerun["audit"]["id"]
                st.session_state["last_rerun_comparison"] = rerun["comparison"]
                st.success(f"Corrected API verification completed as Audit #{rerun['audit']['id']}.")
                st.rerun()
            except BackendError as exc:
                st.error(f"Corrected re-run failed: {exc}")
    elif not detail.get("can_rerun", False):
        r_col2.caption("Inline Contract-Based audits without a stored contract cannot be replayed automatically.")

    last_cmp = st.session_state.get("last_rerun_comparison")
    if last_cmp and last_cmp.get("run_b", {}).get("id") == sel_id:
        _render_rerun_comparison(last_cmp)

    # Metrics row distinguishing mandatory, warnings, and non-applicable
    m1, m2, m3, m4, m5, m6 = st.columns(6)
    with m1:
        kpi_card(
            "Mandatory Pass",
            f"{detail.get('passed_mandatory_checks', 0)}/{detail.get('executed_mandatory_checks', 0)}",
            f"Health: {detail['health_score_display']}",
            "#16a34a" if detail.get("failed_mandatory_checks", 0) == 0 else "#dc2626",
        )
    with m2:
        kpi_card("Passed", detail["passed_tests"], "Total passing", "#16a34a")
    with m3:
        kpi_card("Failed", detail["failed_tests"], f"Critical: {detail['critical_defects']}", "#dc2626" if detail["failed_tests"] else "#16a34a")
    with m4:
        kpi_card("Blocked", detail["blocked_tests"], "Security policy", "#991b1b" if detail["blocked_tests"] else "#64748b")
    with m5:
        kpi_card("Warnings", detail.get("optional_warnings", 0), "Advisory / optional", "#d97706" if detail.get("optional_warnings", 0) else "#64748b")
    with m6:
        kpi_card("Not Applicable", detail.get("not_applicable_checks", detail["not_configured_tests"]), "Optional / missing", "#64748b")

    # Charts
    c1, c2 = st.columns([1.0, 1.3])
    with c1:
        st.plotly_chart(build_status_donut(detail), width="stretch")
    with c2:
        st.plotly_chart(build_latency_chart(detail.get("latency_summary")), width="stretch")
    st.caption(
        "Strict Release Gate: Health Score = (Passed mandatory checks / Executed mandatory checks) × 100. "
        "Optional/advisory warnings and NOT_APPLICABLE checks never lower the mandatory health score or trigger false blocks."
    )

    # Export buttons
    dl1, dl2, dl3 = st.columns(3)
    try:
        dl1.download_button(
            "Download JSON Report",
            data=client.download_report(sel_id, "json"),
            file_name=f"api_audit_{sel_id}.json",
            mime="application/json",
            width="stretch",
        )
        dl2.download_button(
            "Download CSV Summary",
            data=client.download_report(sel_id, "csv"),
            file_name=f"api_audit_{sel_id}.csv",
            mime="text/csv",
            width="stretch",
        )
        dl3.download_button(
            "Download PDF Report",
            data=client.download_report(sel_id, "pdf"),
            file_name=f"api_audit_{sel_id}.pdf",
            mime="application/pdf",
            width="stretch",
        )
    except BackendError as exc:
        st.warning(f"Report download unavailable: {exc}")

    results = detail.get("results") or []
    defects = [r for r in results if r["status"] in ("FAIL", "BLOCKED", "ERROR")]

    tab_defects, tab_all, tab_lat = st.tabs(
        [f"Defects, Warnings & Fixes ({len(defects)})", f"All Test Cases ({len(results)})", "Latency Metrics"]
    )

    with tab_defects:
        if not defects:
            st.success("No defects, warnings, blocks, or errors were detected in this audit run.")
        else:
            for d in defects:
                cls_tag = d.get("check_classification", "MANDATORY" if d.get("is_mandatory") else "WARNING")
                header_label = f"[{cls_tag}] [{d['status']}] [{d['severity'].upper()}] {d['case_name']}"
                with st.expander(header_label, expanded=(d["severity"] == "critical" or d["is_mandatory"])):
                    st.markdown(
                        f"{status_badge_html(cls_tag)} &nbsp; {status_badge_html(d['status'])} &nbsp; "
                        f"{status_badge_html(d['severity'])} &nbsp; "
                        f"`{d.get('failure_type', 'api_failure')}` &nbsp; `{d['method']} {d['endpoint']}`",
                        unsafe_allow_html=True,
                    )
                    st.markdown(f"**Expected:** {d['expected_result']}")
                    st.markdown(f"**Actual:** {d['actual_result']}")
                    if d.get("error_details"):
                        st.markdown(f"**Reason / Error Details:** {d['error_details']}")
                    if d.get("business_impact"):
                        st.warning(f"**Business Impact:** {d['business_impact']}")
                    if d.get("fix_suggestion"):
                        st.info(f"**Actionable Fix Suggestion:** {d['fix_suggestion']}")

    with tab_all:
        f1, f2, f3, f4 = st.columns(4)
        st_filter = f1.multiselect(
            "Status",
            ["PASS", "FAIL", "BLOCKED", "ERROR", "NOT CONFIGURED"],
            default=["PASS", "FAIL", "BLOCKED", "ERROR", "NOT CONFIGURED"],
            key="res_st_filter",
        )
        cls_filter = f2.multiselect(
            "Classification",
            ["MANDATORY", "OPTIONAL", "WARNING", "NOT_APPLICABLE"],
            default=["MANDATORY", "OPTIONAL", "WARNING", "NOT_APPLICABLE"],
            key="res_cls_filter",
        )
        sev_filter = f3.multiselect(
            "Severity",
            ["critical", "high", "medium", "low", "info"],
            default=["critical", "high", "medium", "low", "info"],
            key="res_sev_filter",
        )
        cats = sorted({r["category"] for r in results}) if results else []
        cat_filter = f4.multiselect("Category", cats, default=cats, key="res_cat_filter")

        filtered = [
            r
            for r in results
            if r["status"] in st_filter
            and r.get("check_classification", "MANDATORY") in cls_filter
            and r["severity"] in sev_filter
            and r["category"] in cat_filter
        ]
        if filtered:
            df = pd.DataFrame(
                [
                    {
                        "Classification": r.get("check_classification", "MANDATORY"),
                        "Failure Type": r.get("failure_type", "none"),
                        "Status": r["status"],
                        "Severity": r["severity"].upper(),
                        "Category": r["category"],
                        "Method": r["method"],
                        "Endpoint": r["endpoint"],
                        "Test Case": r["case_name"],
                        "HTTP": r["status_code"] if r["status_code"] is not None else "—",
                        "Latency (ms)": f"{r['latency_ms']:.1f}" if r["latency_ms"] is not None else "—",
                        "Actual": r["actual_result"],
                    }
                    for r in filtered
                ]
            )
            st.dataframe(df, width="stretch", hide_index=True)

            st.markdown("**Inspect Individual Test Case**")
            tc_idx = st.selectbox(
                "Choose a test case",
                list(range(len(filtered))),
                format_func=lambda i: f"[{filtered[i].get('check_classification', 'MANDATORY')}] [{filtered[i]['status']}] {filtered[i]['method']} {filtered[i]['endpoint']} — {filtered[i]['case_name']}",
                key="res_tc_inspect",
            )
            tc = filtered[tc_idx]
            st.markdown(
                f"{status_badge_html(tc.get('check_classification', 'MANDATORY'))} &nbsp; "
                f"{status_badge_html(tc['status'])} &nbsp; {status_badge_html(tc['severity'])} &nbsp; "
                f"`{tc.get('failure_type', 'none')}` &nbsp; `{tc['method']} {tc['endpoint']}`",
                unsafe_allow_html=True,
            )
            ic1, ic2 = st.columns(2)
            ic1.markdown(f"**Expected Result:**\n{tc['expected_result']}")
            ic2.markdown(f"**Actual Result:**\n{tc['actual_result']}")
            if tc.get("error_details"):
                st.error(f"**Error / Reason Details:** {tc['error_details']}")
            if tc.get("business_impact"):
                if tc["status"] == "PASS":
                    st.caption(f"**Business Impact:** {tc['business_impact']}")
                else:
                    st.warning(f"**Business Impact:** {tc['business_impact']}")
            if tc.get("fix_suggestion"):
                st.info(f"**Actionable Fix Suggestion:** {tc['fix_suggestion']}")
            if tc.get("request_summary"):
                st.caption("Redacted Request Summary:")
                st.json(tc["request_summary"])
        else:
            st.info("No test results match the current filter selection.")

    with tab_lat:
        endpoints = ((detail.get("latency_summary") or {}).get("endpoints")) or []
        if endpoints:
            ldf = pd.DataFrame(
                [
                    {
                        "Method": e["method"],
                        "Endpoint": e["endpoint"],
                        "Enforcement": str(e.get("enforcement", "mandatory")).upper(),
                        "Samples": e["collected_samples"],
                        "Avg (ms)": e["avg_ms"],
                        "Min (ms)": e["min_ms"],
                        "Max (ms)": e["max_ms"],
                        "Observed p95 (ms)": e["observed_p95_ms"],
                        "Threshold (ms)": e["threshold_ms"] or "—",
                        "Success": e["success_count"],
                        "Failed": e["failure_count"],
                    }
                    for e in endpoints
                ]
            )
            st.dataframe(ldf, width="stretch", hide_index=True)
        else:
            st.info("No latency statistics recorded for this audit.")


if __name__ == "__main__":
    render(ensure_standalone_page("Test Results"))

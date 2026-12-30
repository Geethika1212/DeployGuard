"""Overview page: workflow explanation, mode comparison, and quick-start shortcuts."""
from __future__ import annotations

import html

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
from frontend.components.cards import kpi_card, page_header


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
        "Overview",
        f"{APP_TITLE} — workflow guide and quick starting points.",
    )

    # Live quick stats from backend
    proj_count = 0
    audit_count = 0
    latest_decision = "No Audits"
    backend_ok = False
    try:
        health = client.health()
        backend_ok = health.get("status") == "ok"
        metrics = client.get_dashboard_metrics({"include_demo": True})
        proj_count = metrics["total_projects"]
        audit_count = metrics["total_audits"]
        latest_decision = metrics["latest_decision"]
    except BackendError as exc:
        st.warning(f"Backend status check failed: {exc}")

    c1, c2, c3, c4 = st.columns(4)
    with c1:
        kpi_card("Backend Status", "Online" if backend_ok else "Offline", client.base_url, "#16a34a" if backend_ok else "#dc2626")
    with c2:
        kpi_card("Projects", proj_count, "Configured workspaces")
    with c3:
        kpi_card("Audits Executed", audit_count, "Stored in SQLite")
    with c4:
        col = "#16a34a" if latest_decision == "PASS" else "#dc2626" if latest_decision in ("BLOCK", "ERROR") else "#64748b"
        kpi_card("Latest Release Gate", latest_decision, "Across all runs", col)

    # Quick-start navigation shortcuts
    st.markdown('<div class="qa-section-title">Quick Start Shortcuts</div>', unsafe_allow_html=True)
    s1, s2, s3 = st.columns(3)
    with s1:
        st.markdown("**1. Manage Projects**")
        st.caption("Create isolated API workspaces, save encrypted auth configs, OpenAPI contracts, and reusable manual checks.")
        if st.button("Open Projects", width="stretch", key="ov_btn_projects"):
            navigate_to("Projects")
    with s2:
        st.markdown("**2. Run a New Audit**")
        st.caption("Execute Contract-Based (OpenAPI) or Contract-Free (no docs required) tests and inspect live results immediately.")
        if st.button("Open New Audit", type="primary", width="stretch", key="ov_btn_new_audit"):
            navigate_to("New Audit")
    with s3:
        st.markdown("**3. Compare API Contracts**")
        st.caption("Diff OpenAPI V1 vs V2 JSON/YAML specs to catch removed endpoints, newly required fields, and breaking changes.")
        if st.button("Open Contract Compare", width="stretch", key="ov_btn_compare"):
            navigate_to("Contract Compare")

    s4, s5, s6 = st.columns(3)
    with s4:
        st.markdown("**4. Inspect Test Results**")
        st.caption("Filter checks by status/severity, examine expected vs actual outputs, latency metrics, and fix hints.")
        if st.button("Open Test Results", width="stretch", key="ov_btn_results"):
            navigate_to("Test Results")
    with s5:
        st.markdown("**5. Reports & History**")
        st.caption("Browse persistent history, compare two audit runs for regressions, and download JSON/CSV/PDF reports.")
        if st.button("Open Reports History", width="stretch", key="ov_btn_reports"):
            navigate_to("Reports History")
    with s6:
        st.markdown("**6. Settings & CI/CD**")
        st.caption("Configure backend URL, request timeouts, latency defaults, release gate thresholds, and CLI instructions.")
        if st.button("Open Settings", width="stretch", key="ov_btn_settings"):
            navigate_to("Settings")

    # End-to-end testing workflow
    st.markdown('<div class="qa-section-title">How the DeployGuard QA Workflow Works</div>', unsafe_allow_html=True)
    w1, w2, w3, w4 = st.columns(4)
    w1.info("**Step 1: Setup**\nCreate a project workspace with base URL, auth credentials (encrypted at rest), and optional business impact mappings.")
    w2.info("**Step 2: Choose Mode**\nRun **Contract-Based** (with OpenAPI V1/V2), **Contract-Free** (any HTTP API without docs), or the **Defect Simulation Lab**.")
    w3.info("**Step 3: Analyze & Gate**\nEngine checks SSRF security, HTTP status, JSON schemas/fields, auth enforcement, and observed p95 latency, then evaluates the release gate.")
    w4.info("**Step 4: Report & Deploy**\nReview defect remediation hints, compare runs, export redacted JSON/CSV/PDF reports, or run `cli.py` in CI/CD.")

    # Mode comparison
    st.markdown('<div class="qa-section-title">Testing Modes Supported</div>', unsafe_allow_html=True)
    st.markdown(
        """
| Capability | Mode A: Contract-Based | Mode B: Contract-Free |
|---|---|---|
| Requires OpenAPI file? | Yes (JSON or YAML) | **No** |
| Missing contract penalty | Validation error if invalid | Marked **NOT CONFIGURED** (never blocks) |
| Test case generation | Auto-generates positive, boundary & negative cases | Manual reusable endpoint configurations |
| Response validation | Draft-07 JSON Schema | Optional user-defined field names & types |
| Version comparison | Full OpenAPI V1 vs V2 semantic diff | Run-to-run audit comparison |
| Authentication checks | Bearer, Basic, API Key (valid/missing/invalid) | Bearer, Basic, API Key (valid/missing/invalid) |
| Latency analysis | Bounded samples (avg, min, max, observed p95) | Bounded samples (avg, min, max, observed p95) |
| Release gate rule | `Health Score = Passed Mandatory / Executed Mandatory × 100` (critical failure always **BLOCK**s) | Same transparent rule-based gate |
        """
    )

    st.markdown('<div class="qa-section-title">Built-In Safety & Honest Reporting</div>', unsafe_allow_html=True)
    st.markdown(
        "- **SSRF Protection:** Blocks `localhost`, loopback (`127.0.0.1`, `::1`), private RFC1918 networks, link-local ranges, and cloud metadata endpoints (`169.254.169.254`, `metadata.google.internal`).\n"
        "- **Secret Redaction:** Tokens, passwords, and API keys are encrypted at rest and masked in UI summaries, logs, JSON, CSV, and PDF reports.\n"
        "- **Defect Simulation Lab:** Controlled in-process sample API (clean reference + 10 defect variants) kept separate from real user projects."
    )


if __name__ == "__main__":
    render(ensure_standalone_page("Overview"))

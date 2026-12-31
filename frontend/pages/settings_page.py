"""Settings page: backend URL/connection status, default timeouts, thresholds, and security rules."""
from __future__ import annotations

import streamlit as st

from frontend.api_client import APIClient, BackendError, DEFAULT_API_BASE
from frontend.bootstrap import ensure_standalone_page, get_api_auth_token, get_api_base_url
from frontend.components.cards import kpi_card, page_header


def render(client: APIClient) -> None:
    page_header(
        "Settings",
        "Check backend connection status, configure backend URL, default timeouts, latency thresholds, "
        "and release gate preferences.",
    )

    # Backend Connection Panel
    st.markdown('<div class="qa-section-title">Backend Connection</div>', unsafe_allow_html=True)
    current_url = get_api_base_url()
    b1, b2, b3 = st.columns([2.1, 1.3, 0.9])
    new_url = b1.text_input("FastAPI Backend URL", value=current_url, key="settings_backend_url")
    if b2.button("Save & Test", type="primary", width="stretch", key="settings_test_conn"):
        cleaned_url = new_url.strip().rstrip("/")
        if cleaned_url.startswith(("http://", "https://")):
            st.session_state["api_base_url"] = cleaned_url
            test_client = APIClient(base_url=cleaned_url, timeout=5.0, api_token=get_api_auth_token())
            try:
                h = test_client.health()
                st.success(f"Connected to {cleaned_url} — v{h.get('version', '1.0.0')} ({h.get('status')})")
                st.rerun()
            except BackendError as exc:
                st.error(f"Connection failed: {exc}")
        else:
            st.error("Backend URL must start with http:// or https://")
    if b3.button("Reset Default", width="stretch", key="settings_reset_url"):
        st.session_state["api_base_url"] = DEFAULT_API_BASE
        st.rerun()

    # Current connection status KPI
    connected = False
    version = "—"
    env = "—"
    try:
        health = client.health()
        connected = health.get("status") == "ok"
        version = health.get("version", "1.0.0")
        env = health.get("environment", "development")
    except BackendError as exc:
        st.error(f"Backend Offline: {exc}")

    sc1, sc2, sc3 = st.columns(3)
    with sc1:
        kpi_card("Status", "ONLINE" if connected else "OFFLINE", client.base_url, "#16a34a" if connected else "#dc2626")
    with sc2:
        kpi_card("Backend Version", version, f"Environment: {env}")
    with sc3:
        kpi_card("Secret Storage", "Encrypted", "Never displayed in plain text", "#2563eb")

    if not connected:
        st.warning("Reconnect to the FastAPI backend above before modifying persisted testing defaults.")
        return

    try:
        cfg = client.get_settings()
    except BackendError as exc:
        st.error(str(exc))
        return

    st.markdown('<div class="qa-section-title">Default Testing Preferences (Persisted in SQLite)</div>', unsafe_allow_html=True)
    with st.form("settings_form"):
        c1, c2 = st.columns(2)
        timeout = c1.number_input(
            "Default Request Timeout (seconds)",
            min_value=1.0,
            max_value=30.0,
            value=float(cfg.get("default_timeout_seconds", 10.0)),
            step=1.0,
        )
        max_bytes = c2.number_input(
            "Max Response Size Limit (bytes)",
            min_value=1024,
            max_value=20971520,
            value=int(cfg.get("max_response_size_bytes", 5242880)),
            step=1048576,
        )

        c3, c4 = st.columns(2)
        max_redirects = c3.number_input(
            "Max Redirect Hops (each re-validated for SSRF)",
            min_value=0,
            max_value=10,
            value=int(cfg.get("max_redirects", 5)),
        )
        def_samples = c4.number_input(
            "Default Latency Samples (1–10)",
            min_value=1,
            max_value=10,
            value=int(cfg.get("default_latency_samples", 3)),
        )

        c5, c6 = st.columns(2)
        c5.text_input(
            "Minimum Mandatory Health Score Gate",
            value="100.0% (Strict Policy — locked)",
            disabled=True,
            help="DeployGuard enforces a centralized strict 100.0% mandatory health score policy. Optional/advisory checks never lower this score.",
        )
        min_score = 100.0
        def_lat = c6.number_input(
            "Default Max Latency Threshold (ms)",
            min_value=50.0,
            value=float(cfg.get("default_max_latency_ms", 1000.0)),
            step=50.0,
        )

        enf_opts = ["mandatory", "advisory"]
        cur_enf = str(cfg.get("default_latency_enforcement", "mandatory")).lower()
        def_lat_enf = st.selectbox(
            "Default Performance Threshold Enforcement",
            enf_opts,
            index=enf_opts.index(cur_enf) if cur_enf in enf_opts else 0,
            format_func=lambda x: (
                "Mandatory — threshold breach blocks release"
                if x == "mandatory"
                else "Advisory — threshold breach creates warning only"
            ),
        )

        c7, c8 = st.columns(2)
        c7.checkbox(
            "Always BLOCK release on critical failure (Locked — Strict Policy)",
            value=True,
            disabled=True,
            help="Enforced centrally across backend, CLI, and UI; cannot be disabled.",
        )
        block_critical = True
        allow_http = c8.checkbox(
            "Allow plain http:// staging URLs (uncheck to require HTTPS only)",
            value=bool(cfg.get("allow_http", True)),
        )

        if st.form_submit_button("Save Settings", type="primary"):
            try:
                client.update_settings(
                    {
                        "default_timeout_seconds": timeout,
                        "max_response_size_bytes": int(max_bytes),
                        "max_redirects": int(max_redirects),
                        "default_latency_samples": int(def_samples),
                        "min_health_score": min_score,
                        "default_max_latency_ms": def_lat,
                        "default_latency_enforcement": def_lat_enf,
                        "block_on_critical": block_critical,
                        "allow_http": allow_http,
                    }
                )
                st.success("Settings saved persistently to SQLite.")
                st.rerun()
            except BackendError as exc:
                st.error(str(exc))

    tls_info = cfg.get("trusted_local_staging") or {}
    st.markdown('<div class="qa-section-title">Trusted Local Staging Mode (Admin Environment Only — Read-Only)</div>', unsafe_allow_html=True)
    if tls_info.get("enabled") and tls_info.get("origins"):
        st.success(
            "Enabled via server environment (`ALLOW_TRUSTED_LOCAL_STAGING=true`). "
            "Authorized exact loopback origins: " + ", ".join(f"`{o}`" for o in tls_info["origins"])
        )
    elif tls_info.get("enabled"):
        st.warning("Enabled, but no valid loopback origins are configured in `TRUSTED_LOCAL_STAGING_ORIGINS`.")
    else:
        st.info(
            "Disabled (default). All localhost/loopback targets are blocked by SSRF policy. "
            "To authorize specific local staging servers, set `ALLOW_TRUSTED_LOCAL_STAGING=true` and "
            "`TRUSTED_LOCAL_STAGING_ORIGINS` before starting the backend or CLI."
        )
    if tls_info.get("rejected_entries"):
        st.warning(
            "Ignored invalid/non-loopback allowlist entries: "
            + ", ".join(f"`{e}`" for e in tls_info["rejected_entries"])
        )

    st.markdown('<div class="qa-section-title">Security Guarantees (Always Enforced)</div>', unsafe_allow_html=True)
    st.markdown(
        "- Blocks `localhost`, `127.0.0.1`, `::1`, `*.localhost`, and loopback addresses.\n"
        "- Blocks private RFC1918 networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) and CGNAT (`100.64.0.0/10`).\n"
        "- Blocks link-local (`169.254.0.0/16`, `fe80::/10`) and cloud metadata endpoints (`169.254.169.254`, `metadata.google.internal`).\n"
        "- Re-validates every HTTP redirect target before following.\n"
        "- Encrypts authentication secrets at rest and redacts them from logs, UI summaries, JSON, CSV, and PDF reports."
    )

    st.markdown('<div class="qa-section-title">CI/CD CLI Examples</div>', unsafe_allow_html=True)
    st.code(
        "python cli.py --project-id 1 --output reports/ci_audit.json --pdf-output reports/ci_audit.pdf\n"
        "python cli.py --config config/sample_audit_config.json --no-save\n"
        "python cli.py --lab-variant clean --no-save",
        language="bash",
    )


if __name__ == "__main__":
    render(ensure_standalone_page("Settings"))

"""New Audit page: Contract-Free, Contract-Based, and Controlled Offline Defect Simulation Lab."""
from __future__ import annotations

import json
from typing import Any

import pandas as pd
import streamlit as st

from frontend.api_client import APIClient, BackendError
from frontend.bootstrap import ensure_standalone_page, navigate_to
from frontend.components.cards import kpi_card, page_header, release_gate_banner, status_badge_html


def _auth_inputs(prefix: str) -> dict[str, Any]:
    atype = st.selectbox(
        "Authentication",
        ["none", "bearer", "basic", "api_key"],
        format_func=lambda x: {
            "none": "No Authentication (Public API)",
            "bearer": "Bearer Token",
            "basic": "Basic Auth",
            "api_key": "API Key (Header / Query)",
        }[x],
        key=f"{prefix}_atype",
    )
    cfg: dict[str, Any] = {"type": atype}
    if atype == "bearer":
        cfg["token"] = st.text_input("Bearer Token", type="password", key=f"{prefix}_tok")
    elif atype == "basic":
        c1, c2 = st.columns(2)
        cfg["username"] = c1.text_input("Username", key=f"{prefix}_user")
        cfg["password"] = c2.text_input("Password", type="password", key=f"{prefix}_pwd")
    elif atype == "api_key":
        c1, c2, c3 = st.columns([1.2, 1.5, 0.9])
        cfg["api_key_name"] = c1.text_input("Key Name", value="X-API-Key", key=f"{prefix}_kname")
        cfg["api_key_value"] = c2.text_input("Key Value", type="password", key=f"{prefix}_kval")
        cfg["api_key_in"] = c3.selectbox("Send In", ["header", "query"], key=f"{prefix}_kin")
    return cfg


def _render_inline_audit_result(client: APIClient, audit: dict[str, Any], key_prefix: str) -> None:
    """Display full live execution results, classifications, and Re-run action directly beneath RUN AUDIT."""
    st.markdown("---")
    src_badge = (
        '<span class="qa-demo-pill">CONTROLLED OFFLINE DEMO API</span>'
        if audit.get("is_demo")
        else '<span class="qa-badge badge-neutral">LIVE PUBLIC / STAGING API</span>'
    )
    st.markdown(
        f"### Live Audit Results — Audit #{audit.get('id', 'N/A')} &nbsp; {src_badge}",
        unsafe_allow_html=True,
    )
    release_gate_banner(
        audit["release_decision"],
        audit["health_score_display"],
        audit["risk_level"],
        audit.get("decision_reasons"),
    )

    k1, k2, k3, k4, k5 = st.columns(5)
    with k1:
        kpi_card(
            "Mandatory Pass",
            f"{audit.get('passed_mandatory_checks', 0)}/{audit.get('executed_mandatory_checks', 0)}",
            f"Health: {audit['health_score_display']}",
            "#16a34a" if audit.get("failed_mandatory_checks", 0) == 0 else "#dc2626",
        )
    with k2:
        kpi_card("Passed", audit["passed_tests"], "Total passing", "#16a34a")
    with k3:
        kpi_card("Failed", audit["failed_tests"], f"Critical: {audit['critical_defects']}", "#dc2626" if audit["failed_tests"] else "#16a34a")
    with k4:
        kpi_card("Warnings", audit.get("optional_warnings", 0), "Advisory / optional", "#d97706" if audit.get("optional_warnings", 0) else "#64748b")
    with k5:
        kpi_card("Not Applicable", audit.get("not_applicable_checks", audit["not_configured_tests"]), "Optional / missing", "#64748b")

    results = audit.get("results") or []
    if results:
        df = pd.DataFrame(
            [
                {
                    "Classification": r.get("check_classification", "MANDATORY"),
                    "Failure Type": r.get("failure_type", "none"),
                    "Status": r["status"],
                    "Severity": r["severity"].upper(),
                    "Method": r["method"],
                    "Endpoint": r["endpoint"],
                    "Test Case": r["case_name"],
                    "Expected": r["expected_result"],
                    "Actual": r["actual_result"],
                    "HTTP": r["status_code"] if r["status_code"] is not None else "—",
                    "Latency (ms)": f"{r['latency_ms']:.1f}" if r["latency_ms"] is not None else "—",
                }
                for r in results
            ]
        )
        st.dataframe(df, width="stretch", hide_index=True)

    defects = [r for r in results if r["status"] in ("FAIL", "BLOCKED", "ERROR")]
    if defects:
        st.markdown("**Exact Failure / Warning Reasons & Fix Suggestions**")
        for d in defects:
            cls_tag = d.get("check_classification", "MANDATORY")
            st.markdown(
                f"{status_badge_html(cls_tag)} {status_badge_html(d['status'])} {status_badge_html(d['severity'])} "
                f"**{d['case_name']}** — {d.get('error_details') or d['actual_result']}",
                unsafe_allow_html=True,
            )
            if d.get("business_impact"):
                st.caption(f"Business impact: {d['business_impact']}")
            if d.get("fix_suggestion"):
                st.caption(f"Suggested fix: {d['fix_suggestion']}")

    b1, b2, b3 = st.columns(3)
    if b1.button("Re-run Audit", width="stretch", disabled=not audit.get("can_rerun", False), key=f"{key_prefix}_rerun"):
        try:
            with st.spinner(f"Re-running Audit #{audit['id']}..."):
                rerun = client.rerun_audit(audit["id"])
            st.session_state["selected_audit_id"] = rerun["audit"]["id"]
            st.session_state["last_new_audit_result"] = rerun["audit"]
            st.session_state["last_rerun_comparison"] = rerun["comparison"]
            navigate_to("Test Results", audit_id=rerun["audit"]["id"])
        except BackendError as exc:
            st.error(f"Re-run failed: {exc}")

    if audit.get("mode") == "defect_lab" and audit["release_decision"] == "BLOCK":
        if b2.button("Verify Fix (Corrected API)", type="primary", width="stretch", key=f"{key_prefix}_verify_fix"):
            try:
                with st.spinner("Re-running same test configuration against Corrected API..."):
                    rerun = client.rerun_audit(audit["id"], {"lab_variant_override": "corrected"})
                st.session_state["selected_audit_id"] = rerun["audit"]["id"]
                st.session_state["last_new_audit_result"] = rerun["audit"]
                st.session_state["last_rerun_comparison"] = rerun["comparison"]
                navigate_to("Test Results", audit_id=rerun["audit"]["id"])
            except BackendError as exc:
                st.error(f"Verification failed: {exc}")
    elif b2.button("Open Full Test Results", type="primary", width="stretch", key=f"{key_prefix}_open_res"):
        navigate_to("Test Results", audit_id=audit["id"])

    if b3.button("View in Reports History", width="stretch", key=f"{key_prefix}_open_hist"):
        navigate_to("Reports History")


def render(client: APIClient) -> None:
    page_header(
        "New Audit",
        "Run strict API release-gate audits across Live Public/Staging APIs (Contract-Free or Contract-Based) "
        "or the Controlled Offline Demo Lab.",
    )

    try:
        projects = client.list_projects(include_demo=True)
        app_cfg = client.get_settings()
    except BackendError as exc:
        st.error(str(exc))
        st.info("Start the FastAPI backend with: `uvicorn app.main:app --host 127.0.0.1 --port 8000`")
        return

    default_timeout = float(app_cfg.get("default_timeout_seconds", 10.0))
    default_lat = float(app_cfg.get("default_max_latency_ms", 1000.0))
    default_lat_enf = str(app_cfg.get("default_latency_enforcement", "mandatory")).lower()
    default_samples = int(app_cfg.get("default_latency_samples", 2))
    default_min_score = int(float(app_cfg.get("min_health_score", 100.0)))

    # Project selection OR inline project creation
    with st.expander("Project Workspace (select existing or create new)", expanded=True):
        proj_map: dict[str, int | None] = {"Standalone (No Project)": None}
        for p in projects:
            proj_map[f"#{p['id']} — {p['name']} ({p['environment']})"] = p["id"]
        labels = list(proj_map.keys())

        active_pid = st.session_state.get("active_project_id")
        default_idx = 0
        if active_pid is not None:
            for i, lbl in enumerate(labels):
                if proj_map[lbl] == active_pid:
                    default_idx = i
                    break

        pc1, pc2 = st.columns([2, 1])
        sel_proj_label = pc1.selectbox("Project", labels, index=default_idx, key="na_proj_sel")
        sel_proj_id = proj_map[sel_proj_label]
        if sel_proj_id is not None:
            sel_proj_obj = next((p for p in projects if p["id"] == sel_proj_id), None)
            if sel_proj_obj:
                st.session_state["active_project_id"] = sel_proj_id
                st.session_state["active_project_name"] = sel_proj_obj["name"]
        else:
            sel_proj_obj = None

        show_quick_create = pc2.checkbox("Create new project inline", value=False, key="na_inline_proj_chk")
        if show_quick_create:
            qc1, qc2, qc3 = st.columns([1.4, 1.4, 0.9])
            new_pname = qc1.text_input("New Project Name *", key="na_new_pname")
            new_purl = qc2.text_input("Base URL (optional)", placeholder="https://api.example.com", key="na_new_purl")
            new_penv = qc3.selectbox("Env", ["Staging", "Development", "Custom"], key="na_new_penv")
            if st.button("Create & Select Project", key="na_create_proj_btn"):
                if not new_pname.strip():
                    st.error("Project name is required.")
                else:
                    try:
                        created = client.create_project(
                            {
                                "name": new_pname.strip(),
                                "base_url": new_purl.strip(),
                                "environment": new_penv,
                                "default_auth": {"type": "none"},
                            }
                        )
                        st.session_state["active_project_id"] = created["id"]
                        st.session_state["active_project_name"] = created["name"]
                        st.success(f"Created project '{created['name']}' (#{created['id']}).")
                        st.rerun()
                    except BackendError as exc:
                        st.error(str(exc))

    mode = st.radio(
        "Testing Mode & Environment",
        [
            "Contract-Free (Live Public / Staging API)",
            "Contract-Based (OpenAPI JSON / YAML)",
            "Defect Simulation Lab (Controlled Offline Demo)",
        ],
        horizontal=True,
        key="na_mode_radio",
    )

    # ── MODE B: CONTRACT-FREE (LIVE PUBLIC / STAGING API) ─────────────────────
    if mode.startswith("Contract-Free"):
        st.markdown(
            '<span class="qa-badge badge-neutral">LIVE PUBLIC / STAGING API (Requires Internet)</span>',
            unsafe_allow_html=True,
        )
        st.info(
            "Test any live public or staging API **without** an OpenAPI file or schema. "
            "Missing optional schemas, docs, or auth configs are marked **NOT_APPLICABLE** (`NOT CONFIGURED`) "
            "and never trigger false failures."
        )

        # Preconfigured public API example button (JSONPlaceholder)
        ex_col1, ex_col2 = st.columns([1.6, 2.4])
        if ex_col1.button("Load Public Example (JSONPlaceholder)", width="stretch", key="na_load_jp"):
            st.session_state["na_cf_url"] = "https://jsonplaceholder.typicode.com/posts/1"
            st.session_state["na_cf_method"] = "GET"
            st.session_state["na_cf_name"] = "JSONPlaceholder Public Post Check"
            st.session_state["na_cf_codes"] = "200"
            st.session_state["na_cf_fields"] = json.dumps(
                {"userId": "integer", "id": "integer", "title": "string", "body": "string"},
                indent=2,
            )
            st.session_state["na_cf_lat"] = 3000.0
            st.session_state["na_cf_lat_enf"] = "advisory"
            st.session_state["na_cf_samples"] = 2
            st.rerun()
        ex_col2.caption(
            "Loads a real external public API example (`GET /posts/1`) with expected typed fields and an advisory latency check."
        )

        saved_case_ids: list[int] = []
        if sel_proj_id is not None:
            try:
                p_cases = client.list_test_cases(sel_proj_id)
            except BackendError:
                p_cases = []
            if p_cases:
                with st.expander(f"Also run saved manual test cases ({len(p_cases)} available)"):
                    case_map = {
                        f"#{tc['id']} — {tc['method']} {tc['name']} ({tc['path']})": tc["id"]
                        for tc in p_cases
                    }
                    picked = st.multiselect("Select saved cases", list(case_map.keys()), key="na_cf_saved")
                    saved_case_ids = [case_map[k] for k in picked]

        u1, u2 = st.columns([2.4, 0.8])
        default_cf_url = (
            sel_proj_obj.get("base_url")
            if sel_proj_obj and sel_proj_obj.get("base_url")
            else "https://jsonplaceholder.typicode.com/posts/1"
        )
        if "na_cf_url" not in st.session_state:
            st.session_state["na_cf_url"] = default_cf_url
        cf_url = u1.text_input(
            "API URL *",
            placeholder="https://jsonplaceholder.typicode.com/posts/1",
            help="Live public example: https://jsonplaceholder.typicode.com/posts/1 | SSRF block test: http://localhost:8000",
            key="na_cf_url",
        )
        cf_method = u2.selectbox("HTTP Method", ["GET", "POST", "PUT", "PATCH", "DELETE"], key="na_cf_method")

        sec_col, name_col = st.columns([1.0, 2.2])
        if sec_col.button("Validate URL Security", key="na_cf_check_url", width="stretch"):
            try:
                chk = client.validate_url(cf_url)
                if chk["allowed"]:
                    st.success(f"ALLOWED ({chk['code']}): {chk['reason']} | IPs: {chk['resolved_ips']}")
                else:
                    st.error(f"BLOCKED ({chk['code']}): {chk['reason']}")
            except BackendError as exc:
                st.error(str(exc))
        if "na_cf_name" not in st.session_state:
            st.session_state["na_cf_name"] = "Contract-Free Endpoint Check"
        cf_name = name_col.text_input("Test Name", key="na_cf_name")

        c_q, c_h, c_b = st.columns(3)
        cf_query_raw = c_q.text_area("Query Parameters (JSON)", value="{}", height=90, key="na_cf_query")
        cf_headers_raw = c_h.text_area("Request Headers (JSON)", value="{}", height=90, key="na_cf_headers")
        cf_body_raw = c_b.text_area("JSON Request Body (POST/PUT/PATCH)", value="", height=90, key="na_cf_body")

        cf_auth = _auth_inputs("na_cf")

        e1, e2, e3, e4, e5 = st.columns([1.0, 0.9, 1.0, 1.0, 0.8])
        if "na_cf_codes" not in st.session_state:
            st.session_state["na_cf_codes"] = "200"
        cf_codes_raw = e1.text_input("Expected HTTP Code(s)", key="na_cf_codes")
        cf_expect_json = e2.checkbox("Expect Valid JSON", value=True, key="na_cf_exp_json")
        if "na_cf_lat" not in st.session_state:
            st.session_state["na_cf_lat"] = max(default_lat, 2000.0)
        cf_max_lat = e3.number_input("Latency Threshold (ms)", min_value=0.0, step=100.0, key="na_cf_lat")
        enf_opts = ["mandatory", "advisory"]
        if "na_cf_lat_enf" not in st.session_state:
            st.session_state["na_cf_lat_enf"] = default_lat_enf if default_lat_enf in enf_opts else "mandatory"
        cf_lat_enf = e4.selectbox(
            "Threshold Type",
            enf_opts,
            format_func=lambda x: "Mandatory (block)" if x == "mandatory" else "Advisory (warn)",
            key="na_cf_lat_enf",
        )
        if "na_cf_samples" not in st.session_state:
            st.session_state["na_cf_samples"] = min(max(default_samples, 1), 10)
        cf_samples = e5.number_input("Samples (1–10)", min_value=1, max_value=10, key="na_cf_samples")

        if "na_cf_fields" not in st.session_state:
            st.session_state["na_cf_fields"] = "{}"
        cf_fields_raw = st.text_area(
            "Expected Response Fields (optional JSON mapping field_path -> type)",
            height=90,
            help='Leave {} if unknown (marked NOT_APPLICABLE / NOT CONFIGURED).',
            key="na_cf_fields",
        )

        o1, o2, o3, o4 = st.columns(4)
        cf_auth_check = o1.checkbox("Verify auth enforcement (protected endpoint)", value=False, key="na_cf_auth_chk")
        cf_save_case = o2.checkbox("Save as reusable test case", value=False, disabled=(sel_proj_id is None), key="na_cf_save_tc")
        cf_timeout = o3.number_input("Timeout (sec)", min_value=1.0, max_value=30.0, value=default_timeout, step=1.0, key="na_cf_timeout")
        cf_min_score = 100.0
        o4.text_input("Min Mandatory Health Gate", value="100.0% (Strict Policy)", disabled=True, key="na_cf_min_score_ro")

        cf_env = (sel_proj_obj.get("environment") if sel_proj_obj else "Staging") or "Staging"
        cf_is_prod = str(cf_env).strip().lower() in ("production", "prod", "live") or str(cf_env).strip().lower().startswith("prod")
        cf_allow_destr = False
        if cf_method in ("POST", "PUT", "PATCH", "DELETE"):
            if cf_method == "DELETE":
                if cf_is_prod:
                    st.error(
                        f"Safety Guard: DELETE is a destructive operation and is automatically BLOCKED against production environment '{cf_env}'."
                    )
                else:
                    cf_allow_destr = st.checkbox(
                        f"I explicitly authorize running destructive DELETE request against {cf_env}",
                        value=False,
                        key="na_cf_allow_destr",
                    )
            else:
                st.warning(f"State-changing HTTP method selected: `{cf_method}`. Verify target environment (`{cf_env}`) before executing.")

        if st.button("RUN AUDIT", type="primary", width="stretch", key="na_cf_run_btn"):
            if not cf_url.strip():
                st.error("Please enter an API URL.")
            else:
                try:
                    query_params = json.loads(cf_query_raw or "{}")
                    headers = json.loads(cf_headers_raw or "{}")
                    body = json.loads(cf_body_raw) if cf_body_raw.strip() else None
                    expected_fields = json.loads(cf_fields_raw or "{}")
                    expected_codes = [int(x.strip()) for x in cf_codes_raw.split(",") if x.strip()]

                    if not isinstance(query_params, dict) or not isinstance(headers, dict) or not isinstance(expected_fields, dict):
                        raise ValueError("Query params, headers, and expected fields must be JSON objects.")

                    inline_req = {
                        "name": cf_name.strip() or "Contract-Free Request",
                        "url": cf_url.strip(),
                        "method": cf_method,
                        "headers": headers,
                        "query_params": query_params,
                        "body": body,
                        "auth": cf_auth,
                        "expected_status_codes": expected_codes,
                        "expected_fields": expected_fields,
                        "expect_json": cf_expect_json,
                        "max_latency_ms": cf_max_lat if cf_max_lat > 0 else None,
                        "latency_samples": int(cf_samples),
                        "latency_enforcement": cf_lat_enf,
                        "require_auth_check": cf_auth_check,
                        "is_mandatory": True,
                    }

                    if cf_save_case and sel_proj_id is not None:
                        client.create_test_case(
                            sel_proj_id,
                            {
                                "name": inline_req["name"],
                                "method": cf_method,
                                "path": cf_url.strip(),
                                "headers": headers,
                                "query_params": query_params,
                                "body": body,
                                "auth": cf_auth,
                                "expected_status_codes": expected_codes,
                                "expected_fields": expected_fields,
                                "expect_json": cf_expect_json,
                                "max_latency_ms": cf_max_lat if cf_max_lat > 0 else None,
                                "latency_samples": int(cf_samples),
                                "require_auth_check": cf_auth_check,
                            },
                        )

                    with st.spinner("Executing Contract-Free API audit..."):
                        audit = client.run_contract_free_audit(
                            {
                                "project_id": sel_proj_id,
                                "requests": [inline_req],
                                "saved_test_case_ids": saved_case_ids,
                                "timeout_seconds": float(cf_timeout),
                                "latency_enforcement": cf_lat_enf,
                                "min_health_score": float(cf_min_score),
                                "environment": cf_env,
                                "allow_destructive": bool(cf_allow_destr),
                                "save_history": True,
                            }
                        )
                    st.session_state["selected_audit_id"] = audit["id"]
                    st.session_state["last_new_audit_result"] = audit
                    st.success(f"Audit #{audit['id']} completed and saved to SQLite history.")
                except (ValueError, json.JSONDecodeError) as exc:
                    st.error(f"Invalid input: {exc}")
                except BackendError as exc:
                    st.error(f"Audit failed: {exc}")

        if st.session_state.get("last_new_audit_result", {}).get("mode") == "contract_free":
            _render_inline_audit_result(client, st.session_state["last_new_audit_result"], "cf_inline")

    # ── MODE A: CONTRACT-BASED (OPENAPI JSON / YAML) ──────────────────────────
    elif mode.startswith("Contract-Based"):
        st.markdown(
            '<span class="qa-badge badge-neutral">LIVE STAGING API (Requires Network Access to Target)</span>',
            unsafe_allow_html=True,
        )
        st.info(
            "Upload OpenAPI V1 JSON/YAML (and optionally V2 for version diff comparison). "
            "Authentication enforcement is only checked on endpoints explicitly marked protected in the contract."
        )

        default_cb_url = sel_proj_obj.get("base_url", "") if sel_proj_obj else ""
        cb_target_url = st.text_input(
            "Target Staging Base URL *",
            value=default_cb_url,
            placeholder="https://staging-api.example.com",
            key="na_cb_url",
        )

        proj_contracts: list[dict[str, Any]] = []
        if sel_proj_id is not None:
            try:
                proj_contracts = client.list_project_contracts(sel_proj_id)
            except BackendError:
                proj_contracts = []

        src_opts = ["Upload / Paste OpenAPI V1 & V2"]
        if proj_contracts:
            src_opts.append("Use Stored Project Contract")
        src_choice = st.radio("Contract Source", src_opts, horizontal=True, key="na_cb_src")

        contract_id = None
        baseline_id = None
        v1_content = None
        v2_content = None

        if src_choice == "Use Stored Project Contract" and proj_contracts:
            c_map = {f"#{c['id']} — {c['name']} ({c['version_label']})": c["id"] for c in proj_contracts}
            cc1, cc2 = st.columns(2)
            active_lbl = cc1.selectbox("Active Contract to Test", list(c_map.keys()), key="na_cb_active_id")
            contract_id = c_map[active_lbl]
            b_map: dict[str, int | None] = {"None (skip version comparison)": None, **c_map}
            base_lbl = cc2.selectbox("Optional Baseline Contract (V1)", list(b_map.keys()), key="na_cb_base_id")
            baseline_id = b_map[base_lbl]
        else:
            col_v1, col_v2 = st.columns(2)
            with col_v1:
                st.markdown("**OpenAPI V1 (Required — JSON or YAML)**")
                f1 = st.file_uploader("Upload V1", type=["json", "yaml", "yml"], key="na_cb_f1")
                p1 = st.text_area("Or paste OpenAPI V1", height=160, key="na_cb_p1")
                v1_content = f1.read().decode("utf-8", errors="replace") if f1 else (p1.strip() or None)
            with col_v2:
                st.markdown("**OpenAPI V2 (Optional — for Version Comparison)**")
                f2 = st.file_uploader("Upload V2", type=["json", "yaml", "yml"], key="na_cb_f2")
                p2 = st.text_area("Or paste OpenAPI V2", height=160, key="na_cb_p2")
                v2_content = f2.read().decode("utf-8", errors="replace") if f2 else (p2.strip() or None)

        val_col, prev_col = st.columns(2)
        if val_col.button("Validate Contract(s)", width="stretch", key="na_cb_val_btn"):
            if contract_id is not None:
                st.success("Stored contract was already validated during upload.")
            elif not v1_content:
                st.error("Upload or paste OpenAPI V1 first.")
            else:
                try:
                    v1_res = client.validate_contract(v1_content)
                    s1 = v1_res["summary"]
                    st.success(
                        f"V1 VALID ({v1_res['format'].upper()}): **{s1['title']}** v{s1['api_version']} "
                        f"— {s1['operation_count']} operation(s)"
                    )
                    if v2_content:
                        v2_res = client.validate_contract(v2_content)
                        s2 = v2_res["summary"]
                        st.success(
                            f"V2 VALID ({v2_res['format'].upper()}): **{s2['title']}** v{s2['api_version']} "
                            f"— {s2['operation_count']} operation(s)"
                        )
                except BackendError as exc:
                    st.error(f"Contract validation failed: {exc}")

        active_content_for_exec = v2_content or v1_content
        baseline_content_for_exec = v1_content if (v1_content and v2_content) else None

        cb_auth = _auth_inputs("na_cb")

        # Optional operation-level Request Fixtures (JSON keyed by "METHOD /path")
        with st.expander("Request Fixtures (optional JSON — validated before sending)", expanded=False):
            st.caption(
                "Supply valid path_params, query_params, headers, and/or JSON body keyed by `'METHOD /path'`. "
                "DeployGuard validates fixtures against the OpenAPI schema before sending and refuses to invent missing required business data."
            )
            fx_btn1, fx_btn2 = st.columns([1.4, 2.6])
            if fx_btn1.button("Load Sample Food API Fixtures", key="na_cb_load_fx", width="stretch"):
                st.session_state["na_cb_fixtures"] = json.dumps(
                    {
                        "POST /order": {"body": {"item_id": 101, "quantity": 5}},
                        "DELETE /order/{order_id}": {"path_params": {"order_id": 5001}},
                    },
                    indent=2,
                )
                st.rerun()
            if "na_cb_fixtures" not in st.session_state:
                st.session_state["na_cb_fixtures"] = "{}"
            cb_fixtures_raw = st.text_area(
                "Request Fixtures JSON",
                height=140,
                help='Example: {"POST /order": {"headers": {"X-Trace": "qa"}, "body": {"item_id": 101, "quantity": 5}}}',
                key="na_cb_fixtures",
            )

        cb_env = (sel_proj_obj.get("environment") if sel_proj_obj else "Staging") or "Staging"
        cb_is_prod = str(cb_env).strip().lower() in ("production", "prod", "live") or str(cb_env).strip().lower().startswith("prod")
        cb_allow_destr = False
        if cb_is_prod:
            st.error(
                f"Production Safety Guard active for '{cb_env}': destructive DELETE operations will be BLOCKED automatically."
            )
        else:
            cb_allow_destr = st.checkbox(
                f"Authorize destructive operations (DELETE) against non-production environment ({cb_env})",
                value=False,
                key="na_cb_allow_destr",
                help="Required before running DELETE operations against Staging/Development APIs.",
            )

        s1, s2, s3, s4, s5, s6 = st.columns(6)
        cb_edge = s1.checkbox("Boundary & negative", value=True, key="na_cb_edge")
        cb_auth_enf = s2.checkbox("Check auth (protected)", value=True, key="na_cb_auth_enf")
        cb_samples = s3.number_input("Samples", min_value=1, max_value=10, value=default_samples, key="na_cb_samples")
        cb_max_lat = s4.number_input("Threshold (ms)", min_value=0.0, value=default_lat, step=100.0, key="na_cb_lat")
        cb_lat_enf = s5.selectbox(
            "Threshold Type",
            ["mandatory", "advisory"],
            index=0 if default_lat_enf == "mandatory" else 1,
            format_func=lambda x: "Mandatory" if x == "mandatory" else "Advisory",
            key="na_cb_lat_enf",
        )
        cb_timeout = s6.number_input("Timeout (s)", min_value=1.0, max_value=30.0, value=default_timeout, step=1.0, key="na_cb_timeout")
        cb_min_score = 100.0
        st.text_input("Min Mandatory Health Score Gate", value="100.0% (Strict Policy — cannot be lowered)", disabled=True, key="na_cb_min_score_ro")

        def _parse_cb_fixtures() -> dict[str, dict[str, Any]]:
            parsed_fx = json.loads(cb_fixtures_raw or "{}")
            if not isinstance(parsed_fx, dict):
                raise ValueError("Request fixtures must be a JSON object keyed by 'METHOD /path'.")
            return parsed_fx

        if prev_col.button("Preview Generated Test Cases", width="stretch", key="na_cb_prev_btn"):
            try:
                parsed_fx = _parse_cb_fixtures()
                prev = client.preview_cases(
                    {
                        "contract_id": contract_id,
                        "contract_content": None if contract_id is not None else active_content_for_exec,
                        "run_edge_cases": cb_edge,
                        "request_fixtures": parsed_fx,
                    }
                )
                st.session_state["na_cb_preview"] = prev
            except (ValueError, json.JSONDecodeError) as exc:
                st.error(f"Invalid Request Fixtures JSON: {exc}")
            except BackendError as exc:
                st.error(f"Cannot preview cases: {exc}")

        if "na_cb_preview" in st.session_state:
            prev = st.session_state["na_cb_preview"]
            fv = prev.get("fixture_validation") or {}
            if fv and not fv.get("valid", True):
                st.error("Fixture Validation Errors: " + " | ".join(fv.get("errors") or []))
            elif fv.get("matched_operations"):
                st.success(f"Validated fixtures for: {', '.join(fv['matched_operations'])}")
            if fv.get("unmatched_keys"):
                st.warning(f"Fixture key(s) did not match any OpenAPI operation: {', '.join(fv['unmatched_keys'])}")
            with st.expander(f"Generated Test Cases Preview ({prev['total_cases']} cases)", expanded=True):
                p_df = pd.DataFrame(
                    [
                        {
                            "ID": c["case_id"],
                            "Category": c["category"],
                            "Method": c["method"],
                            "Path": c["path"],
                            "Fixture": "Yes" if c.get("fixture_used") else "No",
                            "Safety": "DESTRUCTIVE" if c.get("is_destructive") else ("STATE-CHANGING" if c.get("is_state_changing") else "READ-ONLY"),
                            "Name": c["name"],
                            "Expected HTTP": str(c["expected_status_codes"]),
                            "Classification": "MANDATORY" if c["is_mandatory"] else "OPTIONAL",
                        }
                        for c in prev["cases"]
                    ]
                )
                st.dataframe(p_df, width="stretch", hide_index=True)

        if st.button("RUN AUDIT", type="primary", width="stretch", key="na_cb_run_btn"):
            if not cb_target_url.strip():
                st.error("Target Staging Base URL is required.")
            elif contract_id is None and not active_content_for_exec:
                st.error("Please select a stored contract or upload OpenAPI V1 (JSON or YAML).")
            else:
                try:
                    parsed_fx = _parse_cb_fixtures()
                    with st.spinner("Executing Contract-Based API audit..."):
                        audit = client.run_contract_based_audit(
                            {
                                "project_id": sel_proj_id,
                                "target_url": cb_target_url.strip(),
                                "contract_id": contract_id,
                                "contract_content": None if contract_id is not None else active_content_for_exec,
                                "baseline_contract_id": baseline_id,
                                "baseline_contract_content": None if contract_id is not None else baseline_content_for_exec,
                                "auth": cb_auth,
                                "test_auth_enforcement": cb_auth_enf,
                                "run_edge_cases": cb_edge,
                                "latency_samples": int(cb_samples),
                                "max_latency_ms": cb_max_lat if cb_max_lat > 0 else None,
                                "latency_enforcement": cb_lat_enf,
                                "timeout_seconds": float(cb_timeout),
                                "min_health_score": float(cb_min_score),
                                "request_fixtures": parsed_fx,
                                "environment": cb_env,
                                "allow_destructive": bool(cb_allow_destr),
                                "save_history": True,
                            }
                        )
                    st.session_state["selected_audit_id"] = audit["id"]
                    st.session_state["last_new_audit_result"] = audit
                    st.success(f"Audit #{audit['id']} completed and saved to SQLite history.")
                except (ValueError, json.JSONDecodeError) as exc:
                    st.error(f"Invalid Request Fixtures JSON: {exc}")
                except BackendError as exc:
                    st.error(f"Contract-Based audit failed: {exc}")

        if st.session_state.get("last_new_audit_result", {}).get("mode") == "contract_based":
            _render_inline_audit_result(client, st.session_state["last_new_audit_result"], "cb_inline")

    # ── DEFECT SIMULATION LAB (CONTROLLED OFFLINE DEMO) ───────────────────────
    else:
        st.markdown(
            '<span class="qa-demo-pill">CONTROLLED OFFLINE DEMO API (No Internet Required)</span>',
            unsafe_allow_html=True,
        )
        st.write(
            "Run real Contract-Based tests offline against the in-process Sample Food Delivery API. "
            "No results are hardcoded — **Healthy**, **Defective**, and **Corrected** API variants are executed "
            "through the exact same strict 100% mandatory release-gate engine."
        )
        try:
            catalog = client.get_lab_catalog()
            defects_map = catalog.get("defects") or {}
        except BackendError as exc:
            st.error(str(exc))
            return

        lab_mode = st.radio(
            "Select Controlled Demo Scenario",
            [
                "Healthy API (100% mandatory checks)",
                "Defective API (missing field, wrong type, invalid boundary)",
                "Corrected API (fixed version — re-runs same checks)",
                "All 10 Defects Combined",
                "Custom Defect Selection",
            ],
            horizontal=False,
            key="na_lab_mode",
        )
        active_defects: list[str] = []
        if lab_mode.startswith("Healthy"):
            variant = "healthy"
        elif lab_mode.startswith("Defective"):
            variant = "defective"
        elif lab_mode.startswith("Corrected"):
            variant = "corrected"
        elif lab_mode.startswith("All 10"):
            variant = "all_defects"
        else:
            variant = "custom"
            active_defects = st.multiselect(
                "Choose defect(s) to inject",
                list(defects_map.keys()),
                default=["missing_response_field", "incorrect_data_type"],
                format_func=lambda k: defects_map[k]["title"],
                key="na_lab_defects",
            )

        lc1, lc2, lc3, lc4 = st.columns(4)
        lab_cmp = lc1.checkbox("Compare vs V1 contract", value=True, key="na_lab_cmp")
        lab_lat = lc2.number_input("Latency Threshold (ms)", min_value=50.0, value=250.0, step=50.0, key="na_lab_lat")
        lab_lat_enf = lc3.selectbox(
            "Threshold Type",
            ["mandatory", "advisory"],
            format_func=lambda x: "Mandatory (block)" if x == "mandatory" else "Advisory (warn)",
            key="na_lab_lat_enf",
        )
        lab_samples = lc4.number_input("Samples", min_value=1, max_value=5, value=2, key="na_lab_samples")

        if st.button("RUN AUDIT", type="primary", width="stretch", key="na_lab_run_btn"):
            try:
                with st.spinner(f"Executing {variant} scenario offline..."):
                    audit = client.run_lab(
                        {
                            "variant": variant,
                            "active_defects": active_defects,
                            "compare_with_v1": lab_cmp,
                            "latency_samples": int(lab_samples),
                            "max_latency_ms": float(lab_lat),
                            "latency_enforcement": lab_lat_enf,
                            "save_history": True,
                        }
                    )
                st.session_state["selected_audit_id"] = audit["id"]
                st.session_state["last_new_audit_result"] = audit
                st.success(f"Demo Lab Audit #{audit['id']} ({variant}) completed and saved to SQLite history.")
            except BackendError as exc:
                st.error(str(exc))

        last_lab = st.session_state.get("last_new_audit_result")
        if last_lab and last_lab.get("mode") == "defect_lab":
            ls = last_lab.get("lab_summary") or {}
            if ls.get("detection_matrix"):
                st.markdown(
                    f"**Defect Detection Effectiveness:** `{ls['detected_count']} / {ls['injected_count']}` injected defects detected."
                )
                dm_df = pd.DataFrame(
                    [
                        {"Defect": row["title"], "Description": row["description"], "Result": row["status"]}
                        for row in ls["detection_matrix"]
                    ]
                )
                st.dataframe(dm_df, width="stretch", hide_index=True)
            _render_inline_audit_result(client, last_lab, "lab_inline")


if __name__ == "__main__":
    render(ensure_standalone_page("New Audit"))

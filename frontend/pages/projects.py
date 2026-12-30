"""Projects & Workspaces management page."""
from __future__ import annotations

import json

import pandas as pd
import streamlit as st

from frontend.api_client import APIClient, BackendError
from frontend.bootstrap import ensure_standalone_page, navigate_to
from frontend.components.cards import page_header


def _auth_form(prefix: str, default_type: str = "none") -> dict:
    types = ["none", "bearer", "basic", "api_key"]
    idx = types.index(default_type) if default_type in types else 0
    atype = st.selectbox(
        "Authentication Type",
        types,
        index=idx,
        format_func=lambda x: {
            "none": "No Authentication",
            "bearer": "Bearer Token",
            "basic": "Basic Authentication",
            "api_key": "API Key (Header / Query)",
        }[x],
        key=f"{prefix}_auth_type",
    )
    cfg: dict = {"type": atype}
    if atype == "bearer":
        cfg["token"] = st.text_input("Bearer Token", type="password", key=f"{prefix}_bearer_tok")
    elif atype == "basic":
        c1, c2 = st.columns(2)
        cfg["username"] = c1.text_input("Username", key=f"{prefix}_basic_user")
        cfg["password"] = c2.text_input("Password", type="password", key=f"{prefix}_basic_pwd")
    elif atype == "api_key":
        c1, c2, c3 = st.columns([1.2, 1.5, 0.9])
        cfg["api_key_name"] = c1.text_input("Key Name", value="X-API-Key", key=f"{prefix}_ak_name")
        cfg["api_key_value"] = c2.text_input("Key Value", type="password", key=f"{prefix}_ak_val")
        cfg["api_key_in"] = c3.selectbox("Location", ["header", "query"], key=f"{prefix}_ak_in")
    return cfg


def render(client: APIClient) -> None:
    page_header(
        "Projects",
        "Create, edit, delete, and activate isolated API workspaces with SQLite-persisted contracts, "
        "manual test cases, auth settings (encrypted at rest), and audit history.",
    )

    try:
        projects = client.list_projects(include_demo=True)
    except BackendError as exc:
        st.error(str(exc))
        st.info("Ensure the FastAPI backend is running at the URL configured in **Settings**.")
        return

    tab_manage, tab_create = st.tabs(["Manage Existing Projects", "Create New Project"])

    with tab_create:
        with st.form("create_project_form", clear_on_submit=True):
            c1, c2 = st.columns([2, 1])
            name = c1.text_input("Project Name *", placeholder="e.g., Payments Staging API")
            env = c2.selectbox("Environment", ["Development", "Staging", "Production", "Production-ReadOnly", "Custom"])
            description = st.text_area("Description", placeholder="Purpose and ownership of this API workspace.")
            base_url = st.text_input("Base API URL", placeholder="https://staging-api.example.com")
            st.markdown("**Default Project Authentication** (secrets are encrypted at rest and never exposed in reports)")
            auth_cfg = _auth_form("create_proj")
            st.markdown("**Optional Business Impact Mapping (JSON)**")
            bm_raw = st.text_area(
                "Map endpoint paths to business functionality (leave `{}` if none)",
                value="{}",
                height=100,
                help='Example: {"/order": {"feature": "Checkout", "criticality": "critical", "impact_description": "Blocks orders"}}',
            )
            submitted = st.form_submit_button("Create Project", type="primary")
            if submitted:
                if not name.strip():
                    st.error("Project name is required.")
                else:
                    try:
                        bm = json.loads(bm_raw or "{}")
                        if not isinstance(bm, dict):
                            raise ValueError("Business mappings must be a JSON object.")
                        created = client.create_project(
                            {
                                "name": name.strip(),
                                "description": description.strip(),
                                "base_url": base_url.strip(),
                                "environment": env,
                                "default_auth": auth_cfg,
                                "business_mappings": bm,
                            }
                        )
                        st.session_state["active_project_id"] = created["id"]
                        st.session_state["active_project_name"] = created["name"]
                        st.success(f"Created project '{created['name']}' (ID #{created['id']}) and set it as Active Project.")
                        st.rerun()
                    except (ValueError, json.JSONDecodeError) as exc:
                        st.error(f"Invalid Business Mapping JSON: {exc}")
                    except BackendError as exc:
                        st.error(str(exc))

    with tab_manage:
        if not projects:
            st.info("No projects created yet. Open the **Create New Project** tab to add your first API workspace.")
            return

        active_pid = st.session_state.get("active_project_id")
        proj_df = pd.DataFrame(
            [
                {
                    "Active": "★" if p["id"] == active_pid else "",
                    "ID": p["id"],
                    "Name": p["name"],
                    "Env": p["environment"],
                    "Base URL": p["base_url"],
                    "Auth": p["default_auth_type"],
                    "Contracts": p["contract_count"],
                    "Manual Cases": p["test_case_count"],
                    "Audits": p["audit_count"],
                    "Latest Health": f"{p['latest_health_score']:.1f}%" if p["latest_health_score"] is not None else "N/A",
                    "Decision": p["latest_decision"] or "—",
                }
                for p in projects
            ]
        )
        st.dataframe(proj_df, width="stretch", hide_index=True)

        p_ids = [p["id"] for p in projects]
        default_idx = p_ids.index(active_pid) if active_pid in p_ids else 0
        sel_col, act_col, run_col = st.columns([2.2, 1.0, 1.0])
        sel_id = sel_col.selectbox(
            "Select Project",
            p_ids,
            index=default_idx,
            format_func=lambda pid: next((f"#{p['id']} — {p['name']} ({p['environment']})" for p in projects if p["id"] == pid), str(pid)),
            key="proj_manage_select",
        )
        proj = next(p for p in projects if p["id"] == sel_id)

        if act_col.button("Set Active Project", width="stretch", key=f"set_active_{sel_id}"):
            st.session_state["active_project_id"] = proj["id"]
            st.session_state["active_project_name"] = proj["name"]
            st.success(f"Active project set to **{proj['name']}**.")
            st.rerun()

        if run_col.button("Audit This Project", type="primary", width="stretch", key=f"audit_proj_{sel_id}"):
            st.session_state["active_project_id"] = proj["id"]
            st.session_state["active_project_name"] = proj["name"]
            navigate_to("New Audit", project_id=proj["id"])

        sub_info, sub_history, sub_contracts, sub_cases, sub_danger = st.tabs(
            [
                "Edit & Business Impact",
                "Project Audit History",
                "OpenAPI Contracts",
                "Saved Manual Test Cases",
                "Delete Project",
            ]
        )

        with sub_info:
            with st.form(f"edit_proj_{sel_id}"):
                c1, c2 = st.columns([2, 1])
                e_name = c1.text_input("Project Name", value=proj["name"])
                envs = ["Development", "Staging", "Production", "Production-ReadOnly", "Custom"]
                e_env = c2.selectbox(
                    "Environment",
                    envs,
                    index=envs.index(proj["environment"]) if proj["environment"] in envs else 3,
                )
                e_desc = st.text_area("Description", value=proj["description"])
                e_url = st.text_input("Base API URL", value=proj["base_url"])
                st.caption(
                    f"Current default auth: `{proj['default_auth_type']}` "
                    f"(configured: `{proj['default_auth_configured']}`). Leave secret blank to keep existing value."
                )
                e_auth = _auth_form(f"edit_proj_{sel_id}", default_type=proj["default_auth_type"])
                e_bm_raw = st.text_area(
                    "Business Impact Mappings (JSON)",
                    value=json.dumps(proj.get("business_mappings") or {}, indent=2),
                    height=130,
                )
                if st.form_submit_button("Save Project Changes", type="primary"):
                    try:
                        bm = json.loads(e_bm_raw or "{}")
                        if not isinstance(bm, dict):
                            raise ValueError("Must be a JSON object.")
                        updated = client.update_project(
                            sel_id,
                            {
                                "name": e_name.strip(),
                                "description": e_desc,
                                "base_url": e_url.strip(),
                                "environment": e_env,
                                "default_auth": e_auth,
                                "business_mappings": bm,
                            },
                        )
                        if st.session_state.get("active_project_id") == sel_id:
                            st.session_state["active_project_name"] = updated["name"]
                        st.success("Project updated and saved to SQLite.")
                        st.rerun()
                    except (ValueError, json.JSONDecodeError) as exc:
                        st.error(f"Invalid JSON: {exc}")
                    except BackendError as exc:
                        st.error(str(exc))

        with sub_history:
            try:
                p_audits = client.list_audits({"project_id": sel_id, "include_demo": True, "limit": 100})
            except BackendError as exc:
                st.error(str(exc))
                p_audits = []

            if p_audits:
                ah_df = pd.DataFrame(
                    [
                        {
                            "Audit ID": a["id"],
                            "Mode": a["mode"],
                            "Target URL": a["target_url"],
                            "Health": a["health_score_display"],
                            "Pass/Fail/Block": f"{a['passed_tests']}/{a['failed_tests']}/{a['blocked_tests']}",
                            "Critical": a["critical_defects"],
                            "Risk": a["risk_level"],
                            "Decision": a["release_decision"],
                            "Date": (a["started_at"] or "")[:19].replace("T", " "),
                        }
                        for a in p_audits
                    ]
                )
                st.dataframe(ah_df, width="stretch", hide_index=True)
                o1, o2 = st.columns([2, 1])
                chosen_aid = o1.selectbox(
                    "Open Audit Run",
                    [a["id"] for a in p_audits],
                    format_func=lambda aid: next(
                        (f"#{a['id']} — {a['mode']} | {a['release_decision']} | {a['health_score_display']}" for a in p_audits if a["id"] == aid),
                        str(aid),
                    ),
                    key=f"proj_hist_sel_{sel_id}",
                )
                if o2.button("Inspect in Test Results", key=f"proj_hist_btn_{sel_id}", width="stretch"):
                    navigate_to("Test Results", audit_id=chosen_aid)
            else:
                st.info(f"No audits recorded yet for **{proj['name']}**. Click **Audit This Project** above to run one.")

        with sub_contracts:
            try:
                contracts = client.list_project_contracts(sel_id)
            except BackendError as exc:
                st.error(str(exc))
                contracts = []

            if contracts:
                c_df = pd.DataFrame(
                    [
                        {
                            "ID": c["id"],
                            "Name": c["name"],
                            "Version": c["version_label"],
                            "Format": c["raw_format"].upper(),
                            "Baseline": "Yes" if c["is_baseline"] else "No",
                            "Operations": (c.get("parsed_summary") or {}).get("operation_count", 0),
                            "Uploaded": (c.get("created_at") or "")[:19].replace("T", " "),
                        }
                        for c in contracts
                    ]
                )
                st.dataframe(c_df, width="stretch", hide_index=True)
                del_cid = st.selectbox(
                    "Remove contract",
                    [c["id"] for c in contracts],
                    format_func=lambda cid: next((f"#{c['id']} — {c['name']} ({c['version_label']})" for c in contracts if c["id"] == cid), str(cid)),
                    key=f"del_c_sel_{sel_id}",
                )
                if st.button("Delete Selected Contract", key=f"del_c_btn_{sel_id}"):
                    try:
                        client.delete_contract(del_cid)
                        st.success("Contract deleted.")
                        st.rerun()
                    except BackendError as exc:
                        st.error(str(exc))
            else:
                st.info("No OpenAPI contracts uploaded yet for this project.")

            st.markdown("**Upload OpenAPI Contract (JSON or YAML)**")
            with st.form(f"upload_contract_{sel_id}"):
                uc1, uc2, uc3 = st.columns([1.8, 0.8, 0.8])
                c_name = uc1.text_input("Contract Name", placeholder="e.g., Orders API")
                c_ver = uc2.text_input("Version Label", value="v1")
                c_base = uc3.checkbox("Set as Baseline (V1)", value=False)
                uploaded_file = st.file_uploader("Choose JSON/YAML file", type=["json", "yaml", "yml"], key=f"file_c_{sel_id}")
                pasted = st.text_area("Or paste OpenAPI JSON/YAML", height=160, key=f"paste_c_{sel_id}")
                if st.form_submit_button("Validate & Upload Contract", type="primary"):
                    raw_text = ""
                    fmt = "auto"
                    if uploaded_file is not None:
                        raw_text = uploaded_file.read().decode("utf-8", errors="replace")
                        fmt = "json" if uploaded_file.name.lower().endswith(".json") else "yaml"
                    elif pasted.strip():
                        raw_text = pasted.strip()
                    if not raw_text:
                        st.error("Upload a file or paste contract content.")
                    elif not c_name.strip():
                        st.error("Contract name is required.")
                    else:
                        try:
                            saved = client.upload_contract(
                                {
                                    "project_id": sel_id,
                                    "name": c_name.strip(),
                                    "version_label": c_ver.strip() or "v1",
                                    "raw_content": raw_text,
                                    "raw_format": fmt,
                                    "is_baseline": c_base,
                                }
                            )
                            ops = (saved.get("parsed_summary") or {}).get("operation_count", 0)
                            st.success(f"Uploaded '{saved['name']}' ({ops} operations parsed).")
                            st.rerun()
                        except BackendError as exc:
                            st.error(str(exc))

        with sub_cases:
            try:
                cases = client.list_test_cases(sel_id)
            except BackendError as exc:
                st.error(str(exc))
                cases = []

            if cases:
                tc_df = pd.DataFrame(
                    [
                        {
                            "ID": tc["id"],
                            "Name": tc["name"],
                            "Method": tc["method"],
                            "Path/URL": tc["path"],
                            "Expected Codes": str(tc["expected_status_codes"] or "2xx/3xx"),
                            "Expected Fields": len(tc["expected_fields"] or {}),
                            "Max Latency (ms)": tc["max_latency_ms"] or "—",
                            "Auth Check": "Yes" if tc["require_auth_check"] else "No",
                            "Criticality": tc["criticality"],
                        }
                        for tc in cases
                    ]
                )
                st.dataframe(tc_df, width="stretch", hide_index=True)
                del_tc_id = st.selectbox(
                    "Remove saved test case",
                    [tc["id"] for tc in cases],
                    format_func=lambda tid: next((f"#{tc['id']} — {tc['method']} {tc['name']}" for tc in cases if tc["id"] == tid), str(tid)),
                    key=f"del_tc_sel_{sel_id}",
                )
                if st.button("Delete Selected Test Case", key=f"del_tc_btn_{sel_id}"):
                    try:
                        client.delete_test_case(sel_id, del_tc_id)
                        st.success("Test case deleted.")
                        st.rerun()
                    except BackendError as exc:
                        st.error(str(exc))
            else:
                st.info("No saved manual test cases yet. Create reusable Contract-Free checks below or from **New Audit**.")

            st.markdown("**Add Reusable Endpoint Test Case**")
            with st.form(f"add_tc_{sel_id}"):
                t1, t2, t3 = st.columns([1.8, 0.8, 1.4])
                tc_name = t1.text_input("Test Case Name *", placeholder="e.g., Health endpoint returns 200")
                tc_method = t2.selectbox("Method", ["GET", "POST", "PUT", "PATCH", "DELETE"])
                tc_path = t3.text_input("Path or Full URL *", placeholder="/posts/1 or https://api.example.com/health")

                t4, t5, t6 = st.columns(3)
                tc_codes = t4.text_input("Expected HTTP Codes (comma-sep)", value="200")
                tc_max_lat = t5.number_input("Max Latency (ms, 0=none)", min_value=0.0, value=0.0, step=100.0)
                tc_crit = t6.selectbox("Criticality", ["low", "medium", "high", "critical"], index=1)

                tc_fields_raw = st.text_input(
                    "Expected Response Fields JSON (optional)",
                    value="{}",
                    help='Example: {"id": "integer", "title": "string"}',
                )
                tc_headers_raw = st.text_input("Headers JSON (optional)", value="{}")
                tc_body_raw = st.text_input("JSON Request Body (optional)", value="")
                tc_auth_chk = st.checkbox("Verify auth enforcement (valid / missing / invalid credentials)")
                tc_impact = st.text_input("Business Impact (optional)", placeholder="e.g., Customer checkout fails")

                if st.form_submit_button("Save Manual Test Case", type="primary"):
                    try:
                        codes = [int(x.strip()) for x in tc_codes.split(",") if x.strip()]
                        fields = json.loads(tc_fields_raw or "{}")
                        headers = json.loads(tc_headers_raw or "{}")
                        body = json.loads(tc_body_raw) if tc_body_raw.strip() else None
                        client.create_test_case(
                            sel_id,
                            {
                                "name": tc_name.strip(),
                                "method": tc_method,
                                "path": tc_path.strip(),
                                "headers": headers,
                                "body": body,
                                "expected_status_codes": codes,
                                "expected_fields": fields,
                                "max_latency_ms": tc_max_lat if tc_max_lat > 0 else None,
                                "criticality": tc_crit,
                                "require_auth_check": tc_auth_chk,
                                "business_impact": tc_impact.strip(),
                            },
                        )
                        st.success("Saved reusable test case.")
                        st.rerun()
                    except (ValueError, json.JSONDecodeError) as exc:
                        st.error(f"Validation error: {exc}")
                    except BackendError as exc:
                        st.error(str(exc))

        with sub_danger:
            st.warning(
                f"Deleting project **{proj['name']}** permanently removes all its contracts "
                f"({proj['contract_count']}), test cases ({proj['test_case_count']}), and audit history ({proj['audit_count']})."
            )
            confirm = st.checkbox(f"I confirm deleting '{proj['name']}'", key=f"confirm_del_{sel_id}")
            if st.button("Delete Project Permanently", disabled=not confirm, key=f"btn_del_proj_{sel_id}"):
                try:
                    client.delete_project(sel_id)
                    if st.session_state.get("active_project_id") == sel_id:
                        st.session_state.pop("active_project_id", None)
                        st.session_state.pop("active_project_name", None)
                    st.success(f"Deleted project '{proj['name']}'.")
                    st.rerun()
                except BackendError as exc:
                    st.error(str(exc))


if __name__ == "__main__":
    render(ensure_standalone_page("Projects"))

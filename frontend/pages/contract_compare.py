"""Contract Compare page: semantic OpenAPI V1 vs V2 comparison."""
from __future__ import annotations

import pandas as pd
import streamlit as st

from frontend.api_client import APIClient, BackendError
from frontend.bootstrap import ensure_standalone_page
from frontend.components.cards import kpi_card, page_header, status_badge_html


def render(client: APIClient) -> None:
    page_header(
        "Contract Compare",
        "Compare two valid OpenAPI JSON/YAML contracts (V1 vs V2) to identify added/removed endpoints, "
        "changed parameters, schema changes, and breaking vs non-breaking compatibility.",
    )

    try:
        projects = client.list_projects(include_demo=True)
    except BackendError as exc:
        st.error(str(exc))
        st.info("Start the FastAPI backend with: `uvicorn app.main:app --host 127.0.0.1 --port 8000`")
        return

    src = st.radio(
        "Contract Source",
        [
            "Upload / Paste V1 & V2",
            "Load Sample Lab Contracts (V1 vs V2)",
            "Compare Stored Project Contracts",
        ],
        horizontal=True,
        key="cmp_src",
    )

    v1_id = None
    v2_id = None
    v1_text = None
    v2_text = None

    if src == "Compare Stored Project Contracts":
        if not projects:
            st.info("Create a project and upload at least two contracts first in **Projects**.")
            return
        pid = st.selectbox(
            "Select Project",
            [p["id"] for p in projects],
            format_func=lambda i: next((f"#{p['id']} — {p['name']}" for p in projects if p["id"] == i), str(i)),
            key="cmp_proj",
        )
        contracts = client.list_project_contracts(pid)
        if len(contracts) < 2:
            st.warning("This project needs at least two stored OpenAPI contracts to compare V1 vs V2.")
            return
        c_map = {f"#{c['id']} — {c['name']} ({c['version_label']})": c["id"] for c in contracts}
        col1, col2 = st.columns(2)
        v1_id = c_map[col1.selectbox("Baseline Contract (V1)", list(c_map.keys()), key="cmp_v1_sel")]
        v2_id = c_map[
            col2.selectbox("Updated Contract (V2)", list(c_map.keys()), index=min(1, len(c_map) - 1), key="cmp_v2_sel")
        ]
    elif src.startswith("Load Sample"):
        try:
            v1_res = client.get_lab_contract("food_api_v1.yaml")
            v2_kind = st.selectbox(
                "Choose V2 Sample Contract",
                ["food_api_v2_breaking.yaml", "food_api_v2_compatible.yaml"],
                key="cmp_sample_kind",
            )
            v2_res = client.get_lab_contract(v2_kind)
            v1_text = v1_res.get("content", "")
            v2_text = v2_res.get("content", "")
            col1, col2 = st.columns(2)
            col1.text_area("Sample V1 (food_api_v1.yaml)", value=v1_text, height=230, disabled=True)
            col2.text_area(f"Sample V2 ({v2_kind})", value=v2_text, height=230, disabled=True)
        except BackendError as exc:
            st.error(str(exc))
            return
    else:
        col1, col2 = st.columns(2)
        with col1:
            st.markdown("**OpenAPI V1 (Baseline)**")
            f1 = st.file_uploader("Upload V1 (JSON/YAML)", type=["json", "yaml", "yml"], key="cmp_f1")
            p1 = st.text_area("Or paste V1", height=230, key="cmp_p1")
            v1_text = f1.read().decode("utf-8", errors="replace") if f1 else (p1.strip() or None)
        with col2:
            st.markdown("**OpenAPI V2 (Updated)**")
            f2 = st.file_uploader("Upload V2 (JSON/YAML)", type=["json", "yaml", "yml"], key="cmp_f2")
            p2 = st.text_area("Or paste V2", height=230, key="cmp_p2")
            v2_text = f2.read().decode("utf-8", errors="replace") if f2 else (p2.strip() or None)

    if st.button("Compare Contracts", type="primary", width="stretch", key="cmp_run_btn"):
        if (v1_id is None and not v1_text) or (v2_id is None and not v2_text):
            st.warning("Version comparison is unavailable until two valid OpenAPI contracts (V1 and V2) are supplied.")
        else:
            try:
                with st.spinner("Comparing OpenAPI V1 and V2..."):
                    diff = client.compare_contracts(
                        {
                            "v1_contract_id": v1_id,
                            "v2_contract_id": v2_id,
                            "v1_content": v1_text,
                            "v2_content": v2_text,
                        }
                    )
                st.session_state["last_contract_diff"] = diff
            except BackendError as exc:
                st.error(f"Contract comparison failed: {exc}")

    diff = st.session_state.get("last_contract_diff")
    if not diff:
        st.caption("Select or upload two OpenAPI contracts above and click **Compare Contracts** to inspect differences.")
        return

    st.markdown("---")
    badge = status_badge_html(diff["compatibility_status"])
    st.markdown(f"### Compatibility Summary &nbsp; {badge}", unsafe_allow_html=True)
    st.write(diff["compatibility_summary"])

    m1, m2, m3, m4 = st.columns(4)
    with m1:
        kpi_card("Total Changes", diff["total_changes"], f"V{diff.get('v1_version', '?')} → V{diff.get('v2_version', '?')}")
    with m2:
        kpi_card("Breaking Changes", diff["breaking_count"], "Require migration / block", "#dc2626" if diff["breaking_count"] else "#16a34a")
    with m3:
        kpi_card("Non-Breaking", diff["non_breaking_count"], "Backward compatible", "#2563eb")
    with m4:
        kpi_card("Removed / Added", f"{len(diff['removed_endpoints'])} / {len(diff['added_endpoints'])}", "Endpoints changed")

    all_changes = diff.get("all_changes") or []
    t_all, t_break, t_ep = st.tabs(
        [
            f"All Changes ({len(all_changes)})",
            f"Breaking Changes ({diff['breaking_count']})",
            "Added / Removed Endpoints",
        ]
    )
    with t_all:
        if all_changes:
            df = pd.DataFrame(
                [
                    {
                        "Severity": ch["severity"].upper(),
                        "Breaking": "YES" if ch["breaking"] else "No",
                        "Change Type": ch["change_type"],
                        "Method": ch["method"],
                        "Endpoint": ch["endpoint"],
                        "Field": ch["field"],
                        "Description": ch["description"],
                    }
                    for ch in all_changes
                ]
            )
            st.dataframe(df, width="stretch", hide_index=True)
        else:
            st.success("V1 and V2 contracts are identical — 0 differences found.")

    with t_break:
        b_list = diff.get("breaking_changes") or []
        if b_list:
            for ch in b_list:
                st.error(f"**[{ch['severity'].upper()}] {ch['method']} {ch['endpoint']}** (`{ch['field']}`): {ch['description']}")
        else:
            st.success("No breaking changes detected.")

    with t_ep:
        ec1, ec2 = st.columns(2)
        with ec1:
            st.markdown("**Added Endpoints**")
            if diff.get("added_endpoints"):
                st.dataframe(pd.DataFrame(diff["added_endpoints"]), width="stretch", hide_index=True)
            else:
                st.caption("None")
        with ec2:
            st.markdown("**Removed Endpoints**")
            if diff.get("removed_endpoints"):
                st.dataframe(pd.DataFrame(diff["removed_endpoints"]), width="stretch", hide_index=True)
            else:
                st.caption("None")


if __name__ == "__main__":
    render(ensure_standalone_page("Contract Compare"))

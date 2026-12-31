"""Main Streamlit entrypoint for DeployGuard — Pre-Deploy API Contract & Health Tester."""
from __future__ import annotations

import hmac
import html
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import streamlit as st

from frontend.api_client import BackendError
from frontend.bootstrap import (
    APP_SUBTITLE,
    APP_TAGLINE,
    APP_TITLE,
    LOGO_PATH,
    NAV_ITEMS,
    get_api_client,
    get_demo_password,
    get_logo_data_uri,
)
from frontend.components.styling import apply_custom_css
from frontend.pages import (
    contract_compare,
    dashboard_page,
    new_audit,
    overview,
    projects,
    reports_history,
    settings_page,
    test_results,
)

PAGE_RENDERERS = {
    "Dashboard": dashboard_page.render,
    "Overview": overview.render,
    "Projects": projects.render,
    "New Audit": new_audit.render,
    "Contract Compare": contract_compare.render,
    "Test Results": test_results.render,
    "Reports History": reports_history.render,
    "Settings": settings_page.render,
}


def main() -> None:
    st.set_page_config(
        page_title=f"{APP_TITLE} — {APP_SUBTITLE}",
        page_icon=str(LOGO_PATH) if LOGO_PATH.exists() else None,
        layout="wide",
        initial_sidebar_state="expanded",
    )
    apply_custom_css()

    # Optional cloud demo password gate (active whenever DEMO_PASSWORD is set)
    demo_password = get_demo_password()
    if demo_password and not st.session_state.get("dg_demo_authenticated", False):
        logo_uri = get_logo_data_uri()
        logo_img = f'<img class="dg-hero-logo" src="{logo_uri}" alt="DeployGuard Logo" />' if logo_uri else ""
        st.markdown(
            f'<div class="dg-hero-brand">{logo_img}'
            f'<div><div class="dg-hero-title">{html.escape(APP_TITLE)}</div>'
            f'<div class="dg-hero-meta"><span class="dg-hero-tagline">{html.escape(APP_TAGLINE)}</span>'
            f' &nbsp;&middot;&nbsp;{html.escape(APP_SUBTITLE)}</div></div></div>',
            unsafe_allow_html=True,
        )
        st.subheader("Demo Access Required")
        st.caption("Enter the evaluation demo password configured for this deployment.")
        with st.form("dg_demo_login_form"):
            entered = st.text_input("Demo Password", type="password", key="dg_demo_pwd_input")
            submitted = st.form_submit_button("Sign In", type="primary")
            if submitted:
                if entered and hmac.compare_digest(entered, demo_password):
                    st.session_state["dg_demo_authenticated"] = True
                    st.rerun()
                else:
                    st.error("Incorrect demo password.")
        return

    # Apply any pending programmatic navigation before instantiating st.radio
    goto = st.session_state.pop("_goto_page", None)
    if goto in NAV_ITEMS:
        st.session_state["nav_radio"] = goto
    if "nav_radio" not in st.session_state or st.session_state["nav_radio"] not in NAV_ITEMS:
        st.session_state["nav_radio"] = "Dashboard"

    client = get_api_client()
    logo_uri = get_logo_data_uri()
    logo_img = f'<img class="dg-sidebar-logo" src="{logo_uri}" alt="DeployGuard Logo" />' if logo_uri else ""

    with st.sidebar:
        st.markdown(
            f'<div class="dg-sidebar-brand">{logo_img}'
            f'<div class="dg-sidebar-title">{html.escape(APP_TITLE)}</div>'
            f'<div class="dg-sidebar-tagline">{html.escape(APP_TAGLINE)}</div>'
            f'<div class="dg-sidebar-subtitle">{html.escape(APP_SUBTITLE)}</div>'
            f'</div>',
            unsafe_allow_html=True,
        )
        st.markdown("---")

        page = st.radio(
            "Navigation",
            NAV_ITEMS,
            key="nav_radio",
            label_visibility="collapsed",
        )

        # Show active project pill if selected
        active_pid = st.session_state.get("active_project_id")
        if active_pid is not None:
            active_pname = st.session_state.get("active_project_name", f"Project #{active_pid}")
            st.caption(f"Active Project: **{active_pname}**")

        st.markdown("---")
        try:
            health = client.health()
            st.success(f"Backend Online (v{health.get('version', '1.0.0')})")
        except BackendError:
            st.error("Backend Offline")
            st.caption("Start with: `uvicorn app.main:app --host 127.0.0.1 --port 8000`")

        st.caption(f"API: `{client.base_url}`")
        if demo_password and st.button("Log Out", width="stretch", key="dg_demo_logout"):
            st.session_state["dg_demo_authenticated"] = False
            st.rerun()

    renderer = PAGE_RENDERERS.get(page, dashboard_page.render)
    try:
        renderer(client)
    except BackendError as exc:
        st.error(f"Backend error while loading **{page}**: {exc}")
        st.info("Ensure the FastAPI backend is running and check the Backend URL in **Settings**.")
    except Exception as exc:
        st.error(f"Unexpected error while rendering **{page}**: {exc}")
        st.exception(exc)


if __name__ == "__main__":
    main()

"""Shared Streamlit page bootstrap and navigation helper."""
from __future__ import annotations

import base64
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import streamlit as st

from frontend.api_client import APIClient, DEFAULT_API_BASE, get_runtime_config
from frontend.components.styling import apply_custom_css

APP_TITLE = "DeployGuard"
APP_TAGLINE = "Detect Defects. Protect Deployment."
APP_SUBTITLE = "Pre-Deploy API Contract & Health Tester"
LOGO_PATH = ROOT_DIR / "frontend" / "assets" / "deployguard-logo.svg"

NAV_ITEMS = [
    "Dashboard",
    "Overview",
    "Projects",
    "New Audit",
    "Contract Compare",
    "Test Results",
    "Reports History",
    "Settings",
]


def get_logo_data_uri() -> str:
    """Return a base64 data URI for the local DeployGuard SVG logo asset."""
    if LOGO_PATH.exists():
        encoded = base64.b64encode(LOGO_PATH.read_bytes()).decode("ascii")
        return f"data:image/svg+xml;base64,{encoded}"
    return ""


def get_logo_svg() -> str:
    """Load the local DeployGuard SVG logo markup compacted onto a single line."""
    if LOGO_PATH.exists():
        raw = LOGO_PATH.read_text(encoding="utf-8")
        return " ".join(line.strip() for line in raw.splitlines() if line.strip())
    return ""


def get_api_base_url() -> str:
    """Resolve backend API base URL from session, Streamlit secrets, or API_BASE_URL env var."""
    configured = get_runtime_config("API_BASE_URL", DEFAULT_API_BASE).rstrip("/")
    return st.session_state.get("api_base_url", configured or DEFAULT_API_BASE).rstrip("/")


def get_api_auth_token() -> str:
    """Resolve backend server-side auth token from Streamlit secrets or env var."""
    return (
        get_runtime_config("DEPLOYGUARD_API_TOKEN")
        or get_runtime_config("API_AUTH_TOKEN")
        or ""
    )


def get_demo_password() -> str:
    """Resolve optional Streamlit frontend demo password from secrets or env var."""
    return get_runtime_config("DEMO_PASSWORD", "")


def get_api_client() -> APIClient:
    """Return an APIClient pointing to the active backend URL with configured auth token."""
    base_url = get_api_base_url()
    timeout = float(st.session_state.get("ui_request_timeout", 45.0))
    return APIClient(base_url=base_url, timeout=timeout, api_token=get_api_auth_token())


def navigate_to(page_name: str, *, audit_id: int | None = None, project_id: int | None = None) -> None:
    """Safely navigate to another sidebar page without mutating active widget keys."""
    if page_name in NAV_ITEMS:
        st.session_state["_goto_page"] = page_name
    if audit_id is not None:
        st.session_state["selected_audit_id"] = audit_id
    if project_id is not None:
        st.session_state["active_project_id"] = project_id
    st.rerun()


def ensure_standalone_page(page_title: str) -> APIClient:
    """Allow any page module in frontend/pages/ to render cleanly if opened directly."""
    try:
        st.set_page_config(
            page_title=f"{page_title} — {APP_TITLE}",
            page_icon=str(LOGO_PATH) if LOGO_PATH.exists() else None,
            layout="wide",
            initial_sidebar_state="expanded",
        )
    except Exception:
        # Page config was already set by dashboard.py
        pass
    apply_custom_css()
    return get_api_client()

"""Reusable KPI cards, status badges, and release gate banners."""
from __future__ import annotations

import html
from typing import Any

import streamlit as st


def kpi_card(label: str, value: Any, sub: str = "", value_color: str = "#0f172a") -> None:
    st.markdown(
        f"""
        <div class="qa-kpi-card">
            <div class="qa-kpi-label">{html.escape(str(label))}</div>
            <div class="qa-kpi-value" style="color: {html.escape(value_color)};">{html.escape(str(value))}</div>
            <div class="qa-kpi-sub">{html.escape(str(sub))}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def status_badge_html(status: str) -> str:
    s = str(status or "").upper().strip()
    if s in ("PASS", "COMPATIBLE", "DETECTED", "LOW"):
        cls = "badge-pass"
    elif s in ("FAIL", "BLOCK", "BLOCKED", "ERROR", "CRITICAL", "BREAKING_CHANGES", "MISSED"):
        cls = "badge-fail"
    elif s in ("WARN", "WARNING", "HIGH", "MEDIUM", "NON_BREAKING_CHANGES"):
        cls = "badge-warn"
    else:
        cls = "badge-neutral"
    return f'<span class="qa-badge {cls}">{html.escape(s)}</span>'


def release_gate_banner(
    decision: str,
    health_score_display: str,
    risk_level: str,
    reasons: list[str] | None = None,
) -> None:
    d = str(decision or "UNKNOWN").upper()
    if d == "PASS":
        cls = "banner-pass"
    elif d == "WARN":
        cls = "banner-warn"
    elif d in ("BLOCK", "ERROR"):
        cls = "banner-block"
    else:
        cls = "banner-neutral"

    reasons_html = ""
    if reasons:
        items = "".join(f"<li>{html.escape(r)}</li>" for r in reasons)
        reasons_html = f"<ul style='margin:0.4rem 0 0 1.2rem;padding:0;'>{items}</ul>"

    st.markdown(
        f"""
        <div class="qa-banner {cls}">
            <strong>RELEASE DECISION: {html.escape(d)}</strong>
            &nbsp;&nbsp;|&nbsp;&nbsp;
            Health Score: <strong>{html.escape(health_score_display)}</strong>
            &nbsp;&nbsp;|&nbsp;&nbsp;
            Risk Level: <strong>{html.escape(risk_level)}</strong>
            {reasons_html}
        </div>
        """,
        unsafe_allow_html=True,
    )


def page_header(title: str, subtitle: str = "") -> None:
    st.markdown(f"## {title}")
    if subtitle:
        st.caption(subtitle)

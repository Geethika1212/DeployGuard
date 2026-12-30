"""Clean SaaS CSS styling for the Streamlit QA platform."""
from __future__ import annotations

import streamlit as st


def apply_custom_css() -> None:
    st.markdown(
        """
        <style>
        .block-container,
        [data-testid="stMainBlockContainer"] {
            padding-top: 4.5rem !important;
            padding-bottom: 2.5rem;
            max-width: 1320px;
        }
        [data-testid="stSidebar"] {
            background-color: #0f172a;
        }
        [data-testid="stSidebar"] * {
            color: #e2e8f0;
        }
        [data-testid="stSidebar"] .stRadio label {
            padding: 0.35rem 0.5rem;
            border-radius: 6px;
        }
        [data-testid="stSidebar"] [data-testid="stAlert"] {
            border-radius: 8px;
        }
        [data-testid="stSidebar"] [data-testid="stAlert"] p,
        [data-testid="stSidebar"] [data-testid="stAlert"] div {
            color: #0f172a !important;
            font-weight: 600;
        }
        [data-testid="stSidebar"] code {
            background: rgba(148, 163, 184, 0.2) !important;
            color: #f1f5f9 !important;
            padding: 0.1rem 0.32rem;
            border-radius: 4px;
        }
        .dg-sidebar-brand {
            padding: 0.2rem 0 0.4rem 0;
        }
        .dg-sidebar-logo {
            width: 44px;
            height: 44px;
            display: block;
            margin-bottom: 0.45rem;
        }
        .dg-sidebar-title {
            font-size: 1.32rem;
            font-weight: 800;
            letter-spacing: -0.02em;
            color: #f8fafc !important;
            line-height: 1.15;
            margin: 0;
        }
        .dg-sidebar-tagline {
            font-size: 0.78rem;
            font-weight: 600;
            color: #5eead4 !important;
            margin: 0.22rem 0 0.12rem 0;
            line-height: 1.25;
        }
        .dg-sidebar-subtitle {
            font-size: 0.72rem;
            color: #94a3b8 !important;
            margin: 0;
            line-height: 1.25;
        }
        .dg-hero-brand {
            display: flex;
            align-items: center;
            gap: 0.85rem;
            margin: 0 0 0.65rem 0;
            padding: 0.65rem 0.9rem;
            background: #ffffff;
            border: 1px solid #e2e8f0;
            border-radius: 10px;
        }
        .dg-hero-logo {
            width: 40px;
            height: 40px;
            display: block;
            flex-shrink: 0;
        }
        .dg-hero-title {
            font-size: 1.28rem;
            font-weight: 800;
            color: #0f172a;
            line-height: 1.15;
            letter-spacing: -0.02em;
            margin: 0;
        }
        .dg-hero-meta {
            font-size: 0.82rem;
            color: #475569;
            margin: 0.1rem 0 0 0;
        }
        .dg-hero-tagline {
            color: #0d9488;
            font-weight: 600;
        }
        .qa-kpi-card {
            background: #ffffff;
            border: 1px solid #e2e8f0;
            border-radius: 10px;
            padding: 0.9rem 1rem;
            box-shadow: 0 1px 2px rgba(15, 23, 42, 0.04);
            margin-bottom: 0.5rem;
        }
        .qa-kpi-label {
            font-size: 0.72rem;
            font-weight: 600;
            text-transform: uppercase;
            letter-spacing: 0.03em;
            color: #64748b;
            margin-bottom: 0.25rem;
            word-break: normal;
            overflow-wrap: break-word;
        }
        .qa-kpi-value {
            font-size: 1.65rem;
            font-weight: 700;
            color: #0f172a;
            line-height: 1.2;
        }
        .qa-kpi-sub {
            font-size: 0.78rem;
            color: #64748b;
            margin-top: 0.2rem;
        }
        .qa-badge {
            display: inline-block;
            padding: 0.18rem 0.58rem;
            border-radius: 999px;
            font-size: 0.74rem;
            font-weight: 700;
            letter-spacing: 0.03em;
        }
        .badge-pass { background: #dcfce7; color: #166534; border: 1px solid #86efac; }
        .badge-fail, .badge-block, .badge-blocked, .badge-error, .badge-critical {
            background: #fee2e2; color: #991b1b; border: 1px solid #fca5a5;
        }
        .badge-warn, .badge-high, .badge-medium {
            background: #fef3c7; color: #92400e; border: 1px solid #fcd34d;
        }
        .badge-neutral, .badge-not-configured, .badge-info, .badge-low {
            background: #f1f5f9; color: #475569; border: 1px solid #cbd5e1;
        }
        .qa-banner {
            border-radius: 10px;
            padding: 0.9rem 1.2rem;
            margin: 0.6rem 0 1rem 0;
            font-size: 0.94rem;
        }
        .banner-pass { background: #f0fdf4; border: 1px solid #86efac; color: #166534; }
        .banner-warn { background: #fffbeb; border: 1px solid #fcd34d; color: #92400e; }
        .banner-block { background: #fef2f2; border: 1px solid #fca5a5; color: #991b1b; }
        .banner-neutral { background: #f8fafc; border: 1px solid #cbd5e1; color: #334155; }
        .qa-section-title {
            font-size: 1.05rem;
            font-weight: 700;
            color: #0f172a;
            margin: 1rem 0 0.5rem 0;
            border-bottom: 1px solid #e2e8f0;
            padding-bottom: 0.3rem;
        }
        .qa-demo-pill {
            display: inline-block;
            background: #e0f2fe;
            color: #075985;
            border: 1px solid #7dd3fc;
            border-radius: 6px;
            padding: 0.1rem 0.45rem;
            font-size: 0.72rem;
            font-weight: 600;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )

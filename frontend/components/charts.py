"""Plotly charts for API health trends, status distribution, and latency analysis."""
from __future__ import annotations

from typing import Any

import pandas as pd
import plotly.graph_objects as go


def build_status_donut(audit_summary: dict[str, Any]) -> go.Figure:
    labels = ["PASS", "FAIL", "BLOCKED", "ERROR", "NOT CONFIGURED"]
    values = [
        int(audit_summary.get("passed_tests", 0)),
        int(audit_summary.get("failed_tests", 0)),
        int(audit_summary.get("blocked_tests", 0)),
        int(audit_summary.get("error_tests", 0)),
        int(audit_summary.get("not_configured_tests", 0)),
    ]
    colors = ["#16a34a", "#dc2626", "#991b1b", "#ea580c", "#94a3b8"]

    filtered = [(l, v, c) for l, v, c in zip(labels, values, colors) if v > 0]
    if not filtered:
        fig = go.Figure()
        fig.add_annotation(text="No test results yet", showarrow=False, font=dict(size=14, color="#64748b"))
        fig.update_layout(height=280, margin=dict(t=20, b=20, l=20, r=20))
        return fig

    fig = go.Figure(
        data=[
            go.Pie(
                labels=[x[0] for x in filtered],
                values=[x[1] for x in filtered],
                hole=0.55,
                marker=dict(colors=[x[2] for x in filtered]),
                textinfo="label+value",
            )
        ]
    )
    fig.update_layout(
        title=dict(text="Test Result Breakdown", font=dict(size=14)),
        height=290,
        margin=dict(t=42, b=16, l=16, r=16),
        showlegend=True,
        legend=dict(orientation="h", yanchor="bottom", y=-0.15, xanchor="center", x=0.5),
    )
    return fig


def build_health_trend_chart(audits: list[dict[str, Any]]) -> go.Figure:
    valid = [a for a in reversed(audits) if a.get("health_score") is not None]
    fig = go.Figure()
    if not valid:
        fig.add_annotation(
            text="No scored audits available yet",
            showarrow=False,
            font=dict(size=14, color="#64748b"),
        )
        fig.update_layout(height=290, margin=dict(t=35, b=20, l=20, r=20))
        return fig

    x_labels = [f"#{a['id']} ({a['started_at'][:10] if a.get('started_at') else ''})" for a in valid]
    y_scores = [float(a["health_score"]) for a in valid]
    marker_colors = [
        "#16a34a" if a["release_decision"] == "PASS"
        else "#d97706" if a["release_decision"] == "WARN"
        else "#dc2626"
        for a in valid
    ]

    fig.add_trace(
        go.Scatter(
            x=x_labels,
            y=y_scores,
            mode="lines+markers",
            line=dict(color="#2563eb", width=2.5),
            marker=dict(size=9, color=marker_colors, line=dict(width=1, color="#ffffff")),
            name="Health Score (%)",
        )
    )
    fig.add_hline(y=100, line_dash="dash", line_color="#16a34a", annotation_text="100% Strict Gate")
    fig.update_layout(
        title=dict(text="Health Score Trend (Recent Audits)", font=dict(size=14)),
        yaxis=dict(range=[0, 105], title="Health Score (%)"),
        xaxis=dict(title="Audit Run"),
        height=290,
        margin=dict(t=42, b=36, l=48, r=20),
    )
    return fig


def build_decision_bar_chart(audits: list[dict[str, Any]]) -> go.Figure:
    counts = {"PASS": 0, "WARN": 0, "BLOCK": 0, "ERROR": 0}
    for a in audits:
        d = str(a.get("release_decision", "ERROR")).upper()
        counts[d] = counts.get(d, 0) + 1
    labels = list(counts.keys())
    vals = list(counts.values())
    colors = ["#16a34a", "#d97706", "#dc2626", "#991b1b"]

    fig = go.Figure(data=[go.Bar(x=labels, y=vals, marker_color=colors, text=vals, textposition="auto")])
    fig.update_layout(
        title=dict(text="Release Decisions Distribution", font=dict(size=14)),
        yaxis=dict(title="Audits", dtick=1),
        height=290,
        margin=dict(t=42, b=32, l=42, r=20),
    )
    return fig


def build_latency_chart(latency_summary: dict[str, Any] | None) -> go.Figure:
    endpoints = (latency_summary or {}).get("endpoints") or []
    fig = go.Figure()
    if not endpoints:
        fig.add_annotation(
            text="No latency samples recorded for this audit",
            showarrow=False,
            font=dict(size=14, color="#64748b"),
        )
        fig.update_layout(height=280)
        return fig

    df = pd.DataFrame(
        [
            {
                "endpoint": f"{e['method']} {e['endpoint']}",
                "avg_ms": e.get("avg_ms") or 0,
                "max_ms": e.get("max_ms") or 0,
                "p95_ms": e.get("observed_p95_ms") or 0,
                "threshold_ms": e.get("threshold_ms"),
            }
            for e in endpoints
        ]
    )
    fig.add_trace(go.Bar(name="Avg (ms)", x=df["endpoint"], y=df["avg_ms"], marker_color="#3b82f6"))
    fig.add_trace(go.Bar(name="Observed p95 (ms)", x=df["endpoint"], y=df["p95_ms"], marker_color="#f59e0b"))
    fig.add_trace(go.Bar(name="Max (ms)", x=df["endpoint"], y=df["max_ms"], marker_color="#ef4444"))

    thresholds = [t for t in df["threshold_ms"].dropna().tolist()]
    if thresholds:
        fig.add_hline(
            y=min(thresholds),
            line_dash="dash",
            line_color="#dc2626",
            annotation_text=f"Threshold {min(thresholds):.0f} ms",
        )

    fig.update_layout(
        barmode="group",
        title=dict(text="Observed Endpoint Latency (QA Samples)", font=dict(size=14)),
        yaxis=dict(title="Latency (ms)"),
        height=310,
        margin=dict(t=42, b=40, l=48, r=20),
    )
    return fig

"""Report generation service: redacted JSON, CSV/Markdown summaries, and fpdf2 PDF reports."""
from __future__ import annotations

import csv
import io
import json
from pathlib import Path
from typing import Any

from app.config import settings
from app.utils.redaction import redact_data


def _safe_pdf_text(value: Any) -> str:
    """Convert text safely for built-in Latin-1 PDF fonts."""
    text = str(value if value is not None else "")
    replacements = {
        "—": "-",
        "–": "-",
        "→": "->",
        "×": "x",
        "≥": ">=",
        "≤": "<=",
        "’": "'",
        "‘": "'",
        "“": '"',
        "”": '"',
        "•": "*",
    }
    for src, dst in replacements.items():
        text = text.replace(src, dst)
    return text.encode("latin-1", errors="replace").decode("latin-1")


def build_json_report(audit_detail: dict[str, Any]) -> str:
    """Return a pretty-printed, secret-redacted JSON report."""
    cleaned = redact_data(audit_detail)
    return json.dumps(cleaned, indent=2, default=str)


def build_csv_summary(audit_detail: dict[str, Any]) -> str:
    """Return a CSV summary of all test results in an audit run."""
    cleaned = redact_data(audit_detail)
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "Audit ID",
            "Project",
            "Mode",
            "Case Name",
            "Category",
            "Method",
            "Endpoint",
            "Status",
            "Severity",
            "Mandatory",
            "HTTP Code",
            "Latency (ms)",
            "Expected",
            "Actual",
            "Error Details",
            "Business Impact",
            "Fix Suggestion",
            "Failure Type",
        ]
    )
    for r in cleaned.get("results", []):
        writer.writerow(
            [
                cleaned.get("id"),
                cleaned.get("project_name"),
                cleaned.get("mode"),
                r.get("case_name", ""),
                r.get("category", ""),
                r.get("method", ""),
                r.get("endpoint", ""),
                r.get("status", ""),
                r.get("severity", ""),
                "Yes" if r.get("is_mandatory") else "No",
                r.get("status_code") if r.get("status_code") is not None else "",
                r.get("latency_ms") if r.get("latency_ms") is not None else "",
                r.get("expected_result", ""),
                r.get("actual_result", ""),
                r.get("error_details", ""),
                r.get("business_impact", ""),
                r.get("fix_suggestion", ""),
                r.get("failure_type") or (r.get("request_summary") or {}).get("failure_type") or "",
            ]
        )
    return buf.getvalue()


def build_pdf_report(audit_detail: dict[str, Any]) -> bytes:
    """Generate a clean, secret-redacted PDF audit report using fpdf2."""
    from fpdf import FPDF
    from fpdf.enums import XPos, YPos

    cleaned = redact_data(audit_detail)

    pdf = FPDF(orientation="P", unit="mm", format="A4")
    pdf.set_margins(12, 12, 12)
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()
    full_w = pdf.epw

    # Header band with DeployGuard branding and vector SVG logo
    pdf.set_fill_color(15, 23, 42)  # slate-900
    pdf.rect(0, 0, 210, 31, "F")
    logo_path = settings.DATA_DIR.parent / "frontend" / "assets" / "deployguard-logo.svg"
    text_x = 12
    if logo_path.exists():
        pdf.image(str(logo_path), x=12, y=6.5, w=18, h=18)
        text_x = 34
    header_w = full_w - (text_x - pdf.l_margin)
    pdf.set_text_color(255, 255, 255)
    pdf.set_font("Helvetica", "B", 16)
    pdf.set_xy(text_x, 6.5)
    pdf.cell(
        header_w,
        7.5,
        _safe_pdf_text(settings.APP_NAME),
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )
    pdf.set_text_color(94, 234, 212)  # teal-300 accent
    pdf.set_font("Helvetica", "B", 9)
    pdf.set_x(text_x)
    pdf.cell(
        header_w,
        5,
        _safe_pdf_text(settings.APP_TAGLINE),
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )
    pdf.set_text_color(203, 213, 225)  # slate-300
    pdf.set_font("Helvetica", "", 8.5)
    pdf.set_x(text_x)
    pdf.cell(
        header_w,
        5,
        _safe_pdf_text(
            f"{settings.APP_SUBTITLE}  |  Audit #{cleaned.get('id', 'N/A')}  |  "
            f"Release Decision: {cleaned.get('release_decision', 'N/A')}"
        ),
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )

    pdf.set_text_color(30, 41, 59)
    pdf.set_xy(pdf.l_margin, 37)

    # Release decision badge box
    decision = str(cleaned.get("release_decision", "UNKNOWN"))
    if decision == "PASS":
        pdf.set_fill_color(220, 252, 231)
        pdf.set_text_color(22, 101, 52)
    elif decision == "WARN":
        pdf.set_fill_color(254, 243, 199)
        pdf.set_text_color(146, 64, 14)
    else:
        pdf.set_fill_color(254, 226, 226)
        pdf.set_text_color(153, 27, 27)
    pdf.set_font("Helvetica", "B", 11)
    enforced_threshold = float(
        (cleaned.get("summary") or cleaned.get("risk") or {}).get("enforced_min_health_score", 100.0)
    )
    pdf.cell(
        full_w,
        10,
        _safe_pdf_text(
            f"RELEASE GATE: {decision}   |   HEALTH SCORE: {cleaned.get('health_score_display', 'Not Available')}   |   "
            f"POLICY: >= {enforced_threshold:.1f}%   |   "
            f"RISK: {cleaned.get('risk_level', 'UNKNOWN')}"
        ),
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
        fill=True,
        align="C",
    )

    pdf.ln(4)
    pdf.set_text_color(30, 41, 59)
    pdf.set_font("Helvetica", "B", 11)
    pdf.cell(full_w, 7, "1. Audit Metadata", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font("Helvetica", "", 9)
    meta_rows = [
        ("Project Name", cleaned.get("project_name", "Standalone")),
        ("Demo / Lab Data", "Yes" if cleaned.get("is_demo") else "No"),
        ("Target URL", cleaned.get("target_url", "N/A")),
        ("Testing Mode", cleaned.get("mode", "N/A")),
        ("Contract", cleaned.get("contract_name") or "Not supplied"),
        ("Audit Timestamp", cleaned.get("started_at", "N/A")),
        ("Duration", f"{cleaned.get('duration_ms', 0):.1f} ms"),
    ]
    for label, val in meta_rows:
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "B", 9)
        pdf.cell(42, 6, _safe_pdf_text(f"{label}:"), border=0)
        pdf.set_font("Helvetica", "", 9)
        pdf.multi_cell(
            full_w - 42,
            6,
            _safe_pdf_text(val),
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
        )

    pdf.ln(2)
    pdf.set_x(pdf.l_margin)
    pdf.set_font("Helvetica", "B", 11)
    pdf.cell(full_w, 7, "2. Test Summary", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font("Helvetica", "", 9)
    stats = (
        f"Total: {cleaned.get('total_tests', 0)}   |   "
        f"Passed: {cleaned.get('passed_tests', 0)}   |   "
        f"Failed: {cleaned.get('failed_tests', 0)}   |   "
        f"Blocked: {cleaned.get('blocked_tests', 0)}   |   "
        f"Errors: {cleaned.get('error_tests', 0)}   |   "
        f"Not Configured: {cleaned.get('not_configured_tests', 0)}   |   "
        f"Critical Defects: {cleaned.get('critical_defects', 0)}   |   "
        f"Warnings: {cleaned.get('warnings', 0)}"
    )
    pdf.multi_cell(full_w, 6, _safe_pdf_text(stats), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    reasons = cleaned.get("decision_reasons") or []
    if reasons:
        pdf.ln(2)
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "B", 10)
        pdf.cell(full_w, 6, "Release Gate Rules Triggered:", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.set_font("Helvetica", "", 9)
        for reason in reasons:
            pdf.set_x(pdf.l_margin)
            pdf.multi_cell(full_w, 5, _safe_pdf_text(f"- {reason}"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    # Defects section
    results = cleaned.get("results") or []
    defects = [r for r in results if r.get("status") in ("FAIL", "BLOCKED", "ERROR")]

    pdf.ln(4)
    pdf.set_x(pdf.l_margin)
    pdf.set_font("Helvetica", "B", 11)
    pdf.cell(
        full_w,
        7,
        f"3. Detected Defects & Fix Suggestions ({len(defects)})",
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )
    if not defects:
        pdf.set_font("Helvetica", "", 9)
        pdf.cell(
            full_w,
            6,
            "No defects, blocks, or execution errors were recorded in this audit.",
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
        )
    else:
        for idx, d in enumerate(defects, 1):
            pdf.set_x(pdf.l_margin)
            pdf.set_fill_color(248, 250, 252)
            pdf.set_font("Helvetica", "B", 9)
            pdf.multi_cell(
                full_w,
                5.5,
                _safe_pdf_text(
                    f"{idx}. [{d.get('status')}] [{str(d.get('severity', '')).upper()}] "
                    f"{d.get('case_name', '')}"
                ),
                fill=True,
                new_x=XPos.LMARGIN,
                new_y=YPos.NEXT,
            )
            pdf.set_font("Helvetica", "", 8.5)
            pdf.set_x(pdf.l_margin)
            pdf.multi_cell(
                full_w,
                4.8,
                _safe_pdf_text(
                    f"   Endpoint: {d.get('method', '')} {d.get('endpoint', '')}\n"
                    f"   Failure Type: {d.get('failure_type') or (d.get('request_summary') or {}).get('failure_type') or 'api_failure'}\n"
                    f"   Expected: {d.get('expected_result', '')}\n"
                    f"   Actual: {d.get('actual_result', '')}\n"
                    f"   Details: {d.get('error_details', '')}"
                ),
                new_x=XPos.LMARGIN,
                new_y=YPos.NEXT,
            )
            if d.get("business_impact"):
                pdf.set_x(pdf.l_margin)
                pdf.multi_cell(
                    full_w,
                    4.8,
                    _safe_pdf_text(f"   Business Impact: {d['business_impact']}"),
                    new_x=XPos.LMARGIN,
                    new_y=YPos.NEXT,
                )
            if d.get("fix_suggestion"):
                pdf.set_x(pdf.l_margin)
                pdf.multi_cell(
                    full_w,
                    4.8,
                    _safe_pdf_text(f"   Suggested Fix: {d['fix_suggestion']}"),
                    new_x=XPos.LMARGIN,
                    new_y=YPos.NEXT,
                )
            pdf.ln(1.5)

    # All results compact table
    pdf.ln(3)
    pdf.set_x(pdf.l_margin)
    pdf.set_font("Helvetica", "B", 11)
    pdf.cell(full_w, 7, f"4. All Test Results ({len(results)})", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font("Helvetica", "B", 8)
    pdf.set_fill_color(226, 232, 240)
    col_w = [85, 16, 28, 18, 18, full_w - 165]
    pdf.cell(col_w[0], 6, "Test Case", border=1, fill=True)
    pdf.cell(col_w[1], 6, "Method", border=1, fill=True)
    pdf.cell(col_w[2], 6, "Status", border=1, fill=True)
    pdf.cell(col_w[3], 6, "Severity", border=1, fill=True)
    pdf.cell(col_w[4], 6, "HTTP", border=1, fill=True)
    pdf.cell(col_w[5], 6, "Latency", border=1, fill=True, new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    pdf.set_font("Helvetica", "", 7.5)
    for r in results[:150]:
        name = _safe_pdf_text(str(r.get("case_name", ""))[:50])
        lat = f"{r['latency_ms']:.1f}ms" if r.get("latency_ms") is not None else "-"
        code = str(r["status_code"]) if r.get("status_code") is not None else "-"
        pdf.cell(col_w[0], 5.5, name, border=1)
        pdf.cell(col_w[1], 5.5, _safe_pdf_text(r.get("method", "")), border=1)
        pdf.cell(col_w[2], 5.5, _safe_pdf_text(r.get("status", "")), border=1)
        pdf.cell(col_w[3], 5.5, _safe_pdf_text(r.get("severity", "")), border=1)
        pdf.cell(col_w[4], 5.5, code, border=1)
        pdf.cell(col_w[5], 5.5, lat, border=1, new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    if len(results) > 150:
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "I", 7.5)
        pdf.cell(
            full_w,
            5,
            f"Note: Showing first 150 of {len(results)} total results. Export JSON or CSV for the complete dataset.",
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
        )

    pdf.ln(4)
    pdf.set_x(pdf.l_margin)
    pdf.set_font("Helvetica", "I", 8)
    pdf.set_text_color(100, 116, 139)
    pdf.multi_cell(
        full_w,
        4.5,
        "Security Notice: All authentication tokens, passwords, and API keys are automatically redacted from this report. "
        "Latency values represent observed samples during QA testing, not guaranteed production SLA performance.",
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )

    output = pdf.output()
    if isinstance(output, str):
        return output.encode("latin-1")
    return bytes(output)


def persist_report_files(audit_detail: dict[str, Any]) -> dict[str, Path]:
    """Save JSON and CSV reports under REPORTS_DIR and return their paths."""
    settings.ensure_dirs()
    aid = audit_detail.get("id", "run")
    json_path = settings.REPORTS_DIR / f"audit_{aid}.json"
    csv_path = settings.REPORTS_DIR / f"audit_{aid}.csv"
    json_path.write_text(build_json_report(audit_detail), encoding="utf-8")
    csv_path.write_text(build_csv_summary(audit_detail), encoding="utf-8")
    return {"json": json_path, "csv": csv_path}

"""Regression tests for accurate fix suggestions and context-aware business impact."""
from __future__ import annotations

import csv
import io
import json
import re
import zlib

from app.engine.fix_hints import (
    NO_ISSUE_IMPACT,
    generate_business_impact,
    generate_fix_suggestion,
)
from app.services.report_service import (
    build_csv_summary,
    build_json_report,
    build_pdf_report,
)
from mock_api.server import run_defect_lab_simulation


def test_http_status_mismatch_fix_suggestion_is_status_specific() -> None:
    hint = generate_fix_suggestion(
        "contract_schema",
        "FAIL",
        "Unexpected HTTP status code 200 (expected [201]).",
        "/order",
        "POST",
        expected_result="HTTP [201]",
        actual_result="HTTP 200 (12.3 ms)",
        status_code=200,
    )
    assert "HTTP 201" in hint
    assert "HTTP 200" in hint
    assert "POST /order" in hint
    assert "extra fields" not in hint.lower()


def test_extra_field_fix_suggestion_still_targets_extra_fields() -> None:
    hint = generate_fix_suggestion(
        "contract_schema",
        "FAIL",
        "Unexpected extra field at 'items.0': Additional properties are not allowed ('internal_flag' was unexpected)",
        "/menu",
        "GET",
    )
    assert "extra fields" in hint.lower()


def test_auth_failure_business_impact_distinguishes_missing_invalid_vs_valid() -> None:
    missing_impact = generate_business_impact(
        "auth",
        "FAIL",
        "/user",
        "GET",
        error_details="Missing auth credentials were accepted with HTTP 200 instead of 401/403.",
        expected_result="401 or 403 (unauthenticated rejected)",
        actual_result="HTTP 200 (5.0 ms)",
        status_code=200,
        feature_name="Customer profile",
        auth_scenario="missing",
    )
    assert "unauthorized access" in missing_impact.lower()
    assert "without valid credentials" in missing_impact.lower()
    assert "authenticated customers cannot access" not in missing_impact.lower()

    invalid_impact = generate_business_impact(
        "auth",
        "FAIL",
        "/user",
        "GET",
        error_details="Invalid credentials were accepted with HTTP 200 instead of 401/403.",
        expected_result="401 or 403 (invalid credentials rejected)",
        actual_result="HTTP 200 (4.5 ms)",
        status_code=200,
        feature_name="Customer profile",
        auth_scenario="invalid",
    )
    assert "unauthorized access" in invalid_impact.lower()
    assert "authenticated customers cannot access" not in invalid_impact.lower()

    valid_rejected = generate_business_impact(
        "auth",
        "FAIL",
        "/user",
        "GET",
        error_details="Valid credentials were rejected with HTTP 401.",
        expected_result="2xx/3xx (accepted; not 401/403)",
        actual_result="HTTP 401 (3.2 ms)",
        status_code=401,
        feature_name="Customer profile",
        auth_scenario="valid",
    )
    assert "authorized users" in valid_rejected.lower()
    assert "unable to access" in valid_rejected.lower()


def test_clean_simulation_has_no_negative_business_impact() -> None:
    res = run_defect_lab_simulation(variant="clean", max_latency_ms=500.0)
    assert res["risk"]["release_decision"] == "PASS"
    assert res["risk"]["health_score"] == 100.0
    for item in res["results"]:
        if item["status"] == "PASS":
            assert item["business_impact"] == NO_ISSUE_IMPACT
            assert item["fix_suggestion"] == ""


def test_all_defects_simulation_and_all_report_formats_are_accurate() -> None:
    res = run_defect_lab_simulation(variant="all_defects", max_latency_ms=250.0)
    assert res["risk"]["release_decision"] == "BLOCK"
    assert res["lab_summary"]["detected_count"] == 10

    # Check PASS items never carry negative business impact
    for item in res["results"]:
        if item["status"] == "PASS":
            assert item["business_impact"] == NO_ISSUE_IMPACT
        assert "revenue" not in (item.get("business_impact") or "").lower()

    # Check POST /order HTTP 200 vs 201 suggestion
    status_fails = [
        r
        for r in res["results"]
        if r["method"] == "POST"
        and r["endpoint"] == "/order"
        and r["status"] == "FAIL"
        and "Unexpected HTTP status code 200" in r["error_details"]
    ]
    assert len(status_fails) >= 1
    for sf in status_fails:
        assert "HTTP 201" in sf["fix_suggestion"]
        assert "HTTP 200" in sf["fix_suggestion"]
        assert "extra fields" not in sf["fix_suggestion"].lower()
        assert "expected" in sf["business_impact"].lower() or "expecting" in sf["business_impact"].lower()

    # Check GET /user missing/invalid auth impact
    auth_fails = [
        r
        for r in res["results"]
        if r["category"] == "auth"
        and r["endpoint"] == "/user"
        and r["status"] == "FAIL"
    ]
    assert len(auth_fails) == 2
    for af in auth_fails:
        assert "unauthorized access" in af["business_impact"].lower()
        assert "authenticated customers cannot access" not in af["business_impact"].lower()

    # Check consistency across JSON, CSV, and PDF report builders
    detail = {"id": 999, "project_name": "Defect Lab Verification", "is_demo": True, **res["risk"], **res}
    json_data = json.loads(build_json_report(detail))
    assert any("HTTP 201" in r["fix_suggestion"] and "HTTP 200" in r["fix_suggestion"] for r in json_data["results"])
    assert any("unauthorized access" in r["business_impact"].lower() for r in json_data["results"])

    csv_rows = list(csv.DictReader(io.StringIO(build_csv_summary(detail))))
    assert any(row["Status"] == "PASS" and row["Business Impact"] == NO_ISSUE_IMPACT for row in csv_rows)
    assert any("HTTP 201" in row["Fix Suggestion"] and "HTTP 200" in row["Fix Suggestion"] for row in csv_rows)
    assert any("unauthorized access" in row["Business Impact"].lower() for row in csv_rows)

    pdf_bytes = build_pdf_report(detail)
    assert pdf_bytes.startswith(b"%PDF")
    streams = re.findall(rb"stream\r?\n(.*?)\r?\nendstream", pdf_bytes, re.S)
    decoded = "\n".join((zlib.decompress(s) if s[:1] == b"x" else s).decode("latin-1", "replace") for s in streams)
    assert "Return HTTP 201 instead of HTTP 200" in decoded
    assert "unauthorized access" in decoded.lower()
    assert "authenticated customers cannot access" not in decoded.lower()

"""Unified testing orchestrator supporting Contract-Based and Contract-Free modes."""
from __future__ import annotations

import json
import time
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx

from app.engine.auth_tester import build_auth_components, run_auth_checks
from app.engine.contract_diff import compare_openapi_docs
from app.engine.contract_validator import (
    parse_and_validate_openapi,
    validate_manual_fields,
    validate_response_against_schema,
)
from app.engine.edge_case_generator import generate_contract_test_cases
from app.engine.fix_hints import NO_ISSUE_IMPACT, generate_business_impact, generate_fix_suggestion
from app.engine.latency_analyzer import measure_endpoint_latency
from app.engine.request_fixtures import (
    is_destructive_method,
    is_production_environment,
    is_state_changing_method,
)
from app.engine.risk_gate import evaluate_release_gate
from app.engine.url_security import (
    ResponseTooLargeError,
    URLSecurityError,
    safe_request,
)
from app.utils.redaction import (
    collect_secrets_from_auth,
    redact_headers,
    redact_text,
    redact_url,
)


def _lookup_business_feature(
    path: str, business_mappings: dict[str, dict[str, str]] | None
) -> tuple[str, str | None]:
    """Return (feature_name, criticality) without baking static negative sentences into every check."""
    if not business_mappings:
        return "", None
    entry: dict[str, str] | None = None
    if path in business_mappings:
        entry = business_mappings[path]
    else:
        best_key = ""
        for key in business_mappings:
            if path.startswith(key) and len(key) > len(best_key):
                best_key = key
        if best_key:
            entry = business_mappings[best_key]
    if not entry:
        return "", None
    return str(entry.get("feature", "") or "").strip(), entry.get("criticality")


def _lookup_business_impact(
    path: str, business_mappings: dict[str, dict[str, str]] | None
) -> tuple[str, str | None]:
    if not business_mappings:
        return "", None
    if path in business_mappings:
        entry = business_mappings[path]
        feature = entry.get("feature", "")
        desc = entry.get("impact_description", "")
        crit = entry.get("criticality")
        impact = f"{feature}: {desc}".strip(": ") if (feature or desc) else ""
        return impact, crit
    # Prefix match fallback (longest prefix wins)
    best_key = ""
    for key in business_mappings:
        if path.startswith(key) and len(key) > len(best_key):
            best_key = key
    if best_key:
        entry = business_mappings[best_key]
        feature = entry.get("feature", "")
        desc = entry.get("impact_description", "")
        crit = entry.get("criticality")
        impact = f"{feature}: {desc}".strip(": ") if (feature or desc) else ""
        return impact, crit
    return "", None


def _build_url(base_url: str, path: str) -> str:
    if path.startswith("http://") or path.startswith("https://"):
        return path
    return urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))


def _is_json_content_type(content_type: str) -> bool:
    ct = (content_type or "").lower()
    return "application/json" in ct or "+json" in ct


def classify_failure_type(result: dict[str, Any]) -> str:
    """Distinguish API failures, contract mismatches, configuration errors, network errors, and safety blocks."""
    explicit = str(result.get("failure_type") or "").strip().lower()
    if explicit:
        return explicit
    status = str(result.get("status") or "").upper()
    if status in ("PASS", "NOT CONFIGURED"):
        return "none"
    cat = str(result.get("category") or "").lower()
    if status == "ERROR":
        return "network_error"
    if status == "BLOCKED" or cat in ("security", "safety_guard"):
        return "security_block"
    if cat == "configuration_error":
        return "configuration_error"
    if cat == "auth":
        return "auth_failure"
    if cat == "latency":
        return "latency_failure"
    if cat in ("contract_schema", "contract_diff", "boundary", "edge_case"):
        return "contract_mismatch"
    if cat == "contract_free":
        details = str(result.get("error_details") or "").lower()
        if "field" in details or "type" in details or "json" in details or "content-type" in details:
            return "contract_mismatch"
        return "api_failure"
    return "api_failure"


def _tag_failure_types(results: list[dict[str, Any]]) -> None:
    for r in results:
        ft = classify_failure_type(r)
        r["failure_type"] = ft
        if isinstance(r.get("request_summary"), dict):
            r["request_summary"].setdefault("failure_type", ft)


def execute_contract_free_audit(
    requests_list: list[dict[str, Any]],
    *,
    timeout_seconds: float | None = None,
    default_max_latency_ms: float | None = None,
    default_latency_enforcement: str = "mandatory",
    min_health_score: float = 100.0,
    block_on_critical: bool = True,
    allow_http: bool = True,
    environment: str = "Staging",
    allow_destructive: bool = False,
    business_mappings: dict[str, dict[str, str]] | None = None,
    client: httpx.Client | None = None,
    in_process_transport: bool = False,
) -> dict[str, Any]:
    """Execute Contract-Free Mode tests without inventing undocumented schemas."""
    t0 = time.perf_counter()
    results: list[dict[str, Any]] = []
    latency_entries: list[dict[str, Any]] = []

    for item in requests_list:
        name = item.get("name") or "Contract-Free Request"
        url = str(item.get("url") or "").strip()
        method = str(item.get("method") or "GET").upper()
        parsed_path = urlparse(url).path or "/"
        custom_headers = dict(item.get("headers") or {})
        custom_params = dict(item.get("query_params") or {})
        body = item.get("body")
        auth_cfg = item.get("auth") or {}
        secrets = collect_secrets_from_auth(auth_cfg)
        auth_headers, auth_params, auth_type = build_auth_components(auth_cfg)
        merged_headers = {**custom_headers, **auth_headers}
        merged_params = {**custom_params, **auth_params}

        expected_codes = [int(c) for c in (item.get("expected_status_codes") or [])]
        expected_fields = dict(item.get("expected_fields") or {})
        expect_json = bool(item.get("expect_json", True))
        max_latency_ms = item.get("max_latency_ms") or default_max_latency_ms
        latency_samples = int(item.get("latency_samples") or 1)
        latency_enforcement = str(item.get("latency_enforcement") or default_latency_enforcement or "mandatory").lower()
        require_auth_check = bool(item.get("require_auth_check", False))
        mapped_feature, mapped_crit = _lookup_business_feature(parsed_path, business_mappings)
        custom_impact = str(item.get("business_impact") or "").strip()
        criticality = item.get("criticality") or mapped_crit or "medium"
        is_mandatory = bool(item.get("is_mandatory", True))

        state_changing = is_state_changing_method(method)
        destructive = is_destructive_method(method)
        req_summary = {
            "method": method,
            "url": redact_url(url),
            "headers": redact_headers(merged_headers),
            "query_params": {
                k: (
                    "***REDACTED***"
                    if any(frag in k.lower() for frag in ("key", "token", "secret", "password", "auth", "sig"))
                    else v
                )
                for k, v in merged_params.items()
            },
            "auth_type": auth_type,
            "is_state_changing": state_changing,
            "is_destructive": destructive,
        }

        # Safe execution guard for destructive operations (DELETE)
        if destructive and is_production_environment(environment):
            msg = (
                f"Destructive operation {method} {parsed_path} is blocked because the target environment "
                f"is '{environment}' (production). Destructive tests never run automatically against production."
            )
            results.append(
                {
                    "case_name": f"{name} — Production Safety Guard",
                    "category": "safety_guard",
                    "failure_type": "security_block",
                    "endpoint": parsed_path,
                    "method": method,
                    "request_summary": req_summary,
                    "expected_result": "Non-production target for destructive operations",
                    "actual_result": "BLOCKED (PRODUCTION_DESTRUCTIVE_GUARD)",
                    "status": "BLOCKED",
                    "severity": "critical",
                    "is_mandatory": True,
                    "status_code": None,
                    "latency_ms": None,
                    "error_details": msg,
                    "business_impact": generate_business_impact(
                        "safety_guard", "BLOCKED", parsed_path, method, error_details=msg, feature_name=mapped_feature, custom_impact=custom_impact
                    ),
                    "fix_suggestion": generate_fix_suggestion("safety_guard", "BLOCKED", msg, parsed_path, method),
                }
            )
            continue
        if destructive and not allow_destructive and not bool(item.get("allow_destructive", False)):
            msg = (
                f"Destructive operation {method} {parsed_path} requires explicit authorization "
                "(allow_destructive=true) before execution against a non-production environment."
            )
            results.append(
                {
                    "case_name": f"{name} — Destructive Authorization Required",
                    "category": "safety_guard",
                    "failure_type": "security_block",
                    "endpoint": parsed_path,
                    "method": method,
                    "request_summary": req_summary,
                    "expected_result": "Explicit authorization for destructive request",
                    "actual_result": "BLOCKED (DESTRUCTIVE_AUTH_REQUIRED)",
                    "status": "BLOCKED",
                    "severity": "high",
                    "is_mandatory": True,
                    "status_code": None,
                    "latency_ms": None,
                    "error_details": msg,
                    "business_impact": generate_business_impact(
                        "safety_guard", "BLOCKED", parsed_path, method, error_details=msg, feature_name=mapped_feature, custom_impact=custom_impact
                    ),
                    "fix_suggestion": generate_fix_suggestion("safety_guard", "BLOCKED", msg, parsed_path, method),
                }
            )
            continue

        try:
            resp = safe_request(
                method,
                url,
                headers=merged_headers,
                params=merged_params,
                json_body=body if isinstance(body, (dict, list)) else None,
                data=body if isinstance(body, str) else None,
                timeout_seconds=timeout_seconds,
                allow_http=allow_http,
                client=client,
                in_process_transport=in_process_transport,
            )
        except URLSecurityError as exc:
            msg = redact_text(exc.reason, secrets)
            results.append(
                {
                    "case_name": f"{name} — Reachability & Security Check",
                    "category": "security",
                    "endpoint": parsed_path,
                    "method": method,
                    "request_summary": req_summary,
                    "expected_result": "URL complies with security policy",
                    "actual_result": f"BLOCKED ({exc.code})",
                    "status": "BLOCKED",
                    "severity": "critical",
                    "is_mandatory": True,
                    "status_code": None,
                    "latency_ms": None,
                    "error_details": msg,
                    "business_impact": generate_business_impact(
                        "security",
                        "BLOCKED",
                        parsed_path,
                        method,
                        error_details=msg,
                        actual_result=f"BLOCKED ({exc.code})",
                        feature_name=mapped_feature,
                        custom_impact=custom_impact,
                    ),
                    "fix_suggestion": generate_fix_suggestion("security", "BLOCKED", msg, parsed_path, method),
                }
            )
            continue
        except (httpx.HTTPError, ResponseTooLargeError) as exc:
            msg = redact_text(str(exc), secrets)
            actual_str = f"ERROR ({type(exc).__name__})"
            results.append(
                {
                    "case_name": f"{name} — Reachability Check",
                    "category": "contract_free",
                    "endpoint": parsed_path,
                    "method": method,
                    "request_summary": req_summary,
                    "expected_result": "API reachable without connection/timeout error",
                    "actual_result": actual_str,
                    "status": "ERROR",
                    "severity": "critical" if criticality == "critical" else "high",
                    "is_mandatory": is_mandatory,
                    "status_code": None,
                    "latency_ms": None,
                    "error_details": msg,
                    "business_impact": generate_business_impact(
                        "contract_free",
                        "ERROR",
                        parsed_path,
                        method,
                        error_details=msg,
                        actual_result=actual_str,
                        feature_name=mapped_feature,
                        custom_impact=custom_impact,
                    ),
                    "fix_suggestion": generate_fix_suggestion("contract_free", "ERROR", msg, parsed_path, method),
                }
            )
            continue

        # 1. HTTP status check
        if expected_codes:
            status_ok = resp.status_code in expected_codes
            expected_desc = f"HTTP status in {expected_codes}"
            status_val = "PASS" if status_ok else "FAIL"
            sev = "info" if status_ok else ("critical" if criticality == "critical" or resp.status_code >= 500 else "high")
            err = "" if status_ok else f"Expected HTTP status in {expected_codes} but received HTTP {resp.status_code}."
        else:
            status_ok = 200 <= resp.status_code < 400
            expected_desc = "Reachable 2xx/3xx HTTP response (no explicit status list configured)"
            status_val = "PASS" if status_ok else "FAIL"
            sev = "info" if status_ok else ("critical" if resp.status_code >= 500 else "high")
            err = "" if status_ok else f"Received HTTP {resp.status_code} response."

        actual_str = f"HTTP {resp.status_code} ({resp.latency_ms:.1f} ms) | {resp.content_type or 'no content-type'}"
        results.append(
            {
                "case_name": f"{name} — Reachability & HTTP Status",
                "category": "contract_free",
                "endpoint": parsed_path,
                "method": method,
                "request_summary": req_summary,
                "expected_result": expected_desc,
                "actual_result": actual_str,
                "status": status_val,
                "severity": sev,
                "is_mandatory": is_mandatory,
                "status_code": resp.status_code,
                "latency_ms": resp.latency_ms,
                "error_details": redact_text(err, secrets),
                "business_impact": generate_business_impact(
                    "contract_free",
                    status_val,
                    parsed_path,
                    method,
                    error_details=err,
                    expected_result=expected_desc,
                    actual_result=actual_str,
                    status_code=resp.status_code,
                    feature_name=mapped_feature,
                    custom_impact=custom_impact,
                ),
                "fix_suggestion": generate_fix_suggestion(
                    "contract_free",
                    status_val,
                    err,
                    parsed_path,
                    method,
                    expected_result=expected_desc,
                    actual_result=actual_str,
                    status_code=resp.status_code,
                ),
            }
        )

        # 2. Content-Type & JSON validity check
        parsed_json: Any = None
        is_valid_json = False
        if expect_json:
            try:
                parsed_json = json.loads(resp.text) if resp.text.strip() else None
                is_valid_json = resp.text.strip() != ""
            except ValueError as exc:
                is_valid_json = False
                json_err = f"Expected valid JSON response, but JSON parsing failed: {exc}"
            else:
                json_err = "" if is_valid_json else "Expected JSON response body, but response body was empty."

            ct_ok = _is_json_content_type(resp.content_type)
            json_status = "PASS" if (is_valid_json and ct_ok) else "FAIL"
            if is_valid_json and not ct_ok:
                json_err = f"Response body is valid JSON, but Content-Type is '{resp.content_type}' (expected application/json)."
            json_expected = "Valid JSON with application/json Content-Type"
            json_actual = f"Content-Type: {resp.content_type or 'missing'} | Valid JSON: {is_valid_json}"
            results.append(
                {
                    "case_name": f"{name} — Content-Type & JSON Validity",
                    "category": "contract_free",
                    "endpoint": parsed_path,
                    "method": method,
                    "request_summary": req_summary,
                    "expected_result": json_expected,
                    "actual_result": json_actual,
                    "status": json_status,
                    "severity": "info" if json_status == "PASS" else ("high" if not is_valid_json else "medium"),
                    "is_mandatory": is_mandatory and not is_valid_json,
                    "status_code": resp.status_code,
                    "latency_ms": resp.latency_ms,
                    "error_details": redact_text(json_err, secrets),
                    "business_impact": generate_business_impact(
                        "contract_free",
                        json_status,
                        parsed_path,
                        method,
                        error_details=json_err,
                        expected_result=json_expected,
                        actual_result=json_actual,
                        status_code=resp.status_code,
                        feature_name=mapped_feature,
                        custom_impact=custom_impact,
                    ),
                    "fix_suggestion": generate_fix_suggestion("contract_free", json_status, json_err, parsed_path, method),
                }
            )
        else:
            results.append(
                {
                    "case_name": f"{name} — JSON Format Check",
                    "category": "contract_free",
                    "endpoint": parsed_path,
                    "method": method,
                    "request_summary": req_summary,
                    "expected_result": "Not requested",
                    "actual_result": f"NOT CONFIGURED (Content-Type: {resp.content_type or 'unknown'})",
                    "status": "NOT CONFIGURED",
                    "severity": "info",
                    "is_mandatory": False,
                    "status_code": resp.status_code,
                    "latency_ms": resp.latency_ms,
                    "error_details": "JSON expectation disabled for this request.",
                    "business_impact": "",
                    "fix_suggestion": "",
                }
            )

        # 3. Schema / expected response fields check (honestly NOT CONFIGURED if absent)
        if not expected_fields:
            results.append(
                {
                    "case_name": f"{name} — Schema Validation",
                    "category": "contract_free",
                    "endpoint": parsed_path,
                    "method": method,
                    "request_summary": req_summary,
                    "expected_result": "Expected response fields/schema",
                    "actual_result": "NOT CONFIGURED (no contract or expected fields supplied)",
                    "status": "NOT CONFIGURED",
                    "severity": "info",
                    "is_mandatory": False,
                    "status_code": resp.status_code,
                    "latency_ms": None,
                    "error_details": (
                        "Contract-Free Mode: No OpenAPI schema or manual expected response fields were configured. "
                        "A missing contract is NOT treated as a security defect or release blocker."
                    ),
                    "business_impact": "",
                    "fix_suggestion": "",
                }
            )
        elif not is_valid_json:
            err_msg = "Cannot validate expected response fields because the response body is not valid JSON."
            results.append(
                {
                    "case_name": f"{name} — Expected Response Fields",
                    "category": "contract_free",
                    "endpoint": parsed_path,
                    "method": method,
                    "request_summary": req_summary,
                    "expected_result": f"Fields: {expected_fields}",
                    "actual_result": "FAIL (response is not valid JSON)",
                    "status": "FAIL",
                    "severity": "critical",
                    "is_mandatory": is_mandatory,
                    "status_code": resp.status_code,
                    "latency_ms": resp.latency_ms,
                    "error_details": err_msg,
                    "business_impact": generate_business_impact(
                        "contract_free",
                        "FAIL",
                        parsed_path,
                        method,
                        error_details="invalid json",
                        expected_result=f"Fields: {expected_fields}",
                        actual_result="FAIL (response is not valid JSON)",
                        status_code=resp.status_code,
                        feature_name=mapped_feature,
                        custom_impact=custom_impact,
                    ),
                    "fix_suggestion": generate_fix_suggestion("contract_free", "FAIL", "invalid json", parsed_path, method),
                }
            )
        else:
            field_issues = validate_manual_fields(parsed_json, expected_fields)
            if not field_issues:
                results.append(
                    {
                        "case_name": f"{name} — Expected Response Fields",
                        "category": "contract_free",
                        "endpoint": parsed_path,
                        "method": method,
                        "request_summary": req_summary,
                        "expected_result": f"Fields & types match: {expected_fields}",
                        "actual_result": f"All {len(expected_fields)} configured field expectation(s) matched",
                        "status": "PASS",
                        "severity": "info",
                        "is_mandatory": is_mandatory,
                        "status_code": resp.status_code,
                        "latency_ms": resp.latency_ms,
                        "error_details": "",
                        "business_impact": NO_ISSUE_IMPACT,
                        "fix_suggestion": "",
                    }
                )
            else:
                for issue in field_issues:
                    exp_field = f"Field '{issue['path']}' matches type '{expected_fields.get(issue['path'], '')}'"
                    results.append(
                        {
                            "case_name": f"{name} — Field Check '{issue['path']}'",
                            "category": "contract_free",
                            "endpoint": parsed_path,
                            "method": method,
                            "request_summary": req_summary,
                            "expected_result": exp_field,
                            "actual_result": "FAIL",
                            "status": "FAIL",
                            "severity": issue["severity"],
                            "is_mandatory": is_mandatory,
                            "status_code": resp.status_code,
                            "latency_ms": resp.latency_ms,
                            "error_details": redact_text(issue["message"], secrets),
                            "business_impact": generate_business_impact(
                                "contract_free",
                                "FAIL",
                                parsed_path,
                                method,
                                error_details=issue["message"],
                                expected_result=exp_field,
                                actual_result="FAIL",
                                status_code=resp.status_code,
                                feature_name=mapped_feature,
                                custom_impact=custom_impact,
                            ),
                            "fix_suggestion": generate_fix_suggestion(
                                "contract_free", "FAIL", issue["message"], parsed_path, method
                            ),
                        }
                    )

        # 4. Latency check (samples > 1 OR threshold configured)
        if latency_samples > 1 or max_latency_ms is not None:
            l_stats, l_res = measure_endpoint_latency(
                method=method,
                url=url,
                endpoint=parsed_path,
                headers=merged_headers,
                params=merged_params,
                json_body=body if isinstance(body, (dict, list)) else None,
                data=body if isinstance(body, str) else None,
                samples=latency_samples,
                max_latency_ms=max_latency_ms,
                latency_enforcement=latency_enforcement,
                timeout_seconds=timeout_seconds,
                allow_http=allow_http,
                business_impact=custom_impact,
                feature_name=mapped_feature,
                secrets=secrets,
                client=client,
                in_process_transport=in_process_transport,
            )
            latency_entries.append(l_stats)
            results.append(l_res)
        else:
            latency_entries.append(
                {
                    "endpoint": parsed_path,
                    "method": method,
                    "requested_samples": 1,
                    "collected_samples": 1,
                    "samples_ms": [resp.latency_ms],
                    "avg_ms": resp.latency_ms,
                    "min_ms": resp.latency_ms,
                    "max_ms": resp.latency_ms,
                    "observed_p95_ms": resp.latency_ms,
                    "success_count": 1 if status_ok else 0,
                    "failure_count": 0 if status_ok else 1,
                    "threshold_ms": None,
                    "note": "Single request observed latency (no threshold configured).",
                }
            )

        # 5. Optional authentication enforcement check (only when user marks endpoint protected)
        if require_auth_check:
            auth_res = run_auth_checks(
                method=method,
                url=url,
                endpoint=parsed_path,
                base_headers=custom_headers,
                base_params=custom_params,
                json_body=body if isinstance(body, (dict, list)) else None,
                data=body if isinstance(body, str) else None,
                auth_config=auth_cfg,
                timeout_seconds=timeout_seconds,
                allow_http=allow_http,
                business_impact=custom_impact,
                feature_name=mapped_feature,
                client=client,
                in_process_transport=in_process_transport,
            )
            results.extend(auth_res)

    _tag_failure_types(results)
    risk = evaluate_release_gate(
        results,
        min_health_score=min_health_score,
        block_on_critical=block_on_critical,
    )
    duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "mode": "contract_free",
        "risk": risk.to_dict(),
        "results": results,
        "latency_summary": {
            "endpoints": latency_entries,
            "note": "Observed latency only; not a load test or guaranteed SLA.",
        },
        "diff_summary": None,
        "duration_ms": duration_ms,
    }


def execute_contract_based_audit(
    target_url: str,
    contract_content: str,
    *,
    contract_format: str = "auto",
    baseline_contract_content: str | None = None,
    auth_config: dict[str, Any] | None = None,
    test_auth_enforcement: bool = False,
    run_edge_cases: bool = True,
    latency_samples: int = 2,
    max_latency_ms: float | None = None,
    latency_enforcement: str = "mandatory",
    timeout_seconds: float | None = None,
    min_health_score: float = 100.0,
    block_on_critical: bool = True,
    allow_http: bool = True,
    strict_additional_properties: bool = True,
    business_mappings: dict[str, dict[str, str]] | None = None,
    selected_case_ids: list[str] | None = None,
    fixtures: dict[str, dict[str, Any]] | None = None,
    environment: str = "Staging",
    allow_destructive: bool = False,
    mode_label: str = "contract_based",
    client: httpx.Client | None = None,
    in_process_transport: bool = False,
) -> dict[str, Any]:
    """Execute Contract-Based Mode audit against a live staging API (or controlled lab ASGI app)."""
    t0 = time.perf_counter()
    doc, detected_fmt, contract_summary = parse_and_validate_openapi(
        contract_content, preferred_format=contract_format
    )

    secrets = collect_secrets_from_auth(auth_config)
    auth_headers, auth_params, auth_type = build_auth_components(auth_config)
    results: list[dict[str, Any]] = []
    latency_entries: list[dict[str, Any]] = []
    diff_summary: dict[str, Any] | None = None
    diff_breaking_count = 0

    # Optional V1 vs V2 semantic diff
    if baseline_contract_content:
        v1_doc, _, _ = parse_and_validate_openapi(baseline_contract_content, preferred_format="auto")
        diff_summary = compare_openapi_docs(v1_doc, doc)
        diff_breaking_count = diff_summary["breaking_count"]
        for ch in diff_summary["breaking_changes"]:
            ch_feature = _lookup_business_feature(ch["endpoint"], business_mappings)[0]
            results.append(
                {
                    "case_name": f"Contract Diff — {ch['change_type']} ({ch['method']} {ch['endpoint']})",
                    "category": "contract_diff",
                    "endpoint": ch["endpoint"],
                    "method": ch["method"],
                    "request_summary": {"field": ch["field"], "version_compare": "V1 -> V2"},
                    "expected_result": "Backward-compatible contract change",
                    "actual_result": f"BREAKING ({ch['severity'].upper()})",
                    "status": "FAIL",
                    "severity": ch["severity"],
                    "is_mandatory": True,
                    "status_code": None,
                    "latency_ms": None,
                    "error_details": ch["description"],
                    "business_impact": generate_business_impact(
                        "contract_diff",
                        "FAIL",
                        ch["endpoint"],
                        ch["method"],
                        error_details=ch["description"],
                        expected_result="Backward-compatible contract change",
                        actual_result=f"BREAKING ({ch['severity'].upper()})",
                        feature_name=ch_feature,
                    ),
                    "fix_suggestion": generate_fix_suggestion(
                        "contract_diff", "FAIL", ch["description"], ch["endpoint"], ch["method"]
                    ),
                }
            )

    # Generate test cases (with optional user-supplied request fixtures)
    cases = generate_contract_test_cases(
        doc,
        include_edge_cases=run_edge_cases,
        fixtures=fixtures,
    )
    if selected_case_ids:
        selected_set = set(selected_case_ids)
        cases = [c for c in cases if c["case_id"] in selected_set]

    tested_latency_keys: set[tuple[str, str]] = set()
    tested_auth_keys: set[tuple[str, str]] = set()

    for case in cases:
        method = case["method"]
        path = case["path"]
        raw_path = case.get("raw_path", path)
        full_url = _build_url(target_url, path)
        case_headers = dict(case.get("headers") or {})
        query_params = {**(case.get("query_params") or {}), **auth_params}
        headers = {**case_headers, **auth_headers}
        body = case.get("body")
        expected_codes = case["expected_status_codes"]
        expect_rejection = case["expect_rejection"]
        resp_schema = case.get("response_schema")
        openapi_version = str(case.get("openapi_version") or "3.0.3")
        state_changing = bool(case.get("is_state_changing", is_state_changing_method(method)))
        destructive = bool(case.get("is_destructive", is_destructive_method(method)))
        mapped_feature, mapped_crit = _lookup_business_feature(raw_path, business_mappings)
        req_summary = {
            "case_id": case["case_id"],
            "method": method,
            "url": redact_url(full_url),
            "headers": redact_headers(headers),
            "query_params": {
                k: (
                    "***REDACTED***"
                    if any(frag in k.lower() for frag in ("key", "token", "secret", "password", "auth", "sig"))
                    else v
                )
                for k, v in query_params.items()
            },
            "auth_type": auth_type,
            "is_state_changing": state_changing,
            "is_destructive": destructive,
            "fixture_used": bool(case.get("fixture_used", False)),
        }

        # Pre-flight configuration errors (invalid fixture or missing required fixture data) — do NOT send request
        if case.get("category") == "configuration_error":
            err_msg = str(case.get("config_error") or "Missing or invalid request fixture configuration.")
            results.append(
                {
                    "case_name": case["name"],
                    "category": "configuration_error",
                    "failure_type": "configuration_error",
                    "endpoint": raw_path,
                    "method": method,
                    "request_summary": req_summary,
                    "expected_result": "Valid request fixture or explicit OpenAPI example/default/enum",
                    "actual_result": "CONFIGURATION ERROR (request not sent)",
                    "status": "FAIL",
                    "severity": case.get("severity", "high"),
                    "is_mandatory": True,
                    "status_code": None,
                    "latency_ms": None,
                    "error_details": err_msg,
                    "business_impact": generate_business_impact(
                        "configuration_error",
                        "FAIL",
                        raw_path,
                        method,
                        error_details=err_msg,
                        feature_name=mapped_feature,
                    ),
                    "fix_suggestion": generate_fix_suggestion(
                        "configuration_error", "FAIL", err_msg, raw_path, method
                    ),
                }
            )
            continue

        # Safe execution guards for destructive operations (DELETE)
        if destructive and is_production_environment(environment):
            msg = (
                f"Destructive operation {method} {raw_path} is blocked because the target environment "
                f"is '{environment}' (production). Destructive tests never run automatically against production."
            )
            results.append(
                {
                    "case_name": f"{case['name']} — Production Safety Guard",
                    "category": "safety_guard",
                    "failure_type": "security_block",
                    "endpoint": raw_path,
                    "method": method,
                    "request_summary": req_summary,
                    "expected_result": "Non-production target for destructive operations",
                    "actual_result": "BLOCKED (PRODUCTION_DESTRUCTIVE_GUARD)",
                    "status": "BLOCKED",
                    "severity": "critical",
                    "is_mandatory": True,
                    "status_code": None,
                    "latency_ms": None,
                    "error_details": msg,
                    "business_impact": generate_business_impact(
                        "safety_guard", "BLOCKED", raw_path, method, error_details=msg, feature_name=mapped_feature
                    ),
                    "fix_suggestion": generate_fix_suggestion("safety_guard", "BLOCKED", msg, raw_path, method),
                }
            )
            continue

        if destructive and not allow_destructive:
            msg = (
                f"Destructive operation {method} {raw_path} requires explicit authorization "
                "(allow_destructive=true) before execution against a non-production environment."
            )
            results.append(
                {
                    "case_name": f"{case['name']} — Destructive Authorization Required",
                    "category": "safety_guard",
                    "failure_type": "security_block",
                    "endpoint": raw_path,
                    "method": method,
                    "request_summary": req_summary,
                    "expected_result": "Explicit authorization for destructive request",
                    "actual_result": "BLOCKED (DESTRUCTIVE_AUTH_REQUIRED)",
                    "status": "BLOCKED",
                    "severity": "high",
                    "is_mandatory": True,
                    "status_code": None,
                    "latency_ms": None,
                    "error_details": msg,
                    "business_impact": generate_business_impact(
                        "safety_guard", "BLOCKED", raw_path, method, error_details=msg, feature_name=mapped_feature
                    ),
                    "fix_suggestion": generate_fix_suggestion("safety_guard", "BLOCKED", msg, raw_path, method),
                }
            )
            continue

        try:
            resp = safe_request(
                method,
                full_url,
                headers=headers,
                params=query_params,
                json_body=body,
                timeout_seconds=timeout_seconds,
                allow_http=allow_http,
                client=client,
                in_process_transport=in_process_transport,
            )
        except URLSecurityError as exc:
            msg = redact_text(exc.reason, secrets)
            results.append(
                {
                    "case_name": case["name"],
                    "category": "security",
                    "endpoint": raw_path,
                    "method": method,
                    "request_summary": req_summary,
                    "expected_result": "URL complies with security policy",
                    "actual_result": f"BLOCKED ({exc.code})",
                    "status": "BLOCKED",
                    "severity": "critical",
                    "is_mandatory": True,
                    "status_code": None,
                    "latency_ms": None,
                    "error_details": msg,
                    "business_impact": generate_business_impact(
                        "security",
                        "BLOCKED",
                        raw_path,
                        method,
                        error_details=msg,
                        actual_result=f"BLOCKED ({exc.code})",
                        feature_name=mapped_feature,
                    ),
                    "fix_suggestion": generate_fix_suggestion("security", "BLOCKED", msg, raw_path, method),
                }
            )
            # If the base host itself is blocked, stop hammering remaining endpoints
            if exc.code in ("BLOCKED_HOSTNAME", "LOOPBACK_BLOCKED", "PRIVATE_IP_BLOCKED", "CLOUD_METADATA_BLOCKED", "LINK_LOCAL_BLOCKED", "INVALID_SCHEME"):
                break
            continue
        except (httpx.HTTPError, ResponseTooLargeError) as exc:
            msg = redact_text(str(exc), secrets)
            actual_str = f"ERROR ({type(exc).__name__})"
            results.append(
                {
                    "case_name": case["name"],
                    "category": case["category"],
                    "endpoint": raw_path,
                    "method": method,
                    "request_summary": req_summary,
                    "expected_result": f"HTTP {expected_codes}",
                    "actual_result": actual_str,
                    "status": "ERROR",
                    "severity": "critical" if mapped_crit == "critical" else "high",
                    "is_mandatory": case["is_mandatory"],
                    "status_code": None,
                    "latency_ms": None,
                    "error_details": msg,
                    "business_impact": generate_business_impact(
                        case["category"],
                        "ERROR",
                        raw_path,
                        method,
                        error_details=msg,
                        expected_result=f"HTTP {expected_codes}",
                        actual_result=actual_str,
                        feature_name=mapped_feature,
                    ),
                    "fix_suggestion": generate_fix_suggestion(case["category"], "ERROR", msg, raw_path, method),
                }
            )
            continue

        # Evaluate HTTP status code
        status_matched = resp.status_code in expected_codes
        if not status_matched:
            if expect_rejection:
                err = (
                    f"Invalid input was accepted with HTTP {resp.status_code} "
                    f"(expected rejection HTTP {expected_codes})."
                )
            else:
                err = (
                    f"Unexpected HTTP status code {resp.status_code} "
                    f"(expected {expected_codes})."
                )
            sev = case["severity"]
            if mapped_crit == "critical" and sev in ("high", "critical"):
                sev = "critical"
            exp_str = f"HTTP {expected_codes}"
            act_str = f"HTTP {resp.status_code} ({resp.latency_ms:.1f} ms)"
            results.append(
                {
                    "case_name": case["name"],
                    "category": case["category"],
                    "endpoint": raw_path,
                    "method": method,
                    "request_summary": req_summary,
                    "expected_result": exp_str,
                    "actual_result": act_str,
                    "status": "FAIL",
                    "severity": sev,
                    "is_mandatory": case["is_mandatory"],
                    "status_code": resp.status_code,
                    "latency_ms": resp.latency_ms,
                    "error_details": redact_text(err, secrets),
                    "business_impact": generate_business_impact(
                        case["category"],
                        "FAIL",
                        raw_path,
                        method,
                        error_details=err,
                        expected_result=exp_str,
                        actual_result=act_str,
                        status_code=resp.status_code,
                        feature_name=mapped_feature,
                    ),
                    "fix_suggestion": generate_fix_suggestion(
                        case["category"],
                        "FAIL",
                        err,
                        raw_path,
                        method,
                        expected_result=exp_str,
                        actual_result=act_str,
                        status_code=resp.status_code,
                    ),
                }
            )
            # Still validate response schema if a 2xx body was returned for a positive test
            if not (resp_schema and not expect_rejection and 200 <= resp.status_code < 300):
                continue

        # If positive test case with response schema -> validate JSON schema
        if resp_schema and not expect_rejection:
            try:
                parsed_body = json.loads(resp.text)
            except ValueError as exc:
                err = f"Expected JSON response matching OpenAPI schema, got invalid JSON: {exc}"
                results.append(
                    {
                        "case_name": f"{case['name']} — JSON Parse",
                        "category": "contract_schema",
                        "endpoint": raw_path,
                        "method": method,
                        "request_summary": req_summary,
                        "expected_result": "Valid JSON matching response schema",
                        "actual_result": f"Invalid JSON (HTTP {resp.status_code})",
                        "status": "FAIL",
                        "severity": "critical",
                        "is_mandatory": True,
                        "status_code": resp.status_code,
                        "latency_ms": resp.latency_ms,
                        "error_details": err,
                        "business_impact": generate_business_impact(
                            "contract_schema",
                            "FAIL",
                            raw_path,
                            method,
                            error_details=err,
                            expected_result="Valid JSON matching response schema",
                            actual_result=f"Invalid JSON (HTTP {resp.status_code})",
                            status_code=resp.status_code,
                            feature_name=mapped_feature,
                        ),
                        "fix_suggestion": generate_fix_suggestion("contract_schema", "FAIL", err, raw_path, method),
                    }
                )
            else:
                schema_issues = validate_response_against_schema(
                    parsed_body,
                    resp_schema,
                    strict_additional_properties=strict_additional_properties,
                    openapi_version=openapi_version,
                )
                if not schema_issues and status_matched:
                    results.append(
                        {
                            "case_name": case["name"],
                            "category": "contract_schema",
                            "endpoint": raw_path,
                            "method": method,
                            "request_summary": req_summary,
                            "expected_result": f"HTTP {expected_codes} & valid response schema",
                            "actual_result": f"HTTP {resp.status_code} ({resp.latency_ms:.1f} ms) — Schema matched",
                            "status": "PASS",
                            "severity": "info",
                            "is_mandatory": True,
                            "status_code": resp.status_code,
                            "latency_ms": resp.latency_ms,
                            "error_details": "",
                            "business_impact": NO_ISSUE_IMPACT,
                            "fix_suggestion": "",
                        }
                    )
                elif schema_issues:
                    for issue in schema_issues:
                        results.append(
                            {
                                "case_name": f"{method} {raw_path} — {issue['issue_type']} ({issue['path']})",
                                "category": "contract_schema",
                                "endpoint": raw_path,
                                "method": method,
                                "request_summary": req_summary,
                                "expected_result": "Response strictly matches OpenAPI schema",
                                "actual_result": f"HTTP {resp.status_code} — Schema defect",
                                "status": "FAIL",
                                "severity": issue["severity"],
                                "is_mandatory": True if issue["severity"] == "critical" else False,
                                "status_code": resp.status_code,
                                "latency_ms": resp.latency_ms,
                                "error_details": issue["message"],
                                "business_impact": generate_business_impact(
                                    "contract_schema",
                                    "FAIL",
                                    raw_path,
                                    method,
                                    error_details=issue["message"],
                                    expected_result="Response strictly matches OpenAPI schema",
                                    actual_result=f"HTTP {resp.status_code} — Schema defect",
                                    status_code=resp.status_code,
                                    feature_name=mapped_feature,
                                ),
                                "fix_suggestion": generate_fix_suggestion(
                                    "contract_schema", "FAIL", issue["message"], raw_path, method
                                ),
                            }
                        )
        elif status_matched:
            results.append(
                {
                    "case_name": case["name"],
                    "category": case["category"],
                    "endpoint": raw_path,
                    "method": method,
                    "request_summary": req_summary,
                    "expected_result": f"HTTP {expected_codes}",
                    "actual_result": f"HTTP {resp.status_code} ({resp.latency_ms:.1f} ms)",
                    "status": "PASS",
                    "severity": "info",
                    "is_mandatory": case["is_mandatory"],
                    "status_code": resp.status_code,
                    "latency_ms": resp.latency_ms,
                    "error_details": "",
                    "business_impact": NO_ISSUE_IMPACT,
                    "fix_suggestion": "",
                }
            )

        # Once per unique positive operation: run latency + optional auth enforcement
        op_key = (method, raw_path)
        if case["category"] == "contract_schema" and op_key not in tested_latency_keys:
            tested_latency_keys.add(op_key)
            if latency_samples > 1 or max_latency_ms is not None:
                l_stats, l_res = measure_endpoint_latency(
                    method=method,
                    url=full_url,
                    endpoint=raw_path,
                    headers=headers,
                    params=query_params,
                    json_body=body,
                    samples=latency_samples,
                    max_latency_ms=max_latency_ms,
                    latency_enforcement=latency_enforcement,
                    timeout_seconds=timeout_seconds,
                    allow_http=allow_http,
                    feature_name=mapped_feature,
                    secrets=secrets,
                    client=client,
                    in_process_transport=in_process_transport,
                )
                latency_entries.append(l_stats)
                results.append(l_res)

        if (
            case["category"] == "contract_schema"
            and (test_auth_enforcement or case.get("requires_auth"))
            and op_key not in tested_auth_keys
        ):
            if case.get("requires_auth"):
                tested_auth_keys.add(op_key)
                auth_res = run_auth_checks(
                    method=method,
                    url=full_url,
                    endpoint=raw_path,
                    base_headers=case_headers,
                    base_params=case.get("query_params") or {},
                    json_body=body,
                    auth_config=auth_config,
                    timeout_seconds=timeout_seconds,
                    allow_http=allow_http,
                    feature_name=mapped_feature,
                    client=client,
                    in_process_transport=in_process_transport,
                )
                results.extend(auth_res)

    _tag_failure_types(results)
    risk = evaluate_release_gate(
        results,
        min_health_score=min_health_score,
        block_on_critical=block_on_critical,
        diff_breaking_count=diff_breaking_count,
    )
    duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "mode": mode_label,
        "contract_format": detected_fmt,
        "contract_summary": contract_summary,
        "risk": risk.to_dict(),
        "results": results,
        "latency_summary": {
            "endpoints": latency_entries,
            "note": "Observed latency only; not a load test or guaranteed SLA.",
        },
        "diff_summary": diff_summary,
        "duration_ms": duration_ms,
    }

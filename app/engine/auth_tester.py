"""Authentication requirement tester (valid, missing, and invalid credentials)."""
from __future__ import annotations

import base64
from typing import Any

import httpx

from app.engine.fix_hints import generate_business_impact, generate_fix_suggestion
from app.engine.url_security import ResponseTooLargeError, URLSecurityError, safe_request
from app.utils.redaction import collect_secrets_from_auth, redact_headers, redact_text, redact_url


def build_auth_components(
    auth_config: dict[str, Any] | None,
) -> tuple[dict[str, str], dict[str, str], str]:
    """Return (headers, query_params, auth_type) for a given auth configuration."""
    if not auth_config:
        return {}, {}, "none"
    atype = str(auth_config.get("type", "none")).lower()
    if atype == "bearer":
        token = str(auth_config.get("token") or "")
        if token:
            return {"Authorization": f"Bearer {token}"}, {}, "bearer"
        return {}, {}, "bearer"
    if atype == "basic":
        user = str(auth_config.get("username") or "")
        pwd = str(auth_config.get("password") or "")
        encoded = base64.b64encode(f"{user}:{pwd}".encode("utf-8")).decode("ascii")
        return {"Authorization": f"Basic {encoded}"}, {}, "basic"
    if atype == "api_key":
        key_name = str(auth_config.get("api_key_name") or "X-API-Key")
        key_val = str(auth_config.get("api_key_value") or auth_config.get("api_key") or "")
        key_in = str(auth_config.get("api_key_in") or "header").lower()
        if key_in == "query":
            return {}, {key_name: key_val} if key_val else {}, "api_key"
        return ({key_name: key_val} if key_val else {}), {}, "api_key"
    return {}, {}, "none"


def _build_invalid_auth_components(
    auth_config: dict[str, Any] | None,
) -> tuple[dict[str, str], dict[str, str]]:
    if not auth_config:
        return {"Authorization": "Bearer invalid-token-qa-check"}, {}
    atype = str(auth_config.get("type", "none")).lower()
    override = auth_config.get("invalid_token_override")
    if atype == "basic":
        bad = base64.b64encode(b"invalid_qa_user:wrong_qa_password").decode("ascii")
        return {"Authorization": f"Basic {bad}"}, {}
    if atype == "api_key":
        key_name = str(auth_config.get("api_key_name") or "X-API-Key")
        key_in = str(auth_config.get("api_key_in") or "header").lower()
        bad_val = str(override or "invalid-api-key-qa-check")
        if key_in == "query":
            return {}, {key_name: bad_val}
        return {key_name: bad_val}, {}
    return {"Authorization": f"Bearer {override or 'invalid-token-qa-check'}"}, {}


def run_auth_checks(
    *,
    method: str,
    url: str,
    endpoint: str,
    base_headers: dict[str, str] | None = None,
    base_params: dict[str, Any] | None = None,
    json_body: Any = None,
    data: Any = None,
    auth_config: dict[str, Any] | None = None,
    timeout_seconds: float | None = None,
    allow_http: bool = True,
    business_impact: str = "",
    feature_name: str = "",
    client: httpx.Client | None = None,
    in_process_transport: bool = False,
) -> list[dict[str, Any]]:
    """Run valid, missing, and invalid credential checks for a configured protected endpoint."""
    secrets = collect_secrets_from_auth(auth_config)
    valid_auth_headers, valid_auth_params, auth_type = build_auth_components(auth_config)
    has_valid_credentials = bool(valid_auth_headers or valid_auth_params)
    if not has_valid_credentials:
        # Missing optional auth configuration must NOT cause false failures.
        return [
            {
                "case_name": f"{method.upper()} {endpoint} — Auth Enforcement Check",
                "category": "auth",
                "endpoint": endpoint,
                "method": method.upper(),
                "request_summary": {
                    "method": method.upper(),
                    "url": redact_url(url),
                    "auth_type": auth_type,
                },
                "expected_result": "Authentication credentials configured for protected endpoint testing",
                "actual_result": "NOT CONFIGURED (no valid credentials supplied)",
                "status": "NOT CONFIGURED",
                "severity": "info",
                "is_mandatory": False,
                "check_classification": "NOT_APPLICABLE",
                "status_code": None,
                "latency_ms": None,
                "error_details": (
                    "Endpoint is marked protected, but no authentication credentials were supplied. "
                    "Auth enforcement checks were marked NOT CONFIGURED rather than failing the audit."
                ),
                "business_impact": "",
                "fix_suggestion": (
                    "Provide valid Bearer, Basic, or API Key credentials to execute valid/missing/invalid "
                    "auth enforcement checks for this protected endpoint."
                ),
            }
        ]

    invalid_auth_headers, invalid_auth_params = _build_invalid_auth_components(auth_config)
    results: list[dict[str, Any]] = []

    scenarios = [
        (
            "valid",
            "Auth Check — Valid credentials",
            {**(base_headers or {}), **valid_auth_headers},
            {**(base_params or {}), **valid_auth_params},
            "2xx/3xx (accepted; not 401/403)",
        ),
        (
            "missing",
            "Auth Check — Missing credentials",
            dict(base_headers or {}),
            dict(base_params or {}),
            "401 or 403 (unauthenticated rejected)",
        ),
        (
            "invalid",
            "Auth Check — Invalid credentials",
            {**(base_headers or {}), **invalid_auth_headers},
            {**(base_params or {}), **invalid_auth_params},
            "401 or 403 (invalid credentials rejected)",
        ),
    ]

    for scenario_key, label, headers, params, expected in scenarios:
        req_summary = {
            "method": method.upper(),
            "url": redact_url(url),
            "headers": redact_headers(headers),
            "auth_scenario": scenario_key,
            "auth_type": auth_type,
        }
        try:
            resp = safe_request(
                method,
                url,
                headers=headers,
                params=params,
                json_body=json_body,
                data=data,
                timeout_seconds=timeout_seconds,
                allow_http=allow_http,
                client=client,
                in_process_transport=in_process_transport,
            )
            code = resp.status_code
            if scenario_key == "valid":
                if auth_type == "none":
                    results.append(
                        {
                            "case_name": f"{method.upper()} {endpoint} — {label}",
                            "category": "auth",
                            "endpoint": endpoint,
                            "method": method.upper(),
                            "request_summary": req_summary,
                            "expected_result": "Valid credentials configured",
                            "actual_result": "NOT CONFIGURED (no auth credentials supplied)",
                            "status": "NOT CONFIGURED",
                            "severity": "info",
                            "is_mandatory": False,
                            "status_code": None,
                            "latency_ms": None,
                            "error_details": "Endpoint marked protected, but no valid credentials were provided to test authorized access.",
                            "business_impact": "",
                            "fix_suggestion": "",
                        }
                    )
                    continue
                ok = code not in (401, 403) and 200 <= code < 400
                status = "PASS" if ok else "FAIL"
                severity = "info" if ok else "critical"
                err = "" if ok else f"Valid credentials were rejected with HTTP {code}."
            else:
                ok = code in (401, 403)
                status = "PASS" if ok else "FAIL"
                severity = "info" if ok else "critical"
                err = (
                    ""
                    if ok
                    else (
                        f"Missing auth credentials were accepted with HTTP {code} instead of 401/403."
                        if scenario_key == "missing"
                        else f"Invalid credentials were accepted with HTTP {code} instead of 401/403."
                    )
                )

            actual_str = f"HTTP {code} ({resp.latency_ms:.1f} ms)"
            results.append(
                {
                    "case_name": f"{method.upper()} {endpoint} — {label}",
                    "category": "auth",
                    "endpoint": endpoint,
                    "method": method.upper(),
                    "request_summary": req_summary,
                    "expected_result": expected,
                    "actual_result": actual_str,
                    "status": status,
                    "severity": severity,
                    "is_mandatory": True,
                    "status_code": code,
                    "latency_ms": resp.latency_ms,
                    "error_details": redact_text(err, secrets),
                    "business_impact": generate_business_impact(
                        "auth",
                        status,
                        endpoint,
                        method,
                        error_details=err,
                        expected_result=expected,
                        actual_result=actual_str,
                        status_code=code,
                        feature_name=feature_name,
                        auth_scenario=scenario_key,
                        is_mandatory=True,
                        custom_impact=business_impact,
                    ),
                    "fix_suggestion": generate_fix_suggestion(
                        "auth",
                        status,
                        err,
                        endpoint,
                        method,
                        expected_result=expected,
                        actual_result=actual_str,
                        status_code=code,
                    ),
                }
            )
        except URLSecurityError as exc:
            msg = redact_text(exc.reason, secrets)
            actual_str = f"BLOCKED ({exc.code})"
            results.append(
                {
                    "case_name": f"{method.upper()} {endpoint} — {label}",
                    "category": "auth",
                    "endpoint": endpoint,
                    "method": method.upper(),
                    "request_summary": req_summary,
                    "expected_result": expected,
                    "actual_result": actual_str,
                    "status": "BLOCKED",
                    "severity": "critical",
                    "is_mandatory": True,
                    "status_code": None,
                    "latency_ms": None,
                    "error_details": msg,
                    "business_impact": generate_business_impact(
                        "auth",
                        "BLOCKED",
                        endpoint,
                        method,
                        error_details=msg,
                        expected_result=expected,
                        actual_result=actual_str,
                        feature_name=feature_name,
                        auth_scenario=scenario_key,
                        custom_impact=business_impact,
                    ),
                    "fix_suggestion": generate_fix_suggestion("auth", "BLOCKED", msg, endpoint, method),
                }
            )
        except (httpx.HTTPError, ResponseTooLargeError) as exc:
            msg = redact_text(str(exc), secrets)
            actual_str = f"ERROR ({type(exc).__name__})"
            results.append(
                {
                    "case_name": f"{method.upper()} {endpoint} — {label}",
                    "category": "auth",
                    "endpoint": endpoint,
                    "method": method.upper(),
                    "request_summary": req_summary,
                    "expected_result": expected,
                    "actual_result": actual_str,
                    "status": "ERROR",
                    "severity": "high",
                    "is_mandatory": True,
                    "status_code": None,
                    "latency_ms": None,
                    "error_details": msg,
                    "business_impact": generate_business_impact(
                        "auth",
                        "ERROR",
                        endpoint,
                        method,
                        error_details=msg,
                        expected_result=expected,
                        actual_result=actual_str,
                        feature_name=feature_name,
                        auth_scenario=scenario_key,
                        custom_impact=business_impact,
                    ),
                    "fix_suggestion": generate_fix_suggestion("auth", "ERROR", msg, endpoint, method),
                }
            )

    return results

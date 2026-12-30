"""Bounded repeated-request latency measurement and observed p95 calculation."""
from __future__ import annotations

import math
from typing import Any

import httpx

from app.config import settings
from app.engine.fix_hints import generate_business_impact, generate_fix_suggestion
from app.engine.url_security import ResponseTooLargeError, URLSecurityError, safe_request
from app.utils.redaction import redact_headers, redact_text, redact_url


def compute_p95(values: list[float]) -> float | None:
    """Compute observed 95th percentile using nearest-rank method."""
    if not values:
        return None
    sorted_vals = sorted(values)
    idx = max(0, min(len(sorted_vals) - 1, math.ceil(0.95 * len(sorted_vals)) - 1))
    return round(sorted_vals[idx], 2)


def measure_endpoint_latency(
    *,
    method: str,
    url: str,
    endpoint: str,
    headers: dict[str, str] | None = None,
    params: dict[str, Any] | None = None,
    json_body: Any = None,
    data: Any = None,
    samples: int = 3,
    max_latency_ms: float | None = None,
    latency_enforcement: str = "mandatory",
    timeout_seconds: float | None = None,
    allow_http: bool = True,
    business_impact: str = "",
    feature_name: str = "",
    secrets: list[str] | None = None,
    client: httpx.Client | None = None,
    in_process_transport: bool = False,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Measure observed latency across a small bounded number of requests (max 10)."""
    enforcement = "advisory" if str(latency_enforcement).lower() == "advisory" else "mandatory"
    is_mandatory_check = enforcement == "mandatory"
    count = max(1, min(int(samples), settings.MAX_LATENCY_SAMPLES))
    latencies: list[float] = []
    success_count = 0
    failure_count = 0
    last_error = ""
    blocked_error = ""
    last_code: int | None = None

    for _ in range(count):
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
            latencies.append(resp.latency_ms)
            last_code = resp.status_code
            if 200 <= resp.status_code < 400:
                success_count += 1
            else:
                failure_count += 1
        except URLSecurityError as exc:
            blocked_error = redact_text(exc.reason, secrets)
            failure_count += 1
            break
        except (httpx.HTTPError, ResponseTooLargeError) as exc:
            last_error = redact_text(str(exc), secrets)
            failure_count += 1

    avg_ms = round(sum(latencies) / len(latencies), 2) if latencies else None
    min_ms = round(min(latencies), 2) if latencies else None
    max_ms = round(max(latencies), 2) if latencies else None
    p95_ms = compute_p95(latencies)

    stats = {
        "endpoint": endpoint,
        "method": method.upper(),
        "requested_samples": count,
        "collected_samples": len(latencies),
        "samples_ms": latencies,
        "avg_ms": avg_ms,
        "min_ms": min_ms,
        "max_ms": max_ms,
        "observed_p95_ms": p95_ms,
        "success_count": success_count,
        "failure_count": failure_count,
        "threshold_ms": max_latency_ms,
        "enforcement": enforcement,
        "note": "Observed latency across limited QA samples (not guaranteed SLA or load-test performance).",
    }

    req_summary = {
        "method": method.upper(),
        "url": redact_url(url),
        "headers": redact_headers(headers),
        "samples": count,
        "latency_enforcement": enforcement,
    }

    if blocked_error:
        expected_str = f"<= {max_latency_ms:.0f} ms" if max_latency_ms else "Reachable latency measurement"
        actual_str = "BLOCKED by security policy"
        result = {
            "case_name": f"{method.upper()} {endpoint} — Latency check ({count} sample(s))",
            "category": "latency",
            "endpoint": endpoint,
            "method": method.upper(),
            "request_summary": req_summary,
            "expected_result": expected_str,
            "actual_result": actual_str,
            "status": "BLOCKED",
            "severity": "critical",
            "is_mandatory": True,
            "status_code": None,
            "latency_ms": None,
            "error_details": blocked_error,
            "business_impact": generate_business_impact(
                "latency",
                "BLOCKED",
                endpoint,
                method,
                error_details=blocked_error,
                expected_result=expected_str,
                actual_result=actual_str,
                feature_name=feature_name,
                is_mandatory=True,
                custom_impact=business_impact,
            ),
            "fix_suggestion": generate_fix_suggestion("latency", "BLOCKED", blocked_error, endpoint, method),
        }
        return stats, result

    if not latencies:
        expected_str = f"<= {max_latency_ms:.0f} ms" if max_latency_ms else "Reachable latency measurement"
        actual_str = "ERROR (no successful responses measured)"
        result = {
            "case_name": f"{method.upper()} {endpoint} — Latency check ({count} sample(s))",
            "category": "latency",
            "endpoint": endpoint,
            "method": method.upper(),
            "request_summary": req_summary,
            "expected_result": expected_str,
            "actual_result": actual_str,
            "status": "ERROR",
            "severity": "high",
            "is_mandatory": True,
            "status_code": last_code,
            "latency_ms": None,
            "error_details": last_error or "Could not collect any latency sample.",
            "business_impact": generate_business_impact(
                "latency",
                "ERROR",
                endpoint,
                method,
                error_details=last_error,
                expected_result=expected_str,
                actual_result=actual_str,
                status_code=last_code,
                feature_name=feature_name,
                is_mandatory=True,
                custom_impact=business_impact,
            ),
            "fix_suggestion": generate_fix_suggestion("latency", "ERROR", last_error, endpoint, method),
        }
        return stats, result

    if max_latency_ms is None:
        result = {
            "case_name": f"{method.upper()} {endpoint} — Latency measurement ({count} sample(s))",
            "category": "latency",
            "endpoint": endpoint,
            "method": method.upper(),
            "request_summary": req_summary,
            "expected_result": "Threshold NOT CONFIGURED",
            "actual_result": f"avg {avg_ms:.1f} ms | min {min_ms:.1f} ms | max {max_ms:.1f} ms | p95 {p95_ms:.1f} ms",
            "status": "NOT CONFIGURED",
            "severity": "info",
            "is_mandatory": False,
            "status_code": last_code,
            "latency_ms": avg_ms,
            "error_details": "Observed latency recorded, but no maximum latency threshold was configured.",
            "business_impact": "",
            "fix_suggestion": "",
        }
        return stats, result

    passed = (p95_ms is not None and p95_ms <= max_latency_ms)
    err = (
        ""
        if passed
        else (
            f"Observed p95 latency ({p95_ms:.1f} ms) exceeded configured {enforcement} threshold "
            f"({max_latency_ms:.1f} ms) [avg: {avg_ms:.1f} ms, min: {min_ms:.1f} ms, max: {max_ms:.1f} ms]."
        )
    )
    if passed:
        sev = "info"
        classification = "MANDATORY" if is_mandatory_check else "OPTIONAL"
    elif is_mandatory_check:
        sev = "high"
        classification = "MANDATORY"
    else:
        sev = "medium"
        classification = "WARNING"

    st_val = "PASS" if passed else "FAIL"
    expected_str = f"Observed p95 <= {max_latency_ms:.1f} ms ({enforcement})"
    actual_str = f"avg {avg_ms:.1f} ms | min {min_ms:.1f} ms | max {max_ms:.1f} ms | p95 {p95_ms:.1f} ms"
    result = {
        "case_name": f"{method.upper()} {endpoint} — Latency threshold [{enforcement}] ({count} sample(s))",
        "category": "latency",
        "endpoint": endpoint,
        "method": method.upper(),
        "request_summary": req_summary,
        "expected_result": expected_str,
        "actual_result": actual_str,
        "status": st_val,
        "severity": sev,
        "is_mandatory": is_mandatory_check,
        "check_classification": classification,
        "status_code": last_code,
        "latency_ms": p95_ms,
        "error_details": err,
        "business_impact": generate_business_impact(
            "latency",
            st_val,
            endpoint,
            method,
            error_details=err,
            expected_result=expected_str,
            actual_result=actual_str,
            status_code=last_code,
            feature_name=feature_name,
            is_mandatory=is_mandatory_check,
            custom_impact=business_impact,
        ),
        "fix_suggestion": generate_fix_suggestion("latency", st_val, err, endpoint, method),
    }
    return stats, result

"""Evidence-based fix suggestions and context-aware business impact explanations."""
from __future__ import annotations

import re

NO_ISSUE_IMPACT = "No issue detected for this check."

_EXPECTED_CODES_RE = re.compile(r"\[([0-9,\s]+)\]")
_ACTUAL_CODE_RE = re.compile(r"\bHTTP\s+(\d{3})\b|\bcode\s+(\d{3})\b", re.IGNORECASE)


def _extract_status_codes(
    error_details: str = "",
    expected_result: str = "",
    actual_result: str = "",
    status_code: int | None = None,
) -> tuple[str, str]:
    """Return (expected_codes_text, actual_code_text) when identifiable from evidence."""
    exp_match = _EXPECTED_CODES_RE.search(expected_result or "") or _EXPECTED_CODES_RE.search(error_details or "")
    expected_text = ""
    if exp_match:
        codes = [c.strip() for c in exp_match.group(1).split(",") if c.strip()]
        if len(codes) == 1:
            expected_text = f"HTTP {codes[0]}"
        elif codes:
            expected_text = f"HTTP {' or '.join(codes)}"

    actual_text = ""
    if status_code is not None:
        actual_text = f"HTTP {status_code}"
    else:
        act_match = _ACTUAL_CODE_RE.search(actual_result or "") or _ACTUAL_CODE_RE.search(error_details or "")
        if act_match:
            code = act_match.group(1) or act_match.group(2)
            actual_text = f"HTTP {code}"
    return expected_text, actual_text


def _short_value(text: str, fallback: str = "") -> str:
    cleaned = (text or "").strip()
    if not cleaned:
        return fallback
    # Strip trailing timing annotation like "(12.3 ms)" for cleaner prose
    cleaned = re.sub(r"\s*\(\d+(?:\.\d+)?\s*ms\)\s*", " ", cleaned).strip()
    return cleaned


def generate_fix_suggestion(
    category: str,
    status: str,
    error_details: str = "",
    endpoint: str = "",
    method: str = "",
    *,
    expected_result: str = "",
    actual_result: str = "",
    status_code: int | None = None,
) -> str:
    """Return a concise, evidence-based remediation suggestion (no auto-code-fix claims)."""
    if status in ("PASS", "NOT CONFIGURED"):
        return ""

    details = (error_details or "").lower()
    cat = (category or "").lower()
    target = f"{method.upper()} {endpoint}".strip() if (method or endpoint) else "this endpoint"

    if status == "BLOCKED":
        if "metadata" in details:
            return "Do not target cloud metadata endpoints. Provide an external HTTPS staging API URL."
        if "loopback" in details or "localhost" in details or "private" in details:
            return (
                "Target URL was blocked by SSRF protection. Use a publicly routable staging HTTPS endpoint, "
                "or use the Defect Simulation Lab to test controlled sample APIs safely."
            )
        if "scheme" in details:
            return "Use an explicit http:// or https:// URL scheme (HTTPS is strongly recommended)."
        if "redirect" in details:
            return "Verify that the API does not redirect to private, loopback, or disallowed destinations."
        return "Verify the destination URL complies with the configured URL security policy."

    if status == "ERROR":
        if "timeout" in details or "timed out" in details:
            return "Check upstream availability, slow database queries, or adjust the request timeout if justified."
        if "dns" in details or "name or service" in details:
            return "Confirm the API hostname is spelled correctly and DNS resolves in the execution environment."
        if "too large" in details or "exceeded maximum" in details:
            return "Add pagination or reduce payload size so API responses remain within safe size limits."
        return "Verify network connectivity, TLS certificate validity, and that the staging API service is running."

    if cat == "safety_guard":
        if "production" in details:
            return (
                f"Do not run destructive {method.upper()} tests against a production API. "
                "Target an isolated Staging or Development environment instead."
            )
        return (
            f"Explicitly authorize destructive operation testing (allow_destructive=true) only "
            f"against an isolated non-production environment before running {target}."
        )

    if cat == "configuration_error":
        if "missing required fixture" in details or "missing fixture" in details:
            return (
                f"Supply a valid request fixture for {target} (path_params, query_params, headers, or body), "
                "or add explicit example/default/enum values to the OpenAPI specification."
            )
        if "fixture" in details:
            return (
                f"Fix the request fixture for {target} so all supplied parameters and body fields "
                "conform to the OpenAPI schema before re-running the audit."
            )
        return f"Resolve the test configuration error for {target} and re-run the audit."

    if cat == "auth":
        if "missing auth" in details or "without credentials" in details:
            return (
                f"Enforce authentication middleware on {target} so requests without credentials "
                "return 401 Unauthorized or 403 Forbidden."
            )
        if "invalid credentials" in details and "accepted" in details:
            return (
                f"Enforce token/credential validation on {target} so invalid or malformed credentials "
                "return 401 Unauthorized or 403 Forbidden."
            )
        if "valid credentials were rejected" in details:
            return (
                f"Verify that valid credentials configured for {target} are accepted by the "
                "authentication middleware and match the expected auth scheme/token."
            )
        if "accepted" in details:
            return (
                f"Verify and enforce the configured authentication middleware on {target} "
                "so unauthenticated or invalid requests return 401 Unauthorized or 403 Forbidden."
            )
        return "Verify the configured valid credentials match what the target API expects."

    if cat == "latency":
        return (
            "Investigate database queries, missing indexes, N+1 calls, server CPU contention, "
            "or slow downstream dependencies causing latency above the threshold."
        )

    if cat == "contract_diff":
        if "removed endpoint" in details or "removed operation" in details:
            return (
                f"Restore the removed operation ({target}) or coordinate a versioned deprecation window "
                "(e.g., /v2) with downstream consumers before deploying."
            )
        if "required" in details and ("added" in details or "newly" in details):
            return (
                "Make the newly added request field/parameter optional with a safe default value, "
                "or release it under a new API major version."
            )
        if "type" in details:
            return "Preserve the original data type or introduce a versioned schema change for consumers."
        if "removed response" in details or "removed required" in details:
            return "Restore the removed response field so existing clients do not break when parsing responses."
        return "Review the breaking API change with consumers and either maintain backward compatibility or bump the API major version."

    if cat in ("contract_schema", "contract_free"):
        # Check HTTP status-code mismatches FIRST so "Unexpected HTTP status code"
        # never misclassifies as an unexpected extra response field.
        if "status code" in details or "expected status" in details or "expected http status" in details or details.startswith("received http "):
            exp_codes, act_code = _extract_status_codes(
                error_details=error_details,
                expected_result=expected_result,
                actual_result=actual_result,
                status_code=status_code,
            )
            if exp_codes and act_code:
                return (
                    f"Return {exp_codes} instead of {act_code} for {target}, "
                    f"or update the OpenAPI contract/test expectation if {act_code} is the intended response status."
                )
            return (
                f"Return the documented/expected HTTP status code for {target}, "
                "or update the contract if the current response status is intentional."
            )
        if "missing required" in details or "is a required property" in details:
            return "Include the required response field in the API response payload as specified in the contract or expectation."
        if "type" in details or "is not of type" in details:
            return "Return the exact data type specified in the contract or expected field definition."
        if "additional properties" in details or "unexpected extra field" in details:
            return "Remove unexpected extra fields or update the OpenAPI contract if the new field is intentional."
        if "invalid json" in details or "json parsing failed" in details or "content-type" in details:
            return "Ensure the endpoint returns valid JSON with Content-Type: application/json when JSON is expected."
        return "Compare the actual response against the contract/expectations and fix the mismatched field or status."

    if cat in ("boundary", "edge_case"):
        if "accepted" in details or "expected rejection" in details or "4xx" in details:
            return (
                f"Implement strict server-side input validation on {target} (type, required fields, min/max bounds, "
                "enum values) and return 400 Bad Request or 422 Unprocessable Entity for invalid inputs."
            )
        exp_codes, act_code = _extract_status_codes(
            error_details=error_details,
            expected_result=expected_result,
            actual_result=actual_result,
            status_code=status_code,
        )
        if exp_codes and act_code:
            return (
                f"Return {exp_codes} instead of {act_code} for boundary/edge input handling on {target} "
                f"(or update the OpenAPI contract if {act_code} is intended)."
            )
        return "Check request handling for boundary and valid inputs so valid cases succeed and invalid cases are rejected."

    return "Review the expected vs. actual result above and update the API implementation or test expectation accordingly."


def generate_business_impact(
    category: str,
    status: str,
    endpoint: str = "",
    method: str = "",
    *,
    error_details: str = "",
    expected_result: str = "",
    actual_result: str = "",
    status_code: int | None = None,
    feature_name: str = "",
    auth_scenario: str = "",
    is_mandatory: bool = True,
    custom_impact: str = "",
) -> str:
    """Generate accurate, context-aware potential business impact for an audit check.

    - PASS checks never report negative business impact.
    - NOT CONFIGURED checks return an empty string.
    - Non-PASS checks describe potential consequences grounded in the actual
      category, endpoint, method, expected result, and observed result.
    """
    st = str(status or "").upper()
    if st == "PASS":
        return NO_ISSUE_IMPACT
    if st == "NOT CONFIGURED":
        return ""

    # Preserve explicit user-supplied impact on manual Contract-Free failures only.
    if custom_impact and custom_impact.strip():
        return custom_impact.strip()

    cat = (category or "").lower()
    details = (error_details or "").lower()
    target = f"{method.upper()} {endpoint}".strip() if (method or endpoint) else "this endpoint"
    feature_label = f" ({feature_name.strip()})" if feature_name and feature_name.strip() else ""
    exp_codes, act_code = _extract_status_codes(
        error_details=error_details,
        expected_result=expected_result,
        actual_result=actual_result,
        status_code=status_code,
    )
    exp_short = exp_codes or _short_value(expected_result, "the expected result")
    act_short = act_code or _short_value(actual_result, "an unexpected result")

    if st == "BLOCKED":
        return (
            f"Audit check for {target}{feature_label} was blocked by URL/SSRF security policy; "
            "endpoint readiness could not be verified."
        )

    if st == "ERROR":
        return (
            f"Potential availability or verification gap on {target}{feature_label}: "
            f"the check could not complete due to an execution error ({_short_value(actual_result, 'ERROR')}), "
            "leaving endpoint readiness unverified."
        )

    if cat == "safety_guard":
        if "production" in details:
            return (
                f"Destructive operation {target}{feature_label} was intentionally blocked by the production safety guard; "
                "no data was modified and endpoint readiness remains unverified."
            )
        return (
            f"Destructive operation {target}{feature_label} was held pending explicit authorization; "
            "no request was sent and this mandatory check remains unverified."
        )

    if cat == "configuration_error":
        return (
            f"Verification gap on {target}{feature_label}: the check could not be executed safely "
            "because required request fixture information was missing or invalid."
        )

    if cat == "auth":
        scenario = (auth_scenario or "").lower()
        if scenario in ("missing", "invalid") or "missing auth" in details or "invalid credentials were accepted" in details:
            subject = (
                f"protected {feature_name.strip().lower()} data or operations"
                if feature_name and feature_name.strip()
                else "protected data or operations"
            )
            return (
                f"Potential unauthorized access risk on {target}{feature_label}: "
                f"users without valid credentials may access {subject} "
                f"(returned {act_short}; expected {exp_short})."
            )
        if scenario == "valid" or "valid credentials were rejected" in details:
            return (
                f"Potential access disruption on {target}{feature_label}: "
                f"authorized users with valid credentials may be unable to access this protected operation "
                f"(returned {act_short}; expected {exp_short})."
            )
        return (
            f"Potential authentication enforcement risk on {target}{feature_label}: "
            f"observed {act_short} when expecting {exp_short}."
        )

    if cat == "latency":
        if is_mandatory:
            return (
                f"Potential responsiveness degradation on {target}{feature_label}: "
                "observed latency exceeded the configured mandatory threshold and may slow dependent user workflows."
            )
        return (
            f"Potential responsiveness concern on {target}{feature_label}: "
            "observed latency exceeded the advisory threshold; review recommended to avoid slower user workflows."
        )

    if cat == "contract_diff":
        if "removed endpoint" in details or "removed operation" in details:
            return (
                f"Potential backward-compatibility break on {target}{feature_label}: "
                "existing clients calling this removed operation may receive errors after deployment."
            )
        if "required" in details and ("added" in details or "newly" in details):
            return (
                f"Potential backward-compatibility break on {target}{feature_label}: "
                "existing clients omitting the newly required input may have requests rejected after deployment."
            )
        return (
            f"Potential backward-compatibility break on {target}{feature_label}: "
            "downstream clients built against the prior API contract version may fail after deployment."
        )

    if cat in ("contract_schema", "contract_free"):
        if "status code" in details or "expected status" in details or "expected http status" in details or details.startswith("received http "):
            return (
                f"Potential integration mismatch on {target}{feature_label}: "
                f"clients expecting {exp_short} may misinterpret the response outcome when receiving {act_short}."
            )
        if "missing required" in details or "is a required property" in details:
            return (
                f"Potential client compatibility risk on {target}{feature_label}: "
                "consumers relying on the missing required response field may fail to parse or display data accurately."
            )
        if "type" in details or "is not of type" in details:
            return (
                f"Potential client parsing risk on {target}{feature_label}: "
                "consumers expecting the contracted data type may encounter deserialization, calculation, or display errors."
            )
        if "additional properties" in details or "unexpected extra field" in details:
            return (
                f"Potential contract-drift or unintended data exposure risk on {target}{feature_label}: "
                "undocumented response fields may break strict schema clients or expose unintended internal properties."
            )
        if "invalid json" in details or "json parsing failed" in details or "content-type" in details:
            return (
                f"Potential response-parsing risk on {target}{feature_label}: "
                "clients expecting valid JSON may fail to decode responses from this endpoint."
            )
        return (
            f"Potential client compatibility risk on {target}{feature_label}: "
            f"observed {act_short} did not match expected {exp_short}."
        )

    if cat in ("boundary", "edge_case"):
        if "accepted" in details or "expected rejection" in details or "4xx" in details:
            return (
                f"Potential data-integrity risk on {target}{feature_label}: "
                f"invalid or incomplete requests were accepted ({act_short}; expected {exp_short}) and may "
                "persist inconsistent data or bypass validation rules."
            )
        if status_code is not None and 200 <= status_code < 300:
            return (
                f"Potential integration mismatch on {target}{feature_label}: "
                f"boundary/edge input returned {act_short} instead of expected {exp_short}, "
                f"which may cause clients expecting {exp_short} to misinterpret the response."
            )
        return (
            f"Potential request-handling risk on {target}{feature_label}: "
            f"boundary/edge input returned {act_short} instead of expected {exp_short}, which may reject valid requests."
        )

    return (
        f"Potential quality or reliability risk on {target}{feature_label}: "
        f"observed {act_short} did not match expected {exp_short}."
    )

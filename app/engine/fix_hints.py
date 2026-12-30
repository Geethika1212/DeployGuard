"""Evidence-based fix suggestions for detected API defects."""
from __future__ import annotations


def generate_fix_suggestion(
    category: str,
    status: str,
    error_details: str = "",
    endpoint: str = "",
    method: str = "",
) -> str:
    """Return a concise, evidence-based remediation suggestion (no auto-code-fix claims)."""
    if status in ("PASS", "NOT CONFIGURED"):
        return ""

    details = (error_details or "").lower()
    cat = (category or "").lower()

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

    if cat == "auth":
        if "without credentials" in details or "missing auth" in details or "accepted" in details:
            return (
                f"Verify and enforce the configured authentication middleware on {method} {endpoint} "
                "so unauthenticated requests return 401 Unauthorized or 403 Forbidden."
            )
        if "invalid credentials" in details:
            return (
                "Ensure token/signature validation rejects malformed or invalid credentials with 401 Unauthorized."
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
                "Restore the removed endpoint or coordinate a versioned deprecation window (e.g., /v2) "
                "with downstream consumers before deploying."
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
        if "missing required" in details or "is a required property" in details:
            return "Include the required response field in the API response payload as specified in the contract or expectation."
        if "type" in details or "is not of type" in details:
            return "Return the exact data type specified in the contract or expected field definition."
        if "unexpected" in details or "additional properties" in details:
            return "Remove unexpected extra fields or update the OpenAPI contract if the new field is intentional."
        if "status code" in details or "expected status" in details:
            return "Return the documented/expected HTTP status code for this operation and request outcome."
        if "invalid json" in details or "json" in details:
            return "Ensure the endpoint returns valid JSON with Content-Type: application/json when JSON is expected."
        return "Compare the actual response against the contract/expectations and fix the mismatched field or status."

    if cat in ("boundary", "edge_case"):
        if "accepted" in details or "expected rejection" in details or "4xx" in details:
            return (
                "Implement strict server-side input validation (type, required fields, min/max bounds, enum values) "
                "and return 400 Bad Request or 422 Unprocessable Entity for invalid inputs."
            )
        return "Check request handling for boundary and valid inputs so valid cases succeed and invalid cases are rejected."

    return "Review the expected vs. actual result above and update the API implementation or test expectation accordingly."

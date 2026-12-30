"""Automated positive, boundary, and negative test case generation from OpenAPI contracts."""
from __future__ import annotations

import copy
from typing import Any

from app.engine.contract_validator import extract_operations


def synthesize_valid_value(schema: dict[str, Any] | None) -> Any:
    """Synthesize a reasonable valid sample value satisfying basic JSON Schema constraints."""
    if not isinstance(schema, dict):
        return "sample"
    if "example" in schema:
        return copy.deepcopy(schema["example"])
    if "default" in schema:
        return copy.deepcopy(schema["default"])
    if "enum" in schema and isinstance(schema["enum"], list) and schema["enum"]:
        return copy.deepcopy(schema["enum"][0])

    stype = schema.get("type")
    if isinstance(stype, list):
        stype = next((t for t in stype if t != "null"), "string")

    if stype == "integer":
        low = schema.get("minimum")
        high = schema.get("maximum")
        if low is not None and high is not None:
            return int((low + high) // 2)
        if low is not None:
            return int(low)
        if high is not None:
            return int(high)
        return 1

    if stype == "number":
        low = schema.get("minimum")
        high = schema.get("maximum")
        if low is not None and high is not None:
            return round((float(low) + float(high)) / 2.0, 2)
        if low is not None:
            return float(low)
        if high is not None:
            return float(high)
        return 1.5

    if stype == "boolean":
        return True

    if stype == "array":
        items_schema = schema.get("items") or {}
        min_items = int(schema.get("minItems", 1))
        count = max(1, min_items)
        return [synthesize_valid_value(items_schema) for _ in range(count)]

    if stype == "object" or "properties" in schema:
        props = schema.get("properties") or {}
        result: dict[str, Any] = {}
        for pname, pschema in props.items():
            result[pname] = synthesize_valid_value(pschema)
        return result

    # string
    fmt = schema.get("format", "")
    if fmt == "email":
        return "qa@example.com"
    if fmt == "uuid":
        return "123e4567-e89b-12d3-a456-426614174000"
    if fmt == "date":
        return "2025-01-15"
    if fmt == "date-time":
        return "2025-01-15T10:30:00Z"
    min_len = int(schema.get("minLength", 1))
    max_len = schema.get("maxLength")
    base = "sample"
    if len(base) < min_len:
        base = "a" * min_len
    if max_len is not None and len(base) > int(max_len):
        base = base[: int(max_len)]
    return base


def _fill_path_params(path: str, params: list[dict[str, Any]]) -> str:
    resolved = path
    for p in params:
        if p.get("in") == "path" and p.get("name"):
            val = p.get("example")
            if val is None:
                val = synthesize_valid_value(p.get("schema"))
            resolved = resolved.replace("{" + p["name"] + "}", str(val))
    return resolved


def _preferred_success_codes(responses: dict[str, Any]) -> list[int]:
    codes: list[int] = []
    for k in responses.keys():
        if k.isdigit() and 200 <= int(k) < 300:
            codes.append(int(k))
    return sorted(codes) or [200]


def _success_schema(responses: dict[str, Any]) -> tuple[int | None, dict[str, Any] | None]:
    for code in _preferred_success_codes(responses):
        resp = responses.get(str(code))
        if isinstance(resp, dict):
            return code, resp.get("schema")
    return None, None


def generate_contract_test_cases(
    doc: dict[str, Any],
    *,
    include_edge_cases: bool = True,
) -> list[dict[str, Any]]:
    """Generate inspectable positive, boundary, missing-required, and negative test cases."""
    operations = extract_operations(doc)
    cases: list[dict[str, Any]] = []
    counter = 1

    def _next_id() -> str:
        nonlocal counter
        cid = f"TC-{counter:03d}"
        counter += 1
        return cid

    for op in operations:
        path = op["path"]
        method = op["method"]
        params = op["parameters"]
        req_schema = op.get("request_body_schema")
        responses = op.get("responses") or {}
        expected_2xx = _preferred_success_codes(responses)
        _, resp_schema = _success_schema(responses)

        resolved_path = _fill_path_params(path, params)
        query_defaults = {
            p["name"]: (
                p["example"] if p.get("example") is not None else synthesize_valid_value(p.get("schema"))
            )
            for p in params
            if p.get("in") == "query" and p.get("required")
        }
        valid_body = synthesize_valid_value(req_schema) if req_schema else None

        # 1. Positive baseline test case
        cases.append(
            {
                "case_id": _next_id(),
                "name": f"{method} {path} — Valid request & schema check",
                "category": "contract_schema",
                "method": method,
                "path": resolved_path,
                "raw_path": path,
                "query_params": query_defaults,
                "body": valid_body,
                "expected_status_codes": expected_2xx,
                "expect_rejection": False,
                "response_schema": resp_schema,
                "requires_auth": op["requires_auth"],
                "severity": "critical",
                "is_mandatory": True,
                "description": "Validates HTTP status code and JSON response body against the OpenAPI schema.",
            }
        )

        if not include_edge_cases:
            continue

        # 2. Request body boundary, required, enum, and invalid type cases
        if isinstance(req_schema, dict) and isinstance(valid_body, dict):
            props = req_schema.get("properties") or {}
            required_fields = list(req_schema.get("required") or [])

            # Missing required fields
            for req_field in required_fields:
                mutated = copy.deepcopy(valid_body)
                mutated.pop(req_field, None)
                cases.append(
                    {
                        "case_id": _next_id(),
                        "name": f"{method} {path} — Missing required field '{req_field}'",
                        "category": "edge_case",
                        "method": method,
                        "path": resolved_path,
                        "raw_path": path,
                        "query_params": query_defaults,
                        "body": mutated,
                        "expected_status_codes": [400, 422],
                        "expect_rejection": True,
                        "response_schema": None,
                        "requires_auth": op["requires_auth"],
                        "severity": "high",
                        "is_mandatory": True,
                        "description": f"Omits required field '{req_field}'. API should reject with 400/422.",
                    }
                )

            # Property constraints
            for pname, pschema in props.items():
                if not isinstance(pschema, dict):
                    continue
                ptype = pschema.get("type")

                # Numeric min/max boundaries
                if ptype in ("integer", "number"):
                    step = 1 if ptype == "integer" else 0.5
                    if "minimum" in pschema:
                        min_val = pschema["minimum"]
                        # Valid boundary = min
                        b_ok = copy.deepcopy(valid_body)
                        b_ok[pname] = min_val
                        cases.append(
                            {
                                "case_id": _next_id(),
                                "name": f"{method} {path} — Boundary valid '{pname}' = {min_val} (min)",
                                "category": "boundary",
                                "method": method,
                                "path": resolved_path,
                                "raw_path": path,
                                "query_params": query_defaults,
                                "body": b_ok,
                                "expected_status_codes": expected_2xx,
                                "expect_rejection": False,
                                "response_schema": None,
                                "requires_auth": op["requires_auth"],
                                "severity": "medium",
                                "is_mandatory": False,
                                "description": f"Tests inclusive lower boundary {min_val} for '{pname}'.",
                            }
                        )
                        # Invalid below min
                        b_bad = copy.deepcopy(valid_body)
                        b_bad[pname] = min_val - step
                        cases.append(
                            {
                                "case_id": _next_id(),
                                "name": f"{method} {path} — Invalid '{pname}' = {min_val - step} (below min)",
                                "category": "boundary",
                                "method": method,
                                "path": resolved_path,
                                "raw_path": path,
                                "query_params": query_defaults,
                                "body": b_bad,
                                "expected_status_codes": [400, 422],
                                "expect_rejection": True,
                                "response_schema": None,
                                "requires_auth": op["requires_auth"],
                                "severity": "high",
                                "is_mandatory": True,
                                "description": f"Tests value below minimum ({min_val}) for '{pname}'. Must be rejected.",
                            }
                        )
                        if min_val >= 0 and (min_val - step) >= 0:
                            b_neg = copy.deepcopy(valid_body)
                            b_neg[pname] = -1
                            cases.append(
                                {
                                    "case_id": _next_id(),
                                    "name": f"{method} {path} — Invalid negative '{pname}' = -1",
                                    "category": "boundary",
                                    "method": method,
                                    "path": resolved_path,
                                    "raw_path": path,
                                    "query_params": query_defaults,
                                    "body": b_neg,
                                    "expected_status_codes": [400, 422],
                                    "expect_rejection": True,
                                    "response_schema": None,
                                    "requires_auth": op["requires_auth"],
                                    "severity": "high",
                                    "is_mandatory": True,
                                    "description": f"Tests negative value -1 for '{pname}' (min {min_val}). Must be rejected.",
                                }
                            )

                    if "maximum" in pschema:
                        max_val = pschema["maximum"]
                        b_ok = copy.deepcopy(valid_body)
                        b_ok[pname] = max_val
                        cases.append(
                            {
                                "case_id": _next_id(),
                                "name": f"{method} {path} — Boundary valid '{pname}' = {max_val} (max)",
                                "category": "boundary",
                                "method": method,
                                "path": resolved_path,
                                "raw_path": path,
                                "query_params": query_defaults,
                                "body": b_ok,
                                "expected_status_codes": expected_2xx,
                                "expect_rejection": False,
                                "response_schema": None,
                                "requires_auth": op["requires_auth"],
                                "severity": "medium",
                                "is_mandatory": False,
                                "description": f"Tests inclusive upper boundary {max_val} for '{pname}'.",
                            }
                        )
                        b_bad = copy.deepcopy(valid_body)
                        b_bad[pname] = max_val + step
                        cases.append(
                            {
                                "case_id": _next_id(),
                                "name": f"{method} {path} — Invalid '{pname}' = {max_val + step} (above max)",
                                "category": "boundary",
                                "method": method,
                                "path": resolved_path,
                                "raw_path": path,
                                "query_params": query_defaults,
                                "body": b_bad,
                                "expected_status_codes": [400, 422],
                                "expect_rejection": True,
                                "response_schema": None,
                                "requires_auth": op["requires_auth"],
                                "severity": "high",
                                "is_mandatory": True,
                                "description": f"Tests value above maximum ({max_val}) for '{pname}'. Must be rejected.",
                            }
                        )

                # String length boundaries
                if ptype == "string" and "minLength" in pschema and int(pschema["minLength"]) > 0:
                    s_bad = copy.deepcopy(valid_body)
                    s_bad[pname] = ""
                    cases.append(
                        {
                            "case_id": _next_id(),
                            "name": f"{method} {path} — Invalid empty string '{pname}'",
                            "category": "boundary",
                            "method": method,
                            "path": resolved_path,
                            "raw_path": path,
                            "query_params": query_defaults,
                            "body": s_bad,
                            "expected_status_codes": [400, 422],
                            "expect_rejection": True,
                            "response_schema": None,
                            "requires_auth": op["requires_auth"],
                            "severity": "medium",
                            "is_mandatory": False,
                            "description": f"Tests empty string violating minLength={pschema['minLength']}.",
                        }
                    )

                # Enum invalid value
                if isinstance(pschema.get("enum"), list) and pschema["enum"]:
                    e_bad = copy.deepcopy(valid_body)
                    e_bad[pname] = "__INVALID_ENUM_VALUE__"
                    cases.append(
                        {
                            "case_id": _next_id(),
                            "name": f"{method} {path} — Invalid enum value for '{pname}'",
                            "category": "edge_case",
                            "method": method,
                            "path": resolved_path,
                            "raw_path": path,
                            "query_params": query_defaults,
                            "body": e_bad,
                            "expected_status_codes": [400, 422],
                            "expect_rejection": True,
                            "response_schema": None,
                            "requires_auth": op["requires_auth"],
                            "severity": "medium",
                            "is_mandatory": False,
                            "description": f"Supplies unlisted enum value for '{pname}'.",
                        }
                    )

        # 3. Query parameter required/boundary checks
        for p in params:
            if p.get("in") != "query":
                continue
            pname = p["name"]
            if p.get("required"):
                q_missing = {k: v for k, v in query_defaults.items() if k != pname}
                cases.append(
                    {
                        "case_id": _next_id(),
                        "name": f"{method} {path} — Missing required query param '{pname}'",
                        "category": "edge_case",
                        "method": method,
                        "path": resolved_path,
                        "raw_path": path,
                        "query_params": q_missing,
                        "body": valid_body,
                        "expected_status_codes": [400, 422],
                        "expect_rejection": True,
                        "response_schema": None,
                        "requires_auth": op["requires_auth"],
                        "severity": "high",
                        "is_mandatory": True,
                        "description": f"Omits required query parameter '{pname}'.",
                    }
                )

    return cases

"""Automated positive, boundary, and negative test case generation with request fixtures."""
from __future__ import annotations

import copy
from typing import Any

from app.engine.contract_validator import extract_operations
from app.engine.request_fixtures import (
    get_operation_fixture,
    is_destructive_method,
    is_state_changing_method,
    validate_operation_fixture,
)


def _primary_type(schema: dict[str, Any] | None) -> str | None:
    if not isinstance(schema, dict):
        return None
    stype = schema.get("type")
    if isinstance(stype, list):
        return next((str(t) for t in stype if t != "null"), "string")
    if isinstance(stype, str):
        return stype
    if "properties" in schema:
        return "object"
    if "items" in schema:
        return "array"
    return None


def _merge_all_of(schema: dict[str, Any]) -> dict[str, Any]:
    """Merge simple object allOf branches into a unified schema dict for synthesis/validation."""
    if not isinstance(schema, dict) or "allOf" not in schema:
        return schema
    merged: dict[str, Any] = {k: copy.deepcopy(v) for k, v in schema.items() if k != "allOf"}
    props = dict(merged.get("properties") or {})
    required = list(merged.get("required") or [])
    for branch in schema.get("allOf") or []:
        if not isinstance(branch, dict):
            continue
        b = _merge_all_of(branch)
        if b.get("type") and "type" not in merged:
            merged["type"] = b["type"]
        if isinstance(b.get("properties"), dict):
            props.update(copy.deepcopy(b["properties"]))
        for r in b.get("required") or []:
            if r not in required:
                required.append(r)
    if props:
        merged["properties"] = props
        merged.setdefault("type", "object")
    if required:
        merged["required"] = required
    return merged


def synthesize_valid_value(schema: dict[str, Any] | None) -> Any:
    """Synthesize a reasonable valid sample value satisfying basic JSON Schema constraints."""
    if not isinstance(schema, dict):
        return "sample"
    schema = _merge_all_of(schema)
    if "example" in schema:
        return copy.deepcopy(schema["example"])
    if "default" in schema:
        return copy.deepcopy(schema["default"])
    if "const" in schema:
        return copy.deepcopy(schema["const"])
    if "enum" in schema and isinstance(schema["enum"], list) and schema["enum"]:
        return copy.deepcopy(schema["enum"][0])
    if "oneOf" in schema and isinstance(schema["oneOf"], list) and schema["oneOf"]:
        return synthesize_valid_value(schema["oneOf"][0])
    if "anyOf" in schema and isinstance(schema["anyOf"], list) and schema["anyOf"]:
        non_null = [b for b in schema["anyOf"] if isinstance(b, dict) and b.get("type") != "null"]
        return synthesize_valid_value(non_null[0] if non_null else schema["anyOf"][0])

    stype = _primary_type(schema)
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


def synthesize_value_strict(
    schema: dict[str, Any] | None,
    *,
    location: str,
    missing: list[str],
    required_context: bool = True,
) -> tuple[bool, Any]:
    """Synthesize a value ONLY from explicit OpenAPI metadata or bounded constraints.

    Does NOT invent arbitrary required business data (e.g., undocumented IDs or strings).
    Records missing field paths in `missing` when required info is absent.
    """
    if not isinstance(schema, dict):
        if required_context:
            missing.append(location)
        return False, None

    schema = _merge_all_of(schema)
    if "example" in schema:
        return True, copy.deepcopy(schema["example"])
    if "default" in schema:
        return True, copy.deepcopy(schema["default"])
    if "const" in schema:
        return True, copy.deepcopy(schema["const"])
    if "enum" in schema and isinstance(schema["enum"], list) and schema["enum"]:
        return True, copy.deepcopy(schema["enum"][0])
    if "oneOf" in schema and isinstance(schema["oneOf"], list) and schema["oneOf"]:
        return synthesize_value_strict(
            schema["oneOf"][0], location=location, missing=missing, required_context=required_context
        )
    if "anyOf" in schema and isinstance(schema["anyOf"], list) and schema["anyOf"]:
        non_null = [b for b in schema["anyOf"] if isinstance(b, dict) and b.get("type") != "null"]
        target = non_null[0] if non_null else schema["anyOf"][0]
        return synthesize_value_strict(
            target, location=location, missing=missing, required_context=required_context
        )

    stype = _primary_type(schema)
    if stype in ("integer", "number"):
        low = schema.get("minimum")
        high = schema.get("maximum")
        if low is not None and high is not None:
            mid = (low + high) // 2 if stype == "integer" else round((float(low) + float(high)) / 2.0, 2)
            return True, mid
        if required_context:
            missing.append(location)
        return False, None

    if stype == "boolean":
        return True, True

    if stype == "array":
        min_items = int(schema.get("minItems", 0))
        if min_items == 0:
            return True, []
        items_schema = schema.get("items") or {}
        ok, item_val = synthesize_value_strict(
            items_schema,
            location=f"{location}[]",
            missing=missing,
            required_context=required_context,
        )
        if not ok:
            return False, None
        return True, [copy.deepcopy(item_val) for _ in range(min_items)]

    if stype == "object" or "properties" in schema:
        props = schema.get("properties") or {}
        req_fields = list(schema.get("required") or [])
        if not props:
            if required_context and req_fields:
                missing.append(location)
                return False, None
            return True, {}
        result: dict[str, Any] = {}
        all_ok = True
        for pname, pschema in props.items():
            is_req = pname in req_fields
            ok, val = synthesize_value_strict(
                pschema,
                location=f"{location}.{pname}",
                missing=missing,
                required_context=is_req,
            )
            if ok:
                result[pname] = val
            elif is_req:
                all_ok = False
        for req_name in req_fields:
            if req_name not in props:
                missing.append(f"{location}.{req_name}")
                all_ok = False
        return all_ok, result

    # String without example/default/enum/const -> do NOT invent required business data
    if required_context:
        missing.append(location)
    return False, None


def _invalid_type_sample(schema: dict[str, Any] | None) -> Any:
    """Return a value guaranteed to mismatch the declared JSON Schema type."""
    stype = _primary_type(schema)
    if stype == "string":
        return 12345
    if stype in ("integer", "number", "boolean", "object", "array"):
        return "__INVALID_TYPE__"
    return "__INVALID_TYPE__"


def _fill_path_params_from_values(path: str, path_values: dict[str, Any]) -> str:
    resolved = path
    for pname, val in path_values.items():
        resolved = resolved.replace("{" + pname + "}", str(val))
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
    fixtures: dict[str, dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Generate inspectable positive, boundary, negative, and fixture-validated test cases."""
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
        openapi_version = str(op.get("openapi_version") or "3.0.3")
        state_changing = is_state_changing_method(method)
        destructive = is_destructive_method(method)
        params = op["parameters"]
        req_schema_raw = op.get("request_body_schema")
        req_schema = _merge_all_of(req_schema_raw) if isinstance(req_schema_raw, dict) else None
        req_body_required = bool(op.get("request_body_required", False))
        responses = op.get("responses") or {}
        expected_2xx = _preferred_success_codes(responses)
        _, resp_schema = _success_schema(responses)

        fixture_key, fixture = get_operation_fixture(fixtures, method, path)
        fx_errors = validate_operation_fixture(op, fixture, fixture_key=fixture_key)
        fx_path = dict((fixture or {}).get("path_params") or {}) if isinstance(fixture, dict) else {}
        fx_query = dict((fixture or {}).get("query_params") or {}) if isinstance(fixture, dict) else {}
        fx_headers = dict((fixture or {}).get("headers") or {}) if isinstance(fixture, dict) else {}
        fx_has_body = isinstance(fixture, dict) and "body" in fixture and fixture.get("body") is not None
        fx_body = copy.deepcopy(fixture["body"]) if fx_has_body else None

        # Emit configuration error case if supplied fixture is invalid (do NOT send request)
        if fx_errors:
            cases.append(
                {
                    "case_id": _next_id(),
                    "name": f"{method} {path} — Invalid request fixture configuration",
                    "category": "configuration_error",
                    "failure_type": "configuration_error",
                    "method": method,
                    "path": path,
                    "raw_path": path,
                    "query_params": {},
                    "headers": {},
                    "body": None,
                    "expected_status_codes": expected_2xx,
                    "expect_rejection": False,
                    "response_schema": None,
                    "openapi_version": openapi_version,
                    "requires_auth": op["requires_auth"],
                    "is_state_changing": state_changing,
                    "is_destructive": destructive,
                    "fixture_used": bool(fixture is not None),
                    "config_error": "; ".join(fx_errors),
                    "severity": "high",
                    "is_mandatory": True,
                    "description": "Supplied request fixture failed pre-flight OpenAPI validation and was NOT sent.",
                }
            )
            continue

        # Collect path, query, header parameter values strictly (no inventing required business data)
        missing_inputs: list[str] = []
        path_values: dict[str, Any] = {}
        query_defaults: dict[str, Any] = dict(fx_query)
        header_defaults: dict[str, Any] = dict(fx_headers)
        headers_lower = {str(k).lower() for k in header_defaults.keys()}

        for p in params:
            pin = str(p.get("in") or "query").lower()
            pname = str(p.get("name") or "")
            preq = bool(p.get("required", False))
            pschema = p.get("schema") or {}
            if not pname:
                continue

            if pin == "path":
                if pname in fx_path:
                    path_values[pname] = fx_path[pname]
                elif p.get("example") is not None:
                    path_values[pname] = p["example"]
                else:
                    ok, val = synthesize_value_strict(
                        pschema, location=f"path.{pname}", missing=missing_inputs, required_context=True
                    )
                    if ok:
                        path_values[pname] = val
            elif pin == "query":
                if pname in query_defaults:
                    continue
                if p.get("example") is not None and preq:
                    query_defaults[pname] = p["example"]
                elif preq:
                    ok, val = synthesize_value_strict(
                        pschema, location=f"query.{pname}", missing=missing_inputs, required_context=True
                    )
                    if ok:
                        query_defaults[pname] = val
            elif pin == "header":
                if pname.lower() in headers_lower:
                    continue
                if p.get("example") is not None and preq:
                    header_defaults[pname] = str(p["example"])
                elif preq:
                    ok, val = synthesize_value_strict(
                        pschema, location=f"header.{pname}", missing=missing_inputs, required_context=True
                    )
                    if ok:
                        header_defaults[pname] = str(val)

        # Build request body strictly from fixture OR explicit OpenAPI metadata
        valid_body: Any = None
        if fx_has_body:
            valid_body = fx_body
        elif isinstance(req_schema, dict):
            ok, synth_body = synthesize_value_strict(
                req_schema,
                location="body",
                missing=missing_inputs,
                required_context=req_body_required,
            )
            if ok:
                valid_body = synth_body
            elif not req_body_required:
                valid_body = None

        resolved_path = _fill_path_params_from_values(path, path_values)

        # Do NOT invent missing required business data — emit honest configuration_error
        if missing_inputs:
            uniq_missing = list(dict.fromkeys(missing_inputs))
            cases.append(
                {
                    "case_id": _next_id(),
                    "name": f"{method} {path} — Missing required fixture data",
                    "category": "configuration_error",
                    "failure_type": "configuration_error",
                    "method": method,
                    "path": resolved_path,
                    "raw_path": path,
                    "query_params": query_defaults,
                    "headers": header_defaults,
                    "body": None,
                    "expected_status_codes": expected_2xx,
                    "expect_rejection": False,
                    "response_schema": None,
                    "openapi_version": openapi_version,
                    "requires_auth": op["requires_auth"],
                    "is_state_changing": state_changing,
                    "is_destructive": destructive,
                    "fixture_used": bool(fixture is not None),
                    "config_error": (
                        "Missing required fixture information (refusing to invent business data): "
                        + ", ".join(uniq_missing)
                    ),
                    "missing_inputs": uniq_missing,
                    "severity": "high",
                    "is_mandatory": True,
                    "description": "Operation lacks a fixture or OpenAPI example/default/enum for required inputs.",
                }
            )
            continue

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
                "headers": header_defaults,
                "body": valid_body,
                "expected_status_codes": expected_2xx,
                "expect_rejection": False,
                "response_schema": resp_schema,
                "openapi_version": openapi_version,
                "requires_auth": op["requires_auth"],
                "is_state_changing": state_changing,
                "is_destructive": destructive,
                "fixture_used": bool(fixture is not None),
                "description": "Validates HTTP status code and JSON response body against the OpenAPI schema.",
                "severity": "critical",
                "is_mandatory": True,
            }
        )

        if not include_edge_cases:
            continue

        # 2. Request body boundary, required, enum, length, array, and invalid type cases
        if isinstance(req_schema, dict) and isinstance(valid_body, dict):
            props = req_schema.get("properties") or {}
            required_fields = list(req_schema.get("required") or [])

            # Missing required fields (top-level + 1-level nested required fields)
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
                        "headers": header_defaults,
                        "body": mutated,
                        "expected_status_codes": [400, 422],
                        "expect_rejection": True,
                        "response_schema": None,
                        "openapi_version": openapi_version,
                        "requires_auth": op["requires_auth"],
                        "is_state_changing": state_changing,
                        "is_destructive": destructive,
                        "fixture_used": bool(fixture is not None),
                        "severity": "high",
                        "is_mandatory": True,
                        "description": f"Omits required field '{req_field}'. API should reject with 400/422.",
                    }
                )

            # Property constraints
            for pname, pschema_raw in props.items():
                if not isinstance(pschema_raw, dict):
                    continue
                pschema = _merge_all_of(pschema_raw)
                ptype = _primary_type(pschema)

                # Invalid type mutation for required properties
                if pname in required_fields and ptype in ("integer", "number", "boolean", "string", "array", "object"):
                    t_bad = copy.deepcopy(valid_body)
                    t_bad[pname] = _invalid_type_sample(pschema)
                    cases.append(
                        {
                            "case_id": _next_id(),
                            "name": f"{method} {path} — Invalid data type for '{pname}'",
                            "category": "edge_case",
                            "method": method,
                            "path": resolved_path,
                            "raw_path": path,
                            "query_params": query_defaults,
                            "headers": header_defaults,
                            "body": t_bad,
                            "expected_status_codes": [400, 422],
                            "expect_rejection": True,
                            "response_schema": None,
                            "openapi_version": openapi_version,
                            "requires_auth": op["requires_auth"],
                            "is_state_changing": state_changing,
                            "is_destructive": destructive,
                            "fixture_used": bool(fixture is not None),
                            "severity": "high",
                            "is_mandatory": False,
                            "description": f"Supplies wrong JSON type for '{pname}' (declared '{ptype}'). API should reject with 400/422.",
                        }
                    )

                # Numeric min/max boundaries (including exclusiveMinimum/Maximum)
                if ptype in ("integer", "number"):
                    step = 1 if ptype == "integer" else 0.5
                    excl_min = pschema.get("exclusiveMinimum")
                    if "minimum" in pschema:
                        min_val = pschema["minimum"]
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
                                "headers": header_defaults,
                                "body": b_ok,
                                "expected_status_codes": expected_2xx,
                                "expect_rejection": False,
                                "response_schema": None,
                                "openapi_version": openapi_version,
                                "requires_auth": op["requires_auth"],
                                "is_state_changing": state_changing,
                                "is_destructive": destructive,
                                "fixture_used": bool(fixture is not None),
                                "severity": "medium",
                                "is_mandatory": False,
                                "description": f"Tests inclusive lower boundary {min_val} for '{pname}'.",
                            }
                        )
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
                                "headers": header_defaults,
                                "body": b_bad,
                                "expected_status_codes": [400, 422],
                                "expect_rejection": True,
                                "response_schema": None,
                                "openapi_version": openapi_version,
                                "requires_auth": op["requires_auth"],
                                "is_state_changing": state_changing,
                                "is_destructive": destructive,
                                "fixture_used": bool(fixture is not None),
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
                                    "headers": header_defaults,
                                    "body": b_neg,
                                    "expected_status_codes": [400, 422],
                                    "expect_rejection": True,
                                    "response_schema": None,
                                    "openapi_version": openapi_version,
                                    "requires_auth": op["requires_auth"],
                                    "is_state_changing": state_changing,
                                    "is_destructive": destructive,
                                    "fixture_used": bool(fixture is not None),
                                    "severity": "high",
                                    "is_mandatory": True,
                                    "description": f"Tests negative value -1 for '{pname}' (min {min_val}). Must be rejected.",
                                }
                            )
                    elif isinstance(excl_min, (int, float)) and not isinstance(excl_min, bool):
                        b_bad = copy.deepcopy(valid_body)
                        b_bad[pname] = excl_min
                        cases.append(
                            {
                                "case_id": _next_id(),
                                "name": f"{method} {path} — Invalid '{pname}' = {excl_min} (exclusiveMinimum)",
                                "category": "boundary",
                                "method": method,
                                "path": resolved_path,
                                "raw_path": path,
                                "query_params": query_defaults,
                                "headers": header_defaults,
                                "body": b_bad,
                                "expected_status_codes": [400, 422],
                                "expect_rejection": True,
                                "response_schema": None,
                                "openapi_version": openapi_version,
                                "requires_auth": op["requires_auth"],
                                "is_state_changing": state_changing,
                                "is_destructive": destructive,
                                "fixture_used": bool(fixture is not None),
                                "severity": "high",
                                "is_mandatory": True,
                                "description": f"Tests value equal to exclusiveMinimum ({excl_min}) for '{pname}'.",
                            }
                        )

                    excl_max = pschema.get("exclusiveMaximum")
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
                                "headers": header_defaults,
                                "body": b_ok,
                                "expected_status_codes": expected_2xx,
                                "expect_rejection": False,
                                "response_schema": None,
                                "openapi_version": openapi_version,
                                "requires_auth": op["requires_auth"],
                                "is_state_changing": state_changing,
                                "is_destructive": destructive,
                                "fixture_used": bool(fixture is not None),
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
                                "headers": header_defaults,
                                "body": b_bad,
                                "expected_status_codes": [400, 422],
                                "expect_rejection": True,
                                "response_schema": None,
                                "openapi_version": openapi_version,
                                "requires_auth": op["requires_auth"],
                                "is_state_changing": state_changing,
                                "is_destructive": destructive,
                                "fixture_used": bool(fixture is not None),
                                "severity": "high",
                                "is_mandatory": True,
                                "description": f"Tests value above maximum ({max_val}) for '{pname}'. Must be rejected.",
                            }
                        )
                    elif isinstance(excl_max, (int, float)) and not isinstance(excl_max, bool):
                        b_bad = copy.deepcopy(valid_body)
                        b_bad[pname] = excl_max
                        cases.append(
                            {
                                "case_id": _next_id(),
                                "name": f"{method} {path} — Invalid '{pname}' = {excl_max} (exclusiveMaximum)",
                                "category": "boundary",
                                "method": method,
                                "path": resolved_path,
                                "raw_path": path,
                                "query_params": query_defaults,
                                "headers": header_defaults,
                                "body": b_bad,
                                "expected_status_codes": [400, 422],
                                "expect_rejection": True,
                                "response_schema": None,
                                "openapi_version": openapi_version,
                                "requires_auth": op["requires_auth"],
                                "is_state_changing": state_changing,
                                "is_destructive": destructive,
                                "fixture_used": bool(fixture is not None),
                                "severity": "high",
                                "is_mandatory": True,
                                "description": f"Tests value equal to exclusiveMaximum ({excl_max}) for '{pname}'.",
                            }
                        )

                # String length boundaries
                if ptype == "string":
                    if "minLength" in pschema and int(pschema["minLength"]) > 0:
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
                                "headers": header_defaults,
                                "body": s_bad,
                                "expected_status_codes": [400, 422],
                                "expect_rejection": True,
                                "response_schema": None,
                                "openapi_version": openapi_version,
                                "requires_auth": op["requires_auth"],
                                "is_state_changing": state_changing,
                                "is_destructive": destructive,
                                "fixture_used": bool(fixture is not None),
                                "severity": "medium",
                                "is_mandatory": False,
                                "description": f"Tests empty string violating minLength={pschema['minLength']}.",
                            }
                        )
                    if "maxLength" in pschema and int(pschema["maxLength"]) >= 0:
                        max_len = int(pschema["maxLength"])
                        s_over = copy.deepcopy(valid_body)
                        s_over[pname] = "x" * (max_len + 1)
                        cases.append(
                            {
                                "case_id": _next_id(),
                                "name": f"{method} {path} — Invalid over-length string '{pname}'",
                                "category": "boundary",
                                "method": method,
                                "path": resolved_path,
                                "raw_path": path,
                                "query_params": query_defaults,
                                "headers": header_defaults,
                                "body": s_over,
                                "expected_status_codes": [400, 422],
                                "expect_rejection": True,
                                "response_schema": None,
                                "openapi_version": openapi_version,
                                "requires_auth": op["requires_auth"],
                                "is_state_changing": state_changing,
                                "is_destructive": destructive,
                                "fixture_used": bool(fixture is not None),
                                "severity": "medium",
                                "is_mandatory": False,
                                "description": f"Tests length {max_len + 1} violating maxLength={max_len}.",
                            }
                        )

                # Array size boundaries
                if ptype == "array":
                    if "minItems" in pschema and int(pschema["minItems"]) > 0:
                        a_bad = copy.deepcopy(valid_body)
                        a_bad[pname] = []
                        cases.append(
                            {
                                "case_id": _next_id(),
                                "name": f"{method} {path} — Invalid empty array '{pname}'",
                                "category": "boundary",
                                "method": method,
                                "path": resolved_path,
                                "raw_path": path,
                                "query_params": query_defaults,
                                "headers": header_defaults,
                                "body": a_bad,
                                "expected_status_codes": [400, 422],
                                "expect_rejection": True,
                                "response_schema": None,
                                "openapi_version": openapi_version,
                                "requires_auth": op["requires_auth"],
                                "is_state_changing": state_changing,
                                "is_destructive": destructive,
                                "fixture_used": bool(fixture is not None),
                                "severity": "medium",
                                "is_mandatory": False,
                                "description": f"Tests empty array violating minItems={pschema['minItems']}.",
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
                            "headers": header_defaults,
                            "body": e_bad,
                            "expected_status_codes": [400, 422],
                            "expect_rejection": True,
                            "response_schema": None,
                            "openapi_version": openapi_version,
                            "requires_auth": op["requires_auth"],
                            "is_state_changing": state_changing,
                            "is_destructive": destructive,
                            "fixture_used": bool(fixture is not None),
                            "severity": "medium",
                            "is_mandatory": False,
                            "description": f"Supplies unlisted enum value for '{pname}'.",
                        }
                    )

                # Nested object missing required field check (1 level deep)
                if ptype == "object" and isinstance(valid_body.get(pname), dict):
                    nested_req = list(pschema.get("required") or [])
                    for nreq in nested_req:
                        n_bad = copy.deepcopy(valid_body)
                        n_bad[pname].pop(nreq, None)
                        cases.append(
                            {
                                "case_id": _next_id(),
                                "name": f"{method} {path} — Missing required nested field '{pname}.{nreq}'",
                                "category": "edge_case",
                                "method": method,
                                "path": resolved_path,
                                "raw_path": path,
                                "query_params": query_defaults,
                                "headers": header_defaults,
                                "body": n_bad,
                                "expected_status_codes": [400, 422],
                                "expect_rejection": True,
                                "response_schema": None,
                                "openapi_version": openapi_version,
                                "requires_auth": op["requires_auth"],
                                "is_state_changing": state_changing,
                                "is_destructive": destructive,
                                "fixture_used": bool(fixture is not None),
                                "severity": "high",
                                "is_mandatory": True,
                                "description": f"Omits required nested field '{pname}.{nreq}'. API should reject with 400/422.",
                            }
                        )

        # 3. Query & Header parameter required and boundary checks
        for p in params:
            pin = str(p.get("in") or "query").lower()
            pname = str(p.get("name") or "")
            pschema = p.get("schema") or {}
            ptype = _primary_type(pschema)

            if pin == "query":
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
                            "headers": header_defaults,
                            "body": valid_body,
                            "expected_status_codes": [400, 422],
                            "expect_rejection": True,
                            "response_schema": None,
                            "openapi_version": openapi_version,
                            "requires_auth": op["requires_auth"],
                            "is_state_changing": state_changing,
                            "is_destructive": destructive,
                            "fixture_used": bool(fixture is not None),
                            "severity": "high",
                            "is_mandatory": True,
                            "description": f"Omits required query parameter '{pname}'.",
                        }
                    )
                if ptype in ("integer", "number") and "minimum" in pschema:
                    step = 1 if ptype == "integer" else 0.5
                    q_bad = dict(query_defaults)
                    q_bad[pname] = pschema["minimum"] - step
                    cases.append(
                        {
                            "case_id": _next_id(),
                            "name": f"{method} {path} — Invalid query param '{pname}' below minimum",
                            "category": "boundary",
                            "method": method,
                            "path": resolved_path,
                            "raw_path": path,
                            "query_params": q_bad,
                            "headers": header_defaults,
                            "body": valid_body,
                            "expected_status_codes": [400, 422],
                            "expect_rejection": True,
                            "response_schema": None,
                            "openapi_version": openapi_version,
                            "requires_auth": op["requires_auth"],
                            "is_state_changing": state_changing,
                            "is_destructive": destructive,
                            "fixture_used": bool(fixture is not None),
                            "severity": "medium",
                            "is_mandatory": False,
                            "description": f"Tests query param '{pname}' below minimum ({pschema['minimum']}).",
                        }
                    )
                if isinstance(pschema.get("enum"), list) and pschema["enum"]:
                    q_enum_bad = dict(query_defaults)
                    q_enum_bad[pname] = "__INVALID_ENUM_VALUE__"
                    cases.append(
                        {
                            "case_id": _next_id(),
                            "name": f"{method} {path} — Invalid enum query param '{pname}'",
                            "category": "edge_case",
                            "method": method,
                            "path": resolved_path,
                            "raw_path": path,
                            "query_params": q_enum_bad,
                            "headers": header_defaults,
                            "body": valid_body,
                            "expected_status_codes": [400, 422],
                            "expect_rejection": True,
                            "response_schema": None,
                            "openapi_version": openapi_version,
                            "requires_auth": op["requires_auth"],
                            "is_state_changing": state_changing,
                            "is_destructive": destructive,
                            "fixture_used": bool(fixture is not None),
                            "severity": "medium",
                            "is_mandatory": False,
                            "description": f"Supplies unlisted enum value for query parameter '{pname}'.",
                        }
                    )

            elif pin == "header" and p.get("required"):
                h_missing = {k: v for k, v in header_defaults.items() if k.lower() != pname.lower()}
                cases.append(
                    {
                        "case_id": _next_id(),
                        "name": f"{method} {path} — Missing required header '{pname}'",
                        "category": "edge_case",
                        "method": method,
                        "path": resolved_path,
                        "raw_path": path,
                        "query_params": query_defaults,
                        "headers": h_missing,
                        "body": valid_body,
                        "expected_status_codes": [400, 401, 422],
                        "expect_rejection": True,
                        "response_schema": None,
                        "openapi_version": openapi_version,
                        "requires_auth": op["requires_auth"],
                        "is_state_changing": state_changing,
                        "is_destructive": destructive,
                        "fixture_used": bool(fixture is not None),
                        "severity": "high",
                        "is_mandatory": True,
                        "description": f"Omits required header parameter '{pname}'.",
                    }
                )

    return cases

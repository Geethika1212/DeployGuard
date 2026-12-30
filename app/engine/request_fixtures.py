"""User-provided request fixture lookup, validation, and missing-data diagnostics."""
from __future__ import annotations

from typing import Any

from app.engine.contract_validator import (
    _normalize_schema_for_jsonschema,
    build_json_schema_validator,
)

STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
DESTRUCTIVE_METHODS = frozenset({"DELETE"})
PRODUCTION_ENV_NAMES = frozenset({"production", "prod", "live"})


def is_state_changing_method(method: str) -> bool:
    return (method or "").upper() in STATE_CHANGING_METHODS


def is_destructive_method(method: str) -> bool:
    return (method or "").upper() in DESTRUCTIVE_METHODS


def is_production_environment(environment: str | None) -> bool:
    env = (environment or "").strip().lower()
    return env in PRODUCTION_ENV_NAMES or env.startswith("prod-") or env.startswith("production")


def get_operation_fixture(
    fixtures: dict[str, dict[str, Any]] | None,
    method: str,
    path: str,
) -> tuple[str | None, dict[str, Any] | None]:
    """Find a matching fixture by 'METHOD /path' (case-insensitive method) or exact operation key."""
    if not fixtures or not isinstance(fixtures, dict):
        return None, None
    target_key = f"{method.upper()} {path}"
    if target_key in fixtures:
        return target_key, fixtures[target_key]
    target_lower = target_key.lower()
    for key, value in fixtures.items():
        if str(key).strip().lower() == target_lower:
            return str(key), value
    return None, None


def _coerce_param_value(raw_value: Any, schema: dict[str, Any] | None) -> Any:
    """Validate parameter values without silently masking genuine type mismatches."""
    if not isinstance(schema, dict):
        return raw_value
    return raw_value


def _validate_value_against_schema(
    value: Any,
    schema: dict[str, Any] | None,
    *,
    location: str,
    openapi_version: str = "3.0.3",
) -> list[str]:
    if not isinstance(schema, dict) or not schema:
        return []
    normalized = _normalize_schema_for_jsonschema(schema)
    validator = build_json_schema_validator(normalized, openapi_version=openapi_version)
    errors: list[str] = []
    for err in sorted(validator.iter_errors(value), key=lambda e: list(map(str, e.absolute_path))):
        sub_path = ".".join(str(p) for p in err.absolute_path)
        full_path = f"{location}.{sub_path}" if sub_path else location
        errors.append(f"{full_path}: {err.message}")
    return errors


def validate_operation_fixture(
    op: dict[str, Any],
    fixture: dict[str, Any] | None,
    *,
    fixture_key: str | None = None,
) -> list[str]:
    """Validate a user-supplied operation fixture against the OpenAPI operation before sending.

    Returns a list of human-readable configuration error strings (empty if valid or absent).
    """
    if fixture is None:
        return []

    label = fixture_key or f"{op['method']} {op['path']}"
    if not isinstance(fixture, dict):
        return [f"Fixture for '{label}' must be a JSON object."]

    errors: list[str] = []
    openapi_version = str(op.get("openapi_version") or "3.0.3")

    for section in ("path_params", "query_params", "headers"):
        sec_val = fixture.get(section)
        if sec_val is not None and not isinstance(sec_val, dict):
            errors.append(f"Fixture '{label}' field '{section}' must be a JSON object.")

    if errors:
        return errors

    path_params = fixture.get("path_params") or {}
    query_params = fixture.get("query_params") or {}
    headers = fixture.get("headers") or {}
    headers_lower = {str(k).lower(): v for k, v in headers.items()}

    # Validate declared parameter values (path, query, header) when supplied in fixture
    for p in op.get("parameters") or []:
        pin = str(p.get("in") or "query").lower()
        pname = str(p.get("name") or "")
        pschema = p.get("schema") or {}
        if not pname:
            continue

        if pin == "path" and pname in path_params:
            errors.extend(
                _validate_value_against_schema(
                    _coerce_param_value(path_params[pname], pschema),
                    pschema,
                    location=f"path.{pname}",
                    openapi_version=openapi_version,
                )
            )
        elif pin == "query" and pname in query_params:
            errors.extend(
                _validate_value_against_schema(
                    _coerce_param_value(query_params[pname], pschema),
                    pschema,
                    location=f"query.{pname}",
                    openapi_version=openapi_version,
                )
            )
        elif pin == "header" and pname.lower() in headers_lower:
            errors.extend(
                _validate_value_against_schema(
                    _coerce_param_value(headers_lower[pname.lower()], pschema),
                    pschema,
                    location=f"header.{pname}",
                    openapi_version=openapi_version,
                )
            )

    # Validate request body fixture against OpenAPI requestBody schema
    req_schema = op.get("request_body_schema")
    if "body" in fixture and fixture["body"] is not None:
        if req_schema:
            errors.extend(
                _validate_value_against_schema(
                    fixture["body"],
                    req_schema,
                    location="body",
                    openapi_version=openapi_version,
                )
            )
    elif fixture.get("body") is None and "body" in fixture and op.get("request_body_required"):
        errors.append(f"Fixture '{label}' explicitly sets 'body' to null, but request body is required.")

    return errors


def validate_fixtures_map(
    doc_operations: list[dict[str, Any]],
    fixtures: dict[str, dict[str, Any]] | None,
) -> dict[str, Any]:
    """Validate an entire fixtures dictionary against parsed OpenAPI operations."""
    if not fixtures:
        return {"valid": True, "errors": [], "matched_operations": [], "unmatched_keys": []}

    if not isinstance(fixtures, dict):
        return {
            "valid": False,
            "errors": ["Request fixtures must be a JSON object keyed by 'METHOD /path'."],
            "matched_operations": [],
            "unmatched_keys": [],
        }

    op_map = {f"{op['method'].upper()} {op['path']}".lower(): op for op in doc_operations}
    errors: list[str] = []
    matched: list[str] = []
    unmatched: list[str] = []

    for key, fx in fixtures.items():
        lk = str(key).strip().lower()
        op = op_map.get(lk)
        if op is None:
            unmatched.append(str(key))
            continue
        matched.append(f"{op['method']} {op['path']}")
        fx_errors = validate_operation_fixture(op, fx, fixture_key=str(key))
        errors.extend(fx_errors)

    return {
        "valid": len(errors) == 0,
        "errors": errors,
        "matched_operations": matched,
        "unmatched_keys": unmatched,
    }

"""OpenAPI JSON/YAML validation, $ref resolution, and JSON Schema response validation."""
from __future__ import annotations

import copy
from typing import Any

from jsonschema import Draft7Validator, Draft202012Validator

from app.config import settings
from app.utils.parsers import ParseError, parse_json_or_yaml

HTTP_METHODS = {"get", "post", "put", "patch", "delete"}
TYPE_ALIASES = {
    "str": "string",
    "string": "string",
    "int": "integer",
    "integer": "integer",
    "float": "number",
    "number": "number",
    "bool": "boolean",
    "boolean": "boolean",
    "dict": "object",
    "object": "object",
    "list": "array",
    "array": "array",
    "null": "null",
    "none": "null",
    "any": "any",
}


class ContractValidationError(ValueError):
    """Raised when an OpenAPI document fails structural validation."""

    def __init__(self, message: str, errors: list[str] | None = None) -> None:
        super().__init__(message)
        self.errors = errors or [message]


def build_json_schema_validator(schema: dict[str, Any], *, openapi_version: str = "3.0.3"):
    """Select JSON Schema validator matching the OpenAPI version (Draft 2020-12 for 3.1, Draft-07 otherwise)."""
    if str(openapi_version or "").startswith("3.1"):
        return Draft202012Validator(schema)
    return Draft7Validator(schema)


def resolve_ref(
    doc: dict[str, Any],
    node: Any,
    _depth: int = 0,
    _seen: frozenset[str] = frozenset(),
) -> Any:
    """Safely resolve local JSON Pointer $ref entries inside an OpenAPI document (cycle-safe)."""
    if _depth > 16:
        return node
    if isinstance(node, dict):
        if "$ref" in node and isinstance(node["$ref"], str):
            ref = node["$ref"]
            if ref.startswith("#/"):
                if ref in _seen:
                    return {k: v for k, v in node.items() if k != "$ref"}
                parts = ref[2:].split("/")
                current: Any = doc
                for part in parts:
                    unescaped = part.replace("~1", "/").replace("~0", "~")
                    if isinstance(current, dict) and unescaped in current:
                        current = current[unescaped]
                    else:
                        return node
                next_seen = _seen | {ref}
                resolved = resolve_ref(doc, copy.deepcopy(current), _depth + 1, next_seen)
                if isinstance(resolved, dict):
                    merged = dict(resolved)
                    for k, v in node.items():
                        if k != "$ref":
                            merged[k] = resolve_ref(doc, v, _depth + 1, next_seen)
                    return merged
                return resolved
        return {k: resolve_ref(doc, v, _depth + 1, _seen) for k, v in node.items()}
    if isinstance(node, list):
        return [resolve_ref(doc, item, _depth + 1, _seen) for item in node]
    return node


def _normalize_schema_for_jsonschema(schema: dict[str, Any]) -> dict[str, Any]:
    """Adapt OpenAPI 3.0 keywords (e.g., nullable: true) to Draft-07 JSON Schema."""
    if not isinstance(schema, dict):
        return {}
    out = copy.deepcopy(schema)

    def _walk(node: Any) -> Any:
        if isinstance(node, dict):
            nullable = node.pop("nullable", False)
            if nullable and "type" in node:
                t = node["type"]
                if isinstance(t, str) and t != "null":
                    node["type"] = [t, "null"]
                elif isinstance(t, list) and "null" not in t:
                    node["type"] = list(t) + ["null"]
            # Handle OpenAPI 3.0 boolean exclusiveMinimum/Maximum vs numeric
            if isinstance(node.get("exclusiveMinimum"), bool) and node["exclusiveMinimum"] is True:
                if "minimum" in node:
                    node["exclusiveMinimum"] = node.pop("minimum")
                else:
                    node.pop("exclusiveMinimum")
            elif isinstance(node.get("exclusiveMinimum"), bool):
                node.pop("exclusiveMinimum")

            if isinstance(node.get("exclusiveMaximum"), bool) and node["exclusiveMaximum"] is True:
                if "maximum" in node:
                    node["exclusiveMaximum"] = node.pop("maximum")
                else:
                    node.pop("exclusiveMaximum")
            elif isinstance(node.get("exclusiveMaximum"), bool):
                node.pop("exclusiveMaximum")

            for k in list(node.keys()):
                node[k] = _walk(node[k])
        elif isinstance(node, list):
            return [_walk(i) for i in node]
        return node

    return _walk(out)


def parse_and_validate_openapi(
    raw_content: str | bytes,
    preferred_format: str | None = None,
) -> tuple[dict[str, Any], str, dict[str, Any]]:
    """Parse OpenAPI JSON/YAML, validate structure, and return (doc, format, summary)."""
    try:
        doc, detected_fmt = parse_json_or_yaml(
            raw_content,
            preferred_format=None if preferred_format == "auto" else preferred_format,
            max_bytes=settings.MAX_CONTRACT_SIZE_BYTES,
        )
    except ParseError as exc:
        raise ContractValidationError(str(exc), [str(exc)]) from exc

    errors: list[str] = []
    openapi_version = doc.get("openapi") or doc.get("swagger")
    if not openapi_version or not isinstance(openapi_version, str):
        errors.append("Missing required top-level 'openapi' version field (e.g., '3.0.3' or '3.1.0').")
    elif not (openapi_version.startswith("3.") or openapi_version.startswith("2.")):
        errors.append(f"Unsupported OpenAPI/Swagger version '{openapi_version}'. Expected 3.x (or 2.0).")

    info = doc.get("info")
    if not isinstance(info, dict) or not info.get("title"):
        errors.append("Missing required 'info.title' field in OpenAPI specification.")

    paths = doc.get("paths")
    if not isinstance(paths, dict) or len(paths) == 0:
        errors.append("OpenAPI specification must contain a non-empty 'paths' object.")

    if errors:
        raise ContractValidationError(
            "Invalid OpenAPI contract: " + " | ".join(errors),
            errors=errors,
        )

    operations = extract_operations(doc)
    servers = doc.get("servers") or []
    server_urls = [s.get("url") for s in servers if isinstance(s, dict) and s.get("url")]
    summary = {
        "openapi_version": openapi_version,
        "title": info.get("title", ""),
        "api_version": str(info.get("version", "")),
        "description": str(info.get("description", "")),
        "servers": server_urls,
        "path_count": len(paths),
        "operation_count": len(operations),
        "security_schemes": list(((doc.get("components") or {}).get("securitySchemes") or {}).keys()),
        "operations": [
            {
                "method": op["method"],
                "path": op["path"],
                "summary": op["summary"],
                "requires_auth": op["requires_auth"],
                "response_codes": sorted(op["responses"].keys()),
            }
            for op in operations
        ],
    }
    return doc, detected_fmt, summary


def extract_operations(doc: dict[str, Any]) -> list[dict[str, Any]]:
    """Extract normalized operation definitions with resolved schemas from OpenAPI 3.x (and basic 2.0)."""
    global_security = doc.get("security")
    paths = doc.get("paths") or {}
    operations: list[dict[str, Any]] = []

    for path, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue
        path_params = path_item.get("parameters") or []
        for method_key, op_raw in path_item.items():
            ml = method_key.lower()
            if ml not in HTTP_METHODS or not isinstance(op_raw, dict):
                continue

            op_params_raw = list(path_params) + list(op_raw.get("parameters") or [])
            parameters: list[dict[str, Any]] = []
            for p in op_params_raw:
                resolved_p = resolve_ref(doc, p)
                if not isinstance(resolved_p, dict):
                    continue
                schema = resolved_p.get("schema")
                if not schema and "type" in resolved_p:
                    # Swagger 2.0 style
                    schema = {k: resolved_p[k] for k in ("type", "format", "enum", "minimum", "maximum") if k in resolved_p}
                parameters.append(
                    {
                        "name": resolved_p.get("name", ""),
                        "in": resolved_p.get("in", "query"),
                        "required": bool(resolved_p.get("required", False)),
                        "schema": resolve_ref(doc, schema) if isinstance(schema, dict) else {},
                        "example": resolved_p.get("example"),
                    }
                )

            # Request body schema
            request_body_schema: dict[str, Any] | None = None
            request_body_required = False
            req_body_raw = op_raw.get("requestBody")
            if isinstance(req_body_raw, dict):
                rb = resolve_ref(doc, req_body_raw)
                request_body_required = bool(rb.get("required", False))
                content = rb.get("content") or {}
                json_media = content.get("application/json") or next(
                    (v for k, v in content.items() if "json" in k.lower()), None
                )
                if isinstance(json_media, dict) and isinstance(json_media.get("schema"), dict):
                    request_body_schema = resolve_ref(doc, json_media["schema"])
            else:
                # Swagger 2.0 body param
                for p in op_params_raw:
                    rp = resolve_ref(doc, p)
                    if isinstance(rp, dict) and rp.get("in") == "body" and isinstance(rp.get("schema"), dict):
                        request_body_schema = resolve_ref(doc, rp["schema"])
                        request_body_required = bool(rp.get("required", False))
                        break

            # Responses
            responses: dict[str, dict[str, Any]] = {}
            for code, resp_raw in (op_raw.get("responses") or {}).items():
                if not isinstance(resp_raw, dict):
                    continue
                resp = resolve_ref(doc, resp_raw)
                resp_schema: dict[str, Any] | None = None
                content = resp.get("content") or {}
                json_media = content.get("application/json") or next(
                    (v for k, v in content.items() if "json" in k.lower()), None
                )
                if isinstance(json_media, dict) and isinstance(json_media.get("schema"), dict):
                    resp_schema = resolve_ref(doc, json_media["schema"])
                elif isinstance(resp.get("schema"), dict):
                    resp_schema = resolve_ref(doc, resp["schema"])
                responses[str(code)] = {
                    "description": str(resp.get("description", "")),
                    "schema": resp_schema,
                }

            # Effective security requirement
            op_security = op_raw.get("security") if "security" in op_raw else global_security
            requires_auth = bool(
                isinstance(op_security, list)
                and len(op_security) > 0
                and any(bool(entry) for entry in op_security if isinstance(entry, dict))
            )

            operations.append(
                {
                    "path": path,
                    "method": ml.upper(),
                    "openapi_version": str(doc.get("openapi") or doc.get("swagger") or "3.0.3"),
                    "operation_id": op_raw.get("operationId", f"{ml}_{path}"),
                    "summary": str(op_raw.get("summary", "")),
                    "description": str(op_raw.get("description", "")),
                    "parameters": parameters,
                    "request_body_schema": request_body_schema,
                    "request_body_required": request_body_required,
                    "responses": responses,
                    "requires_auth": requires_auth,
                    "security": op_security or [],
                    "tags": op_raw.get("tags") or [],
                }
            )
    return operations


def validate_response_against_schema(
    body: Any,
    schema: dict[str, Any],
    *,
    strict_additional_properties: bool = True,
    openapi_version: str = "3.0.3",
) -> list[dict[str, str]]:
    """Validate a parsed JSON response body against an OpenAPI schema.

    Returns a list of structured defects: {issue_type, path, message, severity}.
    """
    if not schema:
        return []

    normalized = _normalize_schema_for_jsonschema(schema)

    def _apply_strict(node: Any) -> Any:
        if isinstance(node, dict):
            has_composition = any(k in node for k in ("allOf", "oneOf", "anyOf"))
            if (
                strict_additional_properties
                and not has_composition
                and (node.get("type") == "object" or "properties" in node)
                and "properties" in node
                and "additionalProperties" not in node
            ):
                node["additionalProperties"] = False
            if isinstance(node.get("properties"), dict):
                node["properties"] = {k: _apply_strict(v) for k, v in node["properties"].items()}
            if isinstance(node.get("patternProperties"), dict):
                node["patternProperties"] = {
                    k: _apply_strict(v) for k, v in node["patternProperties"].items()
                }
            if isinstance(node.get("items"), dict):
                node["items"] = _apply_strict(node["items"])
            for comp_key in ("oneOf", "anyOf"):
                if isinstance(node.get(comp_key), list):
                    node[comp_key] = [_apply_strict(item) for item in node[comp_key]]
        return node

    if strict_additional_properties:
        normalized = _apply_strict(normalized)

    validator = build_json_schema_validator(normalized, openapi_version=openapi_version)
    issues: list[dict[str, str]] = []
    for err in sorted(validator.iter_errors(body), key=lambda e: list(map(str, e.absolute_path))):
        path = ".".join(str(p) for p in err.absolute_path) or "$"
        if err.validator == "required":
            issues.append(
                {
                    "issue_type": "missing_required_field",
                    "path": path,
                    "message": f"Missing required response field at '{path}': {err.message}",
                    "severity": "critical",
                }
            )
        elif err.validator == "type":
            issues.append(
                {
                    "issue_type": "incorrect_type",
                    "path": path,
                    "message": f"Incorrect data type at '{path}': {err.message}",
                    "severity": "critical",
                }
            )
        elif err.validator == "additionalProperties":
            issues.append(
                {
                    "issue_type": "unexpected_extra_field",
                    "path": path,
                    "message": f"Unexpected extra field at '{path}': {err.message}",
                    "severity": "medium",
                }
            )
        else:
            issues.append(
                {
                    "issue_type": f"schema_{err.validator}",
                    "path": path,
                    "message": f"Schema constraint violation at '{path}': {err.message}",
                    "severity": "high",
                }
            )
    return issues


def _get_nested_value(data: Any, dotted_path: str) -> tuple[bool, Any]:
    """Retrieve a value from nested dict/list using dot notation (e.g., 'items.0.id' or 'items[0].id')."""
    normalized = dotted_path.replace("[", ".").replace("]", "")
    parts = [p for p in normalized.split(".") if p != ""]
    current = data
    for part in parts:
        if isinstance(current, dict) and part in current:
            current = current[part]
        elif isinstance(current, list) and part.isdigit():
            idx = int(part)
            if 0 <= idx < len(current):
                current = current[idx]
            else:
                return False, None
        else:
            return False, None
    return True, current


def _matches_expected_type(value: Any, expected_type: str) -> bool:
    t = TYPE_ALIASES.get(expected_type.strip().lower(), expected_type.strip().lower())
    if t == "any":
        return True
    if t == "null":
        return value is None
    if t == "boolean":
        return isinstance(value, bool)
    if t == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if t == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if t == "string":
        return isinstance(value, str)
    if t == "object":
        return isinstance(value, dict)
    if t == "array":
        return isinstance(value, list)
    return False


def validate_manual_fields(body: Any, expected_fields: dict[str, str]) -> list[dict[str, str]]:
    """Validate user-configured expected response fields and data types for Contract-Free Mode."""
    issues: list[dict[str, str]] = []
    for field_path, expected_type in expected_fields.items():
        found, value = _get_nested_value(body, field_path)
        if not found:
            issues.append(
                {
                    "issue_type": "missing_required_field",
                    "path": field_path,
                    "message": f"Expected field '{field_path}' was not found in the response body.",
                    "severity": "critical",
                }
            )
            continue
        if not _matches_expected_type(value, expected_type):
            actual_type = "null" if value is None else type(value).__name__
            issues.append(
                {
                    "issue_type": "incorrect_type",
                    "path": field_path,
                    "message": (
                        f"Field '{field_path}' expected type '{expected_type}' "
                        f"but got '{actual_type}' (value: {repr(value)[:80]})."
                    ),
                    "severity": "critical",
                }
            )
    return issues

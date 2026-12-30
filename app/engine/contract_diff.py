"""Semantic OpenAPI V1 vs V2 contract comparison and compatibility classifier."""
from __future__ import annotations

from typing import Any

from app.engine.contract_validator import extract_operations, parse_and_validate_openapi


def _schema_type(schema: dict[str, Any] | None) -> str:
    if not isinstance(schema, dict):
        return "unknown"
    t = schema.get("type")
    if isinstance(t, list):
        return "|".join(sorted(str(x) for x in t))
    if t:
        return str(t)
    if "properties" in schema:
        return "object"
    if "items" in schema:
        return "array"
    return "unknown"


def _compare_schemas(
    v1_schema: dict[str, Any] | None,
    v2_schema: dict[str, Any] | None,
    *,
    location: str,
    endpoint: str,
    method: str,
    is_request: bool,
    changes: list[dict[str, Any]],
    prefix: str = "",
) -> None:
    if v1_schema is None and v2_schema is None:
        return
    if v1_schema is None and v2_schema is not None:
        changes.append(
            {
                "change_type": f"added_{location}_schema",
                "endpoint": endpoint,
                "method": method,
                "field": prefix or "$",
                "breaking": False,
                "severity": "info",
                "description": f"Added {location} schema at '{prefix or '$'}'.",
            }
        )
        return
    if v1_schema is not None and v2_schema is None:
        changes.append(
            {
                "change_type": f"removed_{location}_schema",
                "endpoint": endpoint,
                "method": method,
                "field": prefix or "$",
                "breaking": True,
                "severity": "critical",
                "description": f"Removed {location} schema at '{prefix or '$'}'.",
            }
        )
        return

    t1 = _schema_type(v1_schema)
    t2 = _schema_type(v2_schema)
    if t1 != t2 and t1 != "unknown" and t2 != "unknown":
        changes.append(
            {
                "change_type": f"{location}_type_changed",
                "endpoint": endpoint,
                "method": method,
                "field": prefix or "$",
                "breaking": True,
                "severity": "critical",
                "description": f"Changed {location} data type at '{prefix or '$'}' from '{t1}' to '{t2}'.",
            }
        )
        return

    # Compare object properties
    p1 = (v1_schema or {}).get("properties") or {}
    p2 = (v2_schema or {}).get("properties") or {}
    req1 = set((v1_schema or {}).get("required") or [])
    req2 = set((v2_schema or {}).get("required") or [])

    if isinstance(p1, dict) and isinstance(p2, dict):
        for prop_name in sorted(set(p1.keys()) | set(p2.keys())):
            field_path = f"{prefix}.{prop_name}" if prefix else prop_name
            in_v1 = prop_name in p1
            in_v2 = prop_name in p2

            if in_v1 and not in_v2:
                # Removing a response field breaks clients; removing a required request field may also break strict clients
                breaking = (not is_request) or (prop_name in req1)
                changes.append(
                    {
                        "change_type": f"removed_{location}_field",
                        "endpoint": endpoint,
                        "method": method,
                        "field": field_path,
                        "breaking": breaking,
                        "severity": "critical" if breaking else "medium",
                        "description": (
                            f"Removed {location} field '{field_path}'"
                            + (" (previously required)." if prop_name in req1 else ".")
                        ),
                    }
                )
            elif not in_v1 and in_v2:
                newly_req = prop_name in req2
                breaking = is_request and newly_req
                changes.append(
                    {
                        "change_type": f"added_required_{location}_field" if breaking else f"added_{location}_field",
                        "endpoint": endpoint,
                        "method": method,
                        "field": field_path,
                        "breaking": breaking,
                        "severity": "critical" if breaking else "info",
                        "description": (
                            f"Added newly required {location} field '{field_path}'."
                            if breaking
                            else f"Added optional {location} field '{field_path}'."
                        ),
                    }
                )
            else:
                if is_request and prop_name not in req1 and prop_name in req2:
                    changes.append(
                        {
                            "change_type": "request_field_became_required",
                            "endpoint": endpoint,
                            "method": method,
                            "field": field_path,
                            "breaking": True,
                            "severity": "critical",
                            "description": f"Existing request field '{field_path}' became newly required.",
                        }
                    )
                elif not is_request and prop_name in req1 and prop_name not in req2:
                    changes.append(
                        {
                            "change_type": "response_field_became_optional",
                            "endpoint": endpoint,
                            "method": method,
                            "field": field_path,
                            "breaking": True,
                            "severity": "high",
                            "description": f"Response field '{field_path}' is no longer guaranteed (removed from required).",
                        }
                    )
                elif prop_name in req1 and prop_name not in req2 and is_request:
                    changes.append(
                        {
                            "change_type": "request_field_became_optional",
                            "endpoint": endpoint,
                            "method": method,
                            "field": field_path,
                            "breaking": False,
                            "severity": "info",
                            "description": f"Request field '{field_path}' relaxed from required to optional.",
                        }
                    )
                _compare_schemas(
                    p1[prop_name],
                    p2[prop_name],
                    location=location,
                    endpoint=endpoint,
                    method=method,
                    is_request=is_request,
                    changes=changes,
                    prefix=field_path,
                )

    # Compare array item schemas
    if t1 == "array" and t2 == "array":
        items1 = (v1_schema or {}).get("items")
        items2 = (v2_schema or {}).get("items")
        if isinstance(items1, dict) and isinstance(items2, dict):
            _compare_schemas(
                items1,
                items2,
                location=location,
                endpoint=endpoint,
                method=method,
                is_request=is_request,
                changes=changes,
                prefix=f"{prefix}[]" if prefix else "[]",
            )


def compare_openapi_docs(v1_doc: dict[str, Any], v2_doc: dict[str, Any]) -> dict[str, Any]:
    """Compare two validated OpenAPI documents and classify breaking vs non-breaking changes."""
    ops_v1 = {(op["method"], op["path"]): op for op in extract_operations(v1_doc)}
    ops_v2 = {(op["method"], op["path"]): op for op in extract_operations(v2_doc)}

    paths_v1 = {p for _, p in ops_v1.keys()}
    paths_v2 = {p for _, p in ops_v2.keys()}

    added_endpoints: list[dict[str, str]] = []
    removed_endpoints: list[dict[str, str]] = []
    changed_methods: list[dict[str, Any]] = []
    changes: list[dict[str, Any]] = []

    # Track paths where HTTP methods changed
    for path in sorted(paths_v1 & paths_v2):
        m1 = {m for m, p in ops_v1 if p == path}
        m2 = {m for m, p in ops_v2 if p == path}
        if m1 != m2:
            changed_methods.append(
                {
                    "path": path,
                    "v1_methods": sorted(m1),
                    "v2_methods": sorted(m2),
                    "removed_methods": sorted(m1 - m2),
                    "added_methods": sorted(m2 - m1),
                }
            )

    for key in sorted(set(ops_v1.keys()) | set(ops_v2.keys())):
        method, path = key
        in1 = key in ops_v1
        in2 = key in ops_v2

        if in1 and not in2:
            removed_endpoints.append({"method": method, "path": path})
            changes.append(
                {
                    "change_type": "removed_endpoint",
                    "endpoint": path,
                    "method": method,
                    "field": f"{method} {path}",
                    "breaking": True,
                    "severity": "critical",
                    "description": f"Removed API operation {method} {path} that existed in V1.",
                }
            )
            continue

        if not in1 and in2:
            added_endpoints.append({"method": method, "path": path})
            changes.append(
                {
                    "change_type": "added_endpoint",
                    "endpoint": path,
                    "method": method,
                    "field": f"{method} {path}",
                    "breaking": False,
                    "severity": "info",
                    "description": f"Added new API operation {method} {path} (non-breaking).",
                }
            )
            continue

        op1 = ops_v1[key]
        op2 = ops_v2[key]

        # Compare parameters
        params1 = {(p["in"], p["name"]): p for p in op1["parameters"]}
        params2 = {(p["in"], p["name"]): p for p in op2["parameters"]}

        for pkey in sorted(set(params1.keys()) | set(params2.keys())):
            pin, pname = pkey
            if pkey in params1 and pkey not in params2:
                was_req = params1[pkey]["required"]
                changes.append(
                    {
                        "change_type": "removed_parameter",
                        "endpoint": path,
                        "method": method,
                        "field": f"{pin}.{pname}",
                        "breaking": True,
                        "severity": "high" if was_req else "medium",
                        "description": f"Removed {pin} parameter '{pname}'.",
                    }
                )
            elif pkey not in params1 and pkey in params2:
                is_req = params2[pkey]["required"]
                changes.append(
                    {
                        "change_type": "added_required_parameter" if is_req else "added_parameter",
                        "endpoint": path,
                        "method": method,
                        "field": f"{pin}.{pname}",
                        "breaking": is_req,
                        "severity": "critical" if is_req else "info",
                        "description": (
                            f"Added newly required {pin} parameter '{pname}'."
                            if is_req
                            else f"Added optional {pin} parameter '{pname}' (non-breaking)."
                        ),
                    }
                )
            else:
                pr1 = params1[pkey]
                pr2 = params2[pkey]
                if not pr1["required"] and pr2["required"]:
                    changes.append(
                        {
                            "change_type": "parameter_became_required",
                            "endpoint": path,
                            "method": method,
                            "field": f"{pin}.{pname}",
                            "breaking": True,
                            "severity": "critical",
                            "description": f"{pin} parameter '{pname}' changed from optional to required.",
                        }
                    )
                elif pr1["required"] and not pr2["required"]:
                    changes.append(
                        {
                            "change_type": "parameter_became_optional",
                            "endpoint": path,
                            "method": method,
                            "field": f"{pin}.{pname}",
                            "breaking": False,
                            "severity": "info",
                            "description": f"{pin} parameter '{pname}' relaxed from required to optional.",
                        }
                    )
                pt1 = _schema_type(pr1.get("schema"))
                pt2 = _schema_type(pr2.get("schema"))
                if pt1 != pt2 and pt1 != "unknown" and pt2 != "unknown":
                    changes.append(
                        {
                            "change_type": "parameter_type_changed",
                            "endpoint": path,
                            "method": method,
                            "field": f"{pin}.{pname}",
                            "breaking": True,
                            "severity": "critical",
                            "description": f"{pin} parameter '{pname}' changed type from '{pt1}' to '{pt2}'.",
                        }
                    )

        # Compare request bodies
        _compare_schemas(
            op1.get("request_body_schema"),
            op2.get("request_body_schema"),
            location="request",
            endpoint=path,
            method=method,
            is_request=True,
            changes=changes,
        )

        # Compare responses
        resp_codes = sorted(set(op1["responses"].keys()) | set(op2["responses"].keys()))
        for code in resp_codes:
            if code in op1["responses"] and code not in op2["responses"]:
                changes.append(
                    {
                        "change_type": "removed_response_code",
                        "endpoint": path,
                        "method": method,
                        "field": f"response.{code}",
                        "breaking": code.startswith("2"),
                        "severity": "critical" if code.startswith("2") else "medium",
                        "description": f"Removed HTTP {code} response definition.",
                    }
                )
            elif code not in op1["responses"] and code in op2["responses"]:
                changes.append(
                    {
                        "change_type": "added_response_code",
                        "endpoint": path,
                        "method": method,
                        "field": f"response.{code}",
                        "breaking": False,
                        "severity": "info",
                        "description": f"Added HTTP {code} response definition.",
                    }
                )
            else:
                _compare_schemas(
                    op1["responses"][code].get("schema"),
                    op2["responses"][code].get("schema"),
                    location=f"response_{code}",
                    endpoint=path,
                    method=method,
                    is_request=False,
                    changes=changes,
                )

    breaking_changes = [c for c in changes if c["breaking"]]
    non_breaking_changes = [c for c in changes if not c["breaking"]]

    if breaking_changes:
        compatibility_status = "BREAKING_CHANGES"
        compatibility_summary = (
            f"Incompatible: {len(breaking_changes)} breaking change(s) and "
            f"{len(non_breaking_changes)} non-breaking change(s) detected."
        )
    elif non_breaking_changes:
        compatibility_status = "NON_BREAKING_CHANGES"
        compatibility_summary = (
            f"Backward compatible: 0 breaking changes, {len(non_breaking_changes)} non-breaking change(s) detected."
        )
    else:
        compatibility_status = "COMPATIBLE"
        compatibility_summary = "No differences detected between V1 and V2 contracts."

    return {
        "v1_title": (v1_doc.get("info") or {}).get("title", ""),
        "v1_version": str((v1_doc.get("info") or {}).get("version", "")),
        "v2_title": (v2_doc.get("info") or {}).get("title", ""),
        "v2_version": str((v2_doc.get("info") or {}).get("version", "")),
        "compatibility_status": compatibility_status,
        "compatibility_summary": compatibility_summary,
        "total_changes": len(changes),
        "breaking_count": len(breaking_changes),
        "non_breaking_count": len(non_breaking_changes),
        "added_endpoints": added_endpoints,
        "removed_endpoints": removed_endpoints,
        "changed_methods": changed_methods,
        "breaking_changes": breaking_changes,
        "non_breaking_changes": non_breaking_changes,
        "all_changes": changes,
    }


def compare_openapi_raw(
    v1_content: str,
    v2_content: str,
    v1_format: str = "auto",
    v2_format: str = "auto",
) -> dict[str, Any]:
    """Parse, validate, and compare two raw OpenAPI JSON/YAML contract strings."""
    v1_doc, _, _ = parse_and_validate_openapi(v1_content, preferred_format=v1_format)
    v2_doc, _, _ = parse_and_validate_openapi(v2_content, preferred_format=v2_format)
    return compare_openapi_docs(v1_doc, v2_doc)

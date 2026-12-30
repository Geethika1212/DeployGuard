"""Tests for OpenAPI validation, schema validation, and V1 vs V2 diff (Scenarios F & G)."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.engine.contract_diff import compare_openapi_raw
from app.engine.contract_validator import (
    ContractValidationError,
    parse_and_validate_openapi,
    validate_response_against_schema,
)

CONTRACTS_DIR = Path(__file__).resolve().parent.parent / "contracts"


def test_parse_valid_yaml_and_json_contract() -> None:
    yaml_text = (CONTRACTS_DIR / "food_api_v1.yaml").read_text(encoding="utf-8")
    doc, fmt, summary = parse_and_validate_openapi(yaml_text)
    assert fmt == "yaml"
    assert summary["operation_count"] == 4

    json_text = json.dumps(doc)
    _, fmt2, summary2 = parse_and_validate_openapi(json_text)
    assert fmt2 == "json"
    assert summary2["operation_count"] == 4


def test_invalid_contract_raises_clear_error() -> None:
    with pytest.raises(ContractValidationError):
        parse_and_validate_openapi("title: not-openapi\nfoo: bar")


def test_schema_validation_detects_missing_type_and_extra() -> None:
    schema = {
        "type": "object",
        "required": ["id", "price"],
        "properties": {
            "id": {"type": "integer"},
            "price": {"type": "number"},
        },
    }
    issues = validate_response_against_schema(
        {"price": "12.99", "extra_leak": True}, schema, strict_additional_properties=True
    )
    types = {i["issue_type"] for i in issues}
    assert "missing_required_field" in types
    assert "incorrect_type" in types
    assert "unexpected_extra_field" in types


def test_contract_diff_breaking_changes() -> None:
    v1 = (CONTRACTS_DIR / "food_api_v1.yaml").read_text(encoding="utf-8")
    v2 = (CONTRACTS_DIR / "food_api_v2_breaking.yaml").read_text(encoding="utf-8")
    diff = compare_openapi_raw(v1, v2)
    assert diff["compatibility_status"] == "BREAKING_CHANGES"
    assert diff["breaking_count"] >= 2
    change_types = {c["change_type"] for c in diff["breaking_changes"]}
    assert "removed_endpoint" in change_types
    assert "added_required_request_field" in change_types


def test_contract_diff_non_breaking_changes() -> None:
    v1 = (CONTRACTS_DIR / "food_api_v1.yaml").read_text(encoding="utf-8")
    v2 = (CONTRACTS_DIR / "food_api_v2_compatible.yaml").read_text(encoding="utf-8")
    diff = compare_openapi_raw(v1, v2)
    assert diff["compatibility_status"] == "NON_BREAKING_CHANGES"
    assert diff["breaking_count"] == 0
    assert diff["non_breaking_count"] >= 1

"""Pydantic schemas for API requests and responses."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

HTTPMethod = Literal["GET", "POST", "PUT", "PATCH", "DELETE"]
AuthType = Literal["none", "bearer", "basic", "api_key", "inherit"]
TestStatus = Literal["PASS", "FAIL", "BLOCKED", "ERROR", "NOT CONFIGURED"]
Severity = Literal["info", "low", "medium", "high", "critical"]
LatencyEnforcement = Literal["mandatory", "advisory"]


class AuthConfig(BaseModel):
    """Authentication configuration for a project or endpoint test."""

    type: AuthType = "none"
    token: str | None = None
    username: str | None = None
    password: str | None = None
    api_key_name: str | None = "X-API-Key"
    api_key_value: str | None = None
    api_key_in: Literal["header", "query"] = "header"
    invalid_token_override: str | None = None


class BusinessMapping(BaseModel):
    """Optional mapping of an API endpoint path to business functionality."""

    path: str
    feature: str
    criticality: Literal["low", "medium", "high", "critical"] = "medium"
    impact_description: str = ""


class ProjectCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=140)
    description: str = ""
    base_url: str = ""
    environment: str = "Staging"
    default_auth: AuthConfig = Field(default_factory=AuthConfig)
    business_mappings: dict[str, dict[str, str]] = Field(default_factory=dict)
    tags: list[str] = Field(default_factory=list)


class ProjectUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=140)
    description: str | None = None
    base_url: str | None = None
    environment: str | None = None
    default_auth: AuthConfig | None = None
    business_mappings: dict[str, dict[str, str]] | None = None
    tags: list[str] | None = None


class ProjectResponse(BaseModel):
    id: int
    name: str
    description: str
    base_url: str
    environment: str
    default_auth_type: str
    default_auth_configured: bool
    default_auth_summary: dict[str, Any]
    business_mappings: dict[str, dict[str, str]]
    tags: list[str]
    is_demo: bool
    contract_count: int = 0
    test_case_count: int = 0
    audit_count: int = 0
    latest_health_score: float | None = None
    latest_decision: str | None = None
    created_at: datetime
    updated_at: datetime


class ContractUpload(BaseModel):
    project_id: int
    name: str = Field(..., min_length=1, max_length=160)
    version_label: str = "v1"
    raw_content: str = Field(..., min_length=1)
    raw_format: Literal["json", "yaml", "auto"] = "auto"
    is_baseline: bool = False


class ContractValidateRequest(BaseModel):
    raw_content: str = Field(..., min_length=1)
    raw_format: Literal["json", "yaml", "auto"] = "auto"


class ContractCompareRequest(BaseModel):
    v1_contract_id: int | None = None
    v2_contract_id: int | None = None
    v1_content: str | None = None
    v2_content: str | None = None
    v1_format: Literal["json", "yaml", "auto"] = "auto"
    v2_format: Literal["json", "yaml", "auto"] = "auto"


class EndpointTestCaseCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=160)
    description: str = ""
    method: HTTPMethod = "GET"
    path: str = Field(..., min_length=1, max_length=500)
    headers: dict[str, str] = Field(default_factory=dict)
    query_params: dict[str, str] = Field(default_factory=dict)
    body: dict[str, Any] | list[Any] | str | None = None
    auth: AuthConfig = Field(default_factory=lambda: AuthConfig(type="inherit"))
    expected_status_codes: list[int] = Field(default_factory=list)
    expected_fields: dict[str, str] = Field(default_factory=dict)
    expect_json: bool = True
    max_latency_ms: float | None = Field(default=None, gt=0)
    latency_samples: int = Field(default=3, ge=1, le=10)
    criticality: Literal["low", "medium", "high", "critical"] = "medium"
    is_mandatory: bool = True
    business_impact: str = ""
    require_auth_check: bool = False

    @field_validator("expected_status_codes")
    @classmethod
    def check_status_codes(cls, v: list[int]) -> list[int]:
        for code in v:
            if code < 100 or code > 599:
                raise ValueError(f"Invalid HTTP status code: {code}")
        return v


class EndpointTestCaseUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=160)
    description: str | None = None
    method: HTTPMethod | None = None
    path: str | None = Field(default=None, min_length=1, max_length=500)
    headers: dict[str, str] | None = None
    query_params: dict[str, str] | None = None
    body: dict[str, Any] | list[Any] | str | None = None
    auth: AuthConfig | None = None
    expected_status_codes: list[int] | None = None
    expected_fields: dict[str, str] | None = None
    expect_json: bool | None = None
    max_latency_ms: float | None = Field(default=None, gt=0)
    latency_samples: int | None = Field(default=None, ge=1, le=10)
    criticality: Literal["low", "medium", "high", "critical"] | None = None
    is_mandatory: bool | None = None
    business_impact: str | None = None
    require_auth_check: bool | None = None


class ContractFreeRequestInput(BaseModel):
    """Inline Contract-Free test request definition."""

    name: str = "Contract-Free Request"
    url: str = Field(..., min_length=1, max_length=600)
    method: HTTPMethod = "GET"
    headers: dict[str, str] = Field(default_factory=dict)
    query_params: dict[str, str] = Field(default_factory=dict)
    body: dict[str, Any] | list[Any] | str | None = None
    auth: AuthConfig = Field(default_factory=AuthConfig)
    expected_status_codes: list[int] = Field(default_factory=list)
    expected_fields: dict[str, str] = Field(default_factory=dict)
    expect_json: bool = True
    max_latency_ms: float | None = Field(default=None, gt=0)
    latency_samples: int = Field(default=1, ge=1, le=10)
    latency_enforcement: LatencyEnforcement = "mandatory"
    require_auth_check: bool = False
    criticality: Literal["low", "medium", "high", "critical"] = "medium"
    is_mandatory: bool = True
    business_impact: str = ""


class ContractFreeAuditRequest(BaseModel):
    project_id: int | None = None
    requests: list[ContractFreeRequestInput] = Field(default_factory=list)
    saved_test_case_ids: list[int] = Field(default_factory=list)
    timeout_seconds: float | None = Field(default=None, gt=0, le=30)
    max_latency_ms: float | None = Field(default=None, gt=0)
    latency_enforcement: LatencyEnforcement = "mandatory"
    min_health_score: float = Field(default=100.0, ge=100.0, le=100.0)
    environment: str | None = None
    allow_destructive: bool = False
    save_history: bool = True


class ContractBasedAuditRequest(BaseModel):
    project_id: int | None = None
    target_url: str = Field(..., min_length=1, max_length=600)
    contract_id: int | None = None
    contract_content: str | None = None
    contract_format: Literal["json", "yaml", "auto"] = "auto"
    baseline_contract_id: int | None = None
    baseline_contract_content: str | None = None
    auth: AuthConfig = Field(default_factory=AuthConfig)
    test_auth_enforcement: bool = False
    run_edge_cases: bool = True
    latency_samples: int = Field(default=2, ge=1, le=10)
    max_latency_ms: float | None = Field(default=None, gt=0)
    latency_enforcement: LatencyEnforcement = "mandatory"
    timeout_seconds: float | None = Field(default=None, gt=0, le=30)
    min_health_score: float = Field(default=100.0, ge=100.0, le=100.0)
    business_mappings: dict[str, dict[str, str]] = Field(default_factory=dict)
    selected_case_ids: list[str] | None = None
    request_fixtures: dict[str, dict[str, Any]] = Field(default_factory=dict)
    environment: str | None = None
    allow_destructive: bool = False
    save_history: bool = True


class PreviewCasesRequest(BaseModel):
    contract_id: int | None = None
    contract_content: str | None = None
    contract_format: Literal["json", "yaml", "auto"] = "auto"
    run_edge_cases: bool = True
    request_fixtures: dict[str, dict[str, Any]] = Field(default_factory=dict)


class DefectLabRunRequest(BaseModel):
    variant: str = "healthy"
    active_defects: list[str] = Field(default_factory=list)
    compare_with_v1: bool = True
    latency_samples: int = Field(default=2, ge=1, le=5)
    max_latency_ms: float = Field(default=250.0, gt=0)
    latency_enforcement: LatencyEnforcement = "mandatory"
    save_history: bool = True


class RerunAuditRequest(BaseModel):
    lab_variant_override: str | None = None
    active_defects_override: list[str] | None = None
    save_history: bool = True


class SettingsUpdate(BaseModel):
    default_timeout_seconds: float | None = Field(default=None, gt=0, le=30)
    max_response_size_bytes: int | None = Field(default=None, ge=1024, le=20971520)
    max_redirects: int | None = Field(default=None, ge=0, le=10)
    default_max_latency_ms: float | None = Field(default=None, gt=0)
    default_latency_enforcement: LatencyEnforcement | None = None
    min_health_score: float | None = Field(default=None, ge=100.0, le=100.0)
    block_on_critical: Literal[True] | None = None
    allow_http: bool | None = None
    default_latency_samples: int | None = Field(default=None, ge=1, le=10)

"""SQLAlchemy ORM models for persistent project data and audit history."""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    JSON,
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Project(Base):
    """A workspace/project grouping API config, contracts, test cases, and audits."""

    __tablename__ = "projects"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(140), nullable=False, unique=True)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    base_url: Mapped[str] = mapped_column(String(500), default="", nullable=False)
    environment: Mapped[str] = mapped_column(String(50), default="Staging", nullable=False)
    default_auth_type: Mapped[str] = mapped_column(String(30), default="none", nullable=False)
    default_auth_config_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    business_mappings_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    tags_json: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    is_demo: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )

    contracts: Mapped[list[Contract]] = relationship(
        back_populates="project", cascade="all, delete-orphan"
    )
    test_cases: Mapped[list[EndpointTestCase]] = relationship(
        back_populates="project", cascade="all, delete-orphan"
    )
    audits: Mapped[list[AuditRun]] = relationship(
        back_populates="project", cascade="all, delete-orphan"
    )


class Contract(Base):
    """Stored OpenAPI JSON or YAML contract version belonging to a project."""

    __tablename__ = "contracts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    version_label: Mapped[str] = mapped_column(String(50), default="v1", nullable=False)
    raw_format: Mapped[str] = mapped_column(String(10), default="yaml", nullable=False)
    raw_content: Mapped[str] = mapped_column(Text, nullable=False)
    parsed_summary_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    is_baseline: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    project: Mapped[Project] = relationship(back_populates="contracts")


class EndpointTestCase(Base):
    """Reusable manual or contract-free endpoint test configuration."""

    __tablename__ = "endpoint_test_cases"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    method: Mapped[str] = mapped_column(String(10), default="GET", nullable=False)
    path: Mapped[str] = mapped_column(String(500), nullable=False)
    headers_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    query_params_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    body_json: Mapped[dict | list | str | None] = mapped_column(JSON, nullable=True)
    auth_type: Mapped[str] = mapped_column(String(30), default="inherit", nullable=False)
    auth_config_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    expected_status_codes_json: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    expected_fields_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    expect_json: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    max_latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    latency_samples: Mapped[int] = mapped_column(Integer, default=3, nullable=False)
    criticality: Mapped[str] = mapped_column(String(20), default="medium", nullable=False)
    is_mandatory: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    business_impact: Mapped[str] = mapped_column(Text, default="", nullable=False)
    require_auth_check: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )

    project: Mapped[Project] = relationship(back_populates="test_cases")


class AuditRun(Base):
    """Completed (or blocked/errored) API audit execution record."""

    __tablename__ = "audit_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    project_id: Mapped[int | None] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), nullable=True, index=True
    )
    project_name: Mapped[str] = mapped_column(String(160), default="Standalone Audit", nullable=False)
    is_demo: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    mode: Mapped[str] = mapped_column(String(30), nullable=False)
    target_url: Mapped[str] = mapped_column(String(600), default="", nullable=False)
    contract_v1_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    contract_v2_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    contract_name: Mapped[str] = mapped_column(String(160), default="", nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="completed", nullable=False)
    health_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    total_tests: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    passed_tests: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    failed_tests: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    blocked_tests: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    error_tests: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    not_configured_tests: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    critical_defects: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    warnings: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    risk_level: Mapped[str] = mapped_column(String(20), default="UNKNOWN", nullable=False)
    release_decision: Mapped[str] = mapped_column(String(20), default="ERROR", nullable=False)
    decision_reasons_json: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    summary_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    diff_summary_json: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    latency_summary_json: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    duration_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)

    project: Mapped[Project | None] = relationship(back_populates="audits")
    results: Mapped[list[AuditTestResult]] = relationship(
        back_populates="audit", cascade="all, delete-orphan"
    )


class AuditTestResult(Base):
    """Individual executed or skipped check inside an AuditRun."""

    __tablename__ = "audit_test_results"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    audit_id: Mapped[int] = mapped_column(
        ForeignKey("audit_runs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    case_name: Mapped[str] = mapped_column(String(240), nullable=False)
    category: Mapped[str] = mapped_column(String(50), default="general", nullable=False)
    endpoint: Mapped[str] = mapped_column(String(500), default="", nullable=False)
    method: Mapped[str] = mapped_column(String(10), default="GET", nullable=False)
    request_summary_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    expected_result: Mapped[str] = mapped_column(Text, default="", nullable=False)
    actual_result: Mapped[str] = mapped_column(Text, default="", nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False)
    severity: Mapped[str] = mapped_column(String(20), default="info", nullable=False)
    is_mandatory: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    error_details: Mapped[str] = mapped_column(Text, default="", nullable=False)
    business_impact: Mapped[str] = mapped_column(Text, default="", nullable=False)
    fix_suggestion: Mapped[str] = mapped_column(Text, default="", nullable=False)
    executed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    audit: Mapped[AuditRun] = relationship(back_populates="results")


class AppSetting(Base):
    """Key-value application configuration persisted in SQLite."""

    __tablename__ = "app_settings"

    key: Mapped[str] = mapped_column(String(100), primary_key=True)
    value_json: Mapped[dict | list | str | int | float | bool] = mapped_column(
        JSON, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )

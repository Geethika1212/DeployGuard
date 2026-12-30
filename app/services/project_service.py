"""Persistent CRUD services for projects, contracts, endpoint test cases, and settings."""
from __future__ import annotations

from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import settings
from app.engine.contract_validator import parse_and_validate_openapi
from app.engine.risk_gate import STRICT_MIN_HEALTH_SCORE, enforce_strict_min_health_score, validate_strict_min_health_score
from app.models import AppSetting, AuditRun, Contract, EndpointTestCase, Project
from app.utils.redaction import decrypt_dict, encrypt_dict, mask_value


DEFAULT_SETTINGS: dict[str, Any] = {
    "default_timeout_seconds": settings.DEFAULT_TIMEOUT_SECONDS,
    "max_response_size_bytes": settings.MAX_RESPONSE_SIZE_BYTES,
    "max_redirects": settings.MAX_REDIRECTS,
    "default_max_latency_ms": 1000.0,
    "default_latency_enforcement": "mandatory",
    "min_health_score": 100.0,
    "block_on_critical": True,
    "allow_http": True,
    "default_latency_samples": 3,
}


def summarize_auth_config(auth_cfg: dict[str, Any] | None) -> dict[str, Any]:
    """Return a secret-safe summary of stored authentication settings."""
    if not auth_cfg:
        return {"type": "none", "configured": False}
    atype = str(auth_cfg.get("type", "none")).lower()
    if atype == "bearer":
        return {
            "type": "bearer",
            "configured": bool(auth_cfg.get("token")),
            "token": mask_value(auth_cfg.get("token")),
        }
    if atype == "basic":
        return {
            "type": "basic",
            "configured": bool(auth_cfg.get("username")),
            "username": auth_cfg.get("username", ""),
            "password": mask_value(auth_cfg.get("password")),
        }
    if atype == "api_key":
        return {
            "type": "api_key",
            "configured": bool(auth_cfg.get("api_key_value") or auth_cfg.get("api_key")),
            "api_key_name": auth_cfg.get("api_key_name", "X-API-Key"),
            "api_key_in": auth_cfg.get("api_key_in", "header"),
            "api_key_value": mask_value(auth_cfg.get("api_key_value") or auth_cfg.get("api_key")),
        }
    return {"type": atype, "configured": False}


def serialize_project(db: Session, project: Project) -> dict[str, Any]:
    contract_count = db.scalar(
        select(func.count(Contract.id)).where(Contract.project_id == project.id)
    ) or 0
    test_case_count = db.scalar(
        select(func.count(EndpointTestCase.id)).where(EndpointTestCase.project_id == project.id)
    ) or 0
    audit_count = db.scalar(
        select(func.count(AuditRun.id)).where(AuditRun.project_id == project.id)
    ) or 0
    latest_audit = db.scalar(
        select(AuditRun)
        .where(AuditRun.project_id == project.id)
        .order_by(AuditRun.started_at.desc(), AuditRun.id.desc())
        .limit(1)
    )
    auth_cfg = decrypt_dict(project.default_auth_config_enc)
    auth_summary = summarize_auth_config(auth_cfg)
    return {
        "id": project.id,
        "name": project.name,
        "description": project.description,
        "base_url": project.base_url,
        "environment": project.environment,
        "default_auth_type": project.default_auth_type,
        "default_auth_configured": auth_summary["configured"],
        "default_auth_summary": auth_summary,
        "business_mappings": project.business_mappings_json or {},
        "tags": project.tags_json or [],
        "is_demo": project.is_demo,
        "contract_count": int(contract_count),
        "test_case_count": int(test_case_count),
        "audit_count": int(audit_count),
        "latest_health_score": latest_audit.health_score if latest_audit else None,
        "latest_decision": latest_audit.release_decision if latest_audit else None,
        "created_at": project.created_at,
        "updated_at": project.updated_at,
    }


def list_projects(db: Session, include_demo: bool = True) -> list[dict[str, Any]]:
    stmt = select(Project).order_by(Project.updated_at.desc(), Project.id.desc())
    if not include_demo:
        stmt = stmt.where(Project.is_demo.is_(False))
    return [serialize_project(db, p) for p in db.scalars(stmt).all()]


def get_project_or_none(db: Session, project_id: int) -> Project | None:
    return db.get(Project, project_id)


def create_project(db: Session, payload: dict[str, Any], is_demo: bool = False) -> Project:
    auth_cfg = payload.get("default_auth") or {"type": "none"}
    if hasattr(auth_cfg, "model_dump"):
        auth_cfg = auth_cfg.model_dump()
    project = Project(
        name=payload["name"].strip(),
        description=payload.get("description", ""),
        base_url=payload.get("base_url", "").strip(),
        environment=payload.get("environment", "Staging"),
        default_auth_type=str(auth_cfg.get("type", "none")),
        default_auth_config_enc=encrypt_dict(auth_cfg) if auth_cfg.get("type") != "none" else None,
        business_mappings_json=payload.get("business_mappings") or {},
        tags_json=payload.get("tags") or [],
        is_demo=is_demo,
    )
    db.add(project)
    db.commit()
    db.refresh(project)
    return project


def update_project(db: Session, project: Project, payload: dict[str, Any]) -> Project:
    if payload.get("name") is not None:
        project.name = payload["name"].strip()
    if payload.get("description") is not None:
        project.description = payload["description"]
    if payload.get("base_url") is not None:
        project.base_url = payload["base_url"].strip()
    if payload.get("environment") is not None:
        project.environment = payload["environment"]
    if payload.get("business_mappings") is not None:
        project.business_mappings_json = payload["business_mappings"]
    if payload.get("tags") is not None:
        project.tags_json = payload["tags"]
    if payload.get("default_auth") is not None:
        auth_cfg = payload["default_auth"]
        if hasattr(auth_cfg, "model_dump"):
            auth_cfg = auth_cfg.model_dump()
        project.default_auth_type = str(auth_cfg.get("type", "none"))
        if project.default_auth_type == "none":
            project.default_auth_config_enc = None
        else:
            # Preserve existing secret if user left secret blank when updating metadata
            existing = decrypt_dict(project.default_auth_config_enc)
            for secret_key in ("token", "password", "api_key_value"):
                if not auth_cfg.get(secret_key) and existing.get(secret_key) and existing.get("type") == auth_cfg.get("type"):
                    auth_cfg[secret_key] = existing[secret_key]
            project.default_auth_config_enc = encrypt_dict(auth_cfg)
    db.commit()
    db.refresh(project)
    return project


def delete_project(db: Session, project: Project) -> None:
    db.delete(project)
    db.commit()


def get_project_auth(project: Project | None) -> dict[str, Any]:
    if project is None:
        return {"type": "none"}
    return decrypt_dict(project.default_auth_config_enc) or {"type": project.default_auth_type or "none"}


def serialize_contract(contract: Contract, include_raw: bool = False) -> dict[str, Any]:
    data = {
        "id": contract.id,
        "project_id": contract.project_id,
        "name": contract.name,
        "version_label": contract.version_label,
        "raw_format": contract.raw_format,
        "parsed_summary": contract.parsed_summary_json or {},
        "is_baseline": contract.is_baseline,
        "created_at": contract.created_at,
    }
    if include_raw:
        data["raw_content"] = contract.raw_content
    return data


def save_contract(
    db: Session,
    *,
    project_id: int,
    name: str,
    version_label: str,
    raw_content: str,
    raw_format: str = "auto",
    is_baseline: bool = False,
) -> Contract:
    _, detected_fmt, summary = parse_and_validate_openapi(raw_content, preferred_format=raw_format)
    if is_baseline:
        existing = db.scalars(
            select(Contract).where(Contract.project_id == project_id, Contract.is_baseline.is_(True))
        ).all()
        for c in existing:
            c.is_baseline = False
    contract = Contract(
        project_id=project_id,
        name=name.strip(),
        version_label=version_label.strip() or "v1",
        raw_format=detected_fmt,
        raw_content=raw_content,
        parsed_summary_json=summary,
        is_baseline=is_baseline,
    )
    db.add(contract)
    db.commit()
    db.refresh(contract)
    return contract


def serialize_test_case(tc: EndpointTestCase) -> dict[str, Any]:
    auth_cfg = decrypt_dict(tc.auth_config_enc)
    auth_summary = (
        {"type": "inherit", "configured": False}
        if tc.auth_type == "inherit"
        else summarize_auth_config(auth_cfg)
    )
    return {
        "id": tc.id,
        "project_id": tc.project_id,
        "name": tc.name,
        "description": tc.description,
        "method": tc.method,
        "path": tc.path,
        "headers": tc.headers_json or {},
        "query_params": tc.query_params_json or {},
        "body": tc.body_json,
        "auth_type": tc.auth_type,
        "auth_summary": auth_summary,
        "expected_status_codes": tc.expected_status_codes_json or [],
        "expected_fields": tc.expected_fields_json or {},
        "expect_json": tc.expect_json,
        "max_latency_ms": tc.max_latency_ms,
        "latency_samples": tc.latency_samples,
        "criticality": tc.criticality,
        "is_mandatory": tc.is_mandatory,
        "business_impact": tc.business_impact,
        "require_auth_check": tc.require_auth_check,
        "created_at": tc.created_at,
        "updated_at": tc.updated_at,
    }


def create_test_case(db: Session, project_id: int, payload: dict[str, Any]) -> EndpointTestCase:
    auth_cfg = payload.get("auth") or {"type": "inherit"}
    if hasattr(auth_cfg, "model_dump"):
        auth_cfg = auth_cfg.model_dump()
    atype = str(auth_cfg.get("type", "inherit"))
    tc = EndpointTestCase(
        project_id=project_id,
        name=payload["name"].strip(),
        description=payload.get("description", ""),
        method=str(payload.get("method", "GET")).upper(),
        path=payload["path"].strip(),
        headers_json=payload.get("headers") or {},
        query_params_json=payload.get("query_params") or {},
        body_json=payload.get("body"),
        auth_type=atype,
        auth_config_enc=encrypt_dict(auth_cfg) if atype not in ("inherit", "none") else None,
        expected_status_codes_json=payload.get("expected_status_codes") or [],
        expected_fields_json=payload.get("expected_fields") or {},
        expect_json=bool(payload.get("expect_json", True)),
        max_latency_ms=payload.get("max_latency_ms"),
        latency_samples=int(payload.get("latency_samples", 3)),
        criticality=payload.get("criticality", "medium"),
        is_mandatory=bool(payload.get("is_mandatory", True)),
        business_impact=payload.get("business_impact", ""),
        require_auth_check=bool(payload.get("require_auth_check", False)),
    )
    db.add(tc)
    db.commit()
    db.refresh(tc)
    return tc


def update_test_case(db: Session, tc: EndpointTestCase, payload: dict[str, Any]) -> EndpointTestCase:
    simple_map = {
        "name": "name",
        "description": "description",
        "method": "method",
        "path": "path",
        "headers": "headers_json",
        "query_params": "query_params_json",
        "body": "body_json",
        "expected_status_codes": "expected_status_codes_json",
        "expected_fields": "expected_fields_json",
        "expect_json": "expect_json",
        "max_latency_ms": "max_latency_ms",
        "latency_samples": "latency_samples",
        "criticality": "criticality",
        "is_mandatory": "is_mandatory",
        "business_impact": "business_impact",
        "require_auth_check": "require_auth_check",
    }
    for src, dst in simple_map.items():
        if src in payload and payload[src] is not None:
            setattr(tc, dst, payload[src])
    if payload.get("auth") is not None:
        auth_cfg = payload["auth"]
        if hasattr(auth_cfg, "model_dump"):
            auth_cfg = auth_cfg.model_dump()
        tc.auth_type = str(auth_cfg.get("type", "inherit"))
        tc.auth_config_enc = (
            encrypt_dict(auth_cfg) if tc.auth_type not in ("inherit", "none") else None
        )
    db.commit()
    db.refresh(tc)
    return tc


def get_app_settings(db: Session) -> dict[str, Any]:
    out = dict(DEFAULT_SETTINGS)
    rows = db.scalars(select(AppSetting)).all()
    for row in rows:
        out[row.key] = row.value_json
    out["min_health_score"] = enforce_strict_min_health_score(out.get("min_health_score"))
    out["block_on_critical"] = True
    return out


def update_app_settings(db: Session, updates: dict[str, Any]) -> dict[str, Any]:
    for key, val in updates.items():
        if val is None or key not in DEFAULT_SETTINGS:
            continue
        if key == "min_health_score":
            val = validate_strict_min_health_score(val, source="settings")
        if key == "block_on_critical" and not bool(val):
            raise ValueError("Strict release policy violation: block_on_critical cannot be disabled.")
        existing = db.get(AppSetting, key)
        if existing:
            existing.value_json = val
        else:
            db.add(AppSetting(key=key, value_json=val))
    db.commit()
    return get_app_settings(db)

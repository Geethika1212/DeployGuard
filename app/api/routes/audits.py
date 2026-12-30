"""Audit execution, dashboard metrics, history, and run-comparison routes."""
from __future__ import annotations

from typing import Any
from urllib.parse import urljoin

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.database import get_db
from app.engine.contract_validator import ContractValidationError, extract_operations, parse_and_validate_openapi
from app.engine.edge_case_generator import generate_contract_test_cases
from app.engine.request_fixtures import validate_fixtures_map
from app.engine.tester import execute_contract_based_audit, execute_contract_free_audit
from app.engine.url_security import validate_url
from app.models import AuditRun, Contract, EndpointTestCase
from app.schemas import (
    ContractBasedAuditRequest,
    ContractFreeAuditRequest,
    PreviewCasesRequest,
    RerunAuditRequest,
)
from app.services import audit_service, project_service
from app.utils.redaction import decrypt_dict, redact_data
from mock_api.server import run_defect_lab_simulation

router = APIRouter(prefix="/api", tags=["audits"])


@router.get("/security/validate-url")
def check_url_safety(
    url: str = Query(..., min_length=1),
    allow_http: bool = Query(default=True),
    resolve_dns: bool = Query(default=True),
) -> dict[str, Any]:
    res = validate_url(url, allow_http=allow_http, resolve_dns=resolve_dns)
    return {
        "allowed": res.allowed,
        "code": res.code,
        "reason": res.reason,
        "hostname": res.hostname,
        "resolved_ips": res.resolved_ips,
    }


@router.get("/dashboard/metrics")
def dashboard_metrics(
    project_id: int | None = Query(default=None),
    mode: str | None = Query(default=None),
    decision: str | None = Query(default=None),
    date_from: str | None = Query(default=None),
    date_to: str | None = Query(default=None),
    include_demo: bool = Query(default=True),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return audit_service.get_dashboard_metrics(
        db,
        project_id=project_id,
        mode=mode,
        decision=decision,
        date_from=date_from,
        date_to=date_to,
        include_demo=include_demo,
    )


@router.get("/audits")
def list_audits(
    project_id: int | None = Query(default=None),
    mode: str | None = Query(default=None),
    decision: str | None = Query(default=None),
    date_from: str | None = Query(default=None),
    date_to: str | None = Query(default=None),
    include_demo: bool = Query(default=True),
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    return audit_service.list_audits(
        db,
        project_id=project_id,
        mode=mode,
        decision=decision,
        date_from=date_from,
        date_to=date_to,
        include_demo=include_demo,
        limit=limit,
    )


@router.get("/audits/compare")
def compare_runs(
    run_a_id: int = Query(...),
    run_b_id: int = Query(...),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    try:
        return audit_service.compare_audit_runs(db, run_a_id, run_b_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/audits/{audit_id}")
def get_audit(audit_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    audit = db.get(AuditRun, audit_id)
    if not audit:
        raise HTTPException(status_code=404, detail="Audit run not found.")
    return audit_service.serialize_audit_detail(db, audit)


@router.delete("/audits/{audit_id}")
def delete_audit(audit_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    audit = db.get(AuditRun, audit_id)
    if not audit:
        raise HTTPException(status_code=404, detail="Audit run not found.")
    db.delete(audit)
    db.commit()
    return {"deleted": True, "id": audit_id}


@router.post("/audits/preview-cases")
def preview_generated_cases(
    payload: PreviewCasesRequest,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    content = payload.contract_content
    fmt = payload.contract_format
    if payload.contract_id is not None:
        c = db.get(Contract, payload.contract_id)
        if not c:
            raise HTTPException(status_code=404, detail="Contract not found.")
        content = c.raw_content
        fmt = c.raw_format  # type: ignore[assignment]
    if not content:
        raise HTTPException(status_code=400, detail="Provide a contract_id or contract_content.")

    try:
        doc, detected_fmt, summary = parse_and_validate_openapi(content, preferred_format=fmt)
    except ContractValidationError as exc:
        raise HTTPException(status_code=400, detail={"message": str(exc), "errors": exc.errors}) from exc

    ops = extract_operations(doc)
    fixture_validation = validate_fixtures_map(ops, payload.request_fixtures or None)
    cases = generate_contract_test_cases(
        doc,
        include_edge_cases=payload.run_edge_cases,
        fixtures=payload.request_fixtures or None,
    )
    # Strip full response_schema from preview list to keep payload readable
    preview = [
        {k: v for k, v in c.items() if k != "response_schema"}
        | {"has_response_schema": bool(c.get("response_schema"))}
        for c in cases
    ]
    return {
        "format": detected_fmt,
        "contract_summary": summary,
        "total_cases": len(preview),
        "fixture_validation": fixture_validation,
        "cases": preview,
    }


@router.post("/audits/contract-free")
def run_contract_free(
    payload: ContractFreeAuditRequest,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    app_cfg = project_service.get_app_settings(db)
    project = project_service.get_project_or_none(db, payload.project_id) if payload.project_id else None
    project_auth = project_service.get_project_auth(project)
    business_mappings = (project.business_mappings_json or {}) if project else {}

    req_items: list[dict[str, Any]] = []
    for inline in payload.requests:
        d = inline.model_dump()
        if d["auth"]["type"] == "inherit":
            d["auth"] = project_auth
        req_items.append(d)

    for case_id in payload.saved_test_case_ids:
        tc = db.get(EndpointTestCase, case_id)
        if not tc:
            raise HTTPException(status_code=404, detail=f"Saved test case ID {case_id} not found.")
        tc_project = project or project_service.get_project_or_none(db, tc.project_id)
        base_url = tc_project.base_url if tc_project else ""
        url = (
            tc.path
            if tc.path.startswith(("http://", "https://"))
            else urljoin(base_url.rstrip("/") + "/", tc.path.lstrip("/"))
        )
        tc_auth = (
            project_service.get_project_auth(tc_project)
            if tc.auth_type == "inherit"
            else decrypt_dict(tc.auth_config_enc)
        )
        req_items.append(
            {
                "name": tc.name,
                "url": url,
                "method": tc.method,
                "headers": tc.headers_json or {},
                "query_params": tc.query_params_json or {},
                "body": tc.body_json,
                "auth": tc_auth,
                "expected_status_codes": tc.expected_status_codes_json or [],
                "expected_fields": tc.expected_fields_json or {},
                "expect_json": tc.expect_json,
                "max_latency_ms": tc.max_latency_ms,
                "latency_samples": tc.latency_samples,
                "require_auth_check": tc.require_auth_check,
                "criticality": tc.criticality,
                "is_mandatory": tc.is_mandatory,
                "business_impact": tc.business_impact,
            }
        )

    if not req_items:
        raise HTTPException(
            status_code=400,
            detail="Provide at least one request configuration or saved test case ID.",
        )

    effective_env = payload.environment or (project.environment if project else "Staging")
    execution = execute_contract_free_audit(
        req_items,
        timeout_seconds=payload.timeout_seconds or app_cfg["default_timeout_seconds"],
        default_max_latency_ms=payload.max_latency_ms,
        default_latency_enforcement=payload.latency_enforcement or app_cfg.get("default_latency_enforcement", "mandatory"),
        min_health_score=payload.min_health_score,
        block_on_critical=bool(app_cfg["block_on_critical"]),
        allow_http=bool(app_cfg["allow_http"]),
        environment=effective_env,
        allow_destructive=bool(payload.allow_destructive),
        business_mappings=business_mappings,
    )

    # Secret-safe replay config for Re-run Audit (raw tokens/passwords are never stored in summary_json)
    safe_requests = []
    for item in req_items:
        auth_type = str((item.get("auth") or {}).get("type", "none"))
        safe_item = {
            k: v
            for k, v in item.items()
            if k not in ("auth",)
        }
        safe_item["auth_type"] = auth_type
        safe_requests.append(redact_data(safe_item))
    replay_config = {
        "mode": "contract_free",
        "project_id": project.id if project else None,
        "requests": safe_requests,
        "saved_test_case_ids": payload.saved_test_case_ids,
        "timeout_seconds": payload.timeout_seconds or app_cfg["default_timeout_seconds"],
        "max_latency_ms": payload.max_latency_ms,
        "latency_enforcement": payload.latency_enforcement or app_cfg.get("default_latency_enforcement", "mandatory"),
        "min_health_score": payload.min_health_score,
    }

    target_url = req_items[0]["url"] if len(req_items) == 1 else (project.base_url if project else req_items[0]["url"])
    if payload.save_history:
        saved = audit_service.save_audit_run(
            db,
            execution=execution,
            project_id=project.id if project else None,
            project_name=project.name if project else "Standalone Audit",
            target_url=target_url,
            is_demo=bool(project.is_demo) if project else False,
            replay_config=replay_config,
        )
        return audit_service.serialize_audit_detail(db, saved)

    return {"id": None, **execution}


@router.post("/audits/contract-based")
def run_contract_based(
    payload: ContractBasedAuditRequest,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    app_cfg = project_service.get_app_settings(db)
    project = project_service.get_project_or_none(db, payload.project_id) if payload.project_id else None

    contract_content = payload.contract_content
    contract_fmt = payload.contract_format
    contract_name = "Inline OpenAPI Contract"
    contract_v2_id = payload.contract_id
    if payload.contract_id is not None:
        c = db.get(Contract, payload.contract_id)
        if not c:
            raise HTTPException(status_code=404, detail="Contract not found.")
        contract_content = c.raw_content
        contract_fmt = c.raw_format  # type: ignore[assignment]
        contract_name = f"{c.name} ({c.version_label})"

    if not contract_content:
        raise HTTPException(status_code=400, detail="Provide contract_id or contract_content.")

    baseline_content = payload.baseline_contract_content
    contract_v1_id = payload.baseline_contract_id
    if payload.baseline_contract_id is not None:
        bc = db.get(Contract, payload.baseline_contract_id)
        if not bc:
            raise HTTPException(status_code=404, detail="Baseline contract not found.")
        baseline_content = bc.raw_content

    auth_cfg = payload.auth.model_dump()
    if auth_cfg.get("type") == "inherit" and project:
        auth_cfg = project_service.get_project_auth(project)
    elif auth_cfg.get("type") == "none" and project and project.default_auth_type != "none":
        # Keep explicit "none" if user chose it for public API
        pass

    merged_mappings = {
        **((project.business_mappings_json or {}) if project else {}),
        **(payload.business_mappings or {}),
    }

    effective_env = payload.environment or (project.environment if project else "Staging")
    try:
        execution = execute_contract_based_audit(
            target_url=payload.target_url,
            contract_content=contract_content,
            contract_format=contract_fmt,
            baseline_contract_content=baseline_content,
            auth_config=auth_cfg,
            test_auth_enforcement=payload.test_auth_enforcement,
            run_edge_cases=payload.run_edge_cases,
            latency_samples=payload.latency_samples,
            max_latency_ms=payload.max_latency_ms,
            latency_enforcement=payload.latency_enforcement or app_cfg.get("default_latency_enforcement", "mandatory"),
            timeout_seconds=payload.timeout_seconds or app_cfg["default_timeout_seconds"],
            min_health_score=payload.min_health_score,
            block_on_critical=bool(app_cfg["block_on_critical"]),
            allow_http=bool(app_cfg["allow_http"]),
            business_mappings=merged_mappings,
            selected_case_ids=payload.selected_case_ids,
            fixtures=payload.request_fixtures or None,
            environment=effective_env,
            allow_destructive=bool(payload.allow_destructive),
        )
    except ContractValidationError as exc:
        raise HTTPException(status_code=400, detail={"message": str(exc), "errors": exc.errors}) from exc

    replay_config = {
        "mode": "contract_based",
        "project_id": project.id if project else None,
        "target_url": payload.target_url,
        "contract_id": contract_v2_id,
        "baseline_contract_id": contract_v1_id,
        "test_auth_enforcement": payload.test_auth_enforcement,
        "run_edge_cases": payload.run_edge_cases,
        "latency_samples": payload.latency_samples,
        "max_latency_ms": payload.max_latency_ms,
        "latency_enforcement": payload.latency_enforcement or app_cfg.get("default_latency_enforcement", "mandatory"),
        "timeout_seconds": payload.timeout_seconds or app_cfg["default_timeout_seconds"],
        "min_health_score": payload.min_health_score,
        "selected_case_ids": payload.selected_case_ids,
        "request_fixtures": redact_data(payload.request_fixtures or {}),
        "environment": effective_env,
        "allow_destructive": bool(payload.allow_destructive),
        "auth_type": str(auth_cfg.get("type", "none")),
    } if contract_v2_id is not None else None

    if payload.save_history:
        saved = audit_service.save_audit_run(
            db,
            execution=execution,
            project_id=project.id if project else None,
            project_name=project.name if project else "Standalone Audit",
            target_url=payload.target_url,
            contract_v1_id=contract_v1_id,
            contract_v2_id=contract_v2_id,
            contract_name=contract_name,
            is_demo=bool(project.is_demo) if project else False,
            replay_config=replay_config,
        )
        return audit_service.serialize_audit_detail(db, saved)

    return {"id": None, **execution}


@router.post("/audits/{audit_id}/rerun")
def rerun_audit(
    audit_id: int,
    payload: RerunAuditRequest | None = None,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Re-execute an audit using its original configured checks and return a diff vs previous run."""
    opts = payload or RerunAuditRequest()
    prev = db.get(AuditRun, audit_id)
    if not prev:
        raise HTTPException(status_code=404, detail="Audit run not found.")

    app_cfg = project_service.get_app_settings(db)
    summary = prev.summary_json or {}
    replay = summary.get("replay_config") or {}
    mode = prev.mode

    if mode == "defect_lab":
        variant = opts.lab_variant_override or replay.get("variant") or "healthy"
        active_defects = (
            opts.active_defects_override
            if opts.active_defects_override is not None
            else replay.get("active_defects", [])
        )
        execution = run_defect_lab_simulation(
            variant=variant,
            active_defects=active_defects,
            compare_with_v1=bool(replay.get("compare_with_v1", True)),
            latency_samples=int(replay.get("latency_samples", 2)),
            max_latency_ms=float(replay.get("max_latency_ms", 250.0)),
            latency_enforcement=str(replay.get("latency_enforcement", "mandatory")),
            min_health_score=100.0,
        )
        lab_summary = execution.get("lab_summary") or {}
        new_replay = {
            "mode": "defect_lab",
            "variant": lab_summary.get("variant", variant),
            "active_defects": lab_summary.get("active_defects", active_defects),
            "compare_with_v1": bool(replay.get("compare_with_v1", True)),
            "latency_samples": int(replay.get("latency_samples", 2)),
            "max_latency_ms": float(replay.get("max_latency_ms", 250.0)),
            "latency_enforcement": str(replay.get("latency_enforcement", "mandatory")),
        }
        saved = audit_service.save_audit_run(
            db,
            execution=execution,
            project_id=None,
            project_name=f"Defect Simulation Lab ({lab_summary.get('scenario_label', variant)})",
            target_url="in-process://defect-lab.internal",
            contract_name="Sample Food Delivery API",
            is_demo=True,
            replay_config=new_replay,
        )
        detail = audit_service.serialize_audit_detail(db, saved)
        comparison = audit_service.compare_audit_runs(db, audit_id, saved.id)
        return {"audit": detail, "previous_audit_id": audit_id, "comparison": comparison}

    if mode == "contract_free":
        if not replay.get("requests"):
            raise HTTPException(
                status_code=400,
                detail="This audit run does not contain replayable request configuration.",
            )
        project = project_service.get_project_or_none(db, replay.get("project_id")) if replay.get("project_id") else None
        project_auth = project_service.get_project_auth(project)
        req_items = []
        for item in replay["requests"]:
            d = dict(item)
            d.pop("auth_type", None)
            d["auth"] = project_auth if project else {"type": "none"}
            req_items.append(d)

        execution = execute_contract_free_audit(
            req_items,
            timeout_seconds=float(replay.get("timeout_seconds") or app_cfg["default_timeout_seconds"]),
            default_max_latency_ms=replay.get("max_latency_ms"),
            default_latency_enforcement=str(replay.get("latency_enforcement", "mandatory")),
            min_health_score=float(replay.get("min_health_score", 100.0)),
            block_on_critical=bool(app_cfg["block_on_critical"]),
            allow_http=bool(app_cfg["allow_http"]),
            business_mappings=(project.business_mappings_json or {}) if project else {},
        )
        saved = audit_service.save_audit_run(
            db,
            execution=execution,
            project_id=prev.project_id,
            project_name=prev.project_name,
            target_url=prev.target_url,
            is_demo=prev.is_demo,
            replay_config=replay,
        )
        detail = audit_service.serialize_audit_detail(db, saved)
        comparison = audit_service.compare_audit_runs(db, audit_id, saved.id)
        return {"audit": detail, "previous_audit_id": audit_id, "comparison": comparison}

    if mode == "contract_based":
        cid = replay.get("contract_id") or prev.contract_v2_id
        if not cid:
            raise HTTPException(
                status_code=400,
                detail="Inline Contract-Based audits without a stored contract cannot be re-run automatically. Upload the contract to a project first.",
            )
        contract = db.get(Contract, cid)
        if not contract:
            raise HTTPException(status_code=404, detail="Original stored contract no longer exists.")
        bc = db.get(Contract, replay.get("baseline_contract_id") or prev.contract_v1_id) if (replay.get("baseline_contract_id") or prev.contract_v1_id) else None
        project = project_service.get_project_or_none(db, prev.project_id) if prev.project_id else None
        project_auth = project_service.get_project_auth(project)

        execution = execute_contract_based_audit(
            target_url=replay.get("target_url") or prev.target_url,
            contract_content=contract.raw_content,
            contract_format=contract.raw_format,
            baseline_contract_content=bc.raw_content if bc else None,
            auth_config=project_auth,
            test_auth_enforcement=bool(replay.get("test_auth_enforcement", False)),
            run_edge_cases=bool(replay.get("run_edge_cases", True)),
            latency_samples=int(replay.get("latency_samples", 2)),
            max_latency_ms=replay.get("max_latency_ms"),
            latency_enforcement=str(replay.get("latency_enforcement", "mandatory")),
            timeout_seconds=float(replay.get("timeout_seconds") or app_cfg["default_timeout_seconds"]),
            min_health_score=float(replay.get("min_health_score", 100.0)),
            block_on_critical=bool(app_cfg["block_on_critical"]),
            allow_http=bool(app_cfg["allow_http"]),
            environment=str(replay.get("environment") or (project.environment if project else "Staging")),
            allow_destructive=bool(replay.get("allow_destructive", False)),
            business_mappings=(project.business_mappings_json or {}) if project else {},
            selected_case_ids=replay.get("selected_case_ids"),
            fixtures=replay.get("request_fixtures") or None,
        )
        saved = audit_service.save_audit_run(
            db,
            execution=execution,
            project_id=prev.project_id,
            project_name=prev.project_name,
            target_url=prev.target_url,
            contract_v1_id=bc.id if bc else None,
            contract_v2_id=contract.id,
            contract_name=prev.contract_name,
            is_demo=prev.is_demo,
            replay_config=replay,
        )
        detail = audit_service.serialize_audit_detail(db, saved)
        comparison = audit_service.compare_audit_runs(db, audit_id, saved.id)
        return {"audit": detail, "previous_audit_id": audit_id, "comparison": comparison}

    raise HTTPException(status_code=400, detail=f"Re-run is not supported for mode '{mode}'.")

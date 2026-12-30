"""Defect Simulation Lab endpoints (kept separate from real user projects)."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.database import get_db
from app.schemas import DefectLabRunRequest
from app.services import audit_service
from mock_api.server import (
    CONTRACTS_DIR,
    DEFECT_CATALOG,
    DEFAULT_BUSINESS_MAPPINGS,
    run_defect_lab_simulation,
)

router = APIRouter(prefix="/api/lab", tags=["defect-lab"])


@router.get("/catalog")
def get_lab_catalog() -> dict[str, Any]:
    return {
        "defects": DEFECT_CATALOG,
        "business_mappings": DEFAULT_BUSINESS_MAPPINGS,
        "available_contracts": sorted(p.name for p in CONTRACTS_DIR.glob("*.yaml")),
    }


@router.get("/contracts/{filename}")
def get_lab_contract(filename: str) -> dict[str, str]:
    safe_name = filename.replace("/", "").replace("\\", "").replace("..", "")
    path = CONTRACTS_DIR / safe_name
    if not path.exists() or path.suffix.lower() not in (".yaml", ".yml", ".json"):
        return {"error": "Contract file not found.", "filename": safe_name, "content": ""}
    return {"filename": safe_name, "content": path.read_text(encoding="utf-8")}


@router.post("/run")
def run_lab(
    payload: DefectLabRunRequest,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    execution = run_defect_lab_simulation(
        variant=payload.variant,
        active_defects=payload.active_defects,
        compare_with_v1=payload.compare_with_v1,
        latency_samples=payload.latency_samples,
        max_latency_ms=payload.max_latency_ms,
        latency_enforcement=payload.latency_enforcement,
        min_health_score=100.0,
    )
    lab_summary = execution.get("lab_summary") or {}
    replay_config = {
        "mode": "defect_lab",
        "variant": lab_summary.get("variant", payload.variant),
        "active_defects": lab_summary.get("active_defects", payload.active_defects),
        "compare_with_v1": payload.compare_with_v1,
        "latency_samples": payload.latency_samples,
        "max_latency_ms": payload.max_latency_ms,
        "latency_enforcement": payload.latency_enforcement,
    }
    if payload.save_history:
        saved = audit_service.save_audit_run(
            db,
            execution=execution,
            project_id=None,
            project_name=f"Defect Simulation Lab ({lab_summary.get('scenario_label', payload.variant)})",
            target_url="in-process://defect-lab.internal",
            contract_name="Sample Food Delivery API",
            is_demo=True,
            replay_config=replay_config,
        )
        detail = audit_service.serialize_audit_detail(db, saved)
        detail["lab_summary"] = lab_summary
        return detail
    return {"id": None, **execution}

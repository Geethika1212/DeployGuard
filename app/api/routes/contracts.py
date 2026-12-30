"""OpenAPI contract upload, validation, and V1 vs V2 comparison routes."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.database import get_db
from app.engine.contract_diff import compare_openapi_raw
from app.engine.contract_validator import ContractValidationError, parse_and_validate_openapi
from app.models import Contract
from app.schemas import ContractCompareRequest, ContractUpload, ContractValidateRequest
from app.services import project_service

router = APIRouter(prefix="/api/contracts", tags=["contracts"])


@router.post("/validate")
def validate_contract(payload: ContractValidateRequest) -> dict[str, Any]:
    try:
        _, fmt, summary = parse_and_validate_openapi(
            payload.raw_content, preferred_format=payload.raw_format
        )
    except ContractValidationError as exc:
        raise HTTPException(status_code=400, detail={"message": str(exc), "errors": exc.errors}) from exc
    return {"valid": True, "format": fmt, "summary": summary}


@router.post("", status_code=201)
def upload_contract(payload: ContractUpload, db: Session = Depends(get_db)) -> dict[str, Any]:
    if not project_service.get_project_or_none(db, payload.project_id):
        raise HTTPException(status_code=404, detail="Project not found.")
    try:
        contract = project_service.save_contract(
            db,
            project_id=payload.project_id,
            name=payload.name,
            version_label=payload.version_label,
            raw_content=payload.raw_content,
            raw_format=payload.raw_format,
            is_baseline=payload.is_baseline,
        )
    except ContractValidationError as exc:
        raise HTTPException(status_code=400, detail={"message": str(exc), "errors": exc.errors}) from exc
    return project_service.serialize_contract(contract, include_raw=False)


@router.get("/{contract_id}")
def get_contract(
    contract_id: int,
    include_raw: bool = Query(default=True),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    contract = db.get(Contract, contract_id)
    if not contract:
        raise HTTPException(status_code=404, detail="Contract not found.")
    return project_service.serialize_contract(contract, include_raw=include_raw)


@router.delete("/{contract_id}")
def delete_contract(contract_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    contract = db.get(Contract, contract_id)
    if not contract:
        raise HTTPException(status_code=404, detail="Contract not found.")
    db.delete(contract)
    db.commit()
    return {"deleted": True, "id": contract_id}


@router.post("/compare")
def compare_contracts(
    payload: ContractCompareRequest,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    v1_content = payload.v1_content
    v2_content = payload.v2_content
    v1_fmt = payload.v1_format
    v2_fmt = payload.v2_format

    if payload.v1_contract_id is not None:
        c1 = db.get(Contract, payload.v1_contract_id)
        if not c1:
            raise HTTPException(status_code=404, detail="V1 contract not found.")
        v1_content = c1.raw_content
        v1_fmt = c1.raw_format  # type: ignore[assignment]

    if payload.v2_contract_id is not None:
        c2 = db.get(Contract, payload.v2_contract_id)
        if not c2:
            raise HTTPException(status_code=404, detail="V2 contract not found.")
        v2_content = c2.raw_content
        v2_fmt = c2.raw_format  # type: ignore[assignment]

    if not v1_content or not v2_content:
        raise HTTPException(
            status_code=400,
            detail="Two valid OpenAPI contracts (V1 and V2) are required for comparison.",
        )

    try:
        return compare_openapi_raw(v1_content, v2_content, v1_format=v1_fmt, v2_format=v2_fmt)
    except ContractValidationError as exc:
        raise HTTPException(status_code=400, detail={"message": str(exc), "errors": exc.errors}) from exc

"""Project workspace and reusable endpoint test case CRUD routes."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Contract, EndpointTestCase
from app.schemas import (
    EndpointTestCaseCreate,
    EndpointTestCaseUpdate,
    ProjectCreate,
    ProjectUpdate,
)
from app.services import project_service

router = APIRouter(prefix="/api/projects", tags=["projects"])


@router.get("")
def list_projects(
    include_demo: bool = Query(default=True),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    return project_service.list_projects(db, include_demo=include_demo)


@router.post("", status_code=201)
def create_project(
    payload: ProjectCreate,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    try:
        project = project_service.create_project(db, payload.model_dump())
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail=f"A project named '{payload.name}' already exists.",
        ) from exc
    return project_service.serialize_project(db, project)


@router.get("/{project_id}")
def get_project(project_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    project = project_service.get_project_or_none(db, project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Project not found.")
    return project_service.serialize_project(db, project)


@router.put("/{project_id}")
def update_project(
    project_id: int,
    payload: ProjectUpdate,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    project = project_service.get_project_or_none(db, project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Project not found.")
    try:
        updated = project_service.update_project(db, project, payload.model_dump(exclude_unset=True))
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="Project name already in use.") from exc
    return project_service.serialize_project(db, updated)


@router.delete("/{project_id}")
def delete_project(project_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    project = project_service.get_project_or_none(db, project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Project not found.")
    name = project.name
    project_service.delete_project(db, project)
    return {"deleted": True, "id": project_id, "name": name}


@router.get("/{project_id}/contracts")
def list_project_contracts(
    project_id: int,
    include_raw: bool = Query(default=False),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    if not project_service.get_project_or_none(db, project_id):
        raise HTTPException(status_code=404, detail="Project not found.")
    rows = db.scalars(
        select(Contract)
        .where(Contract.project_id == project_id)
        .order_by(Contract.created_at.desc(), Contract.id.desc())
    ).all()
    return [project_service.serialize_contract(c, include_raw=include_raw) for c in rows]


@router.get("/{project_id}/test-cases")
def list_project_test_cases(
    project_id: int,
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    if not project_service.get_project_or_none(db, project_id):
        raise HTTPException(status_code=404, detail="Project not found.")
    rows = db.scalars(
        select(EndpointTestCase)
        .where(EndpointTestCase.project_id == project_id)
        .order_by(EndpointTestCase.updated_at.desc(), EndpointTestCase.id.desc())
    ).all()
    return [project_service.serialize_test_case(tc) for tc in rows]


@router.post("/{project_id}/test-cases", status_code=201)
def create_project_test_case(
    project_id: int,
    payload: EndpointTestCaseCreate,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if not project_service.get_project_or_none(db, project_id):
        raise HTTPException(status_code=404, detail="Project not found.")
    tc = project_service.create_test_case(db, project_id, payload.model_dump())
    return project_service.serialize_test_case(tc)


@router.put("/{project_id}/test-cases/{case_id}")
def update_project_test_case(
    project_id: int,
    case_id: int,
    payload: EndpointTestCaseUpdate,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    tc = db.get(EndpointTestCase, case_id)
    if not tc or tc.project_id != project_id:
        raise HTTPException(status_code=404, detail="Test case not found.")
    updated = project_service.update_test_case(db, tc, payload.model_dump(exclude_unset=True))
    return project_service.serialize_test_case(updated)


@router.delete("/{project_id}/test-cases/{case_id}")
def delete_project_test_case(
    project_id: int,
    case_id: int,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    tc = db.get(EndpointTestCase, case_id)
    if not tc or tc.project_id != project_id:
        raise HTTPException(status_code=404, detail="Test case not found.")
    db.delete(tc)
    db.commit()
    return {"deleted": True, "id": case_id}

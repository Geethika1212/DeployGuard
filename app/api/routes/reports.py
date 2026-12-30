"""Downloadable JSON, CSV, and PDF report endpoints."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import AuditRun
from app.services import audit_service, report_service

router = APIRouter(prefix="/api/reports", tags=["reports"])


def _get_detail(db: Session, audit_id: int) -> dict:
    audit = db.get(AuditRun, audit_id)
    if not audit:
        raise HTTPException(status_code=404, detail="Audit run not found.")
    return audit_service.serialize_audit_detail(db, audit)


@router.get("/{audit_id}/json")
def download_json_report(audit_id: int, db: Session = Depends(get_db)) -> Response:
    detail = _get_detail(db, audit_id)
    content = report_service.build_json_report(detail)
    return Response(
        content=content,
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="api_audit_{audit_id}.json"'},
    )


@router.get("/{audit_id}/csv")
def download_csv_report(audit_id: int, db: Session = Depends(get_db)) -> Response:
    detail = _get_detail(db, audit_id)
    content = report_service.build_csv_summary(detail)
    return Response(
        content=content,
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="api_audit_{audit_id}.csv"'},
    )


@router.get("/{audit_id}/pdf")
def download_pdf_report(audit_id: int, db: Session = Depends(get_db)) -> Response:
    detail = _get_detail(db, audit_id)
    pdf_bytes = report_service.build_pdf_report(detail)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="api_audit_{audit_id}.pdf"'},
    )

"""Application settings routes."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.database import get_db
from app.engine.url_security import describe_trusted_local_staging
from app.schemas import SettingsUpdate
from app.services import project_service

router = APIRouter(prefix="/api/settings", tags=["settings"])


@router.get("")
def get_settings(db: Session = Depends(get_db)) -> dict[str, Any]:
    data = project_service.get_app_settings(db)
    data["trusted_local_staging"] = describe_trusted_local_staging()
    return data


@router.put("")
def update_settings(
    payload: SettingsUpdate,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    data = project_service.update_app_settings(db, payload.model_dump(exclude_unset=True))
    data["trusted_local_staging"] = describe_trusted_local_staging()
    return data

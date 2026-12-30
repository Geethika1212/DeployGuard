"""Shared pytest fixtures with isolated SQLite DB and mock ASGI APIs."""
from __future__ import annotations

import os
import sys
import time
from pathlib import Path

import pytest
from fastapi import FastAPI, Header
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

VALID_TEST_TOKEN = "super-secret-bearer-token-9999"


@pytest.fixture()
def isolated_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Redirect app SQLite DB to a temporary file for clean isolated tests."""
    db_file = tmp_path / "test_api_qa.db"
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)

    from sqlalchemy import create_engine, event
    from sqlalchemy.orm import sessionmaker

    from app import config, database

    test_engine = create_engine(
        f"sqlite:///{db_file.as_posix()}",
        connect_args={"check_same_thread": False},
        future=True,
    )

    @event.listens_for(test_engine, "connect")
    def _fk(conn, _rec):
        cur = conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    TestSession = sessionmaker(
        autocommit=False, autoflush=False, bind=test_engine, expire_on_commit=False
    )

    monkeypatch.setattr(config.settings, "DATABASE_PATH", db_file)
    monkeypatch.setattr(config.settings, "REPORTS_DIR", reports_dir)
    monkeypatch.setattr(database, "engine", test_engine)
    monkeypatch.setattr(database, "SessionLocal", TestSession)
    database.init_db()

    yield db_file, test_engine, TestSession
    test_engine.dispose()


@pytest.fixture()
def api_client(isolated_db):
    from app.main import create_app

    app = create_app()
    with TestClient(app) as client:
        yield client


@pytest.fixture()
def sample_external_app() -> FastAPI:
    """Controlled mock app simulating public, protected, slow, and invalid APIs."""
    app = FastAPI()

    @app.get("/public/post")
    def public_post():
        return {"userId": 1, "id": 10, "title": "Hello API", "body": "World"}

    @app.get("/protected/profile")
    def protected_profile(authorization: str | None = Header(default=None)):
        if authorization != f"Bearer {VALID_TEST_TOKEN}":
            return JSONResponse(status_code=401, content={"error": "Unauthorized"})
        return {"id": 7, "role": "engineer", "name": "Grace Hopper"}

    @app.get("/protected/broken")
    def protected_broken():
        # Defect: accepts missing or invalid credentials
        return {"id": 7, "role": "admin", "leaked": True}

    @app.get("/slow")
    def slow_endpoint():
        time.sleep(0.22)
        return {"status": "ok"}

    @app.get("/invalid-schema")
    def invalid_schema():
        return {"items": [{"id": "wrong-type", "name": 123, "available": True}], "count": 1}

    return app

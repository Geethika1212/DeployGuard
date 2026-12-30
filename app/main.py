"""FastAPI backend entrypoint for DeployGuard — Pre-Deploy API Contract & Health Tester."""
from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import audits, contracts, health, lab, projects, reports, settings as settings_route
from app.config import settings
from app.database import init_db


@asynccontextmanager
async def lifespan(_app: FastAPI):
    settings.ensure_dirs()
    init_db()
    yield


def create_app() -> FastAPI:
    app = FastAPI(
        title=f"{settings.APP_NAME} — {settings.APP_SUBTITLE}",
        version=settings.APP_VERSION,
        description=(
            f"{settings.APP_TAGLINE} "
            "Automated pre-deployment API QA platform supporting Contract-Based (OpenAPI JSON/YAML) "
            "and Contract-Free testing, SSRF protection, authentication checks, latency analysis, "
            "version diffing, rule-based release gating, and downloadable audit reports."
        ),
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=[
            "http://localhost:8501",
            "http://127.0.0.1:8501",
        ],
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["*"],
    )

    app.include_router(health.router)
    app.include_router(projects.router)
    app.include_router(contracts.router)
    app.include_router(audits.router)
    app.include_router(reports.router)
    app.include_router(settings_route.router)
    app.include_router(lab.router)
    return app


app = create_app()

"""FastAPI backend entrypoint for DeployGuard — Pre-Deploy API Contract & Health Tester."""
from __future__ import annotations

from contextlib import asynccontextmanager
import hmac

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.routes import audits, contracts, health, lab, projects, reports, settings as settings_route
from app.config import settings
from app.database import init_db

_PUBLIC_PATHS = frozenset({"/health", "/api/health"})


def _extract_request_token(request: Request) -> str:
    auth_header = request.headers.get("authorization") or ""
    if auth_header.lower().startswith("bearer "):
        return auth_header[7:].strip()
    return (request.headers.get("x-api-key") or "").strip()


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
        allow_origins=list(settings.CORS_ALLOW_ORIGINS),
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-API-Key"],
    )

    @app.middleware("http")
    async def api_token_auth_middleware(request: Request, call_next):
        path = request.url.path
        if request.method == "OPTIONS" or path in _PUBLIC_PATHS or not path.startswith("/api/"):
            return await call_next(request)

        expected_token = (settings.API_AUTH_TOKEN or "").strip()
        if not expected_token:
            if settings.IS_CLOUD_MODE:
                return JSONResponse(
                    status_code=503,
                    content={"detail": "Server authentication token is not configured."},
                )
            return await call_next(request)

        provided = _extract_request_token(request)
        if not provided or not hmac.compare_digest(provided, expected_token):
            return JSONResponse(
                status_code=401,
                content={"detail": "Unauthorized: valid API authentication token required."},
                headers={"WWW-Authenticate": "Bearer"},
            )
        return await call_next(request)

    app.include_router(health.router)
    app.include_router(projects.router)
    app.include_router(contracts.router)
    app.include_router(audits.router)
    app.include_router(reports.router)
    app.include_router(settings_route.router)
    app.include_router(lab.router)
    return app


app = create_app()

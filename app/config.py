"""Application configuration loaded from environment variables."""
from __future__ import annotations

import os
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")


class Settings:
    """Centralized runtime settings."""

    APP_NAME: str = "DeployGuard"
    APP_TAGLINE: str = "Detect Defects. Protect Deployment."
    APP_SUBTITLE: str = "Pre-Deploy API Contract & Health Tester"
    APP_VERSION: str = "1.0.0"
    APP_ENV: str = os.getenv("APP_ENV", "development")
    IS_CLOUD_MODE: bool = APP_ENV.strip().lower() in ("production", "prod", "cloud", "render")
    APP_HOST: str = os.getenv("APP_HOST", "0.0.0.0" if os.getenv("PORT") else "127.0.0.1")
    APP_PORT: int = int(os.getenv("PORT", os.getenv("APP_PORT", "8000")))

    # Optional server-side API auth token (required in cloud/production mode)
    API_AUTH_TOKEN: str = (
        os.getenv("DEPLOYGUARD_API_TOKEN") or os.getenv("API_AUTH_TOKEN") or ""
    ).strip()

    # Additional allowed browser origins (comma-separated, e.g. Streamlit Community Cloud URL)
    CORS_ALLOW_ORIGINS: tuple[str, ...] = tuple(
        dict.fromkeys(
            [
                "http://localhost:8501",
                "http://127.0.0.1:8501",
                *[
                    origin.strip().rstrip("/")
                    for origin in os.getenv("CORS_ALLOW_ORIGINS", "").split(",")
                    if origin.strip()
                ],
            ]
        )
    )

    DATA_DIR: Path = BASE_DIR / "data"
    DATABASE_PATH: Path = Path(
        os.getenv("DATABASE_PATH", str(DATA_DIR / "api_health_tester.db"))
    )
    if not DATABASE_PATH.is_absolute():
        DATABASE_PATH = (BASE_DIR / DATABASE_PATH).resolve()

    REPORTS_DIR: Path = Path(os.getenv("REPORTS_DIR", str(BASE_DIR / "reports")))
    if not REPORTS_DIR.is_absolute():
        REPORTS_DIR = (BASE_DIR / REPORTS_DIR).resolve()

    CONTRACTS_DIR: Path = BASE_DIR / "contracts"

    # Security and HTTP execution limits
    DEFAULT_TIMEOUT_SECONDS: float = float(os.getenv("DEFAULT_TIMEOUT_SECONDS", "10.0"))
    MAX_TIMEOUT_SECONDS: float = float(os.getenv("MAX_TIMEOUT_SECONDS", "30.0"))
    MAX_RESPONSE_SIZE_BYTES: int = int(
        os.getenv("MAX_RESPONSE_SIZE_BYTES", str(5 * 1024 * 1024))
    )
    MAX_REDIRECTS: int = int(os.getenv("MAX_REDIRECTS", "5"))
    MAX_LATENCY_SAMPLES: int = int(os.getenv("MAX_LATENCY_SAMPLES", "10"))
    MAX_CONTRACT_SIZE_BYTES: int = int(
        os.getenv("MAX_CONTRACT_SIZE_BYTES", str(2 * 1024 * 1024))
    )

    # Secret encryption key (optional env var; otherwise persisted locally in data/)
    SECRET_KEY: str = os.getenv("SECRET_KEY", "")

    # Administrator-only trusted local staging mode (exact loopback origins only; never editable via API/UI)
    # Strictly disabled in cloud/production mode regardless of environment variables.
    ALLOW_TRUSTED_LOCAL_STAGING: bool = (
        False
        if IS_CLOUD_MODE
        else os.getenv("ALLOW_TRUSTED_LOCAL_STAGING", "false").strip().lower() in ("1", "true", "yes")
    )
    TRUSTED_LOCAL_STAGING_ORIGINS: tuple[str, ...] = (
        ()
        if IS_CLOUD_MODE
        else tuple(
            item.strip().rstrip("/")
            for item in os.getenv("TRUSTED_LOCAL_STAGING_ORIGINS", "").split(",")
            if item.strip()
        )
    )

    def ensure_dirs(self) -> None:
        self.DATA_DIR.mkdir(parents=True, exist_ok=True)
        self.DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
        self.REPORTS_DIR.mkdir(parents=True, exist_ok=True)
        self.CONTRACTS_DIR.mkdir(parents=True, exist_ok=True)


settings = Settings()
settings.ensure_dirs()

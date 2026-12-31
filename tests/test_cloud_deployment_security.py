"""Tests for cloud deployment security: /health probe, API token auth,
fail-closed cloud mode, disabled trusted local staging in cloud mode, and APIClient headers.
"""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app import config
from app.engine.url_security import validate_url
from app.main import create_app
from frontend.api_client import APIClient


def test_health_endpoints_are_public_and_non_sensitive(isolated_db, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config.settings, "API_AUTH_TOKEN", "top-secret-server-token-123")
    monkeypatch.setattr(config.settings, "IS_CLOUD_MODE", True)

    with TestClient(create_app()) as client:
        r_root = client.get("/health")
        assert r_root.status_code == 200
        body = r_root.json()
        assert body["status"] == "ok"
        assert set(body.keys()) == {"status", "service", "version"}
        assert "top-secret-server-token-123" not in r_root.text

        r_api = client.get("/api/health")
        assert r_api.status_code == 200
        assert r_api.json()["status"] == "ok"
        assert "top-secret-server-token-123" not in r_api.text


def test_api_token_protects_all_api_endpoints(isolated_db, monkeypatch: pytest.MonkeyPatch) -> None:
    token = "dg-cloud-bearer-token-xyz-987654"
    monkeypatch.setattr(config.settings, "API_AUTH_TOKEN", token)
    monkeypatch.setattr(config.settings, "IS_CLOUD_MODE", True)

    protected = [
        ("GET", "/api/projects"),
        ("GET", "/api/audits"),
        ("GET", "/api/settings"),
        ("GET", "/api/lab/catalog"),
        ("GET", "/api/reports/1/json"),
        ("GET", "/api/dashboard/metrics"),
        ("POST", "/api/contracts/validate"),
    ]

    with TestClient(create_app()) as client:
        # Missing token -> 401
        for method, path in protected:
            r = client.request(method, path)
            assert r.status_code == 401, f"Expected 401 for {method} {path}, got {r.status_code}"

        # Wrong token -> 401
        r_bad = client.get("/api/projects", headers={"Authorization": "Bearer wrong-token"})
        assert r_bad.status_code == 401

        # Valid Bearer token -> allowed
        r_ok_bearer = client.get("/api/projects", headers={"Authorization": f"Bearer {token}"})
        assert r_ok_bearer.status_code == 200

        # Valid X-API-Key token -> allowed
        r_ok_key = client.get("/api/settings", headers={"X-API-Key": token})
        assert r_ok_key.status_code == 200


def test_cloud_mode_fails_closed_without_token_and_disables_local_staging(
    isolated_db, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(config.settings, "IS_CLOUD_MODE", True)
    monkeypatch.setattr(config.settings, "API_AUTH_TOKEN", "")
    # Even if someone tries to turn on local staging in cloud mode, url_security refuses!
    monkeypatch.setattr(config.settings, "ALLOW_TRUSTED_LOCAL_STAGING", True)
    monkeypatch.setattr(config.settings, "TRUSTED_LOCAL_STAGING_ORIGINS", ("http://127.0.0.1:8010",))

    with TestClient(create_app()) as client:
        r = client.get("/api/projects")
        assert r.status_code == 503

    res = validate_url("http://127.0.0.1:8010/health", resolve_dns=False)
    assert res.allowed is False
    assert res.code == "LOOPBACK_BLOCKED"


def test_api_client_sends_bearer_token(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict = {}

    class _FakeResp:
        status_code = 200
        headers = {"content-type": "application/json"}

        def json(self):
            return {"status": "ok"}

    def _fake_request(method, url, timeout=None, headers=None, **kwargs):
        captured["method"] = method
        captured["url"] = url
        captured["headers"] = headers or {}
        return _FakeResp()

    monkeypatch.setattr("frontend.api_client.requests.request", _fake_request)
    c = APIClient(base_url="https://deployguard-api.onrender.com", api_token="my-cloud-tok")
    c.health()
    assert captured["url"] == "https://deployguard-api.onrender.com/api/health"
    assert captured["headers"].get("Authorization") == "Bearer my-cloud-tok"


def test_settings_supports_render_port_env_var(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PORT", "10000")
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("ALLOW_TRUSTED_LOCAL_STAGING", "true")
    monkeypatch.setenv("TRUSTED_LOCAL_STAGING_ORIGINS", "http://127.0.0.1:8010")
    monkeypatch.setenv("CORS_ALLOW_ORIGINS", "https://deployguard.streamlit.app")

    import os
    import importlib.util
    from pathlib import Path

    spec = importlib.util.spec_from_file_location("config_cloud_probe", Path(config.__file__))
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)

    assert mod.settings.APP_PORT == 10000
    assert mod.settings.APP_HOST == "0.0.0.0"
    assert mod.settings.IS_CLOUD_MODE is True
    assert mod.settings.ALLOW_TRUSTED_LOCAL_STAGING is False
    assert mod.settings.TRUSTED_LOCAL_STAGING_ORIGINS == ()
    assert "https://deployguard.streamlit.app" in mod.settings.CORS_ALLOW_ORIGINS
    assert os.getenv("PORT") == "10000"

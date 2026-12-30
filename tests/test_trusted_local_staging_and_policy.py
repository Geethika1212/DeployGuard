"""Regression tests for trusted local staging mode, DNS IP pinning,
locked block_on_critical=True strict policy, and CLI env-var secret interpolation.
"""
from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from app import config
from app.engine.risk_gate import evaluate_release_gate
from app.engine.url_security import (
    URLSecurityError,
    _SafePinnedNetworkBackend,
    describe_trusted_local_staging,
    get_trusted_local_staging_origins,
    safe_request,
    validate_url,
)
import cli


def test_trusted_local_staging_disabled_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config.settings, "ALLOW_TRUSTED_LOCAL_STAGING", False)
    monkeypatch.setattr(
        config.settings,
        "TRUSTED_LOCAL_STAGING_ORIGINS",
        ("http://127.0.0.1:8010",),
    )
    res = validate_url("http://127.0.0.1:8010/health", resolve_dns=False)
    assert res.allowed is False
    assert res.code == "LOOPBACK_BLOCKED"


def test_trusted_local_staging_exact_origin_and_port_only(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config.settings, "ALLOW_TRUSTED_LOCAL_STAGING", True)
    monkeypatch.setattr(
        config.settings,
        "TRUSTED_LOCAL_STAGING_ORIGINS",
        (
            "http://127.0.0.1:8010",
            "http://127.0.0.1:8011",
            # Invalid / unsafe entries that MUST be ignored even if misconfigured:
            "http://10.0.0.5:8010",
            "http://169.254.169.254:80",
            "http://127.0.0.1:8010/path",
            "http://user:pass@127.0.0.1:8012",
            "ftp://127.0.0.1:8013",
        ),
    )

    valid, rejected = get_trusted_local_staging_origins()
    assert len(valid) == 2
    assert len(rejected) == 5

    # Authorized exact origins pass
    ok1 = validate_url("http://127.0.0.1:8010/health", resolve_dns=False)
    ok2 = validate_url("http://127.0.0.1:8011/players/", resolve_dns=False)
    assert ok1.allowed is True and ok1.code == "TRUSTED_LOCAL_STAGING"
    assert ok2.allowed is True and ok2.code == "TRUSTED_LOCAL_STAGING"

    # Wrong port, wrong scheme, wrong loopback alias, private IP, metadata ALL blocked
    blocked_urls = [
        "http://127.0.0.1:8000/api/health",
        "http://127.0.0.1:8012/health",
        "https://127.0.0.1:8010/health",
        "http://localhost:8010/health",
        "http://10.0.0.5:8010/secret",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
    ]
    for url in blocked_urls:
        r = validate_url(url, resolve_dns=False)
        assert r.allowed is False, f"Expected blocked for {url}, got {r}"

    # allow_http=False STILL blocks plain http:// even if origin is in trusted allowlist
    http_disallowed = validate_url("http://127.0.0.1:8010/health", allow_http=False, resolve_dns=False)
    assert http_disallowed.allowed is False
    assert http_disallowed.code == "INVALID_SCHEME"


def test_redirect_from_trusted_origin_to_unauthorized_loopback_is_blocked(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config.settings, "ALLOW_TRUSTED_LOCAL_STAGING", True)
    monkeypatch.setattr(
        config.settings,
        "TRUSTED_LOCAL_STAGING_ORIGINS",
        ("http://127.0.0.1:8010",),
    )

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "http://127.0.0.1:8000/api/settings"})

    # Using in_process_transport=False checks ensure_url_safe on redirect target!
    # Patch client creation to return our MockTransport client while keeping ensure_url_safe active.
    import app.engine.url_security as us

    def _fake_pinned(_timeout, _val):
        c = httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False)
        return c, None

    monkeypatch.setattr(us, "_create_pinned_client", _fake_pinned)
    with pytest.raises(URLSecurityError) as exc_info:
        safe_request("GET", "http://127.0.0.1:8010/redir", in_process_transport=False)
    assert exc_info.value.code == "LOOPBACK_BLOCKED"


def test_dns_rebinding_pinned_backend_blocks_rebound_and_uses_pinned_ip(monkeypatch: pytest.MonkeyPatch) -> None:
    called_hosts: list[tuple[str, int]] = []

    def _fake_super_connect(self, host, port, timeout=None, local_address=None, socket_options=None):
        called_hosts.append((host, port))
        raise OSError("sentinel-reached-pinned-ip")

    monkeypatch.setattr("httpcore.SyncBackend.connect_tcp", _fake_super_connect)
    # 1. Pre-pinned IP MUST be used directly without invoking DNS resolution again
    def _fail_dns(*_args, **_kwargs):
        raise AssertionError("DNS should NOT be re-resolved when IP is already pinned!")

    monkeypatch.setattr("app.engine.url_security._resolve_hostname_ips", _fail_dns)
    backend = _SafePinnedNetworkBackend(pinned_ips={"api.example.com": "93.184.216.34"})
    with pytest.raises(OSError, match="sentinel-reached-pinned-ip"):
        backend.connect_tcp("api.example.com", 443)
    assert called_hosts == [("93.184.216.34", 443)]

    # 2. Unpinned host resolving to loopback MUST be blocked before connecting
    monkeypatch.setattr("app.engine.url_security._resolve_hostname_ips", lambda _h, _p: ["127.0.0.1"])
    backend2 = _SafePinnedNetworkBackend()
    with pytest.raises(URLSecurityError) as exc_info:
        backend2.connect_tcp("evil-rebind.example.com", 80)
    assert exc_info.value.code == "LOOPBACK_BLOCKED"


def test_block_on_critical_locked_across_engine_api_and_legacy_db(api_client, isolated_db) -> None:
    from app.models import AppSetting
    from app.services import project_service

    _db_file, _engine, TestSession = isolated_db

    # Engine: passing block_on_critical=False MUST NOT bypass critical blocking
    ev = evaluate_release_gate(
        [
            {"status": "PASS", "severity": "info", "is_mandatory": True},
            {"status": "FAIL", "severity": "critical", "is_mandatory": False},
        ],
        block_on_critical=False,
    )
    assert ev.release_decision == "BLOCK"
    assert any("RULE_CRITICAL_DEFECT" in r for r in ev.decision_reasons)

    # REST API rejects block_on_critical=False
    r = api_client.put("/api/settings", json={"block_on_critical": False})
    assert r.status_code == 422

    # Legacy SQLite row storing False is forced back to True on read
    with TestSession() as db:
        db.add(AppSetting(key="block_on_critical", value_json=False))
        db.commit()
        cfg = project_service.get_app_settings(db)
        assert cfg["block_on_critical"] is True

    # Settings endpoint exposes read-only trusted_local_staging metadata
    s_resp = api_client.get("/api/settings")
    assert s_resp.status_code == 200
    assert s_resp.json()["block_on_critical"] is True
    assert s_resp.json()["trusted_local_staging"]["editable_via_ui"] is False

    # Rest API ignores arbitrary user attempt to inject trusted origins via payload
    cf_resp = api_client.post(
        "/api/audits/contract-free",
        json={
            "requests": [{"name": "Unauthorized loopback", "url": "http://127.0.0.1:8000/api/health", "method": "GET"}],
            "trusted_local_staging_origins": ["http://127.0.0.1:8000"],
        },
    )
    assert cf_resp.status_code == 200
    assert cf_resp.json()["release_decision"] == "BLOCK"
    assert cf_resp.json()["blocked_tests"] == 1


def test_cli_env_var_secret_interpolation_and_missing_var(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    secret_val = "ci-secret-token-value-98765"
    cfg_path = tmp_path / "ci_cfg.json"
    cfg_path.write_text(
        json.dumps(
            {
                "mode": "contract_free",
                "min_health_score": 100,
                "requests": [
                    {
                        "name": "Test",
                        "url": "http://127.0.0.1:8000/api/health",
                        "method": "GET",
                        "auth": {"type": "bearer", "token": "${CI_API_TEST_TOKEN}"},
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    # Missing env var -> exit 2 cleanly
    monkeypatch.delenv("CI_API_TEST_TOKEN", raising=False)
    rc_missing = cli.main(["--config", str(cfg_path), "--no-save"])
    assert rc_missing == 2
    err_out = capsys.readouterr().err
    assert "CI_API_TEST_TOKEN" in err_out

    # Present env var -> resolves cleanly AND never leaks secret into JSON output
    monkeypatch.setenv("CI_API_TEST_TOKEN", secret_val)
    rc_ok = cli.main(["--config", str(cfg_path), "--no-save"])
    assert rc_ok == 1  # BLOCK because 127.0.0.1:8000 is unauthorized loopback
    stdout = capsys.readouterr().out
    assert secret_val not in stdout

    # block_on_critical: false in config file -> rejected with exit 2
    bad_cfg = tmp_path / "bad_policy.json"
    bad_cfg.write_text(
        json.dumps(
            {
                "mode": "contract_free",
                "block_on_critical": False,
                "requests": [{"name": "T", "url": "https://example.com", "method": "GET"}],
            }
        ),
        encoding="utf-8",
    )
    rc_bad = cli.main(["--config", str(bad_cfg), "--no-save"])
    assert rc_bad == 2
    assert "block_on_critical" in capsys.readouterr().err

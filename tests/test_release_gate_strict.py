"""Tests for strict 100% release gate, check classifications, advisory latency, auth guard, and Re-run Audit."""
from __future__ import annotations

from fastapi.testclient import TestClient

from app.engine.auth_tester import run_auth_checks
from app.engine.risk_gate import evaluate_release_gate
from app.engine.tester import execute_contract_free_audit
from mock_api.server import run_defect_lab_simulation


def test_strict_default_100_percent_gate_blocks_below_100() -> None:
    results = [
        {"status": "PASS", "severity": "info", "is_mandatory": True}
        for _ in range(9)
    ] + [
        {"status": "FAIL", "severity": "high", "is_mandatory": True}
    ]
    ev = evaluate_release_gate(results)  # strict default min_health_score=100.0
    assert ev.health_score == 90.0
    assert ev.release_decision == "BLOCK"
    assert any("RULE_HEALTH_THRESHOLD" in r for r in ev.decision_reasons)


def test_optional_and_not_applicable_checks_never_lower_score_or_block() -> None:
    results = [
        {"status": "PASS", "severity": "info", "is_mandatory": True},
        {"status": "PASS", "severity": "info", "is_mandatory": True},
        {"status": "NOT CONFIGURED", "severity": "info", "is_mandatory": False},
    ]
    ev = evaluate_release_gate(results)
    assert ev.health_score == 100.0
    assert ev.release_decision == "PASS"
    assert ev.not_applicable_checks == 1
    assert ev.optional_warnings == 0
    assert results[2]["check_classification"] == "NOT_APPLICABLE"


def test_advisory_vs_mandatory_latency_enforcement(sample_external_app) -> None:
    with TestClient(sample_external_app, base_url="http://mock.test") as client:
        # Advisory violation -> WARN, mandatory health stays 100.0%
        adv = execute_contract_free_audit(
            [
                {
                    "name": "Slow advisory check",
                    "url": "http://mock.test/slow",
                    "method": "GET",
                    "expected_status_codes": [200],
                    "max_latency_ms": 50.0,
                    "latency_samples": 2,
                    "latency_enforcement": "advisory",
                }
            ],
            client=client,
            in_process_transport=True,
        )
        assert adv["risk"]["health_score"] == 100.0
        assert adv["risk"]["release_decision"] == "WARN"
        assert adv["risk"]["optional_warnings"] == 1
        assert any("RULE_ADVISORY_LATENCY_WARNING" in r for r in adv["risk"]["decision_reasons"])

        # Mandatory violation -> BLOCK, health score < 100%
        mand = execute_contract_free_audit(
            [
                {
                    "name": "Slow mandatory check",
                    "url": "http://mock.test/slow",
                    "method": "GET",
                    "expected_status_codes": [200],
                    "max_latency_ms": 50.0,
                    "latency_samples": 2,
                    "latency_enforcement": "mandatory",
                }
            ],
            client=client,
            in_process_transport=True,
        )
        assert mand["risk"]["health_score"] < 100.0
        assert mand["risk"]["release_decision"] == "BLOCK"
        assert any("RULE_MANDATORY_LATENCY" in r for r in mand["risk"]["decision_reasons"])


def test_missing_auth_config_is_not_configured_not_failure(sample_external_app) -> None:
    with TestClient(sample_external_app, base_url="http://mock.test") as client:
        res = run_auth_checks(
            method="GET",
            url="http://mock.test/protected/profile",
            endpoint="/protected/profile",
            auth_config={"type": "none"},
            client=client,
            in_process_transport=True,
        )
    assert len(res) == 1
    assert res[0]["status"] == "NOT CONFIGURED"
    assert res[0]["is_mandatory"] is False
    assert res[0]["check_classification"] == "NOT_APPLICABLE"


def test_healthy_defective_corrected_demo_and_rerun_api(api_client) -> None:
    # 1. Healthy API -> genuine 100% PASS
    healthy = run_defect_lab_simulation(variant="healthy", max_latency_ms=500.0)
    assert healthy["risk"]["health_score"] == 100.0
    assert healthy["risk"]["release_decision"] == "PASS"
    assert healthy["lab_summary"]["source_type"] == "CONTROLLED_DEMO"

    # 2. Defective API via REST -> BLOCK
    r_def = api_client.post(
        "/api/lab/run",
        json={"variant": "defective", "max_latency_ms": 500.0, "latency_enforcement": "mandatory"},
    )
    assert r_def.status_code == 200
    def_audit = r_def.json()
    assert def_audit["release_decision"] == "BLOCK"
    assert def_audit["health_score"] < 100.0
    assert def_audit["can_rerun"] is True

    # 3. Re-run same config on Corrected API -> genuine 100% PASS + resolved defects diff
    r_fix = api_client.post(
        f"/api/audits/{def_audit['id']}/rerun",
        json={"lab_variant_override": "corrected"},
    )
    assert r_fix.status_code == 200
    payload = r_fix.json()
    fixed_audit = payload["audit"]
    cmp = payload["comparison"]
    assert fixed_audit["release_decision"] == "PASS"
    assert fixed_audit["health_score"] == 100.0
    assert cmp["health_score_delta"] > 0
    assert len(cmp["fixes"]) == 5, cmp["fixes"]
    assert len(cmp["regressions"]) == 0


def test_lower_threshold_cannot_bypass_engine_strict_gate() -> None:
    results = [
        {"status": "PASS", "severity": "info", "is_mandatory": True}
        for _ in range(9)
    ] + [
        {"status": "FAIL", "severity": "high", "is_mandatory": True}
    ]
    ev = evaluate_release_gate(results, min_health_score=50.0)
    assert ev.health_score == 90.0
    assert ev.enforced_min_health_score == 100.0
    assert ev.release_decision == "BLOCK"
    assert any("100.0%" in r and "RULE_HEALTH_THRESHOLD" in r for r in ev.decision_reasons)
    assert not any("50.0%" in r for r in ev.decision_reasons)


def test_cli_rejects_lower_flag_and_lower_config_threshold(tmp_path, capsys) -> None:
    import json
    import cli
    from pathlib import Path

    # Sample config itself must be 100
    sample_cfg = json.loads(
        (Path(__file__).resolve().parent.parent / "config" / "sample_audit_config.json").read_text(encoding="utf-8")
    )
    assert float(sample_cfg["min_health_score"]) == 100.0

    # CLI flag below 100 rejected with exit 2
    rc_flag = cli.main(["--lab-variant", "clean", "--min-health-score", "80", "--no-save"])
    assert rc_flag == 2
    err_flag = capsys.readouterr().err
    assert "cannot be lowered below 100.0%" in err_flag

    # Config file below 100 rejected with exit 2
    bad_cfg = tmp_path / "low_threshold.json"
    bad_cfg.write_text(
        json.dumps(
            {
                "mode": "contract_free",
                "min_health_score": 80,
                "requests": [{"name": "Test", "url": "https://example.com", "method": "GET"}],
            }
        ),
        encoding="utf-8",
    )
    rc_cfg = cli.main(["--config", str(bad_cfg), "--no-save"])
    assert rc_cfg == 2
    err_cfg = capsys.readouterr().err
    assert "cannot be lowered below 100.0%" in err_cfg


def test_api_and_legacy_db_enforce_strict_100_policy(api_client, isolated_db) -> None:
    from app.models import AppSetting
    from app.services import project_service

    _db_file, _engine, TestSession = isolated_db

    # REST API rejects < 100
    r_settings = api_client.put("/api/settings", json={"min_health_score": 80})
    assert r_settings.status_code == 422

    r_audit = api_client.post(
        "/api/audits/contract-free",
        json={
            "min_health_score": 80,
            "requests": [{"name": "T", "url": "https://example.com", "method": "GET"}],
        },
    )
    assert r_audit.status_code == 422

    # Legacy SQLite row storing 80.0 is still returned as 100.0
    with TestSession() as db:
        db.add(AppSetting(key="min_health_score", value_json=80.0))
        db.commit()
        cfg = project_service.get_app_settings(db)
        assert cfg["min_health_score"] == 100.0


def test_cli_warn_does_not_approve_deployment(monkeypatch, capsys) -> None:
    import cli

    def _fake_warn_lab(**_kwargs):
        return {
            "mode": "defect_lab",
            "risk": {
                "health_score": 100.0,
                "enforced_min_health_score": 100.0,
                "release_decision": "WARN",
                "decision_reasons": ["RULE_ADVISORY_LATENCY_WARNING: review required."],
            },
            "results": [],
        }

    monkeypatch.setattr(cli, "run_defect_lab_simulation", _fake_warn_lab)
    # Even WITHOUT --fail-on-warn, WARN must exit 1
    rc = cli.main(["--lab-variant", "clean", "--no-save"])
    assert rc == 1

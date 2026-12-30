"""Engine tests covering Scenarios A, B, C, D, E, F, and secret redaction."""
from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from app.engine.tester import execute_contract_based_audit, execute_contract_free_audit
from tests.conftest import VALID_TEST_TOKEN

CONTRACTS_DIR = Path(__file__).resolve().parent.parent / "contracts"


def test_scenario_a_public_api_no_auth_no_openapi(sample_external_app) -> None:
    with TestClient(sample_external_app, base_url="http://mock.test") as client:
        res = execute_contract_free_audit(
            [
                {
                    "name": "Public post",
                    "url": "http://mock.test/public/post",
                    "method": "GET",
                    "expected_status_codes": [200],
                    "expect_json": True,
                }
            ],
            client=client,
            in_process_transport=True,
        )
    assert res["risk"]["release_decision"] == "PASS"
    statuses = {r["case_name"]: r["status"] for r in res["results"]}
    assert any(st == "NOT CONFIGURED" and "Schema Validation" in name for name, st in statuses.items())
    assert res["risk"]["blocked_tests"] == 0


def test_scenario_b_public_api_with_manual_expected_fields(sample_external_app) -> None:
    with TestClient(sample_external_app, base_url="http://mock.test") as client:
        res = execute_contract_free_audit(
            [
                {
                    "name": "Public post typed",
                    "url": "http://mock.test/public/post",
                    "method": "GET",
                    "expected_status_codes": [200],
                    "expected_fields": {
                        "userId": "integer",
                        "id": "integer",
                        "title": "string",
                        "body": "string",
                    },
                }
            ],
            client=client,
            in_process_transport=True,
        )
    assert res["risk"]["release_decision"] == "PASS"
    assert res["risk"]["health_score"] == 100.0


def test_scenario_c_and_d_bearer_auth_checks_and_redaction(sample_external_app) -> None:
    with TestClient(sample_external_app, base_url="http://mock.test") as client:
        # Properly protected endpoint -> PASS
        ok_res = execute_contract_free_audit(
            [
                {
                    "name": "Protected OK",
                    "url": "http://mock.test/protected/profile",
                    "method": "GET",
                    "auth": {"type": "bearer", "token": VALID_TEST_TOKEN},
                    "expected_status_codes": [200],
                    "require_auth_check": True,
                }
            ],
            client=client,
            in_process_transport=True,
        )
        assert ok_res["risk"]["release_decision"] == "PASS"
        assert VALID_TEST_TOKEN not in json.dumps(ok_res)

        # Broken endpoint accepting missing/invalid creds -> BLOCK
        bad_res = execute_contract_free_audit(
            [
                {
                    "name": "Protected Broken",
                    "url": "http://mock.test/protected/broken",
                    "method": "GET",
                    "auth": {"type": "bearer", "token": VALID_TEST_TOKEN},
                    "expected_status_codes": [200],
                    "require_auth_check": True,
                }
            ],
            client=client,
            in_process_transport=True,
        )
        assert bad_res["risk"]["release_decision"] == "BLOCK"
        assert bad_res["risk"]["critical_defects"] >= 1
        assert VALID_TEST_TOKEN not in json.dumps(bad_res)


def test_scenario_e_slow_api_exceeds_latency_threshold(sample_external_app) -> None:
    with TestClient(sample_external_app, base_url="http://mock.test") as client:
        res = execute_contract_free_audit(
            [
                {
                    "name": "Slow endpoint",
                    "url": "http://mock.test/slow",
                    "method": "GET",
                    "expected_status_codes": [200],
                    "max_latency_ms": 100.0,
                    "latency_samples": 2,
                }
            ],
            client=client,
            in_process_transport=True,
        )
    latency_failures = [r for r in res["results"] if r["category"] == "latency" and r["status"] == "FAIL"]
    assert len(latency_failures) == 1
    assert res["latency_summary"]["endpoints"][0]["observed_p95_ms"] > 100.0


def test_scenario_f_invalid_response_against_openapi_contract(sample_external_app) -> None:
    contract = """
openapi: "3.0.3"
info:
  title: Invalid Schema Demo
  version: "1.0.0"
paths:
  /invalid-schema:
    get:
      responses:
        "200":
          description: ok
          content:
            application/json:
              schema:
                type: object
                required: [items, count]
                properties:
                  count: { type: integer }
                  items:
                    type: array
                    items:
                      type: object
                      required: [id, name, price, available]
                      properties:
                        id: { type: integer }
                        name: { type: string }
                        price: { type: number }
                        available: { type: boolean }
"""
    with TestClient(sample_external_app, base_url="http://mock.test") as client:
        res = execute_contract_based_audit(
            target_url="http://mock.test",
            contract_content=contract,
            latency_samples=1,
            client=client,
            in_process_transport=True,
        )
    assert res["risk"]["release_decision"] == "BLOCK"
    assert res["risk"]["critical_defects"] >= 2


def test_scenario_h_localhost_blocked_through_engine() -> None:
    res = execute_contract_free_audit(
        [
            {
                "name": "Localhost SSRF attempt",
                "url": "http://127.0.0.1:8000/api/health",
                "method": "GET",
            }
        ],
    )
    assert res["risk"]["blocked_tests"] == 1
    assert res["risk"]["release_decision"] == "BLOCK"

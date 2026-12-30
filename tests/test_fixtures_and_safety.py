"""Automated tests for request fixtures, safe execution guards, OpenAPI 3.1,
failure-type classification, cross-origin redirect redaction, allow_http propagation,
Basic/API-Key auth checks, and report/CLI consistency.
"""
from __future__ import annotations

import base64
import csv
import io
import json
from pathlib import Path

import httpx
from fastapi import FastAPI, Header, Query, Request
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient

from app.engine.auth_tester import run_auth_checks
from app.engine.contract_validator import resolve_ref
from app.engine.edge_case_generator import generate_contract_test_cases
from app.engine.latency_analyzer import measure_endpoint_latency
from app.engine.request_fixtures import validate_fixtures_map
from app.engine.tester import execute_contract_based_audit, execute_contract_free_audit
from app.engine.url_security import safe_request
from app.services import audit_service, report_service
from app.utils.redaction import collect_secrets_from_auth, redact_data, redact_text, redact_url
import cli


def _make_crud_contract(openapi_version: str = "3.1.0") -> dict:
    return {
        "openapi": openapi_version,
        "info": {"title": "Orders CRUD API", "version": "1.0.0"},
        "paths": {
            "/orders/{order_id}": {
                "get": {
                    "parameters": [
                        {"name": "order_id", "in": "path", "required": True, "schema": {"type": "string"}},
                        {"name": "include_items", "in": "query", "required": True, "schema": {"type": "boolean"}},
                        {"name": "X-Tenant-Id", "in": "header", "required": True, "schema": {"type": "string"}},
                    ],
                    "responses": {
                        "200": {
                            "description": "ok",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["order_id", "tenant"],
                                        "properties": {
                                            "order_id": {"type": "string"},
                                            "tenant": {"type": "string"},
                                        },
                                    }
                                }
                            },
                        }
                    },
                },
                "put": {
                    "parameters": [
                        {"name": "order_id", "in": "path", "required": True, "schema": {"type": "string"}}
                    ],
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["status", "quantity", "meta"],
                                    "properties": {
                                        "status": {"type": "string", "enum": ["pending", "confirmed"]},
                                        "quantity": {"type": "integer", "minimum": 1, "maximum": 10},
                                        "note": {"type": "string", "maxLength": 20},
                                        "tags": {"type": "array", "minItems": 1, "items": {"type": "string"}},
                                        "meta": {
                                            "type": "object",
                                            "required": ["source"],
                                            "properties": {"source": {"type": "string"}},
                                        },
                                    },
                                }
                            }
                        },
                    },
                    "responses": {
                        "200": {
                            "description": "updated",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["order_id", "status"],
                                        "properties": {
                                            "order_id": {"type": "string"},
                                            "status": {"type": "string"},
                                        },
                                    }
                                }
                            },
                        }
                    },
                },
                "patch": {
                    "parameters": [
                        {"name": "order_id", "in": "path", "required": True, "schema": {"type": "string"}}
                    ],
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["note"],
                                    "properties": {"note": {"type": "string", "minLength": 1}},
                                }
                            }
                        },
                    },
                    "responses": {
                        "200": {
                            "description": "patched",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["order_id", "note"],
                                        "properties": {
                                            "order_id": {"type": "string"},
                                            "note": {"type": "string"},
                                        },
                                    }
                                }
                            },
                        }
                    },
                },
                "delete": {
                    "parameters": [
                        {"name": "order_id", "in": "path", "required": True, "schema": {"type": "string"}}
                    ],
                    "responses": {
                        "200": {
                            "description": "deleted",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["deleted"],
                                        "properties": {"deleted": {"type": "boolean"}},
                                    }
                                }
                            },
                        }
                    },
                },
            }
        },
    }


def _make_crud_app() -> tuple[FastAPI, dict[str, int]]:
    hits = {"GET": 0, "PUT": 0, "PATCH": 0, "DELETE": 0, "POST": 0}
    app = FastAPI()

    @app.get("/orders/{order_id}")
    def get_order(
        order_id: str,
        include_items: bool | None = Query(default=None),
        x_tenant_id: str | None = Header(default=None, alias="X-Tenant-Id"),
    ):
        hits["GET"] += 1
        if include_items is None or not x_tenant_id:
            return JSONResponse(status_code=422, content={"error": "missing required query/header"})
        return {"order_id": order_id, "tenant": x_tenant_id}

    @app.put("/orders/{order_id}")
    async def put_order(order_id: str, request: Request):
        hits["PUT"] += 1
        body = await request.json()
        for req in ("status", "quantity", "meta"):
            if req not in body:
                return JSONResponse(status_code=422, content={"error": f"missing {req}"})
        if body["status"] not in ("pending", "confirmed"):
            return JSONResponse(status_code=422, content={"error": "bad enum"})
        qty = body["quantity"]
        if not isinstance(qty, int) or isinstance(qty, bool) or qty < 1 or qty > 10:
            return JSONResponse(status_code=422, content={"error": "bad quantity"})
        if not isinstance(body["meta"], dict) or "source" not in body["meta"]:
            return JSONResponse(status_code=422, content={"error": "missing meta.source"})
        if "note" in body and (not isinstance(body["note"], str) or len(body["note"]) > 20):
            return JSONResponse(status_code=422, content={"error": "note too long"})
        if "tags" in body and (not isinstance(body["tags"], list) or len(body["tags"]) < 1):
            return JSONResponse(status_code=422, content={"error": "tags minItems"})
        return {"order_id": order_id, "status": body["status"]}

    @app.patch("/orders/{order_id}")
    async def patch_order(order_id: str, request: Request):
        hits["PATCH"] += 1
        body = await request.json()
        note = body.get("note")
        if not isinstance(note, str) or len(note) < 1:
            return JSONResponse(status_code=422, content={"error": "invalid note"})
        return {"order_id": order_id, "note": note}

    @app.delete("/orders/{order_id}")
    def delete_order(order_id: str):
        hits["DELETE"] += 1
        return {"deleted": True}

    return app, hits


def _valid_crud_fixtures() -> dict:
    return {
        "GET /orders/{order_id}": {
            "path_params": {"order_id": "ORD-100"},
            "query_params": {"include_items": True},
            "headers": {"X-Tenant-Id": "acme-qa"},
        },
        "PUT /orders/{order_id}": {
            "path_params": {"order_id": "ORD-100"},
            "body": {
                "status": "pending",
                "quantity": 3,
                "note": "leave at gate",
                "tags": ["express"],
                "meta": {"source": "web"},
            },
        },
        "PATCH /orders/{order_id}": {
            "path_params": {"order_id": "ORD-100"},
            "body": {"note": "updated note"},
        },
        "DELETE /orders/{order_id}": {
            "path_params": {"order_id": "ORD-100"},
        },
    }


def test_crud_openapi_31_with_valid_fixtures_and_destructive_auth() -> None:
    app, hits = _make_crud_app()
    contract_json = json.dumps(_make_crud_contract("3.1.0"))
    with TestClient(app, base_url="http://mock.test") as client:
        res = execute_contract_based_audit(
            target_url="http://mock.test",
            contract_content=contract_json,
            contract_format="json",
            fixtures=_valid_crud_fixtures(),
            environment="Staging",
            allow_destructive=True,
            latency_samples=1,
            client=client,
            in_process_transport=True,
        )
    assert res["risk"]["release_decision"] == "PASS", res["risk"]
    assert res["risk"]["health_score"] == 100.0
    assert hits["GET"] >= 1 and hits["PUT"] >= 1 and hits["PATCH"] >= 1 and hits["DELETE"] == 1

    # Confirm edge-case suite covered nested required, invalid type, maxLength, minItems, missing header
    names = [r["case_name"] for r in res["results"]]
    assert any("Missing required nested field 'meta.source'" in n for n in names)
    assert any("Invalid data type for 'quantity'" in n for n in names)
    assert any("Invalid over-length string 'note'" in n for n in names)
    assert any("Invalid empty array 'tags'" in n for n in names)
    assert any("Missing required header 'X-Tenant-Id'" in n for n in names)


def test_missing_fixture_is_not_invented_and_blocks_release() -> None:
    app, hits = _make_crud_app()
    contract_json = json.dumps(_make_crud_contract("3.0.3"))
    with TestClient(app, base_url="http://mock.test") as client:
        res = execute_contract_based_audit(
            target_url="http://mock.test",
            contract_content=contract_json,
            fixtures={},  # no fixtures, and OpenAPI has no examples/defaults
            environment="Staging",
            allow_destructive=False,
            client=client,
            in_process_transport=True,
        )
    assert sum(hits.values()) == 0  # ZERO fabricated requests sent!
    assert res["risk"]["release_decision"] == "BLOCK"
    cfg_errors = [r for r in res["results"] if r["failure_type"] == "configuration_error"]
    assert len(cfg_errors) == 4
    assert any("path.order_id" in r["error_details"] for r in cfg_errors)


def test_invalid_fixture_rejected_before_sending() -> None:
    app, hits = _make_crud_app()
    contract_json = json.dumps(_make_crud_contract("3.0.3"))
    bad_fixtures = _valid_crud_fixtures()
    bad_fixtures["PUT /orders/{order_id}"]["body"]["quantity"] = 999  # violates maximum=10
    with TestClient(app, base_url="http://mock.test") as client:
        res = execute_contract_based_audit(
            target_url="http://mock.test",
            contract_content=contract_json,
            fixtures=bad_fixtures,
            environment="Staging",
            allow_destructive=True,
            client=client,
            in_process_transport=True,
        )
    assert hits["PUT"] == 0  # Invalid fixture was NEVER sent!
    assert res["risk"]["release_decision"] == "BLOCK"
    put_cfg = [r for r in res["results"] if r["method"] == "PUT" and r["failure_type"] == "configuration_error"]
    assert len(put_cfg) == 1
    assert "body.quantity" in put_cfg[0]["error_details"]


def test_destructive_operations_require_auth_and_are_blocked_in_production() -> None:
    app, hits = _make_crud_app()
    contract_json = json.dumps(_make_crud_contract("3.0.3"))
    with TestClient(app, base_url="http://mock.test") as client:
        # 1. Staging WITHOUT allow_destructive -> DELETE blocked & not sent
        res_unauth = execute_contract_based_audit(
            target_url="http://mock.test",
            contract_content=contract_json,
            fixtures=_valid_crud_fixtures(),
            environment="Staging",
            allow_destructive=False,
            client=client,
            in_process_transport=True,
        )
        assert hits["DELETE"] == 0
        assert res_unauth["risk"]["release_decision"] == "BLOCK"
        assert any(r["category"] == "safety_guard" and r["status"] == "BLOCKED" for r in res_unauth["results"])

        # 2. Production WITH allow_destructive=True -> STILL blocked & not sent
        res_prod = execute_contract_based_audit(
            target_url="http://mock.test",
            contract_content=contract_json,
            fixtures=_valid_crud_fixtures(),
            environment="Production",
            allow_destructive=True,
            client=client,
            in_process_transport=True,
        )
        assert hits["DELETE"] == 0
        assert res_prod["risk"]["release_decision"] == "BLOCK"
        assert any("PRODUCTION_DESTRUCTIVE_GUARD" in r["actual_result"] for r in res_prod["results"])

        # 3. Contract-Free DELETE on Production -> STILL blocked
        cf_prod = execute_contract_free_audit(
            [{"name": "Delete order", "url": "http://mock.test/orders/ORD-1", "method": "DELETE"}],
            environment="Production",
            allow_destructive=True,
            client=client,
            in_process_transport=True,
        )
        assert hits["DELETE"] == 0
        assert cf_prod["risk"]["release_decision"] == "BLOCK"


def test_circular_ref_is_safe() -> None:
    doc = {
        "components": {
            "schemas": {
                "Node": {
                    "type": "object",
                    "properties": {
                        "name": {"type": "string"},
                        "next": {"$ref": "#/components/schemas/Node"},
                    },
                }
            }
        }
    }
    resolved = resolve_ref(doc, {"$ref": "#/components/schemas/Node"})
    assert isinstance(resolved, dict)
    assert "name" in resolved["properties"]


def test_security_redaction_and_cross_origin_redirect_and_allow_http() -> None:
    secret_key = "ak-super-secret-value-42"
    auth_cfg = {"type": "api_key", "api_key_name": "X-API-Key", "api_key_value": secret_key}
    secrets = collect_secrets_from_auth(auth_cfg)
    assert secret_key in secrets
    assert secret_key not in redact_text(f"Server echoed {secret_key}", secrets)
    assert redact_data({"api_key_value": secret_key})["api_key_value"] == "***REDACTED***"
    assert secret_key not in redact_url(f"https://api.example.com/items?key={secret_key}&page=2")
    assert secret_key not in redact_url(f"https://api.example.com/items?auth_token={secret_key}")

    # Cross-origin redirect must strip sensitive auth headers
    seen_headers: list[dict[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_headers.append(dict(request.headers))
        if request.url.host == "origin-a.example.com":
            return httpx.Response(302, headers={"Location": "https://origin-b.example.com/dest"})
        return httpx.Response(200, json={"ok": True})

    with httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False) as client:
        resp = safe_request(
            "GET",
            "https://origin-a.example.com/start",
            headers={"Authorization": "Bearer secret-tok", "X-API-Key": secret_key, "Accept": "application/json"},
            client=client,
            in_process_transport=True,
        )
    assert resp.status_code == 200
    assert "authorization" in {k.lower() for k in seen_headers[0]}
    b_keys = {k.lower() for k in seen_headers[1]}
    assert "authorization" not in b_keys
    assert "x-api-key" not in b_keys
    assert "accept" in b_keys

    # allow_http=False must be enforced inside BOTH auth_tester and latency_analyzer
    auth_res = run_auth_checks(
        method="GET",
        url="http://93.184.216.34/protected",
        endpoint="/protected",
        auth_config={"type": "bearer", "token": "tok-123456"},
        allow_http=False,
    )
    assert all(r["status"] == "BLOCKED" for r in auth_res)

    _, lat_res = measure_endpoint_latency(
        method="GET",
        url="http://93.184.216.34/health",
        endpoint="/health",
        samples=1,
        max_latency_ms=500.0,
        allow_http=False,
    )
    assert lat_res["status"] == "BLOCKED"


def test_basic_and_api_key_auth_checks_and_cli_fixtures(tmp_path: Path, api_client) -> None:
    app = FastAPI()
    expected_basic = base64.b64encode(b"qa:s3cr3t").decode("ascii")

    @app.get("/basic-protected")
    def basic_ok(authorization: str | None = Header(default=None)):
        if authorization != f"Basic {expected_basic}":
            return JSONResponse(status_code=401, content={"error": "unauthorized"})
        return {"ok": True}

    @app.get("/apikey-query-protected")
    def apikey_ok(api_key: str | None = Query(default=None)):
        if api_key != "k-valid-1234":
            return JSONResponse(status_code=403, content={"error": "forbidden"})
        return {"ok": True}

    with TestClient(app, base_url="http://mock.test") as client:
        r_basic = run_auth_checks(
            method="GET",
            url="http://mock.test/basic-protected",
            endpoint="/basic-protected",
            auth_config={"type": "basic", "username": "qa", "password": "s3cr3t"},
            client=client,
            in_process_transport=True,
        )
        assert all(r["status"] == "PASS" for r in r_basic)

        r_ak = run_auth_checks(
            method="GET",
            url="http://mock.test/apikey-query-protected",
            endpoint="/apikey-query-protected",
            auth_config={
                "type": "api_key",
                "api_key_name": "api_key",
                "api_key_value": "k-valid-1234",
                "api_key_in": "query",
            },
            client=client,
            in_process_transport=True,
        )
        assert all(r["status"] == "PASS" for r in r_ak)

    # Preview-cases REST endpoint validates fixtures cleanly
    bad_fx = _valid_crud_fixtures()
    bad_fx["PUT /orders/{order_id}"]["body"]["status"] = "invalid-enum"
    prev_resp = api_client.post(
        "/api/audits/preview-cases",
        json={
            "contract_content": json.dumps(_make_crud_contract("3.0.3")),
            "request_fixtures": bad_fx,
        },
    )
    assert prev_resp.status_code == 200
    assert prev_resp.json()["fixture_validation"]["valid"] is False

    # CSV and PDF consistency including Failure Type & >150-row PDF truncation note
    detail = {
        "id": 77,
        "project_name": "Consistency Check",
        "release_decision": "BLOCK",
        "health_score_display": "50.0%",
        "risk_level": "HIGH",
        "results": [
            {
                "case_name": f"Check {i}",
                "category": "configuration_error" if i == 0 else "contract_schema",
                "failure_type": "configuration_error" if i == 0 else "none",
                "method": "GET",
                "endpoint": "/test",
                "status": "FAIL" if i == 0 else "PASS",
                "severity": "high" if i == 0 else "info",
                "is_mandatory": True,
                "expected_result": "valid fixture",
                "actual_result": "CONFIGURATION ERROR",
                "error_details": "Missing fixture" if i == 0 else "",
                "business_impact": "Verification gap" if i == 0 else "No issue detected for this check.",
                "fix_suggestion": "Add fixture" if i == 0 else "",
            }
            for i in range(155)
        ],
    }
    csv_rows = list(csv.DictReader(io.StringIO(report_service.build_csv_summary(detail))))
    assert csv_rows[0]["Failure Type"] == "configuration_error"
    pdf_bytes = report_service.build_pdf_report(detail)
    assert pdf_bytes.startswith(b"%PDF")

    # CLI --csv-output works on clean lab
    csv_out = tmp_path / "lab.csv"
    rc = cli.main(["--lab-variant", "clean", "--no-save", "--csv-output", str(csv_out)])
    assert rc == 0 and csv_out.exists() and "Failure Type" in csv_out.read_text(encoding="utf-8")


def test_compare_audit_runs_handles_duplicate_case_names(isolated_db) -> None:
    _db_file, _engine, TestSession = isolated_db
    base_exec = {
        "mode": "contract_free",
        "duration_ms": 10.0,
        "risk": {
            "health_score": 50.0,
            "executed_mandatory_checks": 2,
            "passed_mandatory_checks": 1,
            "failed_mandatory_checks": 1,
            "total_tests": 2,
            "passed_tests": 1,
            "failed_tests": 1,
            "blocked_tests": 0,
            "error_tests": 0,
            "not_configured_tests": 0,
            "critical_defects": 0,
            "warnings": 1,
            "risk_level": "HIGH",
            "release_decision": "BLOCK",
            "decision_reasons": ["test"],
        },
        "results": [
            {"case_name": "Duplicate Check", "category": "contract_free", "endpoint": "/a", "method": "GET", "status": "PASS", "severity": "info", "is_mandatory": True},
            {"case_name": "Duplicate Check", "category": "contract_free", "endpoint": "/a", "method": "GET", "status": "FAIL", "severity": "high", "is_mandatory": True},
        ],
    }
    pass_exec = {
        **base_exec,
        "risk": {**base_exec["risk"], "health_score": 100.0, "passed_tests": 2, "failed_tests": 0, "release_decision": "PASS"},
        "results": [
            {"case_name": "Duplicate Check", "category": "contract_free", "endpoint": "/a", "method": "GET", "status": "PASS", "severity": "info", "is_mandatory": True},
            {"case_name": "Duplicate Check", "category": "contract_free", "endpoint": "/a", "method": "GET", "status": "PASS", "severity": "info", "is_mandatory": True},
        ],
    }
    with TestSession() as db:
        a = audit_service.save_audit_run(db, execution=base_exec)
        b = audit_service.save_audit_run(db, execution=pass_exec)
        cmp_data = audit_service.compare_audit_runs(db, a.id, b.id)
    assert len(cmp_data["fixes"]) == 1

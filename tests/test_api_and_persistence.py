"""API endpoints, SQLite persistence, restart survival, and report export tests (Scenario L)."""
from __future__ import annotations

from pathlib import Path

CONTRACTS_DIR = Path(__file__).resolve().parent.parent / "contracts"


def test_project_contract_persistence_and_reports(api_client, isolated_db) -> None:
    db_file, _engine, _Session = isolated_db
    secret_token = "never-leak-this-token-xyz123"

    # Create project with encrypted secret
    resp = api_client.post(
        "/api/projects",
        json={
            "name": "Orders Staging QA",
            "description": "Pre-deploy checks",
            "base_url": "https://staging.example.com",
            "environment": "Staging",
            "default_auth": {"type": "bearer", "token": secret_token},
            "business_mappings": {
                "/order": {"feature": "Checkout", "criticality": "critical", "impact_description": "Blocks sales"}
            },
        },
    )
    assert resp.status_code == 201
    proj = resp.json()
    assert secret_token not in resp.text
    pid = proj["id"]

    # Upload V1 and V2 contracts
    v1_text = (CONTRACTS_DIR / "food_api_v1.yaml").read_text(encoding="utf-8")
    v2_text = (CONTRACTS_DIR / "food_api_v2_breaking.yaml").read_text(encoding="utf-8")
    c1 = api_client.post(
        "/api/contracts",
        json={"project_id": pid, "name": "Food API", "version_label": "v1", "raw_content": v1_text, "is_baseline": True},
    )
    c2 = api_client.post(
        "/api/contracts",
        json={"project_id": pid, "name": "Food API", "version_label": "v2", "raw_content": v2_text},
    )
    assert c1.status_code == 201 and c2.status_code == 201

    # Compare stored contracts
    cmp_resp = api_client.post(
        "/api/contracts/compare",
        json={"v1_contract_id": c1.json()["id"], "v2_contract_id": c2.json()["id"]},
    )
    assert cmp_resp.status_code == 200
    assert cmp_resp.json()["compatibility_status"] == "BREAKING_CHANGES"

    # Save a manual Contract-Free test case
    tc = api_client.post(
        f"/api/projects/{pid}/test-cases",
        json={
            "name": "Health Check",
            "method": "GET",
            "path": "/health",
            "expected_status_codes": [200],
            "expected_fields": {"status": "string"},
        },
    )
    assert tc.status_code == 201

    # Run Defect Lab simulations and confirm persistence + reports
    lab_clean = api_client.post("/api/lab/run", json={"variant": "clean", "max_latency_ms": 500.0})
    lab_bad = api_client.post("/api/lab/run", json={"variant": "all_defects", "max_latency_ms": 250.0})
    assert lab_clean.status_code == 200 and lab_clean.json()["release_decision"] == "PASS"
    assert lab_bad.status_code == 200 and lab_bad.json()["release_decision"] == "BLOCK"

    aid_bad = lab_bad.json()["id"]
    aid_clean = lab_clean.json()["id"]

    # Compare two persisted audit runs
    run_cmp = api_client.get(f"/api/audits/compare?run_a_id={aid_clean}&run_b_id={aid_bad}")
    assert run_cmp.status_code == 200
    assert len(run_cmp.json()["regressions"]) >= 1

    # Download JSON, CSV, PDF reports
    r_json = api_client.get(f"/api/reports/{aid_bad}/json")
    r_csv = api_client.get(f"/api/reports/{aid_bad}/csv")
    r_pdf = api_client.get(f"/api/reports/{aid_bad}/pdf")
    assert r_json.status_code == 200 and secret_token not in r_json.text
    assert r_csv.status_code == 200 and "Case Name" in r_csv.text
    assert r_pdf.status_code == 200 and r_pdf.content.startswith(b"%PDF")

    # Simulate restart: create a brand-new FastAPI app pointing to the same SQLite DB file
    from app.main import create_app
    from fastapi.testclient import TestClient

    assert db_file.exists()
    with TestClient(create_app()) as restarted_client:
        projects_after = restarted_client.get("/api/projects").json()
        audits_after = restarted_client.get("/api/audits").json()
        assert any(p["id"] == pid for p in projects_after)
        assert any(a["id"] == aid_bad for a in audits_after)

"""Defect Simulation Lab: Clean reference API + 10 configurable defect variants.

This FastAPI app runs in-process via httpx.ASGITransport inside the Defect Simulation Lab
so the testing engine executes real HTTP/JSON/auth/latency checks without weakening SSRF rules.
"""
from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient

from app.engine.tester import execute_contract_based_audit

VALID_LAB_TOKEN = "lab-valid-bearer-token-2026"

DEFECT_CATALOG: dict[str, dict[str, str]] = {
    "missing_response_field": {
        "title": "1. Missing response field",
        "description": "Omits required field 'total' from POST /order response.",
        "expected_category": "contract_schema",
        "expected_keyword": "missing_required_field",
    },
    "incorrect_data_type": {
        "title": "2. Incorrect data type",
        "description": "Returns 'price' as string instead of number in GET /menu.",
        "expected_category": "contract_schema",
        "expected_keyword": "incorrect_type",
    },
    "unexpected_extra_field": {
        "title": "3. Unexpected extra field",
        "description": "Adds undocumented 'internal_flag' field to GET /menu response.",
        "expected_category": "contract_schema",
        "expected_keyword": "unexpected_extra_field",
    },
    "invalid_boundary_accepted": {
        "title": "4. Invalid boundary input accepted",
        "description": "Accepts quantity < 1 or > 10 on POST /order instead of rejecting with 400/422.",
        "expected_category": "boundary",
        "expected_keyword": "accepted",
    },
    "missing_required_accepted": {
        "title": "5. Missing required input accepted",
        "description": "Accepts POST /order when required fields are omitted instead of returning 400/422.",
        "expected_category": "edge_case",
        "expected_keyword": "Missing required field",
    },
    "missing_auth_enforcement": {
        "title": "6. Missing authentication enforcement",
        "description": "Allows unauthenticated and invalid-token requests to GET /user.",
        "expected_category": "auth",
        "expected_keyword": "Auth Check",
    },
    "incorrect_status_code": {
        "title": "7. Incorrect HTTP status code",
        "description": "Returns HTTP 200 instead of documented HTTP 201 on POST /order.",
        "expected_category": "contract_schema",
        "expected_keyword": "status code",
    },
    "slow_api_response": {
        "title": "8. Slow API response",
        "description": "Injects ~350 ms delay on GET /menu to breach the latency threshold.",
        "expected_category": "latency",
        "expected_keyword": "latency",
    },
    "removed_api_operation": {
        "title": "9. Removed API operation",
        "description": "Removes DELETE /order/{order_id} at runtime (returns 404) and in V2 diff.",
        "expected_category": "contract_diff",
        "expected_keyword": "removed_endpoint",
    },
    "newly_required_request_field": {
        "title": "10. Newly required request field",
        "description": "Introduces newly required 'delivery_instructions' field in V2 contract comparison.",
        "expected_category": "contract_diff",
        "expected_keyword": "added_required_request_field",
    },
}

DEFAULT_BUSINESS_MAPPINGS: dict[str, dict[str, str]] = {
    "/menu": {
        "feature": "Food browsing",
        "criticality": "high",
        "impact_description": "Menu listing and dish details.",
    },
    "/order": {
        "feature": "Order creation and checkout",
        "criticality": "critical",
        "impact_description": "Order submission, validation, and cancellation workflows.",
    },
    "/user": {
        "feature": "Customer profile",
        "criticality": "high",
        "impact_description": "Protected customer profile information.",
    },
}

CONTRACTS_DIR = Path(__file__).resolve().parent.parent / "contracts"


def create_defect_lab_app(active_defects: set[str] | list[str] | None = None) -> FastAPI:
    """Create a fresh controlled FastAPI app configured with the chosen defect flags."""
    defects = set(active_defects or [])
    app = FastAPI(title="Defect Simulation Lab - Sample Food API")

    @app.get("/menu")
    def get_menu() -> JSONResponse:
        if "slow_api_response" in defects:
            time.sleep(0.35)
        item: dict[str, Any] = {
            "id": 101,
            "name": "Margherita Pizza",
            "price": "12.99" if "incorrect_data_type" in defects else 12.99,
            "available": True,
        }
        if "unexpected_extra_field" in defects:
            item["internal_flag"] = "undocumented_leak"
        payload = {"items": [item], "count": 1}
        return JSONResponse(status_code=200, content=payload)

    @app.post("/order")
    async def create_order(request: Request) -> JSONResponse:
        try:
            body = await request.json()
        except Exception:
            return JSONResponse(status_code=400, content={"error": "Invalid JSON body"})

        if not isinstance(body, dict):
            return JSONResponse(status_code=400, content={"error": "Body must be JSON object"})

        # Check required fields unless defect 5 is enabled
        if "missing_required_accepted" not in defects:
            for req in ("item_id", "quantity"):
                if req not in body or body[req] is None:
                    return JSONResponse(
                        status_code=422,
                        content={"error": f"Missing required field '{req}'"},
                    )

        # Check quantity bounds (1..10) unless defect 4 is enabled
        qty = body.get("quantity", 1)
        if not isinstance(qty, int) or isinstance(qty, bool):
            return JSONResponse(
                status_code=422,
                content={"error": "quantity must be an integer between 1 and 10"},
            )
        if "invalid_boundary_accepted" not in defects and (qty < 1 or qty > 10):
            return JSONResponse(
                status_code=422,
                content={"error": "quantity must be an integer between 1 and 10"},
            )

        item_id = body.get("item_id", 101)
        if not isinstance(item_id, int) or isinstance(item_id, bool) or item_id < 1:
            return JSONResponse(status_code=422, content={"error": "item_id must be a positive integer"})

        resp_body: dict[str, Any] = {
            "order_id": 5001,
            "item_id": item_id,
            "quantity": qty,
            "status": "confirmed",
        }
        if "missing_response_field" not in defects:
            resp_body["total"] = round(qty * 12.99, 2)

        status_code = 200 if "incorrect_status_code" in defects else 201
        return JSONResponse(status_code=status_code, content=resp_body)

    @app.get("/user")
    def get_user(authorization: str | None = Header(default=None)) -> JSONResponse:
        if "missing_auth_enforcement" not in defects:
            if not authorization or authorization != f"Bearer {VALID_LAB_TOKEN}":
                return JSONResponse(
                    status_code=401,
                    content={"error": "Unauthorized: valid Bearer token required."},
                )
        return JSONResponse(
            status_code=200,
            content={
                "user_id": 42,
                "name": "Ada Lovelace",
                "email": "ada@example.com",
            },
        )

    @app.delete("/order/{order_id}")
    def delete_order(order_id: int) -> JSONResponse:
        if "removed_api_operation" in defects:
            return JSONResponse(
                status_code=404,
                content={"error": f"Operation DELETE /order/{order_id} has been removed."},
            )
        return JSONResponse(
            status_code=200,
            content={"order_id": order_id, "deleted": True},
        )

    return app


DEMO_DEFECTIVE_SET = [
    "missing_response_field",
    "incorrect_data_type",
    "invalid_boundary_accepted",
]


def run_defect_lab_simulation(
    *,
    variant: str = "healthy",
    active_defects: list[str] | None = None,
    compare_with_v1: bool = True,
    latency_samples: int = 2,
    max_latency_ms: float = 250.0,
    latency_enforcement: str = "mandatory",
    min_health_score: float = 100.0,
) -> dict[str, Any]:
    """Run the real testing engine against the controlled offline in-process sample API.

    Supported scenarios:
    - healthy / clean: No injected defects -> verifies genuine 100% PASS.
    - defective: Injects realistic contract/data defects -> verifies BLOCK.
    - corrected: Runs the exact same test configuration against the fixed API -> genuine PASS.
    - all_defects: Injects all 10 catalog defects -> verifies 10/10 detection & BLOCK.
    - custom: Injects chosen defect keys from DEFECT_CATALOG.
    """
    normalized = (variant or "healthy").strip().lower()
    if normalized in ("clean", "healthy"):
        defects: list[str] = []
        scenario_label = "Healthy API"
    elif normalized == "corrected":
        # Runs the exact same contract & checks as Defective API, with defects fixed in code.
        defects = []
        scenario_label = "Corrected API"
    elif normalized == "defective":
        defects = [d for d in (active_defects or DEMO_DEFECTIVE_SET) if d in DEFECT_CATALOG]
        scenario_label = "Defective API"
    elif normalized == "all_defects":
        defects = list(DEFECT_CATALOG.keys())
        scenario_label = "All 10 Defects"
    elif normalized == "custom":
        defects = [d for d in (active_defects or []) if d in DEFECT_CATALOG]
        scenario_label = "Custom Defect Variant"
    elif normalized in DEFECT_CATALOG:
        defects = [normalized]
        scenario_label = DEFECT_CATALOG[normalized]["title"]
    else:
        defects = [d for d in (active_defects or []) if d in DEFECT_CATALOG]
        scenario_label = normalized

    v1_path = CONTRACTS_DIR / "food_api_v1.yaml"
    v2_breaking_path = CONTRACTS_DIR / "food_api_v2_breaking.yaml"
    v2_compat_path = CONTRACTS_DIR / "food_api_v2_compatible.yaml"

    v1_content = v1_path.read_text(encoding="utf-8")
    needs_breaking_v2 = bool(
        compare_with_v1
        and ("removed_api_operation" in defects or "newly_required_request_field" in defects)
    )
    if needs_breaking_v2:
        active_contract = v2_breaking_path.read_text(encoding="utf-8")
        baseline_content = v1_content
    elif compare_with_v1 and normalized in ("clean", "healthy"):
        active_contract = v2_compat_path.read_text(encoding="utf-8")
        baseline_content = v1_content
    else:
        active_contract = v1_content
        baseline_content = v1_content if compare_with_v1 else None

    lab_app = create_defect_lab_app(defects)

    with TestClient(lab_app, base_url="http://defect-lab.internal") as client:
        execution = execute_contract_based_audit(
            target_url="http://defect-lab.internal",
            contract_content=active_contract,
            contract_format="yaml",
            baseline_contract_content=baseline_content,
            auth_config={"type": "bearer", "token": VALID_LAB_TOKEN},
            test_auth_enforcement=True,
            run_edge_cases=True,
            latency_samples=latency_samples,
            max_latency_ms=max_latency_ms,
            latency_enforcement=latency_enforcement,
            min_health_score=min_health_score,
            business_mappings=DEFAULT_BUSINESS_MAPPINGS,
            mode_label="defect_lab",
            environment="Defect-Lab",
            allow_destructive=True,
            client=client,
            in_process_transport=True,
        )

    # Evaluate which injected defects were detected vs missed
    failed_results = [r for r in execution["results"] if r["status"] in ("FAIL", "ERROR")]
    detection_matrix: list[dict[str, Any]] = []
    for dkey in defects:
        meta = DEFECT_CATALOG[dkey]
        cat = meta["expected_category"]
        kw = meta["expected_keyword"].lower()
        matched = any(
            (r["category"] == cat or cat in r["category"])
            and (
                kw in r["case_name"].lower()
                or kw in r["error_details"].lower()
                or kw in r["actual_result"].lower()
            )
            for r in failed_results
        )
        detection_matrix.append(
            {
                "defect_key": dkey,
                "title": meta["title"],
                "description": meta["description"],
                "detected": matched,
                "status": "DETECTED" if matched else "MISSED",
            }
        )

    execution["lab_summary"] = {
        "variant": normalized,
        "scenario_label": scenario_label,
        "source_type": "CONTROLLED_DEMO",
        "offline_capable": True,
        "active_defects": defects,
        "injected_count": len(defects),
        "detected_count": sum(1 for d in detection_matrix if d["detected"]),
        "missed_count": sum(1 for d in detection_matrix if not d["detected"]),
        "detection_matrix": detection_matrix,
        "note": "Executed offline in-process against the controlled DeployGuard Simulation Lab API via TestClient (no internet required).",
    }
    return execution

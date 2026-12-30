"""Defect Simulation Lab tests (Scenarios I & J)."""
from __future__ import annotations

from mock_api.server import DEFECT_CATALOG, run_defect_lab_simulation


def test_scenario_i_clean_sample_api_passes() -> None:
    res = run_defect_lab_simulation(
        variant="clean",
        compare_with_v1=True,
        latency_samples=2,
        max_latency_ms=500.0,
    )
    assert res["risk"]["release_decision"] == "PASS", res["risk"]["decision_reasons"]
    assert res["risk"]["health_score"] == 100.0
    assert res["risk"]["critical_defects"] == 0


def test_scenario_j_all_10_defects_detected_and_blocked() -> None:
    res = run_defect_lab_simulation(
        variant="all_defects",
        compare_with_v1=True,
        latency_samples=2,
        max_latency_ms=250.0,
    )
    assert res["risk"]["release_decision"] == "BLOCK"
    lab = res["lab_summary"]
    assert lab["injected_count"] == 10
    missed = [d["defect_key"] for d in lab["detection_matrix"] if not d["detected"]]
    assert lab["detected_count"] == 10, f"Missed defects: {missed}"
    assert set(DEFECT_CATALOG.keys()) == set(lab["active_defects"])

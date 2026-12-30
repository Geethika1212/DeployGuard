"""Tests for transparent rule-based risk gate & health score formula (Scenario K)."""
from __future__ import annotations

from app.engine.risk_gate import evaluate_release_gate


def test_critical_failure_blocks_even_at_90_percent_health() -> None:
    results = [
        {"status": "PASS", "severity": "info", "is_mandatory": True}
        for _ in range(9)
    ] + [
        {"status": "FAIL", "severity": "critical", "is_mandatory": True}
    ]
    ev = evaluate_release_gate(results, min_health_score=80.0, block_on_critical=True)
    assert ev.health_score == 90.0
    assert ev.critical_defects == 1
    assert ev.release_decision == "BLOCK"
    assert any("RULE_CRITICAL_DEFECT" in r for r in ev.decision_reasons)


def test_zero_executed_checks_returns_not_available() -> None:
    results = [
        {"status": "NOT CONFIGURED", "severity": "info", "is_mandatory": False}
    ]
    ev = evaluate_release_gate(results)
    assert ev.health_score is None
    assert ev.to_dict()["health_score_display"] == "Not Available"
    assert ev.release_decision == "WARN"


def test_all_passing_checks_pass_gate() -> None:
    results = [
        {"status": "PASS", "severity": "info", "is_mandatory": True}
        for _ in range(5)
    ]
    ev = evaluate_release_gate(results, min_health_score=80.0)
    assert ev.health_score == 100.0
    assert ev.release_decision == "PASS"
    assert ev.risk_level == "LOW"


def test_security_block_always_blocks() -> None:
    results = [
        {"status": "BLOCKED", "severity": "critical", "is_mandatory": True}
    ]
    ev = evaluate_release_gate(results)
    assert ev.release_decision == "BLOCK"
    assert any("RULE_SECURITY_BLOCK" in r for r in ev.decision_reasons)

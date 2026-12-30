"""Transparent rule-based risk analysis, health score calculation, and release gate."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


STRICT_MIN_HEALTH_SCORE: float = 100.0


def enforce_strict_min_health_score(requested: float | None = None) -> float:
    """Centralized DeployGuard policy: enforced minimum mandatory health score is always 100.0%."""
    if requested is None:
        return STRICT_MIN_HEALTH_SCORE
    return max(float(requested), STRICT_MIN_HEALTH_SCORE)


def validate_strict_min_health_score(value: float | None, *, source: str = "configuration") -> float:
    """Validate that a supplied threshold does not attempt to lower the strict 100.0% policy."""
    if value is None:
        return STRICT_MIN_HEALTH_SCORE
    score = float(value)
    if score > 100.0:
        raise ValueError(f"Invalid min_health_score ({score}) in {source}: must not exceed 100.0.")
    if score < STRICT_MIN_HEALTH_SCORE:
        raise ValueError(
            f"Strict release policy violation: min_health_score ({score:.1f}%) in {source} "
            f"cannot be lowered below {STRICT_MIN_HEALTH_SCORE:.1f}%."
        )
    return STRICT_MIN_HEALTH_SCORE


def classify_check(result: dict[str, Any]) -> str:
    """Classify a single test check for clear release-gate reporting."""
    status = str(result.get("status", "")).upper()
    is_mandatory = bool(result.get("is_mandatory", True))
    if status == "NOT CONFIGURED":
        return "NOT_APPLICABLE"
    if status == "BLOCKED":
        return "MANDATORY"
    if not is_mandatory and status in ("FAIL", "ERROR"):
        return "WARNING"
    if is_mandatory:
        return "MANDATORY"
    return "OPTIONAL"


@dataclass
class RiskEvaluation:
    health_score: float | None
    executed_mandatory_checks: int
    passed_mandatory_checks: int
    failed_mandatory_checks: int
    optional_executed_checks: int
    optional_passed_checks: int
    optional_warnings: int
    not_applicable_checks: int
    total_tests: int
    passed_tests: int
    failed_tests: int
    blocked_tests: int
    error_tests: int
    not_configured_tests: int
    critical_defects: int
    warnings: int
    risk_level: str
    release_decision: str
    enforced_min_health_score: float = STRICT_MIN_HEALTH_SCORE
    decision_reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "health_score": self.health_score,
            "health_score_display": (
                f"{self.health_score:.1f}%" if self.health_score is not None else "Not Available"
            ),
            "enforced_min_health_score": self.enforced_min_health_score,
            "executed_mandatory_checks": self.executed_mandatory_checks,
            "passed_mandatory_checks": self.passed_mandatory_checks,
            "failed_mandatory_checks": self.failed_mandatory_checks,
            "optional_executed_checks": self.optional_executed_checks,
            "optional_passed_checks": self.optional_passed_checks,
            "optional_warnings": self.optional_warnings,
            "not_applicable_checks": self.not_applicable_checks,
            "total_tests": self.total_tests,
            "passed_tests": self.passed_tests,
            "failed_tests": self.failed_tests,
            "blocked_tests": self.blocked_tests,
            "error_tests": self.error_tests,
            "not_configured_tests": self.not_configured_tests,
            "critical_defects": self.critical_defects,
            "warnings": self.warnings,
            "risk_level": self.risk_level,
            "release_decision": self.release_decision,
            "decision_reasons": self.decision_reasons,
        }


def evaluate_release_gate(
    results: list[dict[str, Any]],
    *,
    min_health_score: float = STRICT_MIN_HEALTH_SCORE,
    block_on_critical: bool = True,
    block_on_error: bool = True,
    diff_breaking_count: int = 0,
) -> RiskEvaluation:
    """Evaluate audit test results using explicit, deterministic release rules.

    Formula:
        Health Score = (Passed mandatory checks / Executed mandatory checks) * 100
    If zero mandatory checks were executed, health_score is None ("Not Available").

    STRICT RULES:
        - Centralized enforced minimum mandatory health score is ALWAYS 100.0%.
        - Any caller-supplied threshold below 100.0% cannot lower the release gate.
        - Critical failures, unresolved mandatory defects, and security blocks ALWAYS block release.
        - Mandatory latency threshold violations block release.
        - Optional/advisory failures produce WARN (never approve deployment in CI/CD).
        - Missing optional docs/schemas/auth configs are NOT CONFIGURED (NOT_APPLICABLE) and never fail.
    """
    enforced_threshold = enforce_strict_min_health_score(min_health_score)
    for r in results:
        r.setdefault("check_classification", classify_check(r))

    total = len(results)
    passed = sum(1 for r in results if r.get("status") == "PASS")
    failed = sum(1 for r in results if r.get("status") == "FAIL")
    blocked = sum(1 for r in results if r.get("status") == "BLOCKED")
    errored = sum(1 for r in results if r.get("status") == "ERROR")
    not_configured = sum(1 for r in results if r.get("status") == "NOT CONFIGURED")

    mandatory_executed = [
        r
        for r in results
        if r.get("is_mandatory", True) and r.get("status") in ("PASS", "FAIL", "ERROR")
    ]
    mandatory_passed = [r for r in mandatory_executed if r.get("status") == "PASS"]
    mandatory_failed = [r for r in mandatory_executed if r.get("status") in ("FAIL", "ERROR")]

    optional_executed = [
        r
        for r in results
        if not r.get("is_mandatory", True) and r.get("status") in ("PASS", "FAIL", "ERROR")
    ]
    optional_passed = [r for r in optional_executed if r.get("status") == "PASS"]
    optional_warnings = [r for r in optional_executed if r.get("status") in ("FAIL", "ERROR")]

    executed_count = len(mandatory_executed)
    passed_mandatory_count = len(mandatory_passed)
    failed_mandatory_count = len(mandatory_failed)

    if executed_count == 0:
        health_score: float | None = None
    else:
        health_score = round((passed_mandatory_count / executed_count) * 100.0, 2)

    critical_defects = sum(
        1
        for r in results
        if r.get("status") in ("FAIL", "ERROR") and str(r.get("severity", "")).lower() == "critical"
    )
    high_defects = sum(
        1
        for r in results
        if r.get("status") in ("FAIL", "ERROR") and str(r.get("severity", "")).lower() == "high"
    )
    mandatory_latency_failures = sum(
        1
        for r in results
        if r.get("category") == "latency" and r.get("is_mandatory", True) and r.get("status") == "FAIL"
    )
    advisory_latency_warnings = sum(
        1
        for r in results
        if r.get("category") == "latency" and not r.get("is_mandatory", True) and r.get("status") == "FAIL"
    )
    warnings = sum(
        1
        for r in results
        if r.get("status") == "FAIL"
        and str(r.get("severity", "")).lower() in ("low", "medium", "high")
    )

    reasons: list[str] = []
    decision = "PASS"

    # Rule 1: Security policy blocks
    if blocked > 0:
        decision = "BLOCK"
        reasons.append(
            f"RULE_SECURITY_BLOCK: {blocked} test(s) were BLOCKED by URL/SSRF security policy."
        )

    # Rule 2: Critical failure ALWAYS blocks regardless of health score
    if block_on_critical and critical_defects > 0:
        decision = "BLOCK"
        score_note = f"{health_score:.1f}%" if health_score is not None else "Not Available"
        reasons.append(
            f"RULE_CRITICAL_DEFECT: {critical_defects} critical defect(s) detected. "
            f"Critical failures always BLOCK release even when health score is {score_note}."
        )

    # Rule 3: Breaking contract changes detected in V1 vs V2 diff
    if diff_breaking_count > 0:
        decision = "BLOCK"
        reasons.append(
            f"RULE_BREAKING_CONTRACT: {diff_breaking_count} breaking change(s) detected between API contract versions."
        )

    # Rule 4: Mandatory latency threshold violations
    if mandatory_latency_failures > 0:
        decision = "BLOCK"
        reasons.append(
            f"RULE_MANDATORY_LATENCY: {mandatory_latency_failures} mandatory latency threshold check(s) exceeded the configured limit."
        )

    # Rule 5: Execution errors on mandatory checks
    mandatory_errors = sum(
        1 for r in results if r.get("is_mandatory", True) and r.get("status") == "ERROR"
    )
    if block_on_error and mandatory_errors > 0:
        decision = "BLOCK"
        reasons.append(
            f"RULE_EXECUTION_ERROR: {mandatory_errors} mandatory check(s) failed with network/DNS/timeout/execution errors."
        )

    # Rule 6: Strict mandatory health score threshold (every mandatory check must pass)
    if health_score is not None and (
        health_score < enforced_threshold or failed_mandatory_count > 0
    ):
        decision = "BLOCK"
        reasons.append(
            f"RULE_HEALTH_THRESHOLD: Mandatory health score {health_score:.1f}% "
            f"({passed_mandatory_count}/{executed_count} passed) is below the enforced strict threshold ({enforced_threshold:.1f}%)."
        )

    # Rule 7: Advisory / optional warnings requiring review (WARN never approves deployment in CI/CD)
    if advisory_latency_warnings > 0:
        if decision == "PASS":
            decision = "WARN"
        reasons.append(
            f"RULE_ADVISORY_LATENCY_WARNING: {advisory_latency_warnings} advisory latency check(s) exceeded threshold "
            "(review required; WARN does not approve deployment)."
        )

    non_lat_opt_warnings = len(optional_warnings) - advisory_latency_warnings
    if non_lat_opt_warnings > 0:
        if decision == "PASS":
            decision = "WARN"
        reasons.append(
            f"RULE_OPTIONAL_WARNING: {non_lat_opt_warnings} optional/informational check(s) reported warnings "
            "(review required; WARN does not approve deployment)."
        )

    # Rule 8: Zero executed mandatory checks (e.g., all NOT CONFIGURED)
    if decision == "PASS" and executed_count == 0 and blocked == 0:
        decision = "WARN"
        reasons.append(
            "RULE_NO_MANDATORY_CHECKS: Zero mandatory checks were executed (health score is Not Available; deployment not approved)."
        )

    if not reasons:
        na_note = f" ({not_configured} non-applicable/not-configured check(s) excluded.)" if not_configured > 0 else ""
        reasons.append(
            f"RULE_ALL_GATES_PASSED: All {passed_mandatory_count}/{executed_count} mandatory checks passed "
            f"with 0 critical defects and health score {health_score:.1f}% (>= {enforced_threshold:.1f}%).{na_note}"
        )

    # Determine transparent risk level
    if critical_defects > 0 or blocked > 0 or diff_breaking_count > 0:
        risk_level = "CRITICAL"
    elif (
        (health_score is not None and health_score < 60.0)
        or high_defects >= 2
        or mandatory_errors > 0
        or mandatory_latency_failures > 0
    ):
        risk_level = "HIGH"
    elif warnings > 0 or len(optional_warnings) > 0 or (health_score is not None and health_score < enforced_threshold):
        risk_level = "MEDIUM"
    elif executed_count == 0:
        risk_level = "UNKNOWN"
    else:
        risk_level = "LOW"

    return RiskEvaluation(
        health_score=health_score,
        executed_mandatory_checks=executed_count,
        passed_mandatory_checks=passed_mandatory_count,
        failed_mandatory_checks=failed_mandatory_count,
        optional_executed_checks=len(optional_executed),
        optional_passed_checks=len(optional_passed),
        optional_warnings=len(optional_warnings),
        not_applicable_checks=not_configured,
        total_tests=total,
        passed_tests=passed,
        failed_tests=failed,
        blocked_tests=blocked,
        error_tests=errored,
        not_configured_tests=not_configured,
        critical_defects=critical_defects,
        warnings=warnings,
        risk_level=risk_level,
        release_decision=decision,
        enforced_min_health_score=enforced_threshold,
        decision_reasons=reasons,
    )

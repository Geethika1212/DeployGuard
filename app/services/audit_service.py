"""Audit persistence, history filtering, dashboard metrics, and run comparison."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.engine.risk_gate import classify_check
from app.models import AuditRun, AuditTestResult, Project
from app.utils.redaction import redact_data, redact_url


def save_audit_run(
    db: Session,
    *,
    execution: dict[str, Any],
    project_id: int | None = None,
    project_name: str = "Standalone Audit",
    target_url: str = "",
    contract_v1_id: int | None = None,
    contract_v2_id: int | None = None,
    contract_name: str = "",
    is_demo: bool = False,
    replay_config: dict[str, Any] | None = None,
) -> AuditRun:
    """Persist an audit execution and all redacted test results to SQLite."""
    risk = dict(execution["risk"])
    risk["source_type"] = "CONTROLLED_DEMO" if is_demo else "LIVE_API"
    if execution.get("lab_summary"):
        risk["lab_summary"] = redact_data(execution["lab_summary"])
    if replay_config is not None:
        risk["replay_config"] = redact_data(replay_config)
    now = datetime.now(timezone.utc)
    status = "blocked" if risk["blocked_tests"] > 0 and risk["executed_mandatory_checks"] == 0 else "completed"

    audit = AuditRun(
        project_id=project_id,
        project_name=project_name,
        is_demo=is_demo,
        mode=execution["mode"],
        target_url=redact_url(target_url),
        contract_v1_id=contract_v1_id,
        contract_v2_id=contract_v2_id,
        contract_name=contract_name,
        status=status,
        health_score=risk["health_score"],
        total_tests=risk["total_tests"],
        passed_tests=risk["passed_tests"],
        failed_tests=risk["failed_tests"],
        blocked_tests=risk["blocked_tests"],
        error_tests=risk["error_tests"],
        not_configured_tests=risk["not_configured_tests"],
        critical_defects=risk["critical_defects"],
        warnings=risk["warnings"],
        risk_level=risk["risk_level"],
        release_decision=risk["release_decision"],
        decision_reasons_json=risk["decision_reasons"],
        summary_json=redact_data(risk),
        diff_summary_json=redact_data(execution.get("diff_summary")),
        latency_summary_json=redact_data(execution.get("latency_summary")),
        started_at=now,
        completed_at=now,
        duration_ms=float(execution.get("duration_ms", 0.0)),
    )
    db.add(audit)
    db.flush()

    for r in execution.get("results", []):
        req_sum = redact_data(r.get("request_summary") or {})
        req_sum["check_classification"] = r.get("check_classification") or classify_check(r)
        if r.get("failure_type"):
            req_sum["failure_type"] = r["failure_type"]
        db.add(
            AuditTestResult(
                audit_id=audit.id,
                case_name=str(r.get("case_name", ""))[:240],
                category=str(r.get("category", "general"))[:50],
                endpoint=str(r.get("endpoint", ""))[:500],
                method=str(r.get("method", "GET"))[:10],
                request_summary_json=req_sum,
                expected_result=str(r.get("expected_result", "")),
                actual_result=str(r.get("actual_result", "")),
                status=str(r.get("status", "ERROR")),
                severity=str(r.get("severity", "info")),
                is_mandatory=bool(r.get("is_mandatory", True)),
                status_code=r.get("status_code"),
                latency_ms=r.get("latency_ms"),
                error_details=str(r.get("error_details", "")),
                business_impact=str(r.get("business_impact", "")),
                fix_suggestion=str(r.get("fix_suggestion", "")),
                executed_at=now,
            )
        )

    db.commit()
    db.refresh(audit)
    return audit


def serialize_audit_summary(audit: AuditRun) -> dict[str, Any]:
    summary = audit.summary_json or {}
    return {
        "id": audit.id,
        "project_id": audit.project_id,
        "project_name": audit.project_name,
        "is_demo": audit.is_demo,
        "source_type": summary.get("source_type") or ("CONTROLLED_DEMO" if audit.is_demo else "LIVE_API"),
        "mode": audit.mode,
        "target_url": audit.target_url,
        "contract_v1_id": audit.contract_v1_id,
        "contract_v2_id": audit.contract_v2_id,
        "contract_name": audit.contract_name,
        "status": audit.status,
        "health_score": audit.health_score,
        "health_score_display": (
            f"{audit.health_score:.1f}%" if audit.health_score is not None else "Not Available"
        ),
        "total_tests": audit.total_tests,
        "passed_tests": audit.passed_tests,
        "failed_tests": audit.failed_tests,
        "blocked_tests": audit.blocked_tests,
        "error_tests": audit.error_tests,
        "not_configured_tests": audit.not_configured_tests,
        "critical_defects": audit.critical_defects,
        "warnings": audit.warnings,
        "optional_warnings": summary.get("optional_warnings", 0),
        "executed_mandatory_checks": summary.get("executed_mandatory_checks", 0),
        "passed_mandatory_checks": summary.get("passed_mandatory_checks", 0),
        "failed_mandatory_checks": summary.get("failed_mandatory_checks", 0),
        "not_applicable_checks": summary.get("not_applicable_checks", audit.not_configured_tests),
        "can_rerun": bool(summary.get("replay_config")) or audit.mode == "defect_lab",
        "risk_level": audit.risk_level,
        "release_decision": audit.release_decision,
        "decision_reasons": audit.decision_reasons_json or [],
        "started_at": audit.started_at.isoformat() if audit.started_at else None,
        "completed_at": audit.completed_at.isoformat() if audit.completed_at else None,
        "duration_ms": audit.duration_ms,
    }


def serialize_audit_detail(db: Session, audit: AuditRun) -> dict[str, Any]:
    data = serialize_audit_summary(audit)
    rows = db.scalars(
        select(AuditTestResult)
        .where(AuditTestResult.audit_id == audit.id)
        .order_by(AuditTestResult.id.asc())
    ).all()
    data["summary"] = audit.summary_json or {}
    data["lab_summary"] = (audit.summary_json or {}).get("lab_summary")
    data["diff_summary"] = audit.diff_summary_json
    data["latency_summary"] = audit.latency_summary_json
    data["results"] = [
        {
            "id": row.id,
            "case_name": row.case_name,
            "category": row.category,
            "endpoint": row.endpoint,
            "method": row.method,
            "request_summary": row.request_summary_json or {},
            "expected_result": row.expected_result,
            "actual_result": row.actual_result,
            "status": row.status,
            "severity": row.severity,
            "is_mandatory": row.is_mandatory,
            "check_classification": (
                (row.request_summary_json or {}).get("check_classification")
                or classify_check({"status": row.status, "is_mandatory": row.is_mandatory})
            ),
            "failure_type": (row.request_summary_json or {}).get("failure_type") or (
                "none" if row.status in ("PASS", "NOT CONFIGURED") else "api_failure"
            ),
            "status_code": row.status_code,
            "latency_ms": row.latency_ms,
            "error_details": row.error_details,
            "business_impact": row.business_impact,
            "fix_suggestion": row.fix_suggestion,
            "executed_at": row.executed_at.isoformat() if row.executed_at else None,
        }
        for row in rows
    ]
    return data


def list_audits(
    db: Session,
    *,
    project_id: int | None = None,
    mode: str | None = None,
    decision: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
    include_demo: bool = True,
    limit: int = 100,
) -> list[dict[str, Any]]:
    stmt = select(AuditRun).order_by(AuditRun.started_at.desc(), AuditRun.id.desc())
    if project_id is not None:
        stmt = stmt.where(AuditRun.project_id == project_id)
    if mode and mode != "all":
        stmt = stmt.where(AuditRun.mode == mode)
    if decision and decision != "all":
        stmt = stmt.where(AuditRun.release_decision == decision)
    if not include_demo:
        stmt = stmt.where(AuditRun.is_demo.is_(False))
    if date_from:
        try:
            dt_from = datetime.fromisoformat(date_from)
            stmt = stmt.where(AuditRun.started_at >= dt_from)
        except ValueError:
            pass
    if date_to:
        try:
            dt_to = datetime.fromisoformat(date_to)
            stmt = stmt.where(AuditRun.started_at <= dt_to)
        except ValueError:
            pass
    stmt = stmt.limit(max(1, min(limit, 500)))
    return [serialize_audit_summary(a) for a in db.scalars(stmt).all()]


def get_dashboard_metrics(
    db: Session,
    *,
    project_id: int | None = None,
    mode: str | None = None,
    decision: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
    include_demo: bool = True,
) -> dict[str, Any]:
    """Compute real dashboard metrics purely from stored SQLite records."""
    proj_stmt = select(func.count(Project.id))
    if not include_demo:
        proj_stmt = proj_stmt.where(Project.is_demo.is_(False))
    total_projects = int(db.scalar(proj_stmt) or 0)

    audits = list_audits(
        db,
        project_id=project_id,
        mode=mode,
        decision=decision,
        date_from=date_from,
        date_to=date_to,
        include_demo=include_demo,
        limit=200,
    )
    total_audits = len(audits)
    passed_audits = sum(1 for a in audits if a["release_decision"] == "PASS")
    warn_audits = sum(1 for a in audits if a["release_decision"] == "WARN")
    blocked_audits = sum(1 for a in audits if a["release_decision"] in ("BLOCK", "ERROR"))
    total_critical = sum(int(a["critical_defects"] or 0) for a in audits)
    latest = audits[0] if audits else None

    return {
        "total_projects": total_projects,
        "total_audits": total_audits,
        "passed_audits": passed_audits,
        "warn_audits": warn_audits,
        "blocked_audits": blocked_audits,
        "critical_defects_total": total_critical,
        "latest_health_score": latest["health_score"] if latest else None,
        "latest_health_score_display": (
            latest["health_score_display"] if latest else "Not Available"
        ),
        "latest_decision": latest["release_decision"] if latest else "No Audits",
        "latest_risk_level": latest["risk_level"] if latest else "UNKNOWN",
        "latest_critical_defects": latest["critical_defects"] if latest else 0,
        "recent_audits": audits[:15],
        "has_demo_data": any(a["is_demo"] for a in audits),
    }


def compare_audit_runs(db: Session, run_a_id: int, run_b_id: int) -> dict[str, Any]:
    """Compare two persisted audit runs and report regressions, fixes, and score delta."""
    audit_a = db.get(AuditRun, run_a_id)
    audit_b = db.get(AuditRun, run_b_id)
    if not audit_a or not audit_b:
        raise ValueError("One or both audit run IDs were not found.")

    detail_a = serialize_audit_detail(db, audit_a)
    detail_b = serialize_audit_detail(db, audit_b)

    def _index_results(rows: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
        seen: dict[str, int] = {}
        indexed: dict[str, dict[str, Any]] = {}
        for r in rows:
            base = f"{r['case_name']} [{r.get('method', '')} {r.get('endpoint', '')}]"
            count = seen.get(base, 0) + 1
            seen[base] = count
            key = base if count == 1 else f"{base} #{count}"
            indexed[key] = r
        return indexed

    map_a = _index_results(detail_a["results"])
    map_b = _index_results(detail_b["results"])

    regressions: list[dict[str, Any]] = []
    fixes: list[dict[str, Any]] = []
    unchanged_failures: list[dict[str, Any]] = []
    added_checks: list[str] = []
    removed_checks: list[str] = []

    # Track endpoints whose positive schema check passed in run B
    passed_schema_eps_b = {
        (r["method"], r["endpoint"])
        for r in detail_b["results"]
        if r.get("category") == "contract_schema" and r.get("status") == "PASS"
    }
    passed_schema_eps_a = {
        (r["method"], r["endpoint"])
        for r in detail_a["results"]
        if r.get("category") == "contract_schema" and r.get("status") == "PASS"
    }

    for name in sorted(set(map_a.keys()) | set(map_b.keys())):
        if name in map_a and name not in map_b:
            ra = map_a[name]
            # Schema defect renamed back to "Valid request & schema check" once fixed
            if (
                ra.get("category") == "contract_schema"
                and ra.get("status") in ("FAIL", "ERROR")
                and (ra["method"], ra["endpoint"]) in passed_schema_eps_b
            ):
                fixes.append(
                    {
                        "case_name": name,
                        "from_status": ra["status"],
                        "to_status": "PASS",
                    }
                )
            else:
                removed_checks.append(name)
            continue
        if name not in map_a and name in map_b:
            rb = map_b[name]
            # New schema defect on an endpoint that previously passed schema check
            if (
                rb.get("category") == "contract_schema"
                and rb.get("status") in ("FAIL", "ERROR")
                and (rb["method"], rb["endpoint"]) in passed_schema_eps_a
            ):
                regressions.append(
                    {
                        "case_name": name,
                        "from_status": "PASS",
                        "to_status": rb["status"],
                        "severity": rb["severity"],
                        "error_details": rb["error_details"],
                    }
                )
            else:
                added_checks.append(name)
            continue
        sa = map_a[name]["status"]
        sb = map_b[name]["status"]
        if sa == "PASS" and sb in ("FAIL", "ERROR", "BLOCKED"):
            regressions.append(
                {
                    "case_name": name,
                    "from_status": sa,
                    "to_status": sb,
                    "severity": map_b[name]["severity"],
                    "error_details": map_b[name]["error_details"],
                }
            )
        elif sa in ("FAIL", "ERROR", "BLOCKED") and sb == "PASS":
            fixes.append(
                {
                    "case_name": name,
                    "from_status": sa,
                    "to_status": sb,
                }
            )
        elif sa in ("FAIL", "ERROR", "BLOCKED") and sb in ("FAIL", "ERROR", "BLOCKED"):
            unchanged_failures.append(
                {
                    "case_name": name,
                    "status": sb,
                    "severity": map_b[name]["severity"],
                }
            )

    score_delta: float | None = None
    if audit_a.health_score is not None and audit_b.health_score is not None:
        score_delta = round(audit_b.health_score - audit_a.health_score, 2)

    return {
        "run_a": serialize_audit_summary(audit_a),
        "run_b": serialize_audit_summary(audit_b),
        "health_score_delta": score_delta,
        "critical_defects_delta": audit_b.critical_defects - audit_a.critical_defects,
        "regressions": regressions,
        "fixes": fixes,
        "unchanged_failures": unchanged_failures,
        "added_checks": added_checks,
        "removed_checks": removed_checks,
    }

#!/usr/bin/env python3
"""Command-line interface for running DeployGuard API Contract & Health audits in CI/CD.

Strict release policy:
  - Enforced minimum mandatory health score is always 100.0% (cannot be lowered).
  - Exit code 0: Release gate PASS (all mandatory checks passed, 0 critical defects, 0 warnings).
  - Exit code 1: Release gate BLOCK or WARN (deployment is NOT approved).
  - Exit code 2: Execution / configuration / strict-policy validation error.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urljoin

from app.database import db_session, init_db
from app.engine.contract_validator import ContractValidationError
from app.engine.risk_gate import STRICT_MIN_HEALTH_SCORE, validate_strict_min_health_score
from app.engine.tester import execute_contract_based_audit, execute_contract_free_audit
from app.models import Contract, EndpointTestCase, Project
from app.services import audit_service, project_service, report_service
from app.utils.redaction import decrypt_dict, redact_data
from mock_api.server import run_defect_lab_simulation


_ENV_VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


def _resolve_env_secrets(obj: Any) -> Any:
    """Safely interpolate ${ENV_VAR} placeholders in CLI JSON config values.

    Fails fast with ValueError if any referenced environment variable is unset or empty,
    without printing or logging secret values.
    """
    if isinstance(obj, str):
        def _replace(match: re.Match[str]) -> str:
            var_name = match.group(1)
            val = os.getenv(var_name)
            if val is None or val == "":
                raise ValueError(
                    f"Missing or empty environment variable '{var_name}' referenced in audit config."
                )
            return val

        return _ENV_VAR_RE.sub(_replace, obj)
    if isinstance(obj, list):
        return [_resolve_env_secrets(item) for item in obj]
    if isinstance(obj, dict):
        return {k: _resolve_env_secrets(v) for k, v in obj.items()}
    return obj


def _run_from_config(
    cfg_path: Path,
    save_history: bool,
    min_score_override: float | None = None,
    *,
    allow_destructive_override: bool = False,
    environment_override: str | None = None,
) -> dict[str, Any]:
    raw = _resolve_env_secrets(json.loads(cfg_path.read_text(encoding="utf-8")))
    mode = raw.get("mode", "contract_free")
    cfg_min_score = raw.get("min_health_score")
    if cfg_min_score is not None:
        validate_strict_min_health_score(float(cfg_min_score), source=f"config file '{cfg_path}'")
    if min_score_override is not None:
        validate_strict_min_health_score(float(min_score_override), source="--min-health-score")
    if raw.get("block_on_critical") is False:
        raise ValueError("Strict release policy violation: block_on_critical cannot be disabled.")
    min_score = STRICT_MIN_HEALTH_SCORE
    timeout = float(raw.get("timeout_seconds", 10.0))
    allow_http = bool(raw.get("allow_http", True))
    environment = str(environment_override or raw.get("environment") or "Staging")
    allow_destructive = bool(allow_destructive_override or raw.get("allow_destructive", False))
    latency_enforcement = str(raw.get("latency_enforcement") or "mandatory")

    if mode == "contract_free":
        requests_list = raw.get("requests") or []
        if not requests_list:
            raise ValueError("Config file 'requests' array is empty.")
        execution = execute_contract_free_audit(
            requests_list,
            timeout_seconds=timeout,
            default_max_latency_ms=raw.get("max_latency_ms"),
            default_latency_enforcement=latency_enforcement,
            min_health_score=min_score,
            allow_http=allow_http,
            environment=environment,
            allow_destructive=allow_destructive,
            business_mappings=raw.get("business_mappings") or {},
        )
        target_url = requests_list[0].get("url", "")
    elif mode == "contract_based":
        contract_file = raw.get("contract_file")
        contract_content = raw.get("contract_content")
        if contract_file and not contract_content:
            contract_content = (cfg_path.parent / contract_file).read_text(encoding="utf-8")
        if not contract_content:
            raise ValueError("Contract-based config requires 'contract_file' or 'contract_content'.")
        baseline_content = None
        if raw.get("baseline_contract_file"):
            baseline_content = (cfg_path.parent / raw["baseline_contract_file"]).read_text(
                encoding="utf-8"
            )
        fixtures = raw.get("request_fixtures")
        if raw.get("request_fixtures_file") and not fixtures:
            fixtures = _resolve_env_secrets(
                json.loads((cfg_path.parent / raw["request_fixtures_file"]).read_text(encoding="utf-8"))
            )
        target_url = raw.get("target_url", "")
        if not target_url:
            raise ValueError("Contract-based config requires 'target_url'.")
        execution = execute_contract_based_audit(
            target_url=target_url,
            contract_content=contract_content,
            baseline_contract_content=baseline_content,
            auth_config=raw.get("auth") or {"type": "none"},
            test_auth_enforcement=bool(raw.get("test_auth_enforcement", False)),
            run_edge_cases=bool(raw.get("run_edge_cases", True)),
            latency_samples=int(raw.get("latency_samples", 2)),
            max_latency_ms=raw.get("max_latency_ms"),
            latency_enforcement=latency_enforcement,
            timeout_seconds=timeout,
            min_health_score=min_score,
            allow_http=allow_http,
            fixtures=fixtures or None,
            environment=environment,
            allow_destructive=allow_destructive,
            business_mappings=raw.get("business_mappings") or {},
        )
    else:
        raise ValueError(f"Unsupported mode '{mode}'. Use 'contract_free' or 'contract_based'.")

    if save_history:
        init_db()
        with db_session() as db:
            saved = audit_service.save_audit_run(
                db,
                execution=execution,
                project_name=raw.get("project_name", cfg_path.stem),
                target_url=target_url,
            )
            return audit_service.serialize_audit_detail(db, saved)

    return redact_data(execution)


def _run_from_project(
    *,
    project_id: int | None,
    project_name: str | None,
    mode_override: str | None,
    min_score_override: float | None,
    save_history: bool,
    allow_destructive_override: bool = False,
    environment_override: str | None = None,
) -> dict[str, Any]:
    init_db()
    with db_session() as db:
        project: Project | None = None
        if project_id is not None:
            project = db.get(Project, project_id)
        elif project_name:
            project = (
                db.query(Project).filter(Project.name == project_name).first()
            )
        if not project:
            raise ValueError("Project not found in local database.")

        app_cfg = project_service.get_app_settings(db)
        if min_score_override is not None:
            validate_strict_min_health_score(float(min_score_override), source="--min-health-score")
        min_score = STRICT_MIN_HEALTH_SCORE
        project_auth = project_service.get_project_auth(project)

        contracts = (
            db.query(Contract)
            .filter(Contract.project_id == project.id)
            .order_by(Contract.created_at.desc(), Contract.id.desc())
            .all()
        )
        test_cases = (
            db.query(EndpointTestCase)
            .filter(EndpointTestCase.project_id == project.id)
            .order_by(EndpointTestCase.id.asc())
            .all()
        )

        selected_mode = mode_override or ("contract_based" if contracts else "contract_free")
        if selected_mode == "contract_based":
            if not contracts:
                raise ValueError(
                    f"Project '{project.name}' has no uploaded OpenAPI contract for contract_based mode."
                )
            active = contracts[0]
            baseline = next((c for c in contracts[1:] if c.is_baseline), contracts[1] if len(contracts) > 1 else None)
            execution = execute_contract_based_audit(
                target_url=project.base_url,
                contract_content=active.raw_content,
                contract_format=active.raw_format,
                baseline_contract_content=baseline.raw_content if baseline else None,
                auth_config=project_auth,
                latency_samples=int(app_cfg["default_latency_samples"]),
                timeout_seconds=float(app_cfg["default_timeout_seconds"]),
                min_health_score=min_score,
                block_on_critical=bool(app_cfg["block_on_critical"]),
                allow_http=bool(app_cfg["allow_http"]),
                environment=str(environment_override or project.environment or "Staging"),
                allow_destructive=bool(allow_destructive_override),
                business_mappings=project.business_mappings_json or {},
            )
            contract_v1_id = baseline.id if baseline else None
            contract_v2_id = active.id
            contract_name = f"{active.name} ({active.version_label})"
        else:
            if not test_cases:
                raise ValueError(
                    f"Project '{project.name}' has no saved endpoint test cases for contract_free mode."
                )
            req_items = []
            for tc in test_cases:
                url = (
                    tc.path
                    if tc.path.startswith(("http://", "https://"))
                    else urljoin(project.base_url.rstrip("/") + "/", tc.path.lstrip("/"))
                )
                tc_auth = (
                    project_auth
                    if tc.auth_type == "inherit"
                    else decrypt_dict(tc.auth_config_enc)
                )
                req_items.append(
                    {
                        "name": tc.name,
                        "url": url,
                        "method": tc.method,
                        "headers": tc.headers_json or {},
                        "query_params": tc.query_params_json or {},
                        "body": tc.body_json,
                        "auth": tc_auth,
                        "expected_status_codes": tc.expected_status_codes_json or [],
                        "expected_fields": tc.expected_fields_json or {},
                        "expect_json": tc.expect_json,
                        "max_latency_ms": tc.max_latency_ms,
                        "latency_samples": tc.latency_samples,
                        "require_auth_check": tc.require_auth_check,
                        "criticality": tc.criticality,
                        "is_mandatory": tc.is_mandatory,
                        "business_impact": tc.business_impact,
                    }
                )
            execution = execute_contract_free_audit(
                req_items,
                timeout_seconds=float(app_cfg["default_timeout_seconds"]),
                min_health_score=min_score,
                block_on_critical=bool(app_cfg["block_on_critical"]),
                allow_http=bool(app_cfg["allow_http"]),
                environment=str(environment_override or project.environment or "Staging"),
                allow_destructive=bool(allow_destructive_override),
                business_mappings=project.business_mappings_json or {},
            )
            contract_v1_id = None
            contract_v2_id = None
            contract_name = ""

        if save_history:
            saved = audit_service.save_audit_run(
                db,
                execution=execution,
                project_id=project.id,
                project_name=project.name,
                target_url=project.base_url,
                contract_v1_id=contract_v1_id,
                contract_v2_id=contract_v2_id,
                contract_name=contract_name,
                is_demo=project.is_demo,
            )
            return audit_service.serialize_audit_detail(db, saved)

        return redact_data(execution)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="DeployGuard — Pre-Deploy API Contract & Health Tester CLI (CI/CD Release Gate)"
    )
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--config", type=Path, help="Path to JSON audit configuration file.")
    source.add_argument("--project-id", type=int, help="Run audit for a saved project ID.")
    source.add_argument("--project-name", type=str, help="Run audit for a saved project name.")
    source.add_argument(
        "--lab-variant",
        type=str,
        help="Run Defect Simulation Lab variant (e.g., clean, all_defects, or a defect key).",
    )

    parser.add_argument(
        "--mode",
        choices=["contract_based", "contract_free"],
        default=None,
        help="Override testing mode when running a saved project.",
    )
    parser.add_argument(
        "--min-health-score",
        type=float,
        default=STRICT_MIN_HEALTH_SCORE,
        help="Strict minimum mandatory health score policy (fixed at 100.0; values below 100 are rejected).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional path to write the JSON audit report.",
    )
    parser.add_argument(
        "--pdf-output",
        type=Path,
        default=None,
        help="Optional path to write a PDF audit report.",
    )
    parser.add_argument(
        "--no-save",
        action="store_true",
        help="Do not persist the audit run in the local SQLite history.",
    )
    parser.add_argument(
        "--fail-on-warn",
        action="store_true",
        help="Retained for CI/CD compatibility (WARN always exits with code 1 under strict policy).",
    )
    parser.add_argument(
        "--csv-output",
        type=Path,
        default=None,
        help="Optional path to write a CSV summary report.",
    )
    parser.add_argument(
        "--environment",
        type=str,
        default=None,
        help="Target environment label (e.g., Staging, Development, Production). Production always blocks destructive operations.",
    )
    parser.add_argument(
        "--allow-destructive",
        action="store_true",
        help="Explicitly authorize destructive (DELETE) tests against isolated non-production targets.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    save_history = not args.no_save

    try:
        validate_strict_min_health_score(args.min_health_score, source="--min-health-score")
        if args.config is not None:
            if not args.config.exists():
                raise FileNotFoundError(f"Config file not found: {args.config}")
            result = _run_from_config(
                args.config,
                save_history=save_history,
                min_score_override=args.min_health_score,
                allow_destructive_override=args.allow_destructive,
                environment_override=args.environment,
            )
        elif args.lab_variant is not None:
            execution = run_defect_lab_simulation(
                variant=args.lab_variant,
                compare_with_v1=True,
                latency_samples=2,
                max_latency_ms=250.0,
                min_health_score=STRICT_MIN_HEALTH_SCORE,
            )
            if save_history:
                init_db()
                with db_session() as db:
                    saved = audit_service.save_audit_run(
                        db,
                        execution=execution,
                        project_name=f"Defect Simulation Lab ({args.lab_variant})",
                        target_url="in-process://defect-lab.internal",
                        contract_name="Sample Food Delivery API",
                        is_demo=True,
                    )
                    result = audit_service.serialize_audit_detail(db, saved)
                    result["lab_summary"] = execution.get("lab_summary")
            else:
                result = redact_data(execution)
        else:
            result = _run_from_project(
                project_id=args.project_id,
                project_name=args.project_name,
                mode_override=args.mode,
                min_score_override=args.min_health_score,
                save_history=save_history,
                allow_destructive_override=args.allow_destructive,
                environment_override=args.environment,
            )
    except (FileNotFoundError, ValueError, ContractValidationError, json.JSONDecodeError) as exc:
        err_payload = {"error": str(exc), "release_decision": "ERROR"}
        print(json.dumps(err_payload, indent=2), file=sys.stderr)
        return 2
    except Exception as exc:
        err_payload = {"error": f"Unexpected execution error: {type(exc).__name__}", "release_decision": "ERROR"}
        print(json.dumps(err_payload, indent=2), file=sys.stderr)
        return 2

    json_text = report_service.build_json_report(result)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json_text, encoding="utf-8")
    if args.pdf_output:
        args.pdf_output.parent.mkdir(parents=True, exist_ok=True)
        args.pdf_output.write_bytes(report_service.build_pdf_report(result))
    if args.csv_output:
        args.csv_output.parent.mkdir(parents=True, exist_ok=True)
        args.csv_output.write_text(report_service.build_csv_summary(result), encoding="utf-8")

    print(json_text)

    # Determine exit code from release decision
    decision = (
        result.get("release_decision")
        or (result.get("risk") or {}).get("release_decision")
        or "ERROR"
    )
    if decision == "PASS":
        return 0
    if decision in ("WARN", "BLOCK"):
        return 1
    return 2


if __name__ == "__main__":
    sys.exit(main())

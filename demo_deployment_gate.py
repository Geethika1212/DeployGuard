#!/usr/bin/env python3
"""Reproducible local deployment-gate fallback demo for DeployGuard.

Simulates a CI/CD pipeline with an explicit release gate:
  - Runs `python cli.py` as a subprocess (exact same exit codes as GitHub Actions).
  - Exit code 0 (PASS, 100.0% mandatory health) -> deploys release manifest to isolated staging dir.
  - Exit code 1 (WARN or BLOCK) or 2 (ERROR)     -> BLOCKS deployment and preserves prior state.

Does NOT modify DeployGuard's engine, database, or SSRF protections.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def _run_gate_and_maybe_deploy(
    label: str,
    cli_args: list[str],
    deploy_dir: Path,
    release_tag: str,
) -> int:
    print(f"\n=== [{label}] ===")
    cmd = [sys.executable, "cli.py", *cli_args, "--no-save"]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)

    summary_line = ""
    try:
        payload = json.loads(proc.stdout)
        risk = payload.get("risk") or {}
        summary_line = (
            f"decision={risk.get('release_decision')} | "
            f"health={risk.get('health_score_display')} | "
            f"mandatory={risk.get('passed_mandatory_checks')}/{risk.get('executed_mandatory_checks')} | "
            f"critical={risk.get('critical_defects')} | "
            f"risk={risk.get('risk_level')}"
        )
    except Exception:
        summary_line = (proc.stderr or proc.stdout).strip()[:200]

    print(f"CLI exit code: {proc.returncode} | {summary_line}")

    manifest_path = deploy_dir / "active_release.json"
    if proc.returncode == 0:
        deploy_dir.mkdir(parents=True, exist_ok=True)
        manifest = {
            "release": release_tag,
            "status": "DEPLOYED_ISOLATED_STAGING",
            "gate_exit_code": proc.returncode,
            "deployed_at": datetime.now(timezone.utc).isoformat(),
        }
        manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        print(f"DEPLOY RESULT: ALLOWED -> deployed '{release_tag}' ({manifest_path.name})")
    else:
        active = json.loads(manifest_path.read_text(encoding="utf-8"))["release"] if manifest_path.exists() else "none"
        print(f"DEPLOY RESULT: PREVENTED -> '{release_tag}' BLOCKED (active release remains '{active}')")

    return proc.returncode


def main() -> int:
    deploy_dir = Path(tempfile.mkdtemp(prefix="deployguard_stage_"))
    try:
        # 1. Healthy release -> exit 0 -> deployed
        rc_healthy = _run_gate_and_maybe_deploy(
            "Scenario 1: Healthy API (clean)",
            ["--lab-variant", "clean", "--min-health-score", "100", "--fail-on-warn"],
            deploy_dir,
            "release-v1.0-healthy",
        )
        # 2. Defective release -> exit 1 -> deployment PREVENTED, v1.0 preserved
        rc_defective = _run_gate_and_maybe_deploy(
            "Scenario 2: Defective API (all_defects)",
            ["--lab-variant", "all_defects", "--min-health-score", "100", "--fail-on-warn"],
            deploy_dir,
            "release-v1.1-defective",
        )
        ok = (rc_healthy == 0) and (rc_defective == 1)
        print(f"\n=== SUMMARY ===\nGate enforcement verified: {ok}")
        print(f"Active staging release: {json.loads((deploy_dir / 'active_release.json').read_text(encoding='utf-8'))['release']}")
        return 0 if ok else 1
    finally:
        shutil.rmtree(deploy_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())

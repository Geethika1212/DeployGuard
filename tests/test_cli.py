"""CLI exit codes and report output tests."""
from __future__ import annotations

import json
from pathlib import Path

import cli


def test_cli_clean_lab_exits_0_and_writes_reports(tmp_path: Path, capsys) -> None:
    out_json = tmp_path / "clean.json"
    out_pdf = tmp_path / "clean.pdf"
    rc = cli.main(
        [
            "--lab-variant",
            "clean",
            "--no-save",
            "--output",
            str(out_json),
            "--pdf-output",
            str(out_pdf),
        ]
    )
    assert rc == 0
    assert out_json.exists()
    assert out_pdf.exists() and out_pdf.read_bytes().startswith(b"%PDF")
    data = json.loads(out_json.read_text(encoding="utf-8"))
    assert data["risk"]["release_decision"] == "PASS"


def test_cli_defective_lab_exits_1(capsys) -> None:
    rc = cli.main(["--lab-variant", "all_defects", "--no-save"])
    assert rc == 1
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert data["risk"]["release_decision"] == "BLOCK"


def test_cli_missing_config_exits_2(capsys) -> None:
    rc = cli.main(["--config", "does_not_exist_12345.json", "--no-save"])
    assert rc == 2

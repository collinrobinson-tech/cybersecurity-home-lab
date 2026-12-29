from __future__ import annotations

import subprocess
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "linux_hardening_check.sh"


def test_help_exits_zero() -> None:
    result = subprocess.run(
        ["bash", str(SCRIPT), "--help"],
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0
    assert "read-only" in result.stdout.lower()


def test_report_only_exits_zero() -> None:
    result = subprocess.run(
        ["bash", str(SCRIPT), "--report-only"],
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0
    assert "Linux hardening check" in result.stdout
    assert "does not record results" in result.stdout

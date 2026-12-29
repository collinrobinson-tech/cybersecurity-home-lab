from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from labtools.log_parser import (
    detect_bruteforce,
    main,
    parse_linux_auth_log,
    parse_windows_events,
)

ROOT = Path(__file__).resolve().parents[1]
SAMPLE_LINUX = ROOT / "labs/04-log-analysis/data/sample-auth.log"
SAMPLE_WINDOWS = ROOT / "labs/04-log-analysis/data/sample-windows-security.json"


def test_parse_linux_sample_counts_failures_and_successes() -> None:
    events = parse_linux_auth_log(SAMPLE_LINUX.read_text(encoding="utf-8"), year=2026)
    failures = [event for event in events if event.outcome == "failure"]
    successes = [event for event in events if event.outcome == "success"]
    assert len(failures) == 7
    assert len(successes) == 3
    assert failures[0].source == "192.168.56.40"
    assert failures[0].timestamp == datetime(2026, 12, 15, 10, 22, 1, tzinfo=timezone.utc)


def test_linux_sample_flags_bruteforce_and_success_after_failures() -> None:
    events = parse_linux_auth_log(SAMPLE_LINUX.read_text(encoding="utf-8"), year=2026)
    findings = detect_bruteforce(events, threshold=5, window_minutes=10)
    kinds = {finding.kind for finding in findings}
    assert "brute_force" in kinds
    assert "success_after_failures" in kinds
    brute = next(finding for finding in findings if finding.kind == "brute_force")
    assert brute.source == "192.168.56.40"
    assert brute.host == "ubuntu-srv"
    assert brute.count >= 5


def test_isolated_linux_failure_is_not_flagged() -> None:
    text = (
        "Dec 15 11:04:44 ubuntu-srv sshd[1301]: Failed password for labadmin "
        "from 192.168.56.20 port 55110 ssh2\n"
    )
    events = parse_linux_auth_log(text, year=2026)
    assert detect_bruteforce(events, threshold=5, window_minutes=10) == []


def test_windows_sample_flags_bruteforce_and_lockout() -> None:
    payload = json.loads(SAMPLE_WINDOWS.read_text(encoding="utf-8"))
    events = parse_windows_events(payload)
    findings = detect_bruteforce(events, threshold=5, window_minutes=10)
    kinds = {finding.kind for finding in findings}
    assert "brute_force" in kinds
    assert "account_lockout" in kinds
    lockout = next(finding for finding in findings if finding.kind == "account_lockout")
    assert lockout.usernames == ["labuser"]
    brute = next(finding for finding in findings if finding.kind == "brute_force")
    assert brute.source == "192.168.56.40"
    assert brute.host == "WIN-CLIENT"


def test_windows_parser_ignores_unrelated_event_ids() -> None:
    payload = [
        {
            "EventID": 4688,
            "TimeCreated": "2026-12-15T10:00:00Z",
            "TargetUserName": "labadmin",
            "IpAddress": "192.168.56.20",
            "Computer": "WIN-CLIENT",
        }
    ]
    assert parse_windows_events(payload) == []


def test_empty_inputs_produce_no_findings() -> None:
    assert parse_linux_auth_log("", year=2026) == []
    assert parse_windows_events([]) == []
    assert detect_bruteforce([]) == []


def test_cli_reports_sample_patterns(capsys) -> None:
    exit_code = main(
        [
            "--linux",
            str(SAMPLE_LINUX),
            "--windows",
            str(SAMPLE_WINDOWS),
            "--year",
            "2026",
        ]
    )
    captured = capsys.readouterr()
    assert exit_code == 0
    assert "brute_force" in captured.out
    assert "account_lockout" in captured.out
    assert "success_after_failures" in captured.out


def test_cli_json_output(capsys) -> None:
    exit_code = main(["--linux", str(SAMPLE_LINUX), "--year", "2026", "--json"])
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert exit_code == 0
    assert isinstance(payload, list)
    assert payload

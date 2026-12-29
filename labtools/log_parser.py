"""Parse lab authentication logs and flag brute-force patterns.

This module is meant for isolated home-lab logs and the synthetic sample
dataset in labs/04-log-analysis/data/. It does not collect logs from remote
systems.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

LINUX_FAILED_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+sshd\[\d+\]:\s+"
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)"
)
LINUX_ACCEPTED_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+sshd\[\d+\]:\s+"
    r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\S+)"
)

WINDOWS_FAIL_IDS = {4625}
WINDOWS_SUCCESS_IDS = {4624}
WINDOWS_LOCKOUT_IDS = {4740}


@dataclass(frozen=True)
class AuthEvent:
    timestamp: datetime
    source: str
    host: str
    username: str
    outcome: str
    event_id: str
    raw: str


@dataclass
class Finding:
    kind: str
    source: str
    host: str
    count: int
    window_start: str
    window_end: str
    usernames: list[str] = field(default_factory=list)
    detail: str = ""


def parse_linux_timestamp(value: str, year: int) -> datetime:
    parsed = datetime.strptime(f"{year} {value}", "%Y %b %d %H:%M:%S")
    return parsed.replace(tzinfo=timezone.utc)


def parse_windows_timestamp(value: str) -> datetime:
    cleaned = value.replace("Z", "+00:00")
    parsed = datetime.fromisoformat(cleaned)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def parse_linux_auth_log(text: str, year: int) -> list[AuthEvent]:
    events: list[AuthEvent] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        failed = LINUX_FAILED_RE.match(stripped)
        if failed:
            events.append(
                AuthEvent(
                    timestamp=parse_linux_timestamp(failed.group("ts"), year),
                    source=failed.group("ip"),
                    host=failed.group("host"),
                    username=failed.group("user"),
                    outcome="failure",
                    event_id="sshd-failed",
                    raw=stripped,
                )
            )
            continue
        accepted = LINUX_ACCEPTED_RE.match(stripped)
        if accepted:
            events.append(
                AuthEvent(
                    timestamp=parse_linux_timestamp(accepted.group("ts"), year),
                    source=accepted.group("ip"),
                    host=accepted.group("host"),
                    username=accepted.group("user"),
                    outcome="success",
                    event_id="sshd-accepted",
                    raw=stripped,
                )
            )
    events.sort(key=lambda event: event.timestamp)
    return events


def _windows_records(payload: object) -> list[dict]:
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    if isinstance(payload, dict):
        for key in ("Events", "events", "Records", "records"):
            nested = payload.get(key)
            if isinstance(nested, list):
                return [item for item in nested if isinstance(item, dict)]
        return [payload]
    return []


def parse_windows_events(payload: object) -> list[AuthEvent]:
    events: list[AuthEvent] = []
    for record in _windows_records(payload):
        event_id_raw = record.get("EventID", record.get("event_id", record.get("Id")))
        try:
            event_id = int(event_id_raw)
        except (TypeError, ValueError):
            continue
        if event_id not in WINDOWS_FAIL_IDS | WINDOWS_SUCCESS_IDS | WINDOWS_LOCKOUT_IDS:
            continue
        time_created = str(
            record.get("TimeCreated")
            or record.get("time_created")
            or record.get("TimeGenerated")
            or ""
        )
        if not time_created:
            continue
        username = str(
            record.get("TargetUserName")
            or record.get("target_user")
            or record.get("AccountName")
            or "-"
        )
        source = str(
            record.get("IpAddress")
            or record.get("ip_address")
            or record.get("SourceNetworkAddress")
            or "-"
        )
        host = str(record.get("Computer") or record.get("computer") or record.get("host") or "-")
        if event_id in WINDOWS_FAIL_IDS:
            outcome = "failure"
        elif event_id in WINDOWS_LOCKOUT_IDS:
            outcome = "lockout"
        else:
            outcome = "success"
        events.append(
            AuthEvent(
                timestamp=parse_windows_timestamp(time_created),
                source=source,
                host=host,
                username=username,
                outcome=outcome,
                event_id=str(event_id),
                raw=json.dumps(record, sort_keys=True),
            )
        )
    events.sort(key=lambda event: event.timestamp)
    return events


def load_windows_events(path: Path) -> list[AuthEvent]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    return parse_windows_events(payload)


def _window_failures(
    failures: Sequence[AuthEvent], window: timedelta
) -> tuple[list[AuthEvent], datetime, datetime] | None:
    if not failures:
        return None
    best: list[AuthEvent] = []
    best_start = failures[0].timestamp
    best_end = failures[0].timestamp
    start_idx = 0
    for end_idx, event in enumerate(failures):
        while event.timestamp - failures[start_idx].timestamp > window:
            start_idx += 1
        current = list(failures[start_idx : end_idx + 1])
        if len(current) > len(best):
            best = current
            best_start = current[0].timestamp
            best_end = current[-1].timestamp
    if not best:
        return None
    return best, best_start, best_end


def detect_bruteforce(
    events: Iterable[AuthEvent],
    threshold: int = 5,
    window_minutes: int = 10,
) -> list[Finding]:
    window = timedelta(minutes=window_minutes)
    grouped: dict[tuple[str, str], list[AuthEvent]] = defaultdict(list)
    successes: dict[tuple[str, str], list[AuthEvent]] = defaultdict(list)
    lockouts: list[AuthEvent] = []

    for event in events:
        key = (event.source, event.host)
        if event.outcome == "failure":
            grouped[key].append(event)
        elif event.outcome == "success":
            successes[key].append(event)
        elif event.outcome == "lockout":
            lockouts.append(event)

    findings: list[Finding] = []
    brute_keys: set[tuple[str, str]] = set()

    for key, failures in grouped.items():
        failures = sorted(failures, key=lambda item: item.timestamp)
        windowed = _window_failures(failures, window)
        if windowed is None:
            continue
        best, start, end = windowed
        if len(best) < threshold:
            continue
        source, host = key
        brute_keys.add(key)
        usernames = sorted({item.username for item in best})
        findings.append(
            Finding(
                kind="brute_force",
                source=source,
                host=host,
                count=len(best),
                window_start=start.isoformat(),
                window_end=end.isoformat(),
                usernames=usernames,
                detail=(
                    f"{len(best)} failed authentications from {source} against {host} "
                    f"within {window_minutes} minutes"
                ),
            )
        )
        later_success = [
            item
            for item in successes.get(key, [])
            if start <= item.timestamp <= end + window
        ]
        if later_success:
            findings.append(
                Finding(
                    kind="success_after_failures",
                    source=source,
                    host=host,
                    count=len(later_success),
                    window_start=later_success[0].timestamp.isoformat(),
                    window_end=later_success[-1].timestamp.isoformat(),
                    usernames=sorted({item.username for item in later_success}),
                    detail=(
                        f"Successful authentication from {source} on {host} after a "
                        "brute-force pattern; review for possible compromise"
                    ),
                )
            )

    for event in lockouts:
        findings.append(
            Finding(
                kind="account_lockout",
                source=event.source,
                host=event.host,
                count=1,
                window_start=event.timestamp.isoformat(),
                window_end=event.timestamp.isoformat(),
                usernames=[event.username],
                detail=f"Account lockout (Event ID {event.event_id}) for {event.username}",
            )
        )

    findings.sort(key=lambda item: (item.window_start, item.kind, item.source))
    return findings


def findings_to_json(findings: Sequence[Finding]) -> str:
    return json.dumps([asdict(item) for item in findings], indent=2)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Parse lab authentication logs and flag brute-force patterns. "
            "Use only with logs from systems you own."
        )
    )
    parser.add_argument("--linux", type=Path, help="Path to a Linux auth.log file")
    parser.add_argument(
        "--windows",
        type=Path,
        help="Path to a JSON export of Windows Security events",
    )
    parser.add_argument(
        "--year",
        type=int,
        default=datetime.now(timezone.utc).year,
        help="Year to apply to Linux syslog timestamps (they omit the year)",
    )
    parser.add_argument(
        "--threshold",
        type=int,
        default=5,
        help="Failed attempts from one source/host pair that count as brute force",
    )
    parser.add_argument(
        "--window-minutes",
        type=int,
        default=10,
        help="Sliding window, in minutes, used for brute-force detection",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print findings as JSON instead of a text report",
    )
    return parser


def format_report(findings: Sequence[Finding]) -> str:
    if not findings:
        return "No brute-force, lockout, or success-after-failure patterns were flagged."
    lines = [f"Flagged {len(findings)} pattern(s):", ""]
    for index, finding in enumerate(findings, start=1):
        users = ", ".join(finding.usernames) if finding.usernames else "-"
        lines.extend(
            [
                f"{index}. {finding.kind}",
                f"   source: {finding.source}",
                f"   host:   {finding.host}",
                f"   users:  {users}",
                f"   count:  {finding.count}",
                f"   window: {finding.window_start} -> {finding.window_end}",
                f"   detail: {finding.detail}",
                "",
            ]
        )
    return "\n".join(lines).rstrip() + "\n"


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.linux and not args.windows:
        parser.error("provide --linux and/or --windows")

    events: list[AuthEvent] = []
    if args.linux:
        events.extend(parse_linux_auth_log(args.linux.read_text(encoding="utf-8"), args.year))
    if args.windows:
        events.extend(load_windows_events(args.windows))

    findings = detect_bruteforce(
        events,
        threshold=args.threshold,
        window_minutes=args.window_minutes,
    )
    if args.json:
        sys.stdout.write(findings_to_json(findings) + "\n")
    else:
        sys.stdout.write(format_report(findings))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

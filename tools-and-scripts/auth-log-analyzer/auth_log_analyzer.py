#!/usr/bin/env python3
"""SSH Authentication Log Analyzer.

Parses Linux OpenSSH logs (e.g., /var/log/auth.log) to summarize failed and
successful logins, flag potential brute-force or username-enumeration activity,
and highlight high-priority cases where a suspicious IP also logged in.

Uses only the Python 3 standard library.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

# Regex patterns for common OpenSSH auth.log messages
FAILED_PASSWORD_RE = re.compile(
    r"sshd\[\d+\]:\s+Failed password for (?:(?P<invalid>invalid user)\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\S+)"
)
INVALID_USER_RE = re.compile(
    r"sshd\[\d+\]:\s+Invalid user\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)"
)
ACCEPTED_RE = re.compile(
    r"sshd\[\d+\]:\s+Accepted\s+(?P<method>\S+)\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)"
)


def is_valid_ip(value: str) -> bool:
    """Return True if value is a valid IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def analyze_log_lines(
    lines: list[str],
    fail_threshold: int = 5,
    spray_user_threshold: int = 3,
) -> dict[str, Any]:
    """Parse SSH log lines and return structured triage findings."""
    failed_by_ip: Counter[str] = Counter()
    users_targeted_by_ip: dict[str, set[str]] = defaultdict(set)
    invalid_user_attempts_by_ip: Counter[str] = Counter()
    accepted_by_ip: dict[str, list[dict[str, str]]] = defaultdict(list)
    total_failed = 0
    total_accepted = 0

    for line in lines:
        failed_match = FAILED_PASSWORD_RE.search(line)
        if failed_match:
            ip = failed_match.group("ip")
            user = failed_match.group("user")
            if is_valid_ip(ip):
                failed_by_ip[ip] += 1
                users_targeted_by_ip[ip].add(user)
                if failed_match.group("invalid"):
                    invalid_user_attempts_by_ip[ip] += 1
                total_failed += 1
            continue

        invalid_match = INVALID_USER_RE.search(line)
        if invalid_match:
            ip = invalid_match.group("ip")
            user = invalid_match.group("user")
            if is_valid_ip(ip):
                failed_by_ip[ip] += 1
                users_targeted_by_ip[ip].add(user)
                invalid_user_attempts_by_ip[ip] += 1
                total_failed += 1
            continue

        accepted_match = ACCEPTED_RE.search(line)
        if accepted_match:
            ip = accepted_match.group("ip")
            user = accepted_match.group("user")
            method = accepted_match.group("method")
            if is_valid_ip(ip):
                accepted_by_ip[ip].append({"user": user, "method": method})
                total_accepted += 1

    alerts: list[dict[str, Any]] = []
    for ip, fail_count in failed_by_ip.most_common():
        targeted_users = sorted(users_targeted_by_ip[ip])
        reasons: list[str] = []

        if fail_count >= fail_threshold:
            reasons.append(f"brute-force volume ({fail_count} >= {fail_threshold})")
        if len(targeted_users) >= spray_user_threshold:
            reasons.append(
                f"multi-user targeting ({len(targeted_users)} distinct users)"
            )

        if not reasons:
            continue

        successful_logins = accepted_by_ip.get(ip, [])
        severity = "HIGH" if successful_logins else "MEDIUM"
        if successful_logins:
            reasons.append(
                f"successful login observed ({len(successful_logins)} event(s))"
            )

        alerts.append(
            {
                "ip": ip,
                "severity": severity,
                "failed_attempts": fail_count,
                "invalid_user_attempts": invalid_user_attempts_by_ip[ip],
                "distinct_users_targeted": targeted_users,
                "successful_logins": successful_logins,
                "reasons": reasons,
            }
        )

    # Sort HIGH severity alerts first, then by failed attempt count descending
    severity_rank = {"HIGH": 0, "MEDIUM": 1}
    alerts.sort(key=lambda a: (severity_rank[a["severity"]], -a["failed_attempts"]))

    return {
        "summary": {
            "lines_scanned": len(lines),
            "total_failed_events": total_failed,
            "total_accepted_events": total_accepted,
            "unique_failed_source_ips": len(failed_by_ip),
            "flagged_ips": len(alerts),
        },
        "thresholds": {
            "fail_threshold": fail_threshold,
            "spray_user_threshold": spray_user_threshold,
        },
        "alerts": alerts,
    }


def format_text_report(report: dict[str, Any], source_name: str) -> str:
    """Format analysis results as a concise human-readable triage report."""
    s = report["summary"]
    t = report["thresholds"]
    out = [
        f"=== SSH Auth Log Triage Report ({source_name}) ===",
        f"Lines scanned:        {s['lines_scanned']}",
        f"Failed auth events:   {s['total_failed_events']} (across {s['unique_failed_source_ips']} IP(s))",
        f"Accepted logins:      {s['total_accepted_events']}",
        f"Thresholds:           >= {t['fail_threshold']} failures OR >= {t['spray_user_threshold']} distinct users",
        f"Flagged source IPs:   {s['flagged_ips']}",
        "",
    ]

    if not report["alerts"]:
        out.append("No source IPs exceeded alert thresholds.")
        return "\n".join(out)

    out.append(f"{'SEVERITY':<9} {'SOURCE IP':<18} {'FAILS':>5}  {'USERS':>5}  DETAILS")
    out.append("-" * 78)
    for alert in report["alerts"]:
        users_preview = ", ".join(alert["distinct_users_targeted"][:4])
        if len(alert["distinct_users_targeted"]) > 4:
            users_preview += ", ..."
        reasons = "; ".join(alert["reasons"])
        out.append(
            f"{alert['severity']:<9} {alert['ip']:<18} {alert['failed_attempts']:>5}  "
            f"{len(alert['distinct_users_targeted']):>5}  {reasons}"
        )
        out.append(f"{'':<36}Targeted accounts: {users_preview}")
        if alert["successful_logins"]:
            logins = ", ".join(
                f"{e['user']} ({e['method']})" for e in alert["successful_logins"]
            )
            out.append(f"{'':<36}INVESTIGATE - Accepted login(s): {logins}")

    return "\n".join(out)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Analyze Linux SSH auth.log files for brute-force and spray activity."
    )
    parser.add_argument(
        "logfile",
        type=Path,
        help="Path to the auth.log file to analyze.",
    )
    parser.add_argument(
        "-t",
        "--threshold",
        type=int,
        default=5,
        help="Minimum failed attempts from one IP to trigger an alert (default: 5).",
    )
    parser.add_argument(
        "-u",
        "--spray-users",
        type=int,
        default=3,
        help="Minimum distinct usernames targeted by one IP to flag spraying (default: 3).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Output report in JSON format.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)

    if not args.logfile.is_file():
        print(f"Error: log file not found: {args.logfile}", file=sys.stderr)
        return 1

    lines = args.logfile.read_text(encoding="utf-8", errors="replace").splitlines()
    report = analyze_log_lines(
        lines,
        fail_threshold=args.threshold,
        spray_user_threshold=args.spray_users,
    )

    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        print(format_text_report(report, source_name=args.logfile.name))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

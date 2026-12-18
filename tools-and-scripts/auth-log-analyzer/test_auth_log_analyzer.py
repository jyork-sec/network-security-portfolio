#!/usr/bin/env python3
"""Unit tests for auth_log_analyzer.py."""

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from auth_log_analyzer import analyze_log_lines

SAMPLE_LOG = Path(__file__).parent / "sample_auth.log"


class TestAuthLogAnalyzer(unittest.TestCase):
    def test_sample_log_scenarios(self) -> None:
        lines = SAMPLE_LOG.read_text(encoding="utf-8").splitlines()
        report = analyze_log_lines(lines, fail_threshold=5, spray_user_threshold=3)

        self.assertEqual(report["summary"]["total_failed_events"], 16)
        self.assertEqual(report["summary"]["total_accepted_events"], 3)
        self.assertEqual(report["summary"]["flagged_ips"], 3)

        alerts_by_ip = {a["ip"]: a for a in report["alerts"]}
        self.assertIn("192.0.2.88", alerts_by_ip)
        self.assertIn("198.51.100.23", alerts_by_ip)
        self.assertIn("203.0.113.45", alerts_by_ip)
        # Benign single failure + normal admin login should not be flagged
        self.assertNotIn("192.0.2.99", alerts_by_ip)
        self.assertNotIn("192.0.2.15", alerts_by_ip)

        # HIGH severity alert (failures + accepted login) should sort first
        self.assertEqual(report["alerts"][0]["ip"], "192.0.2.88")
        self.assertEqual(report["alerts"][0]["severity"], "HIGH")
        self.assertEqual(alerts_by_ip["198.51.100.23"]["severity"], "MEDIUM")
        self.assertEqual(alerts_by_ip["203.0.113.45"]["severity"], "MEDIUM")
        self.assertEqual(
            alerts_by_ip["203.0.113.45"]["distinct_users_targeted"],
            ["admin", "backup", "deploy", "postgres"],
        )

    def test_ignores_invalid_ips(self) -> None:
        lines = [
            "Dec 18 09:00:01 host sshd[100]: Failed password for root from not-an-ip port 22 ssh2"
        ]
        report = analyze_log_lines(lines, fail_threshold=1, spray_user_threshold=1)
        self.assertEqual(report["summary"]["total_failed_events"], 0)
        self.assertEqual(report["alerts"], [])

    def test_ipv6_support(self) -> None:
        lines = [
            "Dec 18 09:00:01 host sshd[101]: Failed password for root from 2001:db8::42 port 50000 ssh2",
            "Dec 18 09:00:02 host sshd[102]: Failed password for root from 2001:db8::42 port 50001 ssh2",
        ]
        report = analyze_log_lines(lines, fail_threshold=2, spray_user_threshold=3)
        self.assertEqual(report["summary"]["flagged_ips"], 1)
        self.assertEqual(report["alerts"][0]["ip"], "2001:db8::42")


if __name__ == "__main__":
    unittest.main()

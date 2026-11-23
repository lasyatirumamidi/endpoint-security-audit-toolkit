"""Unit tests for scan diffing and CIS/NIST compliance aggregation."""

from __future__ import annotations

import unittest

from audit_toolkit.compliance import summarize_compliance
from audit_toolkit.diff import compare_scans
from audit_toolkit.models import AuditReport, Category, Finding, Severity


class TestDiffAndCompliance(unittest.TestCase):
    def test_compare_scans_tracks_resolved_and_new_failures(self) -> None:
        baseline = {
            "scan_id": "scan-1",
            "score": 60,
            "findings": [
                {"check_id": "FW-001", "status": "FAIL", "title": "Firewall off"},
                {"check_id": "ENC-001", "status": "PASS", "title": "Encryption on"},
            ],
        }
        current = {
            "scan_id": "scan-2",
            "score": 75,
            "findings": [
                {"check_id": "FW-001", "status": "PASS", "title": "Firewall on"},
                {"check_id": "NET-001", "status": "FAIL", "title": "Port 445 open"},
            ],
        }
        diff = compare_scans(baseline, current)
        self.assertEqual(diff["score_delta"], 15)
        self.assertEqual(len(diff["resolved"]), 1)
        self.assertEqual(diff["resolved"][0]["check_id"], "FW-001")
        self.assertEqual(len(diff["new_failures"]), 1)
        self.assertEqual(diff["new_failures"][0]["check_id"], "NET-001")

    def test_summarize_compliance_calculates_percentage(self) -> None:
        report = AuditReport(
            scan_id="comp-1",
            hostname="host",
            os_name="linux",
            os_version="6.8",
            findings=[
                Finding(
                    check_id="FW-001",
                    title="UFW Active",
                    category=Category.FIREWALL,
                    severity=Severity.PASS,
                    status="PASS",
                    description="ok",
                    evidence="active",
                    remediation="none",
                    cis_control="CIS 4.4",
                    nist_ref="SC-7",
                ),
                Finding(
                    check_id="ENC-001",
                    title="LUKS Missing",
                    category=Category.ENCRYPTION,
                    severity=Severity.CRITICAL,
                    status="FAIL",
                    description="fail",
                    evidence="none",
                    remediation="enable",
                    cis_control="CIS 3.6",
                    nist_ref="SC-28",
                ),
            ],
        )
        summary = summarize_compliance(report)
        self.assertEqual(summary["overall_compliance_pct"], 50.0)
        self.assertEqual(summary["cis_controls"]["CIS 4.4"]["pass"], 1)
        self.assertEqual(summary["nist_800_53"]["SC-28"]["fail"], 1)


if __name__ == "__main__":
    unittest.main()

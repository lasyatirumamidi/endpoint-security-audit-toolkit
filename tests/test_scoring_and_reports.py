"""Unit tests for scoring, SQLite storage, JIRA payloads, and report formatters."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from audit_toolkit.integrations import build_jira_payloads
from audit_toolkit.models import AuditReport, Category, Finding, Severity
from audit_toolkit.reporters import to_html, to_json, to_markdown, to_remediation_script
from audit_toolkit.scoring import score_report
from audit_toolkit.storage import AuditStorage


def _sample_report() -> AuditReport:
    report = AuditReport(
        scan_id="test1234",
        hostname="test-host",
        os_name="macos",
        os_version="15.1",
        findings=[
            Finding(
                check_id="ENC-001",
                title="FileVault Disabled",
                category=Category.ENCRYPTION,
                severity=Severity.CRITICAL,
                status="FAIL",
                description="Disk is unencrypted.",
                evidence="FileVault is Off.",
                remediation="Enable FileVault.",
                remediation_cmd="sudo fdesetup enable",
                cis_control="CIS 3.6",
                nist_ref="SC-28",
            ),
            Finding(
                check_id="FW-001",
                title="Firewall Enabled",
                category=Category.FIREWALL,
                severity=Severity.PASS,
                status="PASS",
                description="Firewall active.",
                evidence="Enabled",
                remediation="None",
                cis_control="CIS 4.4",
                nist_ref="SC-7",
            ),
        ],
    )
    return score_report(report)


class TestScoringAndReports(unittest.TestCase):
    def test_scoring_deducts_critical_penalty(self) -> None:
        report = _sample_report()
        self.assertEqual(report.score, 75)
        self.assertEqual(report.risk_rating, "MODERATE")
        self.assertEqual(report.summary["CRITICAL"], 1)
        self.assertEqual(report.summary["PASS"], 1)

    def test_sqlite_storage_roundtrip(self) -> None:
        report = _sample_report()
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "audit.db"
            storage = AuditStorage(db_path)
            storage.save_report(report)

            scans = storage.list_scans()
            self.assertEqual(len(scans), 1)
            self.assertEqual(scans[0]["scan_id"], "test1234")

            loaded = storage.get_scan("test1234")
            self.assertIsNotNone(loaded)
            assert loaded is not None
            self.assertEqual(loaded["score"], 75)

    def test_jira_payload_generation(self) -> None:
        report = _sample_report()
        payloads = build_jira_payloads(report, project_key="CYBER")
        self.assertEqual(len(payloads), 1)
        self.assertEqual(payloads[0]["fields"]["project"]["key"], "CYBER")
        self.assertEqual(payloads[0]["fields"]["priority"]["name"], "Highest")

    def test_report_formatters(self) -> None:
        report = _sample_report()
        parsed = json.loads(to_json(report))
        self.assertEqual(parsed["hostname"], "test-host")
        self.assertIn("Endpoint Security Audit Report", to_markdown(report))
        self.assertIn("<html", to_html(report))
        self.assertIn("sudo fdesetup enable", to_remediation_script(report))


if __name__ == "__main__":
    unittest.main()

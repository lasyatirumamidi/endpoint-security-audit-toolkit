"""Unit tests for endpoint security check modules across macOS, Linux, and Windows."""

from __future__ import annotations

import unittest
from unittest.mock import patch

from audit_toolkit.checks.authentication import check_authentication
from audit_toolkit.checks.encryption import check_encryption
from audit_toolkit.checks.firewall import check_firewall
from audit_toolkit.checks.network import check_open_ports
from audit_toolkit.checks.patching import check_patching
from audit_toolkit.checks.privileges import check_privileges
from audit_toolkit.models import Severity
from audit_toolkit.runner import CommandResult


class TestSecurityChecks(unittest.TestCase):
    def test_macos_patching_pass_and_fail(self) -> None:
        with patch(
            "audit_toolkit.checks.patching.run_cmd",
            side_effect=[
                CommandResult(0, "1", ""),
                CommandResult(0, "0", ""),
            ],
        ):
            findings = check_patching("macos")
        self.assertEqual(len(findings), 2)
        self.assertEqual(findings[0].status, "PASS")
        self.assertEqual(findings[1].status, "FAIL")
        self.assertEqual(findings[1].severity, Severity.HIGH)

    def test_linux_firewall_ufw_active(self) -> None:
        with (
            patch("audit_toolkit.checks.firewall.command_exists", return_value=True),
            patch(
                "audit_toolkit.checks.firewall.run_cmd",
                return_value=CommandResult(0, "Status: active", ""),
            ),
        ):
            findings = check_firewall("linux")
        self.assertEqual(findings[0].status, "PASS")

    def test_windows_bitlocker_disabled_is_critical(self) -> None:
        with patch(
            "audit_toolkit.checks.encryption.run_cmd",
            return_value=CommandResult(0, "Protection Status: Protection Off", ""),
        ):
            findings = check_encryption("windows")
        self.assertEqual(findings[0].status, "FAIL")
        self.assertEqual(findings[0].severity, Severity.CRITICAL)

    def test_macos_excessive_admins_flagged(self) -> None:
        with patch(
            "audit_toolkit.checks.privileges.run_cmd",
            side_effect=[
                CommandResult(0, "GroupMembership: root alice bob charlie", ""),
                CommandResult(1, "", "No such key"),
            ],
        ):
            findings = check_privileges("macos")
        self.assertEqual(findings[0].status, "FAIL")
        self.assertEqual(findings[0].severity, Severity.MEDIUM)
        self.assertEqual(findings[1].status, "PASS")

    def test_risky_open_ports_detected(self) -> None:
        with (
            patch("audit_toolkit.checks.network.command_exists", return_value=True),
            patch(
                "audit_toolkit.checks.network.run_cmd",
                return_value=CommandResult(0, "smbd 123 root 4u IPv4 *:445 (LISTEN)", ""),
            ),
        ):
            findings = check_open_ports("macos")
        net_findings = [f for f in findings if f.check_id == "NET-001"]
        self.assertEqual(len(net_findings), 1)
        self.assertEqual(net_findings[0].status, "FAIL")
        self.assertIn("445", net_findings[0].evidence)


if __name__ == "__main__":
    unittest.main()

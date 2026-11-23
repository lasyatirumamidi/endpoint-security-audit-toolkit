"""Endpoint security check registry."""

from __future__ import annotations

from audit_toolkit.checks.authentication import check_authentication
from audit_toolkit.checks.encryption import check_encryption
from audit_toolkit.checks.firewall import check_firewall
from audit_toolkit.checks.network import check_network
from audit_toolkit.checks.patching import check_patching
from audit_toolkit.checks.privileges import check_privileges
from audit_toolkit.models import Finding


def run_all_checks(os_name: str) -> list[Finding]:
    """Execute all endpoint audit domains and return aggregated findings."""
    findings: list[Finding] = []
    findings.extend(check_patching(os_name))
    findings.extend(check_firewall(os_name))
    findings.extend(check_encryption(os_name))
    findings.extend(check_privileges(os_name))
    findings.extend(check_authentication(os_name))
    findings.extend(check_network(os_name))
    return findings

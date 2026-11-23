"""JIRA REST API integration for automated security finding ticketing."""

from __future__ import annotations

import base64
import json
import urllib.error
import urllib.request
from typing import Any

from audit_toolkit.models import AuditReport, Finding, Severity

SEVERITY_TO_JIRA_PRIORITY = {
    Severity.CRITICAL: "Highest",
    Severity.HIGH: "High",
    Severity.MEDIUM: "Medium",
    Severity.LOW: "Low",
}


def build_jira_payloads(
    report: AuditReport,
    project_key: str = "SEC",
    min_severities: tuple[Severity, ...] = (Severity.CRITICAL, Severity.HIGH),
) -> list[dict[str, Any]]:
    """Convert failing findings into JIRA REST API v3 issue payloads."""
    payloads: list[dict[str, Any]] = []
    for finding in report.findings:
        if finding.status == "PASS" or finding.severity not in min_severities:
            continue
        payloads.append(_finding_to_jira_issue(report, finding, project_key))
    return payloads


def _finding_to_jira_issue(
    report: AuditReport, finding: Finding, project_key: str
) -> dict[str, Any]:
    description_text = (
        f"Host: {report.hostname} ({report.os_name} {report.os_version})\n"
        f"Scan ID: {report.scan_id}\n"
        f"Check ID: {finding.check_id} | Category: {finding.category.value}\n"
        f"Severity: {finding.severity.value} | CIS: {finding.cis_control} | NIST: {finding.nist_ref}\n\n"
        f"Description:\n{finding.description}\n\n"
        f"Evidence:\n{finding.evidence}\n\n"
        f"Remediation:\n{finding.remediation}\n"
        + (f"\nSuggested Command:\n{finding.remediation_cmd}\n" if finding.remediation_cmd else "")
    )
    return {
        "fields": {
            "project": {"key": project_key},
            "summary": f"[{finding.severity.value}] {finding.title} on {report.hostname}",
            "issuetype": {"name": "Task"},
            "priority": {"name": SEVERITY_TO_JIRA_PRIORITY.get(finding.severity, "Medium")},
            "labels": ["endpoint-security", finding.category.name.lower(), finding.check_id.lower()],
            "description": {
                "type": "doc",
                "version": 1,
                "content": [
                    {
                        "type": "paragraph",
                        "content": [{"type": "text", "text": description_text}],
                    }
                ],
            },
        }
    }


def submit_jira_issue(
    base_url: str, email: str, api_token: str, payload: dict[str, Any]
) -> tuple[bool, str]:
    """POST a single issue payload to a JIRA Cloud REST API endpoint."""
    url = f"{base_url.rstrip('/')}/rest/api/3/issue"
    auth = base64.b64encode(f"{email}:{api_token}".encode("utf-8")).decode("ascii")
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Basic {auth}",
            "Accept": "application/json",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return True, resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        return False, f"HTTP {exc.code}: {exc.read().decode('utf-8', errors='ignore')}"
    except urllib.error.URLError as exc:
        return False, str(exc.reason)

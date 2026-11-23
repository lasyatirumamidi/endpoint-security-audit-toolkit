"""GitHub-flavored Markdown report formatter."""

from __future__ import annotations

from audit_toolkit.models import AuditReport


def to_markdown(report: AuditReport) -> str:
    """Render an AuditReport as a GitHub-flavored Markdown report."""
    lines = [
        f"# Endpoint Security Audit Report — `{report.hostname}`",
        "",
        f"- **Scan ID:** `{report.scan_id}`",
        f"- **OS:** {report.os_name} ({report.os_version})",
        f"- **Timestamp (UTC):** {report.timestamp}",
        f"- **Security Posture Score:** **{report.score}/100** (`{report.risk_rating}` Risk)",
        "",
        "## Summary",
        "",
        "| Total Checks | Critical | High | Medium | Low | Pass |",
        "|---:|---:|---:|---:|---:|---:|",
        (
            f"| {report.summary.get('total_checks', 0)} "
            f"| {report.summary.get('CRITICAL', 0)} "
            f"| {report.summary.get('HIGH', 0)} "
            f"| {report.summary.get('MEDIUM', 0)} "
            f"| {report.summary.get('LOW', 0)} "
            f"| {report.summary.get('PASS', 0)} |"
        ),
        "",
        "## Findings & Remediation",
        "",
    ]

    for f in report.findings:
        lines.extend(
            [
                f"### [{f.severity.value}] {f.check_id}: {f.title}",
                f"- **Category:** {f.category.value} | **Status:** `{f.status}` | **CIS:** {f.cis_control} | **NIST:** {f.nist_ref}",
                f"- **Description:** {f.description}",
                f"- **Evidence:** `{f.evidence.replace(chr(10), ' ; ')}`",
                f"- **Remediation:** {f.remediation}",
            ]
        )
        if f.remediation_cmd:
            lines.append(f"- **Command:** `{f.remediation_cmd}`")
        lines.append("")

    return "\n".join(lines)

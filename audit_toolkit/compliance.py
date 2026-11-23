"""CIS Controls and NIST SP 800-53 compliance aggregation."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from audit_toolkit.models import AuditReport


def summarize_compliance(report: AuditReport) -> dict[str, Any]:
    """Aggregate pass/fail counts by CIS Control and NIST SP 800-53 reference."""
    cis_stats: dict[str, dict[str, int]] = defaultdict(lambda: {"pass": 0, "fail": 0})
    nist_stats: dict[str, dict[str, int]] = defaultdict(lambda: {"pass": 0, "fail": 0})

    for finding in report.findings:
        bucket = "pass" if finding.status == "PASS" else "fail"
        if finding.cis_control:
            cis_stats[finding.cis_control][bucket] += 1
        if finding.nist_ref:
            nist_stats[finding.nist_ref][bucket] += 1

    total = len(report.findings)
    passed = sum(1 for f in report.findings if f.status == "PASS")
    rate = round((passed / total) * 100, 1) if total else 100.0

    return {
        "overall_compliance_pct": rate,
        "cis_controls": dict(sorted(cis_stats.items())),
        "nist_800_53": dict(sorted(nist_stats.items())),
    }

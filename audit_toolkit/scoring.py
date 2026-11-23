"""Risk classification and security posture scoring engine."""

from __future__ import annotations

from collections import Counter
from audit_toolkit.models import AuditReport, Finding, Severity

SEVERITY_PENALTIES: dict[Severity, int] = {
    Severity.CRITICAL: 25,
    Severity.HIGH: 15,
    Severity.MEDIUM: 8,
    Severity.LOW: 3,
    Severity.PASS: 0,
    Severity.INFO: 0,
}


def classify_overall_risk(score: int) -> str:
    """Map numeric posture score (0-100) to an overall risk tier."""
    if score >= 90:
        return "LOW"
    if score >= 70:
        return "MODERATE"
    if score >= 50:
        return "HIGH"
    return "CRITICAL"


def score_report(report: AuditReport) -> AuditReport:
    """Compute posture score, risk rating, and severity counts for a report."""
    counts: Counter[str] = Counter()
    penalty = 0

    for finding in report.findings:
        counts[finding.severity.value] += 1
        if finding.status != "PASS":
            penalty += SEVERITY_PENALTIES.get(finding.severity, 0)

    report.score = max(0, 100 - penalty)
    report.risk_rating = classify_overall_risk(report.score)
    report.summary = {
        "total_checks": len(report.findings),
        "CRITICAL": counts[Severity.CRITICAL.value],
        "HIGH": counts[Severity.HIGH.value],
        "MEDIUM": counts[Severity.MEDIUM.value],
        "LOW": counts[Severity.LOW.value],
        "PASS": counts[Severity.PASS.value],
        "INFO": counts[Severity.INFO.value],
    }
    return report

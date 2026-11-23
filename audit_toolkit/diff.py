"""Compare two endpoint audit scans to track security posture drift."""

from __future__ import annotations

from typing import Any


def compare_scans(baseline: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    """Compute score delta, newly failing checks, and resolved checks between two scans."""
    base_findings = {f["check_id"]: f for f in baseline.get("findings", [])}
    curr_findings = {f["check_id"]: f for f in current.get("findings", [])}

    new_failures: list[dict[str, Any]] = []
    resolved: list[dict[str, Any]] = []
    unchanged_failures: list[dict[str, Any]] = []

    for check_id, finding in curr_findings.items():
        curr_status = finding.get("status")
        prev = base_findings.get(check_id)
        prev_status = prev.get("status") if prev else None

        if curr_status != "PASS" and (prev_status is None or prev_status == "PASS"):
            new_failures.append(finding)
        elif curr_status != "PASS":
            unchanged_failures.append(finding)

    for check_id, prev_finding in base_findings.items():
        if prev_finding.get("status") != "PASS":
            curr = curr_findings.get(check_id)
            if curr and curr.get("status") == "PASS":
                resolved.append(curr)

    return {
        "baseline_scan_id": baseline.get("scan_id"),
        "current_scan_id": current.get("scan_id"),
        "score_delta": current.get("score", 0) - baseline.get("score", 0),
        "new_failures": new_failures,
        "resolved": resolved,
        "unchanged_failures": unchanged_failures,
    }

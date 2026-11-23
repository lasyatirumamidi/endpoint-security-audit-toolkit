"""Administrative privilege and least-privilege audit checks."""

from __future__ import annotations

from pathlib import Path
from audit_toolkit.models import Category, Finding, Severity
from audit_toolkit.runner import run_cmd


def check_privileges(os_name: str) -> list[Finding]:
    """Check for excessive admin accounts, UID 0 accounts, and risky sudoers."""
    if os_name == "macos":
        return _check_macos_privileges()
    if os_name == "linux":
        return _check_linux_privileges()
    if os_name == "windows":
        return _check_windows_privileges()
    return []


def _check_macos_privileges() -> list[Finding]:
    findings: list[Finding] = []
    res = run_cmd(["dscl", ".", "-read", "/Groups/admin", "GroupMembership"])
    if res.ok:
        raw = res.stdout.replace("GroupMembership:", "").strip()
        admins = [u for u in raw.split() if u != "root"]
        if len(admins) <= 2:
            findings.append(
                Finding(
                    check_id="PRIV-001",
                    title="Admin Group Membership Within Threshold",
                    category=Category.PRIVILEGES,
                    severity=Severity.PASS,
                    status="PASS",
                    description="Local administrator group has a minimal number of accounts.",
                    evidence=f"Admins ({len(admins)}): {', '.join(admins) or 'none'}",
                    remediation="No action required.",
                    cis_control="CIS 5.4",
                    nist_ref="AC-6",
                )
            )
        else:
            findings.append(
                Finding(
                    check_id="PRIV-001",
                    title=f"Excessive Local Administrators ({len(admins)} accounts)",
                    category=Category.PRIVILEGES,
                    severity=Severity.MEDIUM,
                    status="FAIL",
                    description="Too many local admin accounts increase lateral movement and privilege escalation risk.",
                    evidence=f"Admins: {', '.join(admins)}",
                    remediation="Remove unnecessary users from the admin group to enforce least privilege.",
                    remediation_cmd="sudo dseditgroup -o edit -d <username> -t user admin",
                    cis_control="CIS 5.4",
                    nist_ref="AC-6",
                )
            )

    root_check = run_cmd(["dscl", ".", "-read", "/Users/root", "AuthenticationAuthority"])
    if root_check.returncode != 0 or "No such key" in root_check.stderr:
        findings.append(
            Finding(
                check_id="PRIV-002",
                title="macOS Root User Disabled",
                category=Category.PRIVILEGES,
                severity=Severity.PASS,
                status="PASS",
                description="Direct root account login is disabled.",
                evidence="Root AuthenticationAuthority not set",
                remediation="No action required.",
                cis_control="CIS 5.4",
                nist_ref="AC-6",
            )
        )
    else:
        findings.append(
            Finding(
                check_id="PRIV-002",
                title="macOS Root Account Enabled",
                category=Category.PRIVILEGES,
                severity=Severity.HIGH,
                status="FAIL",
                description="Direct root user login is enabled, violating least-privilege best practices.",
                evidence=root_check.stdout,
                remediation="Disable the root user account using dsenableroot -d.",
                remediation_cmd="sudo dsenableroot -d",
                cis_control="CIS 5.4",
                nist_ref="AC-6",
            )
        )
    return findings


def _check_linux_privileges() -> list[Finding]:
    findings: list[Finding] = []
    passwd_path = Path("/etc/passwd")
    if passwd_path.exists():
        uid0_users = []
        for line in passwd_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            parts = line.split(":")
            if len(parts) >= 3 and parts[2] == "0":
                uid0_users.append(parts[0])
        non_root_uid0 = [u for u in uid0_users if u != "root"]
        if not non_root_uid0:
            findings.append(
                Finding(
                    check_id="PRIV-001",
                    title="Only 'root' Holds UID 0",
                    category=Category.PRIVILEGES,
                    severity=Severity.PASS,
                    status="PASS",
                    description="No unauthorized accounts share UID 0 privileges.",
                    evidence="UID 0 accounts: root",
                    remediation="No action required.",
                    cis_control="CIS 5.4",
                    nist_ref="AC-6",
                )
            )
        else:
            findings.append(
                Finding(
                    check_id="PRIV-001",
                    title="Non-Root Accounts With UID 0 Detected",
                    category=Category.PRIVILEGES,
                    severity=Severity.CRITICAL,
                    status="FAIL",
                    description="Multiple UID 0 accounts bypass accountability and grant unrestricted root access.",
                    evidence=f"Non-root UID 0: {', '.join(non_root_uid0)}",
                    remediation="Lock or remove unauthorized UID 0 accounts immediately.",
                    cis_control="CIS 5.4",
                    nist_ref="AC-6",
                )
            )

    sudoers = Path("/etc/sudoers")
    if sudoers.exists():
        try:
            text = sudoers.read_text(encoding="utf-8", errors="ignore")
            nopass = [
                ln.strip()
                for ln in text.splitlines()
                if "NOPASSWD" in ln and not ln.strip().startswith("#")
            ]
            if nopass:
                findings.append(
                    Finding(
                        check_id="PRIV-002",
                        title="Passwordless Sudo (NOPASSWD) Configured",
                        category=Category.PRIVILEGES,
                        severity=Severity.HIGH,
                        status="FAIL",
                        description="NOPASSWD rules allow privilege escalation without re-authentication.",
                        evidence="\n".join(nopass[:3]),
                        remediation="Remove NOPASSWD directives from /etc/sudoers via visudo.",
                        cis_control="CIS 5.4",
                        nist_ref="AC-6",
                    )
                )
        except PermissionError:
            pass
    return findings


def _check_windows_privileges() -> list[Finding]:
    res = run_cmd(
        [
            "powershell",
            "-NoProfile",
            "-Command",
            "(Get-LocalGroupMember -Group 'Administrators').Name -join ','",
        ]
    )
    if res.ok:
        members = [m.strip() for m in res.stdout.split(",") if m.strip()]
        sev = Severity.PASS if len(members) <= 2 else Severity.MEDIUM
        status = "PASS" if len(members) <= 2 else "FAIL"
        return [
            Finding(
                check_id="PRIV-001",
                title=f"Windows Local Administrators ({len(members)} members)",
                category=Category.PRIVILEGES,
                severity=sev,
                status=status,
                description="Review local Administrators group for least-privilege compliance.",
                evidence=res.stdout,
                remediation="Remove non-essential accounts from the local Administrators group.",
                cis_control="CIS 5.4",
                nist_ref="AC-6",
            )
        ]
    return []

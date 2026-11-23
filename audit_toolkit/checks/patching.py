"""OS patching and software update audit checks."""

from __future__ import annotations

from audit_toolkit.models import Category, Finding, Severity
from audit_toolkit.runner import command_exists, run_cmd


def check_patching(os_name: str) -> list[Finding]:
    """Assess OS patch status and automatic update configuration."""
    if os_name == "macos":
        return _check_macos_patching()
    if os_name == "linux":
        return _check_linux_patching()
    if os_name == "windows":
        return _check_windows_patching()
    return []


def _check_macos_patching() -> list[Finding]:
    findings: list[Finding] = []
    auto_check = run_cmd(
        ["defaults", "read", "/Library/Preferences/com.apple.SoftwareUpdate", "AutomaticCheckEnabled"]
    )
    if auto_check.ok and auto_check.stdout.strip() == "1":
        findings.append(
            Finding(
                check_id="PATCH-001",
                title="Automatic macOS Update Checking",
                category=Category.PATCHING,
                severity=Severity.PASS,
                status="PASS",
                description="Automatic check for macOS security and OS updates is enabled.",
                evidence="AutomaticCheckEnabled = 1",
                remediation="No action required.",
                cis_control="CIS 7.3",
                nist_ref="SI-2",
            )
        )
    else:
        findings.append(
            Finding(
                check_id="PATCH-001",
                title="Automatic macOS Update Checking Disabled",
                category=Category.PATCHING,
                severity=Severity.MEDIUM,
                status="FAIL",
                description="Automatic software update checking is disabled or unconfigured, delaying security patches.",
                evidence=auto_check.stdout or auto_check.stderr or "Not enabled",
                remediation="Enable automatic update checks in System Settings or via defaults write.",
                remediation_cmd="sudo defaults write /Library/Preferences/com.apple.SoftwareUpdate AutomaticCheckEnabled -bool true",
                cis_control="CIS 7.3",
                nist_ref="SI-2",
            )
        )

    crit_install = run_cmd(
        ["defaults", "read", "/Library/Preferences/com.apple.SoftwareUpdate", "CriticalUpdateInstall"]
    )
    if crit_install.ok and crit_install.stdout.strip() == "1":
        findings.append(
            Finding(
                check_id="PATCH-002",
                title="Critical Security Updates Auto-Install",
                category=Category.PATCHING,
                severity=Severity.PASS,
                status="PASS",
                description="System data files and critical security updates install automatically.",
                evidence="CriticalUpdateInstall = 1",
                remediation="No action required.",
                cis_control="CIS 7.3",
                nist_ref="SI-2",
            )
        )
    else:
        findings.append(
            Finding(
                check_id="PATCH-002",
                title="Critical Security Updates Auto-Install Disabled",
                category=Category.PATCHING,
                severity=Severity.HIGH,
                status="FAIL",
                description="Critical security patches (XProtect/MRT/Gatekeeper) are not set to auto-install.",
                evidence=crit_install.stdout or crit_install.stderr or "Not enabled",
                remediation="Enable automatic installation of system data files and security updates.",
                remediation_cmd="sudo defaults write /Library/Preferences/com.apple.SoftwareUpdate CriticalUpdateInstall -bool true",
                cis_control="CIS 7.3",
                nist_ref="SI-2",
            )
        )
    return findings


def _check_linux_patching() -> list[Finding]:
    if command_exists("apt"):
        res = run_cmd(["apt", "list", "--upgradable"])
        lines = [ln for ln in res.stdout.splitlines() if "/" in ln and "Listing..." not in ln]
        if not res.ok:
            return [_unverified_patch_finding(res.stderr)]
        if not lines:
            return [
                Finding(
                    check_id="PATCH-001",
                    title="Linux Package Patch Status",
                    category=Category.PATCHING,
                    severity=Severity.PASS,
                    status="PASS",
                    description="No pending APT package updates detected.",
                    evidence="0 upgradable packages",
                    remediation="No action required.",
                    cis_control="CIS 7.3",
                    nist_ref="SI-2",
                )
            ]
        sev = Severity.HIGH if len(lines) >= 10 else Severity.MEDIUM
        return [
            Finding(
                check_id="PATCH-001",
                title=f"{len(lines)} Pending Linux Package Updates",
                category=Category.PATCHING,
                severity=sev,
                status="FAIL",
                description="Outdated packages may contain known vulnerabilities (CVEs).",
                evidence="\n".join(lines[:5]),
                remediation="Update package index and apply security upgrades.",
                remediation_cmd="sudo apt update && sudo apt upgrade -y",
                cis_control="CIS 7.3",
                nist_ref="SI-2",
            )
        ]

    if command_exists("dnf"):
        res = run_cmd(["dnf", "check-update", "--security", "-q"])
        if res.returncode == 0:
            return [
                Finding(
                    check_id="PATCH-001",
                    title="Linux Security Patch Status",
                    category=Category.PATCHING,
                    severity=Severity.PASS,
                    status="PASS",
                    description="No pending DNF security updates detected.",
                    evidence="dnf check-update --security returned 0",
                    remediation="No action required.",
                    cis_control="CIS 7.3",
                    nist_ref="SI-2",
                )
            ]
        if res.returncode == 100:
            return [
                Finding(
                    check_id="PATCH-001",
                    title="Pending Linux Security Updates (DNF)",
                    category=Category.PATCHING,
                    severity=Severity.HIGH,
                    status="FAIL",
                    description="Security updates are available via DNF.",
                    evidence="\n".join(res.stdout.splitlines()[:5]),
                    remediation="Apply pending security updates immediately.",
                    remediation_cmd="sudo dnf upgrade --security -y",
                    cis_control="CIS 7.3",
                    nist_ref="SI-2",
                )
            ]
    return [_unverified_patch_finding("Supported package manager (apt/dnf) not found.")]


def _check_windows_patching() -> list[Finding]:
    res = run_cmd(
        [
            "powershell",
            "-NoProfile",
            "-Command",
            "(Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 1).InstalledOn",
        ]
    )
    if res.ok and res.stdout:
        return [
            Finding(
                check_id="PATCH-001",
                title="Windows HotFix History Present",
                category=Category.PATCHING,
                severity=Severity.PASS,
                status="PASS",
                description="Recent Windows hotfix/patch installation record found.",
                evidence=f"Latest HotFix InstalledOn: {res.stdout}",
                remediation="Continue regular Windows Update cycles.",
                cis_control="CIS 7.3",
                nist_ref="SI-2",
            )
        ]
    return [_unverified_patch_finding(res.stderr or "Unable to query Windows HotFix history.")]


def _unverified_patch_finding(reason: str) -> Finding:
    return Finding(
        check_id="PATCH-001",
        title="Patch Status Verification",
        category=Category.PATCHING,
        severity=Severity.INFO,
        status="WARN",
        description="Could not automatically verify OS patch status in the current environment.",
        evidence=reason,
        remediation="Manually verify pending OS and package security updates.",
        cis_control="CIS 7.3",
        nist_ref="SI-2",
    )

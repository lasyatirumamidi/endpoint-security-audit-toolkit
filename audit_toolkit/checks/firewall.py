"""Host-based firewall configuration audit checks."""

from __future__ import annotations

from audit_toolkit.models import Category, Finding, Severity
from audit_toolkit.runner import command_exists, run_cmd


def check_firewall(os_name: str) -> list[Finding]:
    """Verify host firewall state and stealth/blocking posture."""
    if os_name == "macos":
        return _check_macos_firewall()
    if os_name == "linux":
        return _check_linux_firewall()
    if os_name == "windows":
        return _check_windows_firewall()
    return []


def _check_macos_firewall() -> list[Finding]:
    findings: list[Finding] = []
    fw_state = run_cmd(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"])
    if fw_state.ok and "enabled" in fw_state.stdout.lower():
        findings.append(
            Finding(
                check_id="FW-001",
                title="macOS Application Firewall Enabled",
                category=Category.FIREWALL,
                severity=Severity.PASS,
                status="PASS",
                description="macOS Application Firewall is active and filtering incoming connections.",
                evidence=fw_state.stdout,
                remediation="No action required.",
                cis_control="CIS 4.4",
                nist_ref="SC-7",
            )
        )
    else:
        findings.append(
            Finding(
                check_id="FW-001",
                title="macOS Application Firewall Disabled",
                category=Category.FIREWALL,
                severity=Severity.HIGH,
                status="FAIL",
                description="Host application firewall is disabled, exposing local services to network traffic.",
                evidence=fw_state.stdout or fw_state.stderr or "Disabled",
                remediation="Enable the macOS Application Firewall.",
                remediation_cmd="sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on",
                cis_control="CIS 4.4",
                nist_ref="SC-7",
            )
        )

    stealth = run_cmd(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getstealthmode"])
    if stealth.ok and "enabled" in stealth.stdout.lower():
        findings.append(
            Finding(
                check_id="FW-002",
                title="macOS Firewall Stealth Mode Enabled",
                category=Category.FIREWALL,
                severity=Severity.PASS,
                status="PASS",
                description="Stealth mode prevents the endpoint from responding to unsolicited ICMP/port probes.",
                evidence=stealth.stdout,
                remediation="No action required.",
                cis_control="CIS 4.4",
                nist_ref="SC-7",
            )
        )
    else:
        findings.append(
            Finding(
                check_id="FW-002",
                title="macOS Firewall Stealth Mode Disabled",
                category=Category.FIREWALL,
                severity=Severity.LOW,
                status="FAIL",
                description="Endpoint responds to unauthenticated network probes (ICMP/SYN).",
                evidence=stealth.stdout or stealth.stderr or "Stealth mode disabled",
                remediation="Enable firewall stealth mode to reduce network discoverability.",
                remediation_cmd="sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setstealthmode on",
                cis_control="CIS 4.4",
                nist_ref="SC-7",
            )
        )
    return findings


def _check_linux_firewall() -> list[Finding]:
    if command_exists("ufw"):
        res = run_cmd(["ufw", "status"])
        if res.ok and "status: active" in res.stdout.lower():
            return [
                Finding(
                    check_id="FW-001",
                    title="UFW Host Firewall Active",
                    category=Category.FIREWALL,
                    severity=Severity.PASS,
                    status="PASS",
                    description="Uncomplicated Firewall (UFW) is active.",
                    evidence=res.stdout.splitlines()[0],
                    remediation="No action required.",
                    cis_control="CIS 4.4",
                    nist_ref="SC-7",
                )
            ]
        return [
            Finding(
                check_id="FW-001",
                title="UFW Host Firewall Inactive or Unverified",
                category=Category.FIREWALL,
                severity=Severity.HIGH,
                status="FAIL",
                description="UFW is not active or requires root privileges to confirm.",
                evidence=res.stdout or res.stderr or "Inactive",
                remediation="Enable UFW with default-deny incoming policy.",
                remediation_cmd="sudo ufw default deny incoming && sudo ufw enable",
                cis_control="CIS 4.4",
                nist_ref="SC-7",
            )
        ]

    if command_exists("firewall-cmd"):
        res = run_cmd(["firewall-cmd", "--state"])
        if res.ok and "running" in res.stdout.lower():
            return [
                Finding(
                    check_id="FW-001",
                    title="firewalld Host Firewall Running",
                    category=Category.FIREWALL,
                    severity=Severity.PASS,
                    status="PASS",
                    description="firewalld service is active.",
                    evidence=res.stdout,
                    remediation="No action required.",
                    cis_control="CIS 4.4",
                    nist_ref="SC-7",
                )
            ]

    return [
        Finding(
            check_id="FW-001",
            title="Linux Host Firewall Not Detected",
            category=Category.FIREWALL,
            severity=Severity.HIGH,
            status="FAIL",
            description="Neither UFW nor firewalld was detected as active on this Linux host.",
            evidence="ufw/firewall-cmd unavailable or inactive",
            remediation="Install and enable ufw or firewalld with a default-deny ingress policy.",
            remediation_cmd="sudo apt install -y ufw && sudo ufw default deny incoming && sudo ufw enable",
            cis_control="CIS 4.4",
            nist_ref="SC-7",
        )
    ]


def _check_windows_firewall() -> list[Finding]:
    res = run_cmd(
        [
            "powershell",
            "-NoProfile",
            "-Command",
            "Get-NetFirewallProfile | Select-Object Name,Enabled | ConvertTo-Csv -NoTypeInformation",
        ]
    )
    if res.ok and "False" not in res.stdout and "True" in res.stdout:
        return [
            Finding(
                check_id="FW-001",
                title="Windows Defender Firewall Enabled (All Profiles)",
                category=Category.FIREWALL,
                severity=Severity.PASS,
                status="PASS",
                description="Domain, Private, and Public Windows Firewall profiles are enabled.",
                evidence=res.stdout,
                remediation="No action required.",
                cis_control="CIS 4.4",
                nist_ref="SC-7",
            )
        ]
    return [
        Finding(
            check_id="FW-001",
            title="Windows Defender Firewall Disabled on One or More Profiles",
            category=Category.FIREWALL,
            severity=Severity.HIGH,
            status="FAIL",
            description="One or more Windows Firewall profiles are disabled.",
            evidence=res.stdout or res.stderr or "Unable to verify",
            remediation="Enable Windows Defender Firewall across Domain, Private, and Public profiles.",
            remediation_cmd="Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True",
            cis_control="CIS 4.4",
            nist_ref="SC-7",
        )
    ]

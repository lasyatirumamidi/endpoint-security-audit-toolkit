"""Authentication, screen lock, and SSH configuration checks."""

from __future__ import annotations

from pathlib import Path
from audit_toolkit.models import Category, Finding, Severity
from audit_toolkit.runner import run_cmd


def check_authentication(os_name: str) -> list[Finding]:
    """Inspect authentication controls and SSH hardening."""
    findings: list[Finding] = []
    if os_name == "macos":
        findings.extend(_check_macos_auth())
    elif os_name == "linux":
        findings.extend(_check_linux_ssh())
    elif os_name == "windows":
        findings.extend(_check_windows_auth())
    return findings


def _check_macos_auth() -> list[Finding]:
    findings: list[Finding] = []
    ask_pw = run_cmd(["defaults", "read", "com.apple.screensaver", "askForPassword"])
    if ask_pw.ok and ask_pw.stdout.strip() == "1":
        findings.append(
            Finding(
                check_id="AUTH-001",
                title="Screen Saver Password Lock Enabled",
                category=Category.AUTHENTICATION,
                severity=Severity.PASS,
                status="PASS",
                description="Endpoint requires password authentication after sleep or screen saver.",
                evidence="askForPassword = 1",
                remediation="No action required.",
                cis_control="CIS 4.3",
                nist_ref="AC-11",
            )
        )
    else:
        findings.append(
            Finding(
                check_id="AUTH-001",
                title="Screen Lock Password Requirement Not Enforced",
                category=Category.AUTHENTICATION,
                severity=Severity.MEDIUM,
                status="FAIL",
                description="Unattended endpoint may remain unlocked without immediate password prompt.",
                evidence=ask_pw.stdout or ask_pw.stderr or "askForPassword != 1",
                remediation="Require password immediately after sleep or screen saver begins.",
                remediation_cmd="defaults write com.apple.screensaver askForPassword -int 1",
                cis_control="CIS 4.3",
                nist_ref="AC-11",
            )
        )

    remote_login = run_cmd(["systemsetup", "-getremotelogin"])
    if remote_login.ok and "off" in remote_login.stdout.lower():
        findings.append(
            Finding(
                check_id="AUTH-002",
                title="Remote Login (SSH) Disabled",
                category=Category.AUTHENTICATION,
                severity=Severity.PASS,
                status="PASS",
                description="SSH remote login service is disabled on workstation.",
                evidence=remote_login.stdout,
                remediation="No action required.",
                cis_control="CIS 4.8",
                nist_ref="CM-7",
            )
        )
    elif remote_login.ok and "on" in remote_login.stdout.lower():
        findings.append(
            Finding(
                check_id="AUTH-002",
                title="Remote Login (SSH) Enabled",
                category=Category.AUTHENTICATION,
                severity=Severity.MEDIUM,
                status="FAIL",
                description="SSH daemon is active; disable if remote shell access is not required.",
                evidence=remote_login.stdout,
                remediation="Disable Remote Login if unnecessary, or restrict SSH to key-based auth.",
                remediation_cmd="sudo systemsetup -setremotelogin off",
                cis_control="CIS 4.8",
                nist_ref="CM-7",
            )
        )
    return findings


def _check_linux_ssh() -> list[Finding]:
    sshd_cfg = Path("/etc/ssh/sshd_config")
    if not sshd_cfg.exists():
        return []
    text = sshd_cfg.read_text(encoding="utf-8", errors="ignore")
    findings: list[Finding] = []
    if "PermitRootLogin yes" in text:
        findings.append(
            Finding(
                check_id="AUTH-002",
                title="SSH Root Login Permitted",
                category=Category.AUTHENTICATION,
                severity=Severity.HIGH,
                status="FAIL",
                description="Direct root login over SSH increases brute-force risk.",
                evidence="PermitRootLogin yes in /etc/ssh/sshd_config",
                remediation="Set PermitRootLogin no in /etc/ssh/sshd_config and reload sshd.",
                remediation_cmd="sudo sed -i 's/^PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config && sudo systemctl reload sshd",
                cis_control="CIS 5.2",
                nist_ref="IA-2",
            )
        )
    else:
        findings.append(
            Finding(
                check_id="AUTH-002",
                title="SSH Root Login Restricted",
                category=Category.AUTHENTICATION,
                severity=Severity.PASS,
                status="PASS",
                description="PermitRootLogin is not set to yes in /etc/ssh/sshd_config.",
                evidence="PermitRootLogin yes not present",
                remediation="No action required.",
                cis_control="CIS 5.2",
                nist_ref="IA-2",
            )
        )
    return findings


def _check_windows_auth() -> list[Finding]:
    res = run_cmd(["net", "accounts"])
    if res.ok and "Minimum password length" in res.stdout:
        return [
            Finding(
                check_id="AUTH-001",
                title="Windows Account Password Policy Inspected",
                category=Category.AUTHENTICATION,
                severity=Severity.PASS,
                status="PASS",
                description="Local account password policy retrieved successfully.",
                evidence="\n".join(res.stdout.splitlines()[:6]),
                remediation="Ensure minimum password length >= 12 and lockout threshold <= 5.",
                cis_control="CIS 5.2",
                nist_ref="IA-5",
            )
        ]
    return []


def _check_open_ports(os_name: str) -> list[Finding]:
    """Detect risky listening TCP/IP ports exposed on all interfaces."""
    cmd: list[str] | None = None
    if os_name == "macos" and command_exists("lsof"):
        cmd = ["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"]
    elif os_name == "linux" and command_exists("ss"):
        cmd = ["ss", "-tuln"]
    elif os_name == "windows" and command_exists("netstat"):
        cmd = ["netstat", "-ano"]

    if not cmd:
        return []

    res = run_cmd(cmd)
    if not res.ok:
        return []

    exposed: list[str] = []
    for line in res.stdout.splitlines():
        for port, desc in RISKY_PORTS.items():
            if f":{port} " in line or f":{port}\t" in line or line.endswith(f":{port}"):
                exposed.append(f"Port {port} ({desc})")

    exposed = sorted(set(exposed))
    if not exposed:
        return [
            Finding(
                check_id="NET-001",
                title="No High-Risk Listening TCP/IP Ports Detected",
                category=Category.AUTHENTICATION,
                severity=Severity.PASS,
                status="PASS",
                description="Common high-risk services (FTP, Telnet, SMB, RDP) are not listening.",
                evidence="Scanned active TCP listeners",
                remediation="No action required.",
                cis_control="CIS 4.8",
                nist_ref="CM-7",
            )
        ]

    return [
        Finding(
            check_id="NET-001",
            title=f"High-Risk Listening Ports Detected ({len(exposed)})",
            category=Category.AUTHENTICATION,
            severity=Severity.HIGH,
            status="FAIL",
            description="Unencrypted or high-risk administrative ports are listening on the endpoint.",
            evidence="; ".join(exposed),
            remediation="Disable unnecessary network services or restrict access via host firewall.",
            cis_control="CIS 4.8",
            nist_ref="CM-7",
        )
    ]

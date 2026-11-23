"""TCP/IP network exposure and DNS/resolver security checks."""

from __future__ import annotations

from pathlib import Path

from audit_toolkit.models import Category, Finding, Severity
from audit_toolkit.runner import command_exists, run_cmd

RISKY_PORTS = {
    "21": "FTP (cleartext credentials)",
    "23": "Telnet (unencrypted remote shell)",
    "445": "SMB (lateral movement / ransomware vector)",
    "3389": "RDP (remote desktop exposure)",
}


def check_network(os_name: str) -> list[Finding]:
    """Run TCP/IP listening port and DNS configuration checks."""
    findings: list[Finding] = []
    findings.extend(check_open_ports(os_name))
    findings.extend(check_dns_config(os_name))
    return findings


def check_open_ports(os_name: str) -> list[Finding]:
    """Detect risky listening TCP/IP ports exposed on the endpoint."""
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


def check_dns_config(os_name: str) -> list[Finding]:
    """Verify DNS resolver configuration is present and non-empty."""
    if os_name not in ("macos", "linux"):
        return []
    resolv = Path("/etc/resolv.conf")
    if not resolv.exists():
        return []
    servers = [
        ln.strip()
        for ln in resolv.read_text(encoding="utf-8", errors="ignore").splitlines()
        if ln.strip().startswith("nameserver")
    ]
    if servers:
        return [
            Finding(
                check_id="NET-002",
                title="DNS Resolver Configured",
                category=Category.AUTHENTICATION,
                severity=Severity.PASS,
                status="PASS",
                description="Endpoint has explicit DNS nameserver entries configured.",
                evidence="; ".join(servers[:3]),
                remediation="Ensure DNS resolvers point to trusted corporate or encrypted DNS.",
                cis_control="CIS 4.1",
                nist_ref="SC-20",
            )
        ]
    return []

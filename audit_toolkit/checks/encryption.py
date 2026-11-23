"""Full-disk encryption audit checks."""

from __future__ import annotations

from audit_toolkit.models import Category, Finding, Severity
from audit_toolkit.runner import command_exists, run_cmd


def check_encryption(os_name: str) -> list[Finding]:
    """Verify full-disk encryption status (FileVault / LUKS / BitLocker)."""
    if os_name == "macos":
        return _check_macos_filevault()
    if os_name == "linux":
        return _check_linux_luks()
    if os_name == "windows":
        return _check_windows_bitlocker()
    return []


def _check_macos_filevault() -> list[Finding]:
    res = run_cmd(["fdesetup", "status"])
    if res.ok and "filevault is on" in res.stdout.lower():
        return [
            Finding(
                check_id="ENC-001",
                title="FileVault Full-Disk Encryption Enabled",
                category=Category.ENCRYPTION,
                severity=Severity.PASS,
                status="PASS",
                description="macOS FileVault is encrypting the startup volume at rest.",
                evidence=res.stdout,
                remediation="No action required.",
                cis_control="CIS 3.6",
                nist_ref="SC-28",
            )
        ]
    return [
        Finding(
            check_id="ENC-001",
            title="FileVault Full-Disk Encryption Disabled",
            category=Category.ENCRYPTION,
            severity=Severity.CRITICAL,
            status="FAIL",
            description="Data at rest on the endpoint is unencrypted, creating high risk on device loss or theft.",
            evidence=res.stdout or res.stderr or "FileVault is Off",
            remediation="Enable FileVault full-disk encryption and escrow the recovery key securely.",
            remediation_cmd="sudo fdesetup enable",
            cis_control="CIS 3.6",
            nist_ref="SC-28",
        )
    ]


def _check_linux_luks() -> list[Finding]:
    if not command_exists("lsblk"):
        return [
            Finding(
                check_id="ENC-001",
                title="Linux Disk Encryption Unverified",
                category=Category.ENCRYPTION,
                severity=Severity.INFO,
                status="WARN",
                description="lsblk command not available to inspect block device encryption.",
                evidence="lsblk not found",
                remediation="Verify LUKS/dm-crypt encryption manually with lsblk -f.",
                cis_control="CIS 3.6",
                nist_ref="SC-28",
            )
        ]

    res = run_cmd(["lsblk", "-o", "NAME,TYPE,FSTYPE"])
    output_lower = res.stdout.lower()
    if res.ok and ("crypt" in output_lower or "crypto_luks" in output_lower):
        return [
            Finding(
                check_id="ENC-001",
                title="LUKS / dm-crypt Disk Encryption Detected",
                category=Category.ENCRYPTION,
                severity=Severity.PASS,
                status="PASS",
                description="Encrypted block device mapping (crypt/LUKS) is active.",
                evidence="LUKS/crypt volume detected in lsblk output",
                remediation="No action required.",
                cis_control="CIS 3.6",
                nist_ref="SC-28",
            )
        ]
    return [
        Finding(
            check_id="ENC-001",
            title="No LUKS / dm-crypt Encrypted Volumes Detected",
            category=Category.ENCRYPTION,
            severity=Severity.CRITICAL,
            status="FAIL",
            description="Block devices do not appear to use LUKS full-disk encryption.",
            evidence=res.stdout or res.stderr or "No crypt volumes found",
            remediation="Enable LUKS full-disk encryption for sensitive endpoints and workstations.",
            cis_control="CIS 3.6",
            nist_ref="SC-28",
        )
    ]


def _check_windows_bitlocker() -> list[Finding]:
    res = run_cmd(["manage-bde", "-status", "C:"])
    if res.ok and "protection on" in res.stdout.lower():
        return [
            Finding(
                check_id="ENC-001",
                title="BitLocker Drive Encryption Enabled",
                category=Category.ENCRYPTION,
                severity=Severity.PASS,
                status="PASS",
                description="BitLocker protection is enabled on system drive C:.",
                evidence="Protection Status: Protection On",
                remediation="No action required.",
                cis_control="CIS 3.6",
                nist_ref="SC-28",
            )
        ]
    return [
        Finding(
            check_id="ENC-001",
            title="BitLocker Drive Encryption Not Active on C:",
            category=Category.ENCRYPTION,
            severity=Severity.CRITICAL,
            status="FAIL",
            description="System drive C: is not protected with BitLocker encryption.",
            evidence=res.stdout or res.stderr or "Protection Off",
            remediation="Enable BitLocker with TPM protector and back up recovery key to AD/Entra ID.",
            remediation_cmd="Enable-BitLocker -MountPoint 'C:' -EncryptionMethod XtsAes256 -TpmProtector",
            cis_control="CIS 3.6",
            nist_ref="SC-28",
        )
    ]

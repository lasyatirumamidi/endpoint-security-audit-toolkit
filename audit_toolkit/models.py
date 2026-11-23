"""Data models for endpoint security audit findings and reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Risk severity levels aligned with security triage workflows."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    PASS = "PASS"
    INFO = "INFO"


class Category(str, Enum):
    """Core endpoint security audit domains."""

    PATCHING = "Patching & Updates"
    FIREWALL = "Firewall Configuration"
    ENCRYPTION = "Disk Encryption"
    PRIVILEGES = "Administrative Privileges"
    AUTHENTICATION = "Authentication & Network"


@dataclass
class Finding:
    """Represents a single security check result and its remediation guidance."""

    check_id: str
    title: str
    category: Category
    severity: Severity
    status: str  # "PASS", "FAIL", or "WARN"
    description: str
    evidence: str
    remediation: str
    remediation_cmd: str = ""
    cis_control: str = ""
    nist_ref: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["category"] = self.category.value
        data["severity"] = self.severity.value
        return data


@dataclass
class AuditReport:
    """Complete endpoint audit snapshot with risk score and findings."""

    scan_id: str
    hostname: str
    os_name: str
    os_version: str
    timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    score: int = 100
    risk_rating: str = "LOW"
    findings: list[Finding] = field(default_factory=list)
    summary: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "scan_id": self.scan_id,
            "hostname": self.hostname,
            "os_name": self.os_name,
            "os_version": self.os_version,
            "timestamp": self.timestamp,
            "score": self.score,
            "risk_rating": self.risk_rating,
            "summary": self.summary,
            "findings": [f.to_dict() for f in self.findings],
        }

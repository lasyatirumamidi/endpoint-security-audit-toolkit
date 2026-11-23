"""JSON report serializer."""

from __future__ import annotations

import json
from audit_toolkit.models import AuditReport


def to_json(report: AuditReport, indent: int = 2) -> str:
    """Serialize an AuditReport to formatted JSON."""
    return json.dumps(report.to_dict(), indent=indent)

"""Self-contained HTML executive security report formatter."""

from __future__ import annotations

import html
from audit_toolkit.models import AuditReport


def to_html(report: AuditReport) -> str:
    """Render a self-contained HTML executive security report."""
    rows = []
    for f in report.findings:
        cmd_html = (
            f"<code>{html.escape(f.remediation_cmd)}</code>"
            if f.remediation_cmd
            else "<span class='muted'>Manual review</span>"
        )
        rows.append(
            f"""
            <tr>
              <td><span class="badge {f.severity.value.lower()}">{html.escape(f.severity.value)}</span></td>
              <td><code>{html.escape(f.check_id)}</code></td>
              <td>{html.escape(f.category.value)}</td>
              <td><strong>{html.escape(f.title)}</strong><br><small>{html.escape(f.description)}</small></td>
              <td><code>{html.escape(f.evidence)}</code></td>
              <td>{html.escape(f.remediation)}<br>{cmd_html}</td>
            </tr>
            """
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>Endpoint Security Audit — {html.escape(report.hostname)}</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #0b1120; color: #e2e8f0; margin: 0; padding: 32px; }}
    .container {{ max-width: 1120px; margin: 0 auto; }}
    .header {{ display: flex; justify-content: space-between; align-items: center; background: #111827; padding: 24px; border-radius: 12px; border: 1px solid #1f2937; margin-bottom: 24px; }}
    .score {{ font-size: 40px; font-weight: 700; color: #38bdf8; }}
    table {{ width: 100%; border-collapse: collapse; background: #111827; border-radius: 12px; overflow: hidden; }}
    th, td {{ padding: 12px 14px; text-align: left; border-bottom: 1px solid #1f2937; vertical-align: top; font-size: 14px; }}
    th {{ background: #1e293b; color: #94a3b8; font-size: 12px; text-transform: uppercase; }}
    code {{ background: #1e293b; padding: 2px 6px; border-radius: 4px; font-size: 12px; color: #7dd3fc; }}
    .badge {{ padding: 3px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; }}
    .critical {{ background: #7f1d1d; color: #fecaca; }}
    .high {{ background: #7c2d12; color: #fed7aa; }}
    .medium {{ background: #78350f; color: #fde68a; }}
    .low {{ background: #1e3a8a; color: #bfdbfe; }}
    .pass {{ background: #14532d; color: #bbf7d0; }}
    .info {{ background: #334155; color: #cbd5e1; }}
    .muted {{ color: #64748b; font-size: 12px; }}
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <div>
        <h1 style="margin:0 0 6px 0;">Endpoint Security Audit Report</h1>
        <div class="muted">Host: {html.escape(report.hostname)} &bull; OS: {html.escape(report.os_name)} {html.escape(report.os_version)} &bull; Scan: {html.escape(report.scan_id)}</div>
      </div>
      <div style="text-align:right;">
        <div class="score">{report.score}/100</div>
        <div class="muted">Risk Rating: {html.escape(report.risk_rating)}</div>
      </div>
    </div>
    <table>
      <thead>
        <tr>
          <th>Severity</th>
          <th>ID</th>
          <th>Category</th>
          <th>Finding</th>
          <th>Evidence</th>
          <th>Remediation</th>
        </tr>
      </thead>
      <tbody>
        {''.join(rows)}
      </tbody>
    </table>
  </div>
</body>
</html>
"""

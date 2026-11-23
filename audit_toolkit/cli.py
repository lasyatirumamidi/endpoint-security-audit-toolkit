"""Command-line interface and local REST API server for the audit toolkit."""

from __future__ import annotations

import argparse
import json
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from audit_toolkit.checks import run_all_checks
from audit_toolkit.compliance import summarize_compliance
from audit_toolkit.diff import compare_scans
from audit_toolkit.integrations import build_jira_payloads
from audit_toolkit.models import AuditReport
from audit_toolkit.reporters import to_html, to_json, to_markdown, to_remediation_script
from audit_toolkit.runner import get_os_info
from audit_toolkit.scoring import score_report
from audit_toolkit.storage import DEFAULT_DB_PATH, AuditStorage


def run_scan(os_override: str | None = None) -> AuditReport:
    """Execute a full endpoint security audit and return a scored AuditReport."""
    os_name, os_version, hostname = get_os_info()
    if os_override:
        os_name = os_override
    report = AuditReport(
        scan_id=str(uuid.uuid4())[:8],
        hostname=hostname,
        os_name=os_name,
        os_version=os_version,
        findings=run_all_checks(os_name),
    )
    return score_report(report)


def _serve_api(host: str, port: int, db_path: Path) -> None:
    storage = AuditStorage(db_path)

    class Handler(BaseHTTPRequestHandler):
        def _send_json(self, code: int, payload: object) -> None:
            body = json.dumps(payload, indent=2).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/api/health":
                self._send_json(200, {"status": "ok"})
            elif self.path == "/api/scans":
                self._send_json(200, {"scans": storage.list_scans()})
            elif self.path == "/api/scans/latest":
                latest = storage.get_latest_scan()
                if not latest:
                    latest = run_scan().to_dict()
                self._send_json(200, latest)
            else:
                self._send_json(404, {"error": "Not found"})

        def do_POST(self) -> None:  # noqa: N802
            if self.path == "/api/scans/run":
                report = run_scan()
                storage.save_report(report)
                self._send_json(201, report.to_dict())
            else:
                self._send_json(404, {"error": "Not found"})

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    server = HTTPServer((host, port), Handler)
    print(f"Endpoint Audit API listening on http://{host}:{port}")
    server.serve_forever()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="endpoint-audit",
        description="Endpoint Security Audit & Hardening Toolkit",
    )
    parser.add_argument(
        "--db",
        type=Path,
        default=DEFAULT_DB_PATH,
        help="Path to SQLite audit history database.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Run an endpoint security audit.")
    scan_p.add_argument("--os", choices=["macos", "linux", "windows"], help="Override OS target.")
    scan_p.add_argument(
        "--format",
        choices=["json", "markdown", "html", "remediate"],
        default="markdown",
        help="Output report format.",
    )
    scan_p.add_argument("--out", type=Path, help="Write report output to a file.")
    scan_p.add_argument("--no-save", action="store_true", help="Do not persist scan to SQLite.")

    hist_p = sub.add_parser("history", help="List past endpoint audit scans from SQLite.")
    hist_p.add_argument("--limit", type=int, default=10)

    jira_p = sub.add_parser("jira-export", help="Generate JIRA REST API issue payloads.")
    jira_p.add_argument("--project", default="SEC", help="JIRA project key.")
    jira_p.add_argument("--out", type=Path, help="Optional file path to write JSON payloads.")

    serve_p = sub.add_parser("serve", help="Start local REST API server for the web dashboard.")
    serve_p.add_argument("--host", default="127.0.0.1")
    serve_p.add_argument("--port", type=int, default=8000)

    comp_p = sub.add_parser("compare", help="Compare two saved scans from SQLite.")
    comp_p.add_argument("baseline_id", help="Baseline scan ID.")
    comp_p.add_argument("current_id", help="Current scan ID.")

    sub.add_parser("compliance", help="Summarize CIS and NIST SP 800-53 compliance.")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        report = run_scan(os_override=args.os)
        if not args.no_save:
            AuditStorage(args.db).save_report(report)

        if args.format == "json":
            output = to_json(report)
        elif args.format == "html":
            output = to_html(report)
        elif args.format == "remediate":
            output = to_remediation_script(report)
        else:
            output = to_markdown(report)

        if args.out:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(output, encoding="utf-8")
            print(f"Report written to {args.out}")
        else:
            print(output)
        return 0

    if args.command == "history":
        scans = AuditStorage(args.db).list_scans(limit=args.limit)
        print(json.dumps(scans, indent=2))
        return 0

    if args.command == "jira-export":
        report = run_scan()
        payloads = build_jira_payloads(report, project_key=args.project)
        output = json.dumps(payloads, indent=2)
        if args.out:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(output, encoding="utf-8")
            print(f"JIRA payloads written to {args.out}")
        else:
            print(output)
        return 0

    if args.command == "serve":
        _serve_api(args.host, args.port, args.db)
        return 0

    if args.command == "compare":
        storage = AuditStorage(args.db)
        base = storage.get_scan(args.baseline_id)
        curr = storage.get_scan(args.current_id)
        if not base or not curr:
            print("One or both scan IDs were not found.")
            return 1
        print(json.dumps(compare_scans(base, curr), indent=2))
        return 0

    if args.command == "compliance":
        report = run_scan()
        print(json.dumps(summarize_compliance(report), indent=2))
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())

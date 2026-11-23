"""SQLite persistence layer for endpoint audit history and posture tracking."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from audit_toolkit.models import AuditReport

DEFAULT_DB_PATH = Path.home() / ".endpoint_audit" / "audit_history.db"


class AuditStorage:
    """Stores and queries endpoint audit reports in SQLite."""

    def __init__(self, db_path: Path | str = DEFAULT_DB_PATH) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    scan_id TEXT PRIMARY KEY,
                    hostname TEXT NOT NULL,
                    os_name TEXT NOT NULL,
                    os_version TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    score INTEGER NOT NULL,
                    risk_rating TEXT NOT NULL,
                    summary_json TEXT NOT NULL,
                    report_json TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_scans_timestamp
                ON scans (timestamp DESC)
                """
            )

    def save_report(self, report: AuditReport) -> None:
        payload = report.to_dict()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO scans (
                    scan_id, hostname, os_name, os_version, timestamp,
                    score, risk_rating, summary_json, report_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report.scan_id,
                    report.hostname,
                    report.os_name,
                    report.os_version,
                    report.timestamp,
                    report.score,
                    report.risk_rating,
                    json.dumps(report.summary),
                    json.dumps(payload),
                ),
            )

    def list_scans(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT scan_id, hostname, os_name, os_version, timestamp,
                       score, risk_rating, summary_json
                FROM scans
                ORDER BY timestamp DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        results: list[dict[str, Any]] = []
        for row in rows:
            results.append(
                {
                    "scan_id": row["scan_id"],
                    "hostname": row["hostname"],
                    "os_name": row["os_name"],
                    "os_version": row["os_version"],
                    "timestamp": row["timestamp"],
                    "score": row["score"],
                    "risk_rating": row["risk_rating"],
                    "summary": json.loads(row["summary_json"]),
                }
            )
        return results

    def get_scan(self, scan_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT report_json FROM scans WHERE scan_id = ?", (scan_id,)
            ).fetchone()
        if not row:
            return None
        return json.loads(row["report_json"])

    def get_latest_scan(self) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT report_json FROM scans ORDER BY timestamp DESC LIMIT 1"
            ).fetchone()
        if not row:
            return None
        return json.loads(row["report_json"])

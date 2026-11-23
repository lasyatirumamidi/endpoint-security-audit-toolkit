"""End-to-end CLI tests."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from audit_toolkit.cli import main


class TestCLI(unittest.TestCase):
    def test_cli_scan_json_and_history(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            db_path = tmp_dir / "test.db"
            out_path = tmp_dir / "report.json"

            rc = main(["--db", str(db_path), "scan", "--format", "json", "--out", str(out_path)])
            self.assertEqual(rc, 0)
            self.assertTrue(out_path.exists())

            data = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertIn("score", data)
            self.assertIn("findings", data)
            self.assertGreater(len(data["findings"]), 0)

            rc_hist = main(["--db", str(db_path), "history"])
            self.assertEqual(rc_hist, 0)


if __name__ == "__main__":
    unittest.main()

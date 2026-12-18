import json
import subprocess
import sys
import unittest
from pathlib import Path
from sentinel_web_audit.engine import analyze


class OfflineReportTest(unittest.TestCase):
    def test_metric_counts_expected_records(self):
        result = analyze({"headers":{"X-Content-Type-Options":"nosniff"}})
        self.assertEqual(result["metrics"]["high_priority_review"], 2)

    def test_cli_report_contains_new_metric(self):
        root = Path(__file__).resolve().parents[1]
        result = subprocess.run([sys.executable, str(root / "app.py"), str(root / "examples/sample.json")],
                                cwd=root, capture_output=True, text=True, check=True)
        self.assertIn("high_priority_review", json.loads(result.stdout)["metrics"])

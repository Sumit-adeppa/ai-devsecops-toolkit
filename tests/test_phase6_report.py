"""Regression tests for Phase 6 aggregate report sanitization."""
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parents[1] / ".github" / "scripts" / "phase6_report.py"
SPEC = importlib.util.spec_from_file_location("phase6_report", MODULE_PATH)
REPORT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REPORT)


class Phase6ReportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def test_zap_summary_keeps_only_aggregate_counts(self):
        source = self.root / "zap.json"
        source.write_text(json.dumps({
            "site": [{
                "name": "https://private.example.test/customer/123",
                "alerts": [
                    {"riskcode": "3", "alert": "Sensitive detail", "url": "https://private.example.test/path"},
                    {"riskcode": "1", "evidence": "secret response"},
                    {"riskcode": "0"},
                ],
            }]
        }), encoding="utf-8")
        result = REPORT.zap_summary(source)
        rendered = json.dumps(result)
        self.assertEqual(result["alerts_total"], 3)
        self.assertEqual(result["alerts_by_risk"]["high"], 1)
        self.assertNotIn("private.example.test", rendered)
        self.assertNotIn("secret response", rendered)
        self.assertTrue(result["details_omitted"])

    def test_junit_summary_discards_failure_text_and_urls(self):
        source = self.root / "junit.xml"
        source.write_text(
            '<testsuites><testsuite tests="2" failures="1" errors="0" skipped="1">'
            '<testcase name="https://private.example.test/path"><failure>token=abc123</failure></testcase>'
            '</testsuite></testsuites>',
            encoding="utf-8",
        )
        result = REPORT.junit_summary(source)
        rendered = json.dumps(result)
        self.assertEqual(result["tests"], 2)
        self.assertEqual(result["failures"], 1)
        self.assertEqual(result["skipped"], 1)
        self.assertNotIn("private.example.test", rendered)
        self.assertNotIn("abc123", rendered)

    def test_rejects_junit_entity_expansion(self):
        source = self.root / "junit.xml"
        source.write_text(
            '<!DOCTYPE foo [<!ENTITY x "bad">]><testsuite tests="1"><testcase>&x;</testcase></testsuite>',
            encoding="utf-8",
        )
        with self.assertRaisesRegex(ValueError, "DTD"):
            REPORT.junit_summary(source)

    def test_rejects_malformed_zap_structure(self):
        source = self.root / "zap.json"
        source.write_text(json.dumps({"site": "not-an-array"}), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "site array"):
            REPORT.zap_summary(source)


if __name__ == "__main__":
    unittest.main()

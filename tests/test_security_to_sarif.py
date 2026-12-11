"""Tests for the Phase 9 sanitized SARIF conversion pipeline."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from security_to_sarif import SCANNERS, build_sarif, main, repository_uri
from security_report import parse_semgrep


def complete_report(findings=None):
    return {
        "schema_version": 1,
        "errors": [],
        "scanners": {scanner: {"status": "available", "findings": 0} for scanner in SCANNERS},
        "findings": findings or [],
    }


def finding(**overrides):
    value = {
        "scanner": "semgrep",
        "rule_id": "python.security.demo",
        "severity": "HIGH",
        "title": "Unsafe operation",
        "message": "An unsafe operation was detected.",
        "path": "src/app.py",
        "line": 17,
        "package": "",
        "advisory": "",
        "exception": None,
    }
    value.update(overrides)
    return value


class RepositoryUriTests(unittest.TestCase):
    def test_normalizes_dot_prefix_and_encodes_spaces(self):
        self.assertEqual(repository_uri("./src/my app.py"), "src/my%20app.py")

    def test_rejects_absolute_and_external_paths(self):
        for path in ("/etc/passwd", "C:/temp/file.py", "https://example.com/a.py"):
            with self.subTest(path=path):
                self.assertIsNone(repository_uri(path))

    def test_normalizes_known_trivy_container_mount_only(self):
        self.assertEqual(repository_uri("/work/src/app.py"), "src/app.py")
        self.assertIsNone(repository_uri("/tmp/src/app.py"))
        self.assertIsNone(repository_uri("/work/../etc/passwd"))
        self.assertIsNone(repository_uri("/work/%2e%2e/etc/passwd"))

    def test_rejects_parent_traversal_and_control_characters(self):
        self.assertIsNone(repository_uri("../outside.py"))
        self.assertIsNone(repository_uri("src/../../outside.py"))
        self.assertIsNone(repository_uri("src/app.py\nsecret"))


class SarifConversionTests(unittest.TestCase):
    def test_creates_sarif_2_1_with_six_distinct_scanner_runs(self):
        sarif, summary = build_sarif(complete_report([finding()]))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"]), 6)
        self.assertEqual(sarif["runs"][0]["automationDetails"]["id"],
                         "ai-devsecops-toolkit/semgrep")
        self.assertEqual(summary["results"], 1)

    def test_leaves_source_fingerprints_for_upload_action_to_derive(self):
        sarif, _ = build_sarif(complete_report([finding()]))
        result = sarif["runs"][0]["results"][0]
        self.assertNotIn("partialFingerprints", result)
        self.assertIn("originalUriBaseIds", sarif["runs"][0])
        self.assertEqual(
            result["locations"][0]["physicalLocation"]["artifactLocation"]["uriBaseId"],
            "%SRCROOT%",
        )

    def test_backslash_paths_are_normalized_to_repository_paths(self):
        self.assertEqual(repository_uri(r"src\\app.py"), "src/app.py")

    def test_maps_severity_and_location(self):
        sarif, _ = build_sarif(complete_report([finding(line=42, severity="CRITICAL")]))
        result = sarif["runs"][0]["results"][0]
        self.assertEqual(result["level"], "error")
        self.assertNotIn("partialFingerprints", result)
        self.assertIn("automationDetails", sarif["runs"][0])
        self.assertIn("originalUriBaseIds", sarif["runs"][0])
        self.assertEqual(
            result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "src/app.py",
        )
        self.assertEqual(
            result["locations"][0]["physicalLocation"]["region"]["startLine"],
            42,
        )

    def test_suppressed_findings_are_not_uploaded(self):
        report = complete_report([
            finding(exception={"reason": "reviewed", "expires_on": "2099-01-01"})
        ])
        sarif, summary = build_sarif(report)
        self.assertEqual(summary["results"], 0)
        self.assertEqual(summary["suppressed_findings_excluded"], 1)
        self.assertEqual(sarif["runs"][0]["results"], [])

    def test_untrusted_fields_and_normalized_messages_are_not_copied(self):
        secret = "fixture-secret-value-must-not-appear"
        sarif, _ = build_sarif(complete_report([
            finding(
                secret=secret,
                match=secret,
                author=secret,
                title=secret,
                message=secret,
            )
        ]))
        serialized = json.dumps(sarif)
        self.assertNotIn(secret, serialized)
        self.assertIn("python.security.demo", serialized)
        self.assertIn("Semgrep reported a finding", serialized)

    def test_semgrep_expanded_message_is_never_serialized(self):
        secret = "ghp_fixture_credential_value_123456789"
        normalized = parse_semgrep({
            "results": [{
                "check_id": "python.security.demo",
                "path": "src/app.py",
                "start": {"line": 23},
                "extra": {
                    "severity": "ERROR",
                    "message": f"Found an unsafe value: {secret}",
                    "metadata": {"cwe": "CWE-798"},
                },
            }]
        })
        sarif, _ = build_sarif(complete_report(normalized))
        serialized = json.dumps(sarif)
        self.assertNotIn(secret, serialized)
        self.assertNotIn("Found an unsafe value", serialized)
        self.assertIn("python.security.demo", serialized)
        self.assertIn("src/app.py", serialized)
        self.assertIn("CWE-798", serialized)

    def test_duplicate_rules_share_one_rule_descriptor(self):
        sarif, _ = build_sarif(complete_report([
            finding(line=10),
            finding(line=11, title="Another occurrence"),
        ]))
        run = sarif["runs"][0]
        self.assertEqual(len(run["tool"]["driver"]["rules"]), 1)
        self.assertEqual(len(run["results"]), 2)
        self.assertTrue(all(item["ruleIndex"] == 0 for item in run["results"]))

    def test_findings_without_safe_paths_fail_closed(self):
        for path in ("", "../outside.py", "/tmp/file.py"):
            with self.subTest(path=path):
                with self.assertRaisesRegex(ValueError, "no safe repository-relative file path"):
                    build_sarif(complete_report([finding(path=path)]))

    def test_incomplete_scanner_report_prevents_sarif_generation(self):
        report = complete_report([finding()])
        report["scanners"]["trivy"]["status"] = "missing"
        with self.assertRaisesRegex(ValueError, "scanner reports are incomplete"):
            build_sarif(report)

    def test_report_errors_prevent_sarif_generation(self):
        report = complete_report([finding()])
        report["errors"] = ["missing scanner reports: trivy"]
        with self.assertRaisesRegex(ValueError, "contains errors"):
            build_sarif(report)

    def test_unknown_scanner_and_severity_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "unsupported scanner"):
            build_sarif(complete_report([finding(scanner="other")]))
        with self.assertRaisesRegex(ValueError, "unsupported severity"):
            build_sarif(complete_report([finding(severity="SEVERE")]))

    def test_clean_scanners_have_empty_runs(self):
        sarif, _ = build_sarif(complete_report())
        self.assertEqual(len(sarif["runs"]), 6)
        self.assertTrue(all(run["results"] == [] for run in sarif["runs"]))


class SarifCliTests(unittest.TestCase):
    def test_cli_writes_valid_sarif(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            input_path = root / "summary.json"
            output_path = root / "out" / "summary.sarif"
            input_path.write_text(json.dumps(complete_report([finding()])), encoding="utf-8")
            old_argv = sys.argv
            try:
                sys.argv = [
                    "security_to_sarif.py",
                    "--input-json", str(input_path),
                    "--output-sarif", str(output_path),
                ]
                self.assertEqual(main(), 0)
            finally:
                sys.argv = old_argv
            data = json.loads(output_path.read_text(encoding="utf-8"))
            self.assertEqual(data["version"], "2.1.0")


if __name__ == "__main__":
    unittest.main()

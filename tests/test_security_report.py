import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from security_report import build_report, markdown_report, severity


class SecurityReportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.inputs = self.root / "raw"
        self.inputs.mkdir()
        self.policy = self.root / "policy.json"
        self.write_policy({"version": 1, "fail_on": "HIGH", "allowlist": []})

    def tearDown(self):
        self.temp.cleanup()

    def write_policy(self, value):
        self.policy.write_text(json.dumps(value), encoding="utf-8")

    def write_report(self, scanner, value):
        (self.inputs / f"{scanner}.json").write_text(json.dumps(value), encoding="utf-8")

    def test_semgrep_error_maps_to_high_and_blocks(self):
        self.write_report("semgrep", {"results": [{
            "check_id": "python.security.example",
            "path": "app.py",
            "start": {"line": 12},
            "extra": {"severity": "ERROR", "message": "Unsafe operation"}
        }]})
        report, status = build_report(self.inputs, self.policy, False)
        self.assertEqual(status, 1)
        self.assertEqual(report["summary"]["blocking_findings"], 1)
        self.assertEqual(report["findings"][0]["severity"], "HIGH")

    def test_gitleaks_secret_values_are_never_copied(self):
        self.write_report("gitleaks", [{
            "RuleID": "generic-api-key", "Description": "Generic API key",
            "File": "config.env", "StartLine": 4,
            "Secret": "do-not-copy-this", "Match": "do-not-copy-this"
        }])
        report, _ = build_report(self.inputs, self.policy, False)
        self.assertNotIn("do-not-copy-this", json.dumps(report))
        self.assertEqual(report["findings"][0]["severity"], "HIGH")

    def test_exact_exception_suppresses_only_exact_matching_finding(self):
        self.write_policy({"version": 1, "fail_on": "HIGH", "allowlist": [{
            "scanner": "gitleaks", "rule_id": "generic-api-key", "path": "config.env",
            "reason": "Reviewed false positive in a non-secret fixture",
            "expires_on": "2099-12-31"
        }]})
        self.write_report("gitleaks", [
            {"RuleID": "generic-api-key", "Description": "Fixture", "File": "config.env"},
            {"RuleID": "generic-api-key", "Description": "Other path", "File": "other.env"}
        ])
        report, status = build_report(self.inputs, self.policy, False)
        self.assertEqual(status, 1)
        self.assertEqual(report["summary"]["suppressed_findings"], 1)
        self.assertEqual(report["summary"]["blocking_findings"], 1)

    def test_expired_exception_fails_policy(self):
        self.write_policy({"version": 1, "fail_on": "HIGH", "allowlist": [{
            "scanner": "semgrep", "rule_id": "x", "path": "a.py",
            "reason": "Old exception", "expires_on": "2000-01-01"
        }]})
        report, status = build_report(self.inputs, self.policy, False)
        self.assertEqual(status, 2)
        self.assertTrue(any("expired" in error for error in report["errors"]))

    def test_wildcard_exception_is_rejected(self):
        self.write_policy({"version": 1, "fail_on": "HIGH", "allowlist": [{
            "scanner": "semgrep", "rule_id": "*", "path": "a.py",
            "reason": "Too broad", "expires_on": "2099-12-31"
        }]})
        report, status = build_report(self.inputs, self.policy, False)
        self.assertEqual(status, 2)
        self.assertTrue(any("exact" in error for error in report["errors"]))

    def test_osv_cvss_vector_defaults_to_high_for_triage(self):
        self.write_report("osv", {"results": [{
            "source": {"path": "requirements.txt"},
            "packages": [{"package": {"name": "demo", "version": "1.0"},
                          "vulnerabilities": [{"id": "GHSA-example", "severity": [
                              {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
                          ]}]}]
        }]})
        report, status = build_report(self.inputs, self.policy, False)
        self.assertEqual(status, 1)
        self.assertEqual(report["findings"][0]["severity"], "HIGH")

    def test_zizmor_current_json_schema_is_parsed(self):
        self.write_report("zizmor", [{
            "ident": "template-injection", "desc": "Untrusted expression",
            "url": "https://docs.zizmor.sh/audits/#template-injection",
            "determinations": {"severity": "High"},
            "locations": [{
                "symbolic": {"key": {"Local": {"verbatim_path": "./.github/workflows/ci.yml"}}},
                "concrete": {"location": {"start_point": {"row": 5, "column": 2}}}
            }]
        }])
        report, status = build_report(self.inputs, self.policy, False)
        self.assertEqual(status, 1)
        finding = report["findings"][0]
        self.assertEqual(finding["severity"], "HIGH")
        self.assertEqual(finding["path"], ".github/workflows/ci.yml")
        self.assertEqual(finding["line"], 6)

    def test_trivy_secret_metadata_is_parsed_without_secret_match(self):
        self.write_report("trivy", {"Results": [{
            "Target": "config.env",
            "Secrets": [{"RuleID": "generic-secret", "Category": "Generic",
                         "Severity": "CRITICAL", "Title": "Secret detected",
                         "Match": "sensitive-value"}]
        }]})
        report, status = build_report(self.inputs, self.policy, False)
        self.assertEqual(status, 1)
        self.assertNotIn("sensitive-value", json.dumps(report))
        self.assertEqual(report["findings"][0]["severity"], "CRITICAL")

    def test_missing_reports_fail_when_required(self):
        report, status = build_report(self.inputs, self.policy, True)
        self.assertEqual(status, 2)
        self.assertTrue(any("missing scanner reports" in item for item in report["errors"]))

    def test_markdown_summary_contains_scanner_and_severity_sections(self):
        report, _ = build_report(self.inputs, self.policy, False)
        rendered = markdown_report(report)
        self.assertIn("## Severity summary", rendered)
        self.assertIn("## Scanner status", rendered)

    def test_malformed_scanner_report_fails_closed(self):
        cases = {
            "semgrep": {},
            "gitleaks": {"unexpected": []},
            "osv": {},
            "trivy": {},
            "checkov": {"unexpected": []},
            "zizmor": {"unexpected": []},
        }
        for scanner, payload in cases.items():
            with self.subTest(scanner=scanner):
                self.write_report(scanner, payload)
                report, status = build_report(self.inputs, self.policy, False)
                self.assertEqual(status, 2)
                self.assertTrue(any(f"invalid scanner reports: {scanner}" in error
                                    for error in report["errors"]))
                (self.inputs / f"{scanner}.json").unlink()

    def test_unknown_severity_defaults_to_high(self):
        self.assertEqual(severity("UNRECOGNIZED"), "HIGH")
        self.assertEqual(severity(None), "HIGH")

    def test_trivy_metadata_only_report_is_valid_empty_scan(self):
        self.write_report("trivy", {
            "SchemaVersion": 2,
            "Trivy": {"Version": "0.77.0"},
            "ReportID": "test-report-id",
            "ArtifactType": "repository",
            "ArtifactName": "/work",
            "Metadata": {"RepoURL": "https://github.com/example/repo", "Commit": "0" * 40},
        })
        report, status = build_report(self.inputs, self.policy, False)
        self.assertEqual(status, 0)
        self.assertEqual(report["scanners"]["trivy"]["status"], "available")
        self.assertEqual(report["summary"]["blocking_findings"], 0)

    def test_checkov_list_schema_is_parsed(self):
        self.write_report("checkov", [{
            "results": {"failed_checks": [{
                "check_id": "CKV_TEST_1",
                "check_name": "Test finding",
                "file_path": "infra/main.tf",
                "severity": "HIGH",
            }]}
        }])
        report, status = build_report(self.inputs, self.policy, False)
        self.assertEqual(status, 1)
        self.assertEqual(report["summary"]["blocking_findings"], 1)
        self.assertEqual(report["findings"][0]["rule_id"], "CKV_TEST_1")


if __name__ == "__main__":
    unittest.main()

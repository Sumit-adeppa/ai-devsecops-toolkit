"""Unit tests for local-only advisory AI security findings triage."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from urllib.error import HTTPError

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import ai_security_triage as triage


def finding(**overrides):
    item = {
        "scanner": "semgrep",
        "rule_id": "python.security.demo",
        "severity": "HIGH",
        "title": "Unsafe operation",
        "message": "An unsafe operation was detected.",
        "path": "src/app.py",
        "line": 14,
        "package": "",
        "advisory": "",
        "exception": None,
    }
    item.update(overrides)
    return item


def source_report(findings=None, active=None, errors=None, statuses=None):
    entries = findings if findings is not None else [finding()]
    active_count = sum(1 for item in entries if item.get("exception") is None)
    counts = {name: sum(1 for item in entries if item.get("scanner") == name) for name in triage.SCANNERS}
    scanner_status = statuses or {
        name: {"status": "available", "findings": counts[name]} for name in triage.SCANNERS
    }
    return {
        "schema_version": 1,
        "generated_at": "2026-12-11T00:00:00+00:00",
        "policy": {"fail_on": "HIGH", "exceptions_active": 0},
        "scanners": scanner_status,
        "summary": {
            "total_findings": len(entries),
            "active_findings": active_count if active is None else active,
            "suppressed_findings": len(entries) - active_count,
            "blocking_findings": active_count,
            "by_severity": {
            level: sum(1 for item in entries if item.get("severity") == level)
            for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
        },
        },
        "errors": [] if errors is None else errors,
        "findings": entries,
    }


def model_entry(finding_id, **overrides):
    item = {
        "finding_id": finding_id,
        "suggested_priority": "P1",
        "confidence": "medium",
        "rationale": "The normalized scanner metadata indicates a potentially significant issue.",
        "remediation": "Review the affected code path and apply the scanner-specific secure coding guidance.",
        "validation": "Run the relevant unit tests and rerun the applicable security scanner.",
        "needs_human_context": True,
    }
    item.update(overrides)
    return item


class InputValidationTests(unittest.TestCase):
    def test_accepts_numeric_loopback_urls(self):
        self.assertEqual(
            triage.validate_ollama_url("http://127.0.0.1:11434/"),
            "http://127.0.0.1:11434",
        )
        self.assertEqual(
            triage.validate_ollama_url("http://[::1]:11434"),
            "http://[::1]:11434",
        )

    def test_rejects_external_and_proxy_urls(self):
        values = (
            "https://127.0.0.1:11434",
            "http://localhost:11434",
            "http://example.com:11434",
            "http://192.168.1.5:11434",
            "http://user:pass@127.0.0.1:11434",
            "http://127.0.0.1:11434/api",
            "http://127.0.0.1:11434?next=external",
            "http://127.0.0.1:99999",
        )
        for value in values:
            with self.subTest(value=value), self.assertRaises(triage.TriageError):
                triage.validate_ollama_url(value)

    def test_model_name_is_validated(self):
        self.assertEqual(triage.validate_model("qwen2.5-coder:7b"), "qwen2.5-coder:7b")
        with self.assertRaises(triage.TriageError):
            triage.validate_model("model name; execute")


class SourceReportTests(unittest.TestCase):
    def write_summary(self, path, data):
        path.write_text(json.dumps(data), encoding="utf-8")

    def test_rejects_incomplete_scanner_set(self):
        statuses = source_report()["scanners"]
        statuses["trivy"]["status"] = "missing"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "summary.json"
            self.write_summary(path, source_report(statuses=statuses))
            with self.assertRaisesRegex(triage.TriageError, "trivy"):
                triage.load_summary(path)

    def test_rejects_report_errors_and_wrong_schema(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "summary.json"
            self.write_summary(path, source_report(errors=["scanner failed"]))
            with self.assertRaisesRegex(triage.TriageError, "contains errors"):
                triage.load_summary(path)
            path.write_text(json.dumps({"schema_version": 2}), encoding="utf-8")
            with self.assertRaisesRegex(triage.TriageError, "schema_version 1"):
                triage.load_summary(path)

    def test_rejects_duplicate_json_object_keys(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "summary.json"
            path.write_text('{"schema_version":1,"schema_version":2}', encoding="utf-8")
            with self.assertRaisesRegex(triage.TriageError, "duplicate keys"):
                triage.load_summary(path)

    def test_rejects_mismatched_severity_counts(self):
        data = source_report()
        data["summary"]["by_severity"]["LOW"] = 1
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "summary.json"
            self.write_summary(path, data)
            with self.assertRaisesRegex(triage.TriageError, "Severity counts"):
                triage.load_summary(path)

    def test_active_count_must_match_findings_list(self):
        data = source_report(active=4)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "summary.json"
            self.write_summary(path, data)
            with self.assertRaisesRegex(triage.TriageError, "does not match"):
                triage.load_summary(path)

    def test_suppressed_findings_are_not_sent_for_triage(self):
        data = source_report([
            finding(),
            finding(exception={"reason": "approved exception", "expires_on": "2099-01-01"}),
        ])
        prepared, groups, _ = triage.prepare_findings(data, 60)
        self.assertEqual(len(prepared), 1)
        self.assertEqual(groups, [])

    def test_rejects_parent_traversal_and_absolute_paths(self):
        for value in ("../secret.txt", "src/../../secret.txt", "/etc/passwd", "C:\\temp\\file"):
            with self.subTest(value=value), self.assertRaises(triage.TriageError):
                triage.validate_path(value)

    def test_redacts_common_credentials(self):
        redacted, count = triage.redact_text("apiKey='sample-secret-value' and Bearer abcDEF123456abcDEF123456")
        self.assertGreaterEqual(count, 2)
        self.assertNotIn("sample-secret-value", redacted)
        self.assertNotIn("abcDEF123456", redacted)

    def test_exact_duplicates_are_grouped_but_near_duplicates_are_not(self):
        prepared, groups, _ = triage.prepare_findings(
            source_report([finding(), finding()]), 60
        )
        self.assertEqual(len(prepared), 2)
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0]["count"], 2)
        self.assertEqual(len(set(groups[0]["finding_ids"])), 2)
        _, different, _ = triage.prepare_findings(
            source_report([finding(), finding(message="Different evidence")]), 60
        )
        self.assertEqual(different, [])

    def test_refuses_to_truncate_large_finding_sets(self):
        data = source_report([finding() for _ in range(3)])
        with self.assertRaisesRegex(triage.TriageError, "No findings were truncated"):
            triage.prepare_findings(data, 2)

    def test_prompt_contains_redacted_data_not_original_secret(self):
        item = finding(message="token='sensitive-fixture-value'")
        prepared, groups, _ = triage.prepare_findings(source_report([item]), 60)
        prompt = triage.build_prompt(prepared, groups)
        self.assertNotIn("sensitive-fixture-value", prompt)
        self.assertIn("[REDACTED]", prompt)


class ModelResponseTests(unittest.TestCase):
    def setUp(self):
        self.findings, _, _ = triage.prepare_findings(source_report(), 60)
        self.good = {
            "overall_summary": "Review the reported issue in its application context.",
            "triage": [model_entry(self.findings[0]["finding_id"])],
        }

    def test_accepts_exact_finding_ids_and_expected_schema(self):
        result, _ = triage.validate_ai_response(json.dumps(self.good), self.findings)
        self.assertEqual(result["triage"][0]["finding_id"], self.findings[0]["finding_id"])

    def test_rejects_unknown_id_and_duplicate_id(self):
        data = json.loads(json.dumps(self.good))
        data["triage"][0]["finding_id"] = "F-unknown"
        with self.assertRaisesRegex(triage.TriageError, "unknown"):
            triage.validate_ai_response(json.dumps(data), self.findings)

        two, _, _ = triage.prepare_findings(source_report([finding(), finding()]), 60)
        duplicate = {
            "overall_summary": "summary",
            "triage": [model_entry(two[0]["finding_id"]), model_entry(two[0]["finding_id"])],
        }
        with self.assertRaisesRegex(triage.TriageError, "duplicate"):
            triage.validate_ai_response(json.dumps(duplicate), two)

    def test_rejects_missing_entries_and_extra_fields(self):
        with self.assertRaisesRegex(triage.TriageError, "exactly one"):
            triage.validate_ai_response('{"overall_summary":"summary","triage":[]}', self.findings)
        data = json.loads(json.dumps(self.good))
        data["triage"][0]["apply_patch"] = True
        with self.assertRaisesRegex(triage.TriageError, "required schema"):
            triage.validate_ai_response(json.dumps(data), self.findings)

    def test_rejects_invalid_priority_and_confidence(self):
        for key, value in (("suggested_priority", "BLOCKER"), ("confidence", "certain")):
            data = json.loads(json.dumps(self.good))
            data["triage"][0][key] = value
            with self.subTest(key=key), self.assertRaises(triage.TriageError):
                triage.validate_ai_response(json.dumps(data), self.findings)

    def test_rejects_non_json_output(self):
        with self.assertRaisesRegex(triage.TriageError, "must be JSON"):
            triage.validate_ai_response("Here is my analysis", self.findings)

    def test_redacts_model_response_before_report(self):
        data = json.loads(json.dumps(self.good))
        data["triage"][0]["remediation"] = "rotate apiKey='secret-value-fixture'"
        result, _ = triage.validate_ai_response(json.dumps(data), self.findings)
        self.assertNotIn("secret-value-fixture", json.dumps(result))
        self.assertIn("[REDACTED]", result["triage"][0]["remediation"])


class OllamaTransportTests(unittest.TestCase):
    @patch.object(triage, "build_opener")
    def test_posts_json_to_loopback_without_proxy_or_redirect(self, build_opener):
        class FakeResponse:
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False
            def read(self, limit):
                return json.dumps({"message": {"content": '{"ok":true}'}}).encode()

        opener = SimpleNamespace(open=unittest.mock.Mock(return_value=FakeResponse()))
        build_opener.return_value = opener
        self.assertEqual(triage.call_ollama('{"findings":[]}', timeout=30), '{"ok":true}')
        request = opener.open.call_args.args[0]
        body = json.loads(request.data.decode())
        self.assertEqual(request.full_url, triage.DEFAULT_OLLAMA_URL + "/api/chat")
        self.assertEqual(body["format"], "json")
        self.assertFalse(body["stream"])
        handlers = build_opener.call_args.args
        self.assertTrue(any(isinstance(item, triage.ProxyHandler) for item in handlers))
        self.assertTrue(any(isinstance(item, triage.NoRedirectHandler) for item in handlers))

    @patch.object(triage, "build_opener")
    def test_external_endpoint_rejected_before_network_call(self, build_opener):
        with self.assertRaises(triage.TriageError):
            triage.call_ollama("prompt", base_url="http://example.com:11434")
        build_opener.assert_not_called()

    @patch.object(triage, "build_opener")
    def test_redirect_response_is_rejected(self, build_opener):
        opener = SimpleNamespace(open=unittest.mock.Mock(
            side_effect=HTTPError("http://127.0.0.1:11434/api/chat", 302, "redirect", {}, None)
        ))
        build_opener.return_value = opener
        with self.assertRaisesRegex(triage.TriageError, "HTTP 302"):
            triage.call_ollama("prompt")

    @patch.object(triage, "build_opener")
    def test_oversized_response_is_rejected(self, build_opener):
        class FakeResponse:
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False
            def read(self, limit):
                return b"x" * limit

        build_opener.return_value = SimpleNamespace(
            open=unittest.mock.Mock(return_value=FakeResponse())
        )
        with self.assertRaisesRegex(triage.TriageError, "size limit"):
            triage.call_ollama("prompt")


class OutputTests(unittest.TestCase):
    def test_markdown_escapes_untrusted_model_markup(self):
        data = source_report()
        findings, groups, _ = triage.prepare_findings(data, 60)
        content = {
            "overall_summary": "<img src=x onerror=alert(1)>",
            "triage": [model_entry(findings[0]["finding_id"], rationale="[link](javascript:alert(1)) | unsafe")],
        }
        validated, _ = triage.validate_ai_response(json.dumps(content), findings)
        report = triage.build_report(data, findings, groups, validated, "test-model", 0)
        rendered = triage.markdown_report(report)
        self.assertIn("&lt;img", rendered)
        self.assertIn("\\|", rendered)

    def test_output_paths_cannot_alias_source_report(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "security-summary.json"
            source.write_text('{"source":"authoritative"}', encoding="utf-8")
            json_alias = root / "reports" / ".." / "security-summary.json"
            markdown_alias = source
            markdown_output = root / "triage.md"

            with self.assertRaisesRegex(triage.TriageError, "must not overwrite"):
                triage.validate_output_paths(source, json_alias, markdown_output)
            with self.assertRaisesRegex(triage.TriageError, "must not overwrite"):
                triage.validate_output_paths(source, root / "triage.json", markdown_alias)
            with self.assertRaisesRegex(triage.TriageError, "must not overwrite"):
                triage.write_outputs(
                    json_alias, markdown_output, '{"triage":true}', "# triage",
                    True, source_path=source,
                )

            self.assertEqual(source.read_text(encoding="utf-8"), '{"source":"authoritative"}')
            self.assertFalse(markdown_output.exists())

    def test_main_rejects_input_output_alias_before_read_or_inference(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "security-summary.json"
            markdown = Path(directory) / "triage.md"
            original = '{"authoritative":"phase-4-report"}'
            source.write_text(original, encoding="utf-8")

            with patch.object(triage, "load_summary") as load_summary, patch.object(
                triage, "call_ollama"
            ) as call_ollama:
                result = triage.main([
                    "--input-json", str(source),
                    "--output-json", str(Path(directory) / "reports" / ".." / "security-summary.json"),
                    "--output-markdown", str(markdown),
                    "--overwrite",
                ])

            self.assertEqual(result, 2)
            load_summary.assert_not_called()
            call_ollama.assert_not_called()
            self.assertEqual(source.read_text(encoding="utf-8"), original)
            self.assertFalse(markdown.exists())

    def test_output_writer_preserves_existing_files_without_overwrite(self):
        with tempfile.TemporaryDirectory() as directory:
            json_path = Path(directory) / "report.json"
            md_path = Path(directory) / "report.md"
            json_path.write_text("existing", encoding="utf-8")
            with self.assertRaisesRegex(triage.TriageError, "already exists"):
                triage.write_outputs(json_path, md_path, "{}", "# report", False)
            self.assertEqual(json_path.read_text(encoding="utf-8"), "existing")
            self.assertFalse(md_path.exists())

    def test_output_writer_creates_both_outputs(self):
        with tempfile.TemporaryDirectory() as directory:
            json_path = Path(directory) / "report.json"
            md_path = Path(directory) / "report.md"
            triage.write_outputs(json_path, md_path, "{}", "# report", False)
            self.assertEqual(json_path.read_text(encoding="utf-8"), "{}")
            self.assertEqual(md_path.read_text(encoding="utf-8"), "# report")


if __name__ == "__main__":
    unittest.main()

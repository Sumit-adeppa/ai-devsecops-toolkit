"""Unit tests for the local, advisory Ollama PR review runner."""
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
import local_ai_pr_review as review


class InputValidationTests(unittest.TestCase):
    def test_accepts_repository_slug_and_model(self):
        self.assertEqual(review.validate_repository("owner/repo-name"), "owner/repo-name")
        self.assertEqual(review.validate_model("qwen2.5-coder:7b"), "qwen2.5-coder:7b")

    def test_rejects_repository_urls_and_shell_fragments(self):
        for value in (
            "https://github.com/owner/repo",
            "../owner/repo",
            "owner/repo;echo-bad",
            "owner",
        ):
            with self.subTest(value=value):
                with self.assertRaises(review.ReviewError):
                    review.validate_repository(value)

    def test_only_numeric_loopback_http_ollama_endpoints_are_accepted(self):
        self.assertEqual(
            review.validate_ollama_url("http://127.0.0.1:11434/"),
            "http://127.0.0.1:11434",
        )
        self.assertEqual(
            review.validate_ollama_url("http://[::1]:11434"),
            "http://[::1]:11434",
        )
        for value in (
            "https://127.0.0.1:11434",
            "http://localhost:11434",
            "http://example.com:11434",
            "http://192.168.1.10:11434",
            "http://user:pass@127.0.0.1:11434",
            "http://127.0.0.1:11434/api",
            "http://127.0.0.1:11434?redirect=1",
        ):
            with self.subTest(value=value):
                with self.assertRaises(review.ReviewError):
                    review.validate_ollama_url(value)


class SecretRedactionTests(unittest.TestCase):
    def test_redacts_common_secret_formats_before_inference(self):
        password_value = "sample-" + "password-" + "value"
        aws_label = "AWS_SECRET_" + "ACCESS_KEY"
        aws_value = "aws-secret-" + "fixture-" + "value"
        api_value = "camel-case-" + "secret-" + "fixture"
        bearer_value = ("abcDEF123456" * 3)
        github_token = "".join(chr(code) for code in (103, 104, 112, 95)) + ("abCD012345" * 3)
        aws_access_key = "".join(chr(code) for code in (65, 75, 73, 65)) + "1234567890ABCDEF"
        url_password = "supersecret" + "password"
        source = "\n".join([
            f'password = "{password_value}"',
            aws_label + "=" + aws_value,
            "apiKey: '" + api_value + "'",
            "Authorization: " + "Bearer " + bearer_value,
            github_token,
            aws_access_key,
            "https://user:" + url_password + "@example.test/path",
        ])
        redacted, count = review.redact_secrets(source)
        self.assertGreaterEqual(count, 7)
        for secret in (
            password_value,
            aws_value,
            api_value,
            bearer_value,
            github_token,
            aws_access_key,
            url_password,
        ):
            self.assertNotIn(secret, redacted)
        self.assertIn("[REDACTED]", redacted)

    def test_redacts_multiline_private_key_block(self):
        source = (
            "before\n-----BEGIN PRIVATE KEY-----\n"
            "private-material-fixture\n-----END PRIVATE KEY-----\nafter"
        )
        redacted, count = review.redact_secrets(source)
        self.assertEqual(count, 1)
        self.assertNotIn("private-material-fixture", redacted)
        self.assertIn("before", redacted)
        self.assertIn("after", redacted)

    def test_rejects_non_text_diff(self):
        with self.assertRaises(review.ReviewError):
            review.redact_secrets(b"not text")


class GitHubDiffTests(unittest.TestCase):
    @patch.object(review.subprocess, "run")
    def test_uses_read_only_gh_pr_diff_command(self, run):
        run.return_value = SimpleNamespace(
            returncode=0,
            stdout="diff --git a/a.py b/a.py\n",
            stderr="",
        )
        result = review.fetch_pr_diff("owner/repo", 17)
        self.assertIn("diff --git", result)
        args, kwargs = run.call_args
        command = args[0]
        self.assertEqual(command[:3], ["gh", "pr", "diff"])
        self.assertIn("--patch", command)
        self.assertIn("--repo", command)
        self.assertIn("--color", command)
        self.assertNotIn("--write", command)
        self.assertTrue(kwargs["capture_output"])
        self.assertTrue(kwargs["text"])
        self.assertNotIn("shell", kwargs)

    @patch.object(review.subprocess, "run")
    def test_rejects_oversized_diff_before_model_request(self, run):
        run.return_value = SimpleNamespace(returncode=0, stdout="x" * 2048, stderr="")
        with self.assertRaisesRegex(review.ReviewError, "configured limit"):
            review.fetch_pr_diff("owner/repo", 1, max_diff_bytes=1024)

    @patch.object(review.subprocess, "run")
    def test_does_not_echo_stderr_from_github_cli(self, run):
        run.return_value = SimpleNamespace(
            returncode=1,
            stdout="",
            stderr="sensitive-auth-diagnostic-fixture",
        )
        with self.assertRaisesRegex(review.ReviewError, "could not read") as raised:
            review.fetch_pr_diff("owner/repo", 1)
        self.assertNotIn("sensitive-auth-diagnostic-fixture", str(raised.exception))

    @patch.object(review.subprocess, "run", side_effect=FileNotFoundError)
    def test_reports_missing_github_cli(self, run):
        with self.assertRaisesRegex(review.ReviewError, "was not found"):
            review.fetch_pr_diff("owner/repo", 1)

    @patch.object(review.subprocess, "run")
    def test_rejects_empty_diff(self, run):
        run.return_value = SimpleNamespace(returncode=0, stdout=" \n", stderr="")
        with self.assertRaisesRegex(review.ReviewError, "empty"):
            review.fetch_pr_diff("owner/repo", 1)


class OllamaTests(unittest.TestCase):
    @patch.object(review, "build_opener")
    def test_posts_redacted_diff_to_loopback_api_without_proxy_or_streaming(self, build_opener):
        class FakeResponse:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self, limit):
                self.limit = limit
                return json.dumps({"message": {"content": "## Findings\nNo findings."}}).encode()

        response = FakeResponse()
        opener = SimpleNamespace(open=unittest.mock.Mock(return_value=response))
        build_opener.return_value = opener

        text = review.call_ollama(
            "diff --git a/a.py b/a.py",
            "owner/repo",
            12,
        )
        self.assertIn("No findings", text)
        request = opener.open.call_args.args[0]
        self.assertEqual(request.full_url, "http://127.0.0.1:11434/api/chat")
        body = json.loads(request.data.decode("utf-8"))
        self.assertEqual(body["stream"], False)
        self.assertEqual(body["model"], review.DEFAULT_MODEL)
        self.assertEqual(body["messages"][0]["role"], "system")
        self.assertEqual(body["messages"][1]["role"], "user")
        self.assertIn("untrusted", body["messages"][0]["content"])
        self.assertEqual(opener.open.call_args.kwargs["timeout"], 300)
        build_opener.assert_called_once()
        handlers = build_opener.call_args.args
        self.assertTrue(any(isinstance(item, review.ProxyHandler) for item in handlers))
        self.assertTrue(any(isinstance(item, review.NoRedirectHandler) for item in handlers))

    @patch.object(review, "build_opener")
    def test_rejects_external_endpoint_before_network_call(self, build_opener):
        with self.assertRaises(review.ReviewError):
            review.call_ollama(
                "diff",
                "owner/repo",
                1,
                base_url="http://example.com:11434",
            )
        build_opener.assert_not_called()

    @patch.object(review, "build_opener")
    def test_rejects_invalid_ollama_response(self, build_opener):
        class FakeResponse:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self, limit):
                return b'{"model":"x"}'

        build_opener.return_value = SimpleNamespace(
            open=unittest.mock.Mock(return_value=FakeResponse())
        )
        with self.assertRaisesRegex(review.ReviewError, "did not contain review text"):
            review.call_ollama("diff", "owner/repo", 1)

    @patch.object(review, "build_opener")
    def test_rejects_oversized_ollama_response(self, build_opener):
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
        with self.assertRaisesRegex(review.ReviewError, "response limit"):
            review.call_ollama("diff", "owner/repo", 1)

    @patch.object(review, "build_opener")
    def test_rejects_redirect_response(self, build_opener):
        opener = SimpleNamespace(
            open=unittest.mock.Mock(
                side_effect=HTTPError("http://127.0.0.1:11434/api/chat", 302, "redirect", {}, None)
            )
        )
        build_opener.return_value = opener
        with self.assertRaisesRegex(review.ReviewError, "HTTP 302"):
            review.call_ollama("diff", "owner/repo", 1)


class ReportTests(unittest.TestCase):
    def test_report_is_advisory_and_redacts_model_output(self):
        secret = "".join(chr(code) for code in (103, 104, 112, 95)) + ("abCD012345" * 3)
        report = review.format_report(
            "owner/repo",
            5,
            "qwen2.5-coder:7b",
            "redacted diff",
            2,
            f"Model accidentally repeated {secret}",
        )
        self.assertIn("Advisory only", report)
        self.assertIn("values redacted from the diff and model output", report)
        self.assertIn("[REDACTED]", report)
        self.assertNotIn(secret, report)
        self.assertIn("Automatic comments", report)

    def test_does_not_overwrite_existing_report_without_explicit_flag(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "review.md"
            path.write_text("existing", encoding="utf-8")
            with self.assertRaisesRegex(review.ReviewError, "already exists"):
                review.write_report(path, "new")
            self.assertEqual(path.read_text(encoding="utf-8"), "existing")

    def test_can_overwrite_only_when_explicitly_requested(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "review.md"
            path.write_text("existing", encoding="utf-8")
            review.write_report(path, "new", overwrite=True)
            self.assertEqual(path.read_text(encoding="utf-8"), "new")


if __name__ == "__main__":
    unittest.main()

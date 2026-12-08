"""Regression tests for Phase 6 authorization and input validation."""
import importlib.util
import json
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parents[1] / ".github" / "scripts" / "phase6_validation.py"
SPEC = importlib.util.spec_from_file_location("phase6_validation", MODULE_PATH)
VALIDATION = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = VALIDATION
SPEC.loader.exec_module(VALIDATION)


class Phase6ValidationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        (self.root / "api").mkdir()
        self.allowlist = self.root / "allowed-targets.txt"
        self.allowlist.write_text("https://staging.example.test\n", encoding="utf-8")
        self.now = datetime(2026, 12, 8, 10, 30, tzinfo=timezone.utc)
        self.scope = {
            "target": "https://staging.example.test",
            "approved_scope": "Approved public catalog read endpoints only.",
            "approved_api_paths": '["/api/v1/books", "/api/v1/books/{bookId}"]',
            "authorization_confirmed": "true",
            "approval_record": json.dumps({"reference": "APPROVAL-SEC-2026-001", "approved_by": "System owner"}),
            "environment": "staging",
            "window_start": "2026-12-08T10:00:00Z",
            "window_end": "2026-12-08T11:00:00Z",
            "operational_controls": json.dumps({
                "owner_contact": "owner@example.test",
                "stop_conditions": "Stop if service errors or latency materially increase.",
            }),
        }

    def tearDown(self):
        self.temp.cleanup()

    def test_normalizes_case_and_default_https_port(self):
        self.assertEqual(
            VALIDATION.normalize_origin("HTTPS://STAGING.EXAMPLE.TEST:443/"),
            "https://staging.example.test",
        )

    def test_rejects_path_query_fragment_credentials_and_bad_ports(self):
        values = (
            "https://staging.example.test/api",
            "https://staging.example.test?x=1",
            "https://staging.example.test/#frag",
            "https://user:pass@staging.example.test",
            "ftp://staging.example.test",
            "https://staging.example.test:invalid",
        )
        for value in values:
            with self.subTest(value=value), self.assertRaises(ValueError):
                VALIDATION.normalize_origin(value)

    def test_exact_allowlist_rejects_lookalike_host(self):
        payload = dict(self.scope, target="https://staging.example.test.attacker.invalid")
        with self.assertRaisesRegex(ValueError, "exact match"):
            VALIDATION.validate_scope(payload, self.allowlist, self.now)

    def test_rejects_invalid_allowlist_entry(self):
        self.allowlist.write_text("https://staging.example.test/api\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "Invalid allowlist"):
            VALIDATION.load_allowed_origins(self.allowlist)

    def test_accepts_complete_approved_scope_in_active_window(self):
        result = VALIDATION.validate_scope(self.scope, self.allowlist, self.now)
        self.assertEqual(result.target, "https://staging.example.test")
        self.assertEqual(result.environment, "staging")

    def test_rejects_missing_authorization_fields(self):
        with self.assertRaisesRegex(ValueError, "Missing required"):
            VALIDATION.validate_scope({"target": self.scope["target"]}, self.allowlist, self.now)

    def test_rejects_unconfirmed_authorization(self):
        payload = dict(self.scope, authorization_confirmed="false")
        with self.assertRaisesRegex(ValueError, "confirmation"):
            VALIDATION.validate_scope(payload, self.allowlist, self.now)

    def test_rejects_unapproved_target(self):
        payload = dict(self.scope, target="https://other.example.test")
        with self.assertRaisesRegex(ValueError, "exact match"):
            VALIDATION.validate_scope(payload, self.allowlist, self.now)

    def test_rejects_unsupported_environment(self):
        payload = dict(self.scope, environment="production")
        with self.assertRaisesRegex(ValueError, "Environment must"):
            VALIDATION.validate_scope(payload, self.allowlist, self.now)

    def test_rejects_test_outside_approved_window(self):
        outside = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)
        with self.assertRaisesRegex(ValueError, "outside"):
            VALIDATION.validate_scope(self.scope, self.allowlist, outside)

    def test_rejects_invalid_or_timezone_free_window(self):
        payload = dict(self.scope, window_start="2026-12-08T10:00:00")
        with self.assertRaisesRegex(ValueError, "timezone"):
            VALIDATION.validate_scope(payload, self.allowlist, self.now)
        payload = dict(self.scope, window_start="2026-12-08T11:00:00Z")
        with self.assertRaisesRegex(ValueError, "end after"):
            VALIDATION.validate_scope(payload, self.allowlist, self.now)

    def test_rejects_absolute_traversal_and_windows_paths(self):
        values = (
            "/etc/passwd.json",
            "../outside.yaml",
            "api/../../outside.yaml",
            r"C:\\temp\\openapi.yaml",
        )
        for value in values:
            with self.subTest(value=value), self.assertRaises(ValueError):
                VALIDATION.resolve_schema_path(self.root, value)

    def test_rejects_symlink_escape(self):
        with tempfile.TemporaryDirectory() as outside_dir:
            outside = Path(outside_dir) / "outside.yaml"
            outside.write_text("openapi: 3.0.0\npaths: {}\n", encoding="utf-8")
            (self.root / "api" / "outside.yaml").symlink_to(outside)
            with self.assertRaisesRegex(ValueError, "outside"):
                VALIDATION.resolve_schema_path(self.root, "api/outside.yaml")

    def test_accepts_repository_contained_json_schema(self):
        schema = self.root / "api" / "openapi.json"
        schema.write_text(json.dumps({"openapi": "3.0.3", "paths": {
            "/api/v1/books": {"get": {"responses": {}}},
            "/api/v1/books/{bookId}": {"get": {"responses": {}}},
        }}), encoding="utf-8")
        resolved = VALIDATION.resolve_schema_path(self.root, "api/openapi.json")
        regex = VALIDATION.validate_schema_document(
            resolved, ["/api/v1/books", "/api/v1/books/{bookId}"]
        )
        self.assertTrue(regex.startswith("^(?:"))

    def test_rejects_malformed_json_or_non_openapi_document(self):
        malformed = self.root / "api" / "bad.json"
        malformed.write_text("{not-json", encoding="utf-8")
        with self.assertRaises(json.JSONDecodeError):
            VALIDATION.validate_schema_document(malformed, [])
        invalid = self.root / "api" / "not-openapi.json"
        invalid.write_text(json.dumps({"hello": "world"}), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "OpenAPI or Swagger"):
            VALIDATION.validate_schema_document(invalid, [])

    def test_approved_paths_must_exist_and_define_get(self):
        schema = self.root / "api" / "openapi.json"
        schema.write_text(json.dumps({
            "openapi": "3.0.3",
            "paths": {
                "/api/v1/books": {"get": {"responses": {}}},
                "/api/v1/books/{id}": {"post": {"responses": {}}},
            },
        }), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "not present"):
            VALIDATION.validate_schema_document(schema, ["/api/v1/admin"])
        with self.assertRaisesRegex(ValueError, "must define GET"):
            VALIDATION.validate_schema_document(schema, ["/api/v1/books/{id}"])

    def test_approved_paths_json_is_strict(self):
        for raw in ('{"path": "/a"}', '[]', '["relative"]', '["/a", "/a"]', '["/a?x=1"]'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                VALIDATION.parse_approved_api_paths(raw)


if __name__ == "__main__":
    unittest.main()

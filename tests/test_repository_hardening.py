"""Unit tests for the repository hardening audit."""
import importlib.util
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parents[1] / "scripts" / "audit-repository-hardening.py"
SPEC = importlib.util.spec_from_file_location("audit_repository_hardening", MODULE_PATH)
AUDIT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(AUDIT)


class RepositoryHardeningAuditTests(unittest.TestCase):
    def test_valid_repository_slug(self):
        self.assertIsNotNone(AUDIT.REPO_PATTERN.fullmatch("owner/repository-name"))

    def test_invalid_repository_slug_is_rejected(self):
        for value in ("", "owner", "owner/repo/extra", "../repo", "owner/repo?x=1", "owner/repo\n"):
            with self.subTest(value=value):
                self.assertIsNone(AUDIT.REPO_PATTERN.fullmatch(value))

    def test_protection_passes_when_all_controls_are_enabled(self):
        status, details = AUDIT.evaluate_protection({
            "required_pull_request_reviews": {"required_approving_review_count": 1},
            "required_status_checks": {"contexts": ["CI", "Security"]},
            "required_conversation_resolution": {"enabled": True},
            "allow_force_pushes": {"enabled": False},
            "allow_deletions": {"enabled": False},
        })
        self.assertEqual(status, "PASS")
        self.assertEqual(details["missing"], [])

    def test_protection_fails_when_controls_are_missing(self):
        status, details = AUDIT.evaluate_protection({})
        self.assertEqual(status, "FAIL")
        self.assertEqual(len(details["missing"]), 5)

    def test_forbidden_or_missing_permissions_are_unknown(self):
        state, details = AUDIT.state_from_response(403, {"message": "Resource not accessible"})
        self.assertEqual(state, "unknown")
        self.assertEqual(details["http_status"], 403)

    def test_server_errors_are_errors(self):
        state, details = AUDIT.state_from_response(500, {"message": "Internal error"})
        self.assertEqual(state, "error")
        self.assertEqual(details["http_status"], 500)

    def test_security_features_are_classified_individually(self):
        checks = []
        AUDIT.add_security_feature_checks(checks, {
            "secret_scanning": {"status": "enabled"},
            "secret_scanning_push_protection": {"status": "disabled"},
            "dependabot_security_updates": {"status": "enabled"},
        })
        self.assertEqual([item["status"] for item in checks], ["PASS", "REVIEW", "PASS"])


if __name__ == "__main__":
    unittest.main()

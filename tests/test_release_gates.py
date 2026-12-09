"""Tests for exact-commit release workflow gate evaluation."""
import importlib.util
import sys
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parents[1] / "scripts" / "verify-release-gates.py"
SPEC = importlib.util.spec_from_file_location("verify_release_gates", MODULE_PATH)
GATES = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = GATES
SPEC.loader.exec_module(GATES)


class ReleaseGateTests(unittest.TestCase):
    def setUp(self):
        self.commit = "a" * 40
        names = [
            "CI",
            "Security",
            "Software Bill of Materials",
            "Container Security",
        ]
        workflow_paths = {
            "CI": ".github/workflows/ci.yml@refs/heads/main",
            "Security": ".github/workflows/security.yml@refs/heads/main",
            "Software Bill of Materials": ".github/workflows/sbom.yml@refs/heads/main",
            "Container Security": ".github/workflows/container-security.yml@refs/heads/main",
        }
        self.runs = [
            {
                "name": name,
                "path": workflow_paths[name],
                "head_branch": "main",
                "head_sha": self.commit,
                "event": "push",
                "status": "completed",
                "conclusion": "success",
                "created_at": f"2026-12-08T10:{index:02d}:00Z",
                "run_attempt": 1,
                "id": 1000 + index,
            }
            for index, name in enumerate(names, 1)
        ]

    def test_core_workflows_pass_when_container_is_not_required(self):
        result = GATES.verify_release_gates({"workflow_runs": self.runs[:3]}, self.commit)
        self.assertEqual(set(result), GATES.CORE_WORKFLOWS)

    def test_container_workflow_is_required_when_requested(self):
        with self.assertRaisesRegex(ValueError, "Container Security"):
            GATES.verify_release_gates({"workflow_runs": self.runs[:3]}, self.commit, True)

    def test_all_four_workflows_pass_when_container_is_required(self):
        result = GATES.verify_release_gates({"workflow_runs": self.runs}, self.commit, True)
        self.assertEqual(len(result), 4)
        self.assertTrue(all(status == "success" for status in result.values()))

    def test_missing_core_workflow_fails_closed(self):
        with self.assertRaisesRegex(ValueError, "Missing push workflow"):
            GATES.verify_release_gates({"workflow_runs": self.runs[:2]}, self.commit)

    def test_latest_failed_attempt_overrides_previous_success(self):
        failed = dict(self.runs[0])
        failed.update({
            "created_at": "2026-12-08T11:00:00Z",
            "run_attempt": 2,
            "id": 2000,
            "conclusion": "failure",
        })
        with self.assertRaisesRegex(ValueError, "CI .*conclusion=failure"):
            GATES.verify_release_gates(
                {"workflow_runs": self.runs + [failed]}, self.commit
            )

    def test_ignores_other_commit_and_non_push_runs(self):
        data = {
            "workflow_runs": [
                dict(run, head_sha="b" * 40) for run in self.runs
            ] + [
                dict(run, event="pull_request") for run in self.runs
            ]
        }
        with self.assertRaisesRegex(ValueError, "Missing push workflow"):
            GATES.verify_release_gates(data, self.commit)

    def test_ignores_successful_workflow_from_feature_branch(self):
        data = {"workflow_runs": [
            dict(run, head_branch="feature/some-change") for run in self.runs
        ]}
        with self.assertRaisesRegex(ValueError, "Missing push workflow"):
            GATES.verify_release_gates(data, self.commit)

    def test_ignores_wrong_workflow_file_with_same_display_name(self):
        data = {"workflow_runs": [
            dict(run, path=".github/workflows/untrusted.yml@refs/heads/main")
            if run["name"] == "CI" else run
            for run in self.runs
        ]}
        with self.assertRaisesRegex(ValueError, "Missing push workflow"):
            GATES.verify_release_gates(data, self.commit)

    def test_rejects_invalid_commit_sha(self):
        with self.assertRaisesRegex(ValueError, "40-character"):
            GATES.verify_release_gates({"workflow_runs": self.runs}, "abc")

    def test_rejects_malformed_response(self):
        with self.assertRaisesRegex(ValueError, "workflow_runs"):
            GATES.verify_release_gates({}, self.commit)

    def test_accepts_paginated_github_response(self):
        pages = [
            {"workflow_runs": self.runs[:2]},
            {"workflow_runs": self.runs[2:]},
        ]
        result = GATES.verify_release_gates(pages, self.commit, True)
        self.assertEqual(len(result), 4)


if __name__ == "__main__":
    unittest.main()

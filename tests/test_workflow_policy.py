"""Regression tests for the GitHub Actions workflow policy checker."""
import importlib.util
import tempfile
import unittest
from pathlib import Path

MODULE = Path(__file__).resolve().parents[1] / ".github" / "scripts" / "workflow-policy.py"
SPEC = importlib.util.spec_from_file_location("workflow_policy", MODULE)
POLICY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(POLICY)


class WorkflowPolicyTests(unittest.TestCase):
    def setUp(self):
        POLICY.ERRORS.clear()
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "workflow.yml"

    def tearDown(self):
        self.temp.cleanup()

    def test_accepts_per_job_timeout_and_safe_checkout(self):
        content = """permissions:
  contents: read
jobs:
  audit:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          persist-credentials: false
"""
        POLICY.validate_workflow(self.path, content)
        self.assertEqual(POLICY.ERRORS, [])

    def test_rejects_job_without_own_timeout(self):
        content = """permissions:
  contents: read
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - run: echo test
"""
        POLICY.validate_workflow(self.path, content)
        self.assertTrue(any("audit" in error and "timeout-minutes" in error for error in POLICY.ERRORS))

    def test_rejects_checkout_with_persisted_credentials(self):
        content = """permissions:
  contents: read
jobs:
  audit:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          persist-credentials: true
"""
        POLICY.validate_workflow(self.path, content)
        self.assertTrue(any("persist-credentials: false" in error for error in POLICY.ERRORS))

    def test_rejects_unpinned_action(self):
        content = """permissions:
  contents: read
jobs:
  audit:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v4
"""
        POLICY.validate_workflow(self.path, content)
        self.assertTrue(any("40-character commit SHA" in error for error in POLICY.ERRORS))


if __name__ == "__main__":
    unittest.main()

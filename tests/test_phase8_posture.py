"""Unit tests for Phase 8 ruleset posture evaluation."""
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODULE = ROOT / "scripts" / "phase8_posture.py"
SPEC = importlib.util.spec_from_file_location("phase8_posture", MODULE)
POSTURE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(POSTURE)
POLICY = json.loads((ROOT / "config" / "repository-security-baseline.json").read_text(encoding="utf-8"))


def make_ruleset(rules=None, include=None, exclude=None, enforcement="active", bypass=None):
    if rules is None:
        rules = [
            {"type": "pull_request", "parameters": {"required_approving_review_count": 1}},
            {"type": "deletion"},
            {"type": "non_fast_forward"},
            {"type": "required_conversation_resolution"},
            {"type": "required_status_checks", "parameters": {
                "required_status_checks": [{"context": "CI", "integration_id": 15368}]
            }},
        ]
    return {
        "id": 7,
        "name": "main protection",
        "target": "branch",
        "enforcement": enforcement,
        "conditions": {"ref_name": {
            "include": include if include is not None else ["~DEFAULT_BRANCH"],
            "exclude": exclude if exclude is not None else [],
        }},
        "rules": rules,
        "bypass_actors": bypass if bypass is not None else [],
    }


class BranchSelectorTests(unittest.TestCase):
    def test_default_branch_token_matches(self):
        self.assertTrue(POSTURE.ruleset_applies(make_ruleset(), "main"))

    def test_literal_and_glob_selectors_match(self):
        self.assertTrue(POSTURE.ruleset_applies(make_ruleset(include=["release/*", "main"]), "main"))
        self.assertTrue(POSTURE.ruleset_applies(make_ruleset(include=["release/*"]), "release/2026"))

    def test_exclusion_wins(self):
        self.assertFalse(POSTURE.ruleset_applies(
            make_ruleset(include=["~DEFAULT_BRANCH"], exclude=["main"]), "main"
        ))

    def test_inactive_or_tag_ruleset_is_ignored(self):
        self.assertFalse(POSTURE.ruleset_applies(make_ruleset(enforcement="evaluate"), "main"))
        item = make_ruleset()
        item["target"] = "tag"
        self.assertFalse(POSTURE.ruleset_applies(item, "main"))


class RulesetPolicyTests(unittest.TestCase):
    def test_complete_baseline_passes(self):
        status, details = POSTURE.evaluate_rulesets([make_ruleset()], "main", POLICY)
        self.assertEqual(status, "PASS")
        self.assertEqual(details["missing_rules"], [])
        self.assertEqual(details["observed_required_status_checks"], ["CI"])

    def test_missing_rule_fails(self):
        rules = [item for item in make_ruleset()["rules"]
                 if item["type"] != "required_conversation_resolution"]
        status, details = POSTURE.evaluate_rulesets([make_ruleset(rules=rules)], "main", POLICY)
        self.assertEqual(status, "FAIL")
        self.assertIn("required_conversation_resolution", details["missing_rules"])

    def test_approval_shortfall_fails(self):
        rules = make_ruleset()["rules"]
        rules[0]["parameters"]["required_approving_review_count"] = 0
        status, details = POSTURE.evaluate_rulesets([make_ruleset(rules=rules)], "main", POLICY)
        self.assertEqual(status, "FAIL")
        self.assertTrue(any("approving reviews" in item for item in details["missing_requirements"]))

    def test_missing_named_status_check_fails(self):
        rules = make_ruleset()["rules"]
        rules[-1]["parameters"]["required_status_checks"] = []
        status, details = POSTURE.evaluate_rulesets([make_ruleset(rules=rules)], "main", POLICY)
        self.assertEqual(status, "FAIL")
        self.assertTrue(any("required status checks" in item for item in details["missing_requirements"]))

    def test_always_bypass_is_review(self):
        status, details = POSTURE.evaluate_rulesets(
            [make_ruleset(bypass=[{"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always"}])],
            "main",
            POLICY,
        )
        self.assertEqual(status, "REVIEW")
        self.assertEqual(len(details["always_bypass_actors"]), 1)

    def test_no_matching_ruleset_fails(self):
        status, details = POSTURE.evaluate_rulesets(
            [make_ruleset(include=["release/*"])], "main", POLICY
        )
        self.assertEqual(status, "FAIL")
        self.assertEqual(details["matching_active_rulesets"], 0)

    def test_unreadable_matching_ruleset_is_unknown(self):
        item = make_ruleset()
        item["_detail_error"] = {"http_status": 403}
        status, details = POSTURE.evaluate_rulesets([item], "main", POLICY)
        self.assertEqual(status, "UNKNOWN")

    def test_multiple_rulesets_are_aggregated(self):
        first = make_ruleset(rules=[
            {"type": "pull_request", "parameters": {"required_approving_review_count": 1}},
            {"type": "deletion"},
        ])
        second = make_ruleset(rules=[
            {"type": "non_fast_forward"},
            {"type": "required_conversation_resolution"},
            {"type": "required_status_checks", "parameters": {
                "required_status_checks": [{"context": "Security"}]
            }},
        ])
        status, details = POSTURE.evaluate_rulesets([first, second], "main", POLICY)
        self.assertEqual(status, "PASS")
        self.assertEqual(len(details["matching_active_rulesets"]), 2)

    def test_malformed_ruleset_data_is_error(self):
        status, details = POSTURE.evaluate_rulesets({}, "main", POLICY)
        self.assertEqual(status, "ERROR")

    def test_invalid_policy_rule_is_rejected(self):
        invalid = dict(POLICY)
        invalid["default_branch"] = dict(POLICY["default_branch"], required_rules=["unsafe_rule"])
        with self.assertRaisesRegex(ValueError, "unsupported rule type"):
            POSTURE.load_policy_object(invalid)


if __name__ == "__main__":
    unittest.main()

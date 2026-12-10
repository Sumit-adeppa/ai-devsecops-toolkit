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
            {"type": "pull_request", "parameters": {
                "required_approving_review_count": 1,
                "required_review_thread_resolution": True,
            }},
            {"type": "deletion"},
            {"type": "non_fast_forward"},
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
        rules = [item for item in make_ruleset()["rules"] if item["type"] != "deletion"]
        status, details = POSTURE.evaluate_rulesets([make_ruleset(rules=rules)], "main", POLICY)
        self.assertEqual(status, "FAIL")
        self.assertIn("deletion", details["missing_rules"])

    def test_conversation_resolution_is_checked_in_pull_request_parameters(self):
        status, details = POSTURE.evaluate_rulesets([make_ruleset()], "main", POLICY)
        self.assertEqual(status, "PASS")
        self.assertTrue(details["conversation_resolution_enabled"])

    def test_missing_conversation_resolution_parameter_fails(self):
        item = make_ruleset()
        pull_request_rule = next(rule for rule in item["rules"] if rule["type"] == "pull_request")
        pull_request_rule["parameters"]["required_review_thread_resolution"] = False
        status, details = POSTURE.evaluate_rulesets([item], "main", POLICY)
        self.assertEqual(status, "FAIL")
        self.assertTrue(any("conversation resolution" in value for value in details["missing_requirements"]))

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
            {"type": "pull_request", "parameters": {
                "required_approving_review_count": 1,
                "required_review_thread_resolution": True,
            }},
            {"type": "deletion"},
        ])
        second = make_ruleset(rules=[
            {"type": "non_fast_forward"},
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


class PolicyValidationTests(unittest.TestCase):
    def test_policy_object_rejects_boolean_review_count(self):
        invalid = json.loads(json.dumps(POLICY))
        invalid["default_branch"]["minimum_approving_reviews"] = True
        with self.assertRaisesRegex(ValueError, "non-negative integer"):
            POSTURE.load_policy_object(invalid)

    def test_policy_object_rejects_missing_bypass_visibility_policy(self):
        invalid = json.loads(json.dumps(POLICY))
        invalid["default_branch"].pop("flag_always_bypass_as_review")
        with self.assertRaisesRegex(ValueError, "must be boolean"):
            POSTURE.load_policy_object(invalid)


class BypassVisibilityTests(unittest.TestCase):
    def test_hidden_bypass_field_is_review_not_pass(self):
        item = make_ruleset()
        item.pop("bypass_actors")
        status, details = POSTURE.evaluate_rulesets([item], "main", POLICY)
        self.assertEqual(status, "REVIEW")
        self.assertEqual(
            details["bypass_actor_visibility"],
            "not_exposed_to_read_only_caller",
        )

    def test_visible_empty_bypass_field_can_pass(self):
        status, details = POSTURE.evaluate_rulesets(
            [make_ruleset(bypass=[])], "main", POLICY
        )
        self.assertEqual(status, "PASS")
        self.assertEqual(details["bypass_actor_visibility"], "visible")


class RulesetAPITests(unittest.TestCase):
    class FakeAPI:
        def __init__(self, responses):
            self.responses = list(responses)
            self.paths = []

        def get(self, path):
            self.paths.append(path)
            return self.responses.pop(0)

    def test_inspector_fetches_details_before_matching_branch(self):
        summary = {
            "id": 7,
            "name": "main protection",
            "target": "branch",
            "enforcement": "active",
        }
        api = self.FakeAPI([
            (200, [summary]),
            (200, make_ruleset()),
        ])
        status, details = POSTURE.inspect_rulesets(
            api, "owner/repository", "main", POLICY
        )
        self.assertEqual(status, "PASS")
        self.assertEqual(len(api.paths), 2)
        self.assertIn("/rulesets/7", api.paths[1])

    def test_inaccessible_active_ruleset_is_unknown(self):
        summary = {
            "id": 7,
            "name": "main protection",
            "target": "branch",
            "enforcement": "active",
        }
        api = self.FakeAPI([
            (200, [summary]),
            (403, {"message": "Resource not accessible by integration"}),
        ])
        status, details = POSTURE.inspect_rulesets(
            api, "owner/repository", "main", POLICY
        )
        self.assertEqual(status, "UNKNOWN")
        self.assertEqual(details["unreadable_active_branch_rulesets"][0]["http_status"], 403)

    def test_ruleset_listing_paginates(self):
        api = self.FakeAPI([
            (200, [{"id": index, "target": "tag", "enforcement": "active"} for index in range(100)]),
            (200, []),
        ])
        status, _ = POSTURE.inspect_rulesets(api, "owner/repository", "main", POLICY)
        self.assertEqual(status, "FAIL")
        self.assertEqual(len(api.paths), 2)
        self.assertIn("page=2", api.paths[1])

    def test_ruleset_listing_access_failure_is_unknown(self):
        api = self.FakeAPI([(403, {"message": "Forbidden"})])
        status, details = POSTURE.inspect_rulesets(
            api, "owner/repository", "main", POLICY
        )
        self.assertEqual(status, "UNKNOWN")
        self.assertEqual(details["http_status"], 403)



if __name__ == "__main__":
    unittest.main()

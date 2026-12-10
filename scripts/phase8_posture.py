#!/usr/bin/env python3
"""Read-only Phase 8 repository security posture and ruleset drift audit."""
from __future__ import annotations

import fnmatch
import json
import os
import re
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

API = "https://api.github.com"
REPO = os.environ.get("GITHUB_REPOSITORY", "").strip()
TOKEN = os.environ.get("GITHUB_TOKEN", "").strip()
POLICY_PATH = Path(os.environ.get("AUDIT_POLICY", "config/repository-security-baseline.json"))
OUTPUT = Path(os.environ.get("AUDIT_OUTPUT", "reports/phase-8-security-posture.json"))
REPO_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*\Z")
ALLOWED_RULES = {
    "pull_request",
    "deletion",
    "non_fast_forward",
    "required_status_checks",
}


class GitHubAPI:
    """Minimal read-only GitHub API client with a fixed API origin."""

    def get(self, path: str):
        if not path.startswith("/repos/") or any(char in path for char in "\r\n"):
            return 0, {"message": "Rejected invalid API path"}
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "ai-devsecops-toolkit-phase8",
        }
        if TOKEN:
            headers["Authorization"] = f"Bearer {TOKEN}"
        request = urllib.request.Request(API + path, headers=headers, method="GET")
        try:
            try:
                response = urllib.request.urlopen(request, timeout=20)
            except urllib.error.HTTPError as exc:
                response = exc
            with response:
                body = response.read().decode("utf-8")
                if not body:
                    return response.status, {}
                try:
                    return response.status, json.loads(body)
                except json.JSONDecodeError:
                    return response.status, {"message": "GitHub returned invalid JSON"}
        except (OSError, urllib.error.URLError, TimeoutError) as exc:
            return 0, {"message": str(exc)}


def load_policy(path: Path):
    try:
        policy = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Cannot load posture baseline {path}: {exc}") from exc
    return load_policy_object(policy)


def load_policy_object(policy):
    if not isinstance(policy, dict) or policy.get("schema_version") != 1:
        raise ValueError("Posture baseline must have schema_version=1.")
    branch = policy.get("default_branch")
    if not isinstance(branch, dict):
        raise ValueError("Posture baseline must define default_branch.")
    required = branch.get("required_rules")
    if (
        not isinstance(required, list)
        or not required
        or any(not isinstance(item, str) or item not in ALLOWED_RULES for item in required)
    ):
        raise ValueError("default_branch.required_rules contains an unsupported rule type.")
    for field in ("minimum_approving_reviews", "minimum_required_status_checks"):
        value = branch.get(field)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValueError(f"default_branch.{field} must be a non-negative integer.")
    if not isinstance(branch.get("require_conversation_resolution"), bool):
        raise ValueError("default_branch.require_conversation_resolution must be boolean.")
    if not isinstance(branch.get("flag_always_bypass_as_review"), bool):
        raise ValueError("default_branch.flag_always_bypass_as_review must be boolean.")
    return policy


def branch_pattern_matches(pattern, branch):
    if not isinstance(pattern, str) or not pattern:
        return False
    if pattern in ("~DEFAULT_BRANCH", "~ALL"):
        return True
    if pattern.startswith("refs/heads/"):
        pattern = pattern[len("refs/heads/"):]
    return fnmatch.fnmatchcase(branch, pattern)


def ruleset_applies(ruleset, default_branch):
    if not isinstance(ruleset, dict):
        return False
    if ruleset.get("target") != "branch" or ruleset.get("enforcement") != "active":
        return False
    conditions = ruleset.get("conditions")
    if not isinstance(conditions, dict):
        return False
    condition = conditions.get("ref_name")
    if not isinstance(condition, dict):
        return False
    includes = condition.get("include")
    excludes = condition.get("exclude", [])
    if not isinstance(includes, list) or not includes:
        return False
    if not isinstance(excludes, list):
        return False
    return (
        any(branch_pattern_matches(item, default_branch) for item in includes)
        and not any(branch_pattern_matches(item, default_branch) for item in excludes)
    )


def evaluate_rulesets(rulesets, default_branch, policy):
    if not isinstance(rulesets, list):
        return "ERROR", {"message": "Ruleset listing must be a JSON array."}
    for item in rulesets:
        if not isinstance(item, dict):
            return "UNKNOWN", {"message": "Ruleset entry was not a JSON object."}
        if item.get("target") == "branch" and item.get("enforcement") == "active":
            ref_name = (item.get("conditions") or {}).get("ref_name")
            if not isinstance(ref_name, dict) or not isinstance(ref_name.get("include"), list):
                return "UNKNOWN", {
                    "message": "An active branch ruleset did not expose valid branch selector conditions.",
                    "ruleset": {"id": item.get("id"), "name": item.get("name")},
                }
    matching = [item for item in rulesets if ruleset_applies(item, default_branch)]
    if not matching:
        return "FAIL", {
            "default_branch": default_branch,
            "matching_active_rulesets": 0,
            "message": "No active repository branch ruleset matches the default branch.",
        }

    unreadable = [
        item for item in matching
        if isinstance(item, dict) and item.get("_detail_error")
    ]
    if unreadable:
        return "UNKNOWN", {
            "default_branch": default_branch,
            "unreadable_rulesets": [
                {"id": item.get("id"), "name": item.get("name"), "error": item["_detail_error"]}
                for item in unreadable
            ],
        }

    entries = []
    for item in matching:
        rules = item.get("rules")
        if not isinstance(rules, list):
            return "UNKNOWN", {
                "message": "A matching ruleset did not expose a valid rules array.",
                "ruleset": {"id": item.get("id"), "name": item.get("name")},
            }
        entries.extend(rule for rule in rules if isinstance(rule, dict))

    present = {rule.get("type") for rule in entries if isinstance(rule.get("type"), str)}
    branch_policy = policy["default_branch"]
    required = set(branch_policy["required_rules"])
    missing_rules = sorted(required - present)

    approval_values = []
    for rule in entries:
        if rule.get("type") == "pull_request":
            value = (rule.get("parameters") or {}).get("required_approving_review_count", 0)
            if isinstance(value, int) and not isinstance(value, bool):
                approval_values.append(value)
    observed_approvals = max(approval_values, default=0)

    # GitHub models conversation resolution as a pull_request rule parameter,
    # not as a separate ruleset rule type.
    conversation_resolution_required = any(
        rule.get("type") == "pull_request"
        and (rule.get("parameters") or {}).get("required_review_thread_resolution") is True
        for rule in entries
    )

    status_contexts = set()
    for rule in entries:
        if rule.get("type") != "required_status_checks":
            continue
        required_checks = (rule.get("parameters") or {}).get("required_status_checks") or []
        if not isinstance(required_checks, list):
            continue
        for item in required_checks:
            if isinstance(item, dict):
                context = item.get("context")
                if isinstance(context, str) and context.strip():
                    status_contexts.add(context.strip())

    missing_requirements = []
    minimum_approvals = branch_policy["minimum_approving_reviews"]
    minimum_checks = branch_policy["minimum_required_status_checks"]
    if observed_approvals < minimum_approvals:
        missing_requirements.append(
            f"approving reviews: expected at least {minimum_approvals}, observed {observed_approvals}"
        )
    if branch_policy["require_conversation_resolution"] and not conversation_resolution_required:
        missing_requirements.append(
            "conversation resolution: expected required_review_thread_resolution=true, observed false"
        )
    if len(status_contexts) < minimum_checks:
        missing_requirements.append(
            f"required status checks: expected at least {minimum_checks}, observed {len(status_contexts)}"
        )

    bypass_actors = []
    bypass_visibility_unknown = False
    for item in matching:
        actors = item.get("bypass_actors")
        if not isinstance(actors, list):
            # GitHub hides this field unless the caller has write access to
            # the ruleset. Do not confuse an omitted field with an empty list.
            bypass_visibility_unknown = True
            continue
        for actor in actors:
            if isinstance(actor, dict) and actor.get("bypass_mode") == "always":
                bypass_actors.append({
                    "actor_id": actor.get("actor_id"),
                    "actor_type": actor.get("actor_type"),
                    "bypass_mode": actor.get("bypass_mode"),
                })

    details = {
        "default_branch": default_branch,
        "matching_active_rulesets": [
            {"id": item.get("id"), "name": item.get("name")} for item in matching
        ],
        "present_rules": sorted(present),
        "required_rules": sorted(required),
        "missing_rules": missing_rules,
        "minimum_approving_reviews": minimum_approvals,
        "observed_approving_reviews": observed_approvals,
        "require_conversation_resolution": branch_policy["require_conversation_resolution"],
        "conversation_resolution_enabled": conversation_resolution_required,
        "minimum_required_status_checks": minimum_checks,
        "observed_required_status_checks": sorted(status_contexts),
        "always_bypass_actors": bypass_actors,
        "bypass_actor_visibility": (
            "not_exposed_to_read_only_caller" if bypass_visibility_unknown else "visible"
        ),
        "missing_requirements": missing_requirements,
    }
    if missing_rules or missing_requirements:
        return "FAIL", details
    if branch_policy["flag_always_bypass_as_review"] and (
        bypass_actors or bypass_visibility_unknown
    ):
        details["message"] = (
            "Always-bypass actors are configured and require maintainer review."
            if bypass_actors
            else "GitHub did not expose bypass actors to this read-only caller; review this setting in repository Settings."
        )
        return "REVIEW", details
    return "PASS", details


def inspect_rulesets(api, repository, default_branch, policy):
    summaries = []
    page = 1
    while True:
        status, page_items = api.get(
            f"/repos/{repository}/rulesets?includes_parents=false&per_page=100&page={page}"
        )
        if status != 200:
            state = "UNKNOWN" if status in (401, 403, 404) else "ERROR"
            return state, {"http_status": status, "page": page, "response": page_items}
        if not isinstance(page_items, list):
            return "ERROR", {"message": "Ruleset list response was not an array.", "page": page}
        summaries.extend(page_items)
        if len(page_items) < 100:
            break
        page += 1
        if page > 100:
            return "UNKNOWN", {
                "message": "Ruleset pagination exceeded the safety limit of 100 pages."
            }

    # The collection endpoint returns summary fields but does not reliably
    # include ref_name conditions. Fetch every active branch ruleset before
    # deciding whether it applies to the default branch.
    active_branch_summaries = [
        item for item in summaries
        if isinstance(item, dict)
        and item.get("target") == "branch"
        and item.get("enforcement") == "active"
    ]
    detailed = []
    unreadable = []
    for item in active_branch_summaries:
        ruleset_id = item.get("id")
        if isinstance(ruleset_id, bool) or not str(ruleset_id).isdigit():
            unreadable.append({
                "id": ruleset_id,
                "name": item.get("name"),
                "error": "Ruleset ID is missing or invalid.",
            })
            continue
        detail_status, detail = api.get(f"/repos/{repository}/rulesets/{int(ruleset_id)}")
        if detail_status == 200 and isinstance(detail, dict):
            detailed.append(detail)
        else:
            unreadable.append({
                "id": ruleset_id,
                "name": item.get("name"),
                "http_status": detail_status,
                "response": detail,
            })
    if unreadable:
        return "UNKNOWN", {
            "default_branch": default_branch,
            "unreadable_active_branch_rulesets": unreadable,
            "message": "An active branch ruleset could not be inspected; its default-branch scope is unknown.",
        }
    return evaluate_rulesets(detailed, default_branch, policy)


def main():
    if not REPO_PATTERN.fullmatch(REPO):
        print("GITHUB_REPOSITORY must be a valid owner/name value.", file=sys.stderr)
        return 2
    try:
        policy = load_policy(POLICY_PATH)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    api = GitHubAPI()
    status, repository = api.get(f"/repos/{REPO}")
    if status != 200 or not isinstance(repository, dict):
        print(f"Cannot read repository metadata: HTTP {status}: {repository}", file=sys.stderr)
        return 2
    default_branch = repository.get("default_branch")
    if not isinstance(default_branch, str) or not default_branch:
        print("GitHub did not return a valid default branch.", file=sys.stderr)
        return 2

    posture_status, posture_details = inspect_rulesets(api, REPO, default_branch, policy)
    report = {
        "schema_version": 1,
        "repository": REPO,
        "default_branch": default_branch,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "baseline": policy["default_branch"],
        "posture": {
            "status": posture_status,
            "details": posture_details,
        },
        "interpretation": (
            "PASS satisfies the checked-in ruleset baseline. FAIL means a baseline requirement "
            "is missing. REVIEW requires a maintainer decision. UNKNOWN means API evidence was "
            "not available. ERROR means the audit could not complete. REVIEW and UNKNOWN are not PASS."
        ),
    }
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Repository: {REPO}")
    print(f"Default branch: {default_branch}")
    print(f"Posture: {posture_status}")
    print(json.dumps(posture_details, indent=2))
    print(f"Report: {OUTPUT}")
    # REVIEW and UNKNOWN are not passes: return a non-zero status so scheduled
    # monitoring cannot look healthy when an administrator decision or evidence
    # is still missing.
    return 0 if posture_status == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())

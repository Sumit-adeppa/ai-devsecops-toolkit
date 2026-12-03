#!/usr/bin/env python3
"""Read-only GitHub repository hardening audit using the Python standard library."""
from __future__ import annotations

import urllib.error
import urllib.request
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

API_HOST = "api.github.com"
REPO = os.environ.get("GITHUB_REPOSITORY", "").strip()
TOKEN = os.environ.get("GITHUB_TOKEN", "").strip()
OUTPUT = Path(os.environ.get("AUDIT_OUTPUT", "reports/phase-5-hardening.json"))
REPO_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*\Z")


class GitHubAPI:
    """Minimal HTTPS client pinned to api.github.com (no caller-controlled host)."""

    def get(self, path: str):
        if (path != f"/repos/{REPO}" and not path.startswith(f"/repos/{REPO}/")) or any(char in path for char in "\r\n"):
            return 0, {"message": "Rejected invalid GitHub API path"}

        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "repository-hardening-audit",
        }
        if TOKEN:
            headers["Authorization"] = f"Bearer {TOKEN}"

        request = urllib.request.Request(
            f"https://{API_HOST}{path}",
            headers=headers,
            method="GET",
        )
        try:
            try:
                response = urllib.request.urlopen(request, timeout=20)  # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
            except urllib.error.HTTPError as exc:
                response = exc
            with response:
                raw = response.read().decode("utf-8")
                if not raw:
                    payload = {}
                else:
                    try:
                        payload = json.loads(raw)
                    except json.JSONDecodeError:
                        return response.status, {"message": "GitHub returned a non-JSON response"}
                return response.status, payload
        except (OSError, urllib.error.URLError, TimeoutError) as exc:
            return 0, {"message": str(exc)}


def state_from_response(status: int, data):
    if status in (200, 204) and isinstance(data, dict):
        return "available", data
    if status in (401, 403, 404):
        message = data.get("message", "Access unavailable") if isinstance(data, dict) else "Access unavailable"
        return "unknown", {"http_status": status, "message": message}
    message = data.get("message", "Unexpected API response") if isinstance(data, dict) else "Unexpected API response"
    return "error", {"http_status": status, "message": message}
def check(name, status, data, evaluator):
    state, payload = state_from_response(status, data)
    if state != "available":
        return {"control": name, "status": state.upper(), "details": payload}
    outcome, details = evaluator(payload)
    return {"control": name, "status": outcome, "details": details}


def evaluate_protection(data):
    reviews = data.get("required_pull_request_reviews") or {}
    status_checks = data.get("required_status_checks") or {}
    conversation = data.get("required_conversation_resolution") or {}
    force_pushes = data.get("allow_force_pushes") or {}
    deletions = data.get("allow_deletions") or {}
    approvals = reviews.get("required_approving_review_count", 0)
    check_names = status_checks.get("contexts") or [
        item.get("context") for item in status_checks.get("checks", []) if item.get("context")
    ]
    controls = {
        "pull_request_reviews_required": bool(reviews) and approvals >= 1,
        "required_status_checks_configured": bool(check_names),
        "conversation_resolution_required": conversation.get("enabled") is True,
        "force_pushes_restricted": force_pushes.get("enabled") is False,
        "branch_deletion_restricted": deletions.get("enabled") is False,
    }
    missing = [name for name, enabled in controls.items() if not enabled]
    return ("PASS" if not missing else "FAIL", {
        "controls": controls,
        "required_approvals": approvals,
        "required_status_checks": check_names,
        "missing": missing,
    })


def evaluate_allowed_actions(data):
    enabled = data.get("enabled")
    allowed = data.get("allowed_actions")
    if enabled is False or allowed in {"selected", "local_only"}:
        return "PASS", {
            "enabled": enabled,
            "allowed_actions": allowed,
            "expected_allowed_actions": ["disabled", "selected", "local_only"],
        }
    return "REVIEW", {
        "enabled": enabled,
        "allowed_actions": allowed,
        "expected_allowed_actions": ["disabled", "selected", "local_only"],
    }

def add_security_feature_checks(checks, security):
    if not isinstance(security, dict):
        checks.append({
            "control": "Repository security feature settings",
            "status": "UNKNOWN",
            "details": {"message": "GitHub did not include security_and_analysis in repository metadata."},
        })
        return
    features = {
        "Secret scanning": "secret_scanning",
        "Secret scanning push protection": "secret_scanning_push_protection",
        "Dependabot security updates": "dependabot_security_updates",
    }
    for label, key in features.items():
        feature = security.get(key)
        status = feature.get("status") if isinstance(feature, dict) else None
        outcome = "PASS" if status == "enabled" else "REVIEW" if status == "disabled" else "UNKNOWN"
        checks.append({
            "control": label,
            "status": outcome,
            "details": {"configured_status": status, "expected": "enabled"},
        })


def main():
    if not REPO_PATTERN.fullmatch(REPO):
        print("GITHUB_REPOSITORY must be a valid owner/name value.", file=sys.stderr)
        return 2

    api = GitHubAPI()
    checks = []
    status, repo_data = api.get(f"/repos/{REPO}")
    if status != 200:
        print(f"Cannot read repository metadata: HTTP {status}: {repo_data}", file=sys.stderr)
        return 2

    default_branch = repo_data.get("default_branch", "")
    checks.extend([
        {
            "control": "Repository visibility",
            "status": "PASS" if repo_data.get("visibility") == "private" else "REVIEW",
            "details": {"visibility": repo_data.get("visibility"), "expected": "private"},
        },
        {
            "control": "Default branch",
            "status": "PASS" if default_branch else "FAIL",
            "details": {"default_branch": default_branch},
        },
        {
            "control": "Delete branch on merge",
            "status": "PASS" if repo_data.get("delete_branch_on_merge") is True else "REVIEW",
            "details": {"enabled": repo_data.get("delete_branch_on_merge")},
        },
        {
            "control": "Automatic merge",
            "status": "REVIEW" if repo_data.get("allow_auto_merge") else "PASS",
            "details": {"enabled": repo_data.get("allow_auto_merge")},
        },
    ])

    if default_branch:
        encoded_branch = quote(default_branch, safe="")
        status, branch = api.get(f"/repos/{REPO}/branches/{encoded_branch}")
        checks.append(check(
            "Default branch protection",
            status,
            branch,
            lambda data: ("PASS" if data.get("protected") is True else "FAIL",
                          {"protected": data.get("protected"), "branch": default_branch}),
        ))

        status, protection = api.get(f"/repos/{REPO}/branches/{encoded_branch}/protection")
        checks.append(check("Branch protection policy details", status, protection, evaluate_protection))
    else:
        checks.append({
            "control": "Default branch protection",
            "status": "ERROR",
            "details": {"message": "Repository metadata did not include a default branch."},
        })

    status, workflow_permissions = api.get(f"/repos/{REPO}/actions/permissions/workflow")
    checks.append(check(
        "GitHub Actions workflow token default",
        status,
        workflow_permissions,
        lambda data: (
            "PASS" if data.get("default_workflow_permissions") == "read"
            and data.get("can_approve_pull_request_reviews") is False else "REVIEW",
            {
                "default_workflow_permissions": data.get("default_workflow_permissions"),
                "can_approve_pull_request_reviews": data.get("can_approve_pull_request_reviews"),
            },
        ),
    ))

    status, actions_permissions = api.get(f"/repos/{REPO}/actions/permissions")
    checks.append(check(
        "GitHub Actions allowed actions",
        status,
        actions_permissions,
        evaluate_allowed_actions,
    ))

    add_security_feature_checks(checks, repo_data.get("security_and_analysis"))

    status, dependabot = api.get(f"/repos/{REPO}/automated-security-fixes")
    if status == 404:
        checks.append({
            "control": "Dependabot automated security fixes",
            "status": "REVIEW",
            "details": {"http_status": 404, "message": "Feature may be disabled or unavailable; verify in Settings."},
        })
    else:
        checks.append(check(
            "Dependabot automated security fixes",
            status,
            dependabot,
            lambda data: ("PASS" if data.get("enabled") is True else "REVIEW",
                          {"enabled": data.get("enabled")}),
        ))

    summary = {key: sum(item["status"] == key for item in checks)
               for key in ("PASS", "FAIL", "REVIEW", "UNKNOWN", "ERROR")}
    report = {
        "schema_version": 1,
        "repository": REPO,
        "default_branch": default_branch,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": summary,
        "checks": checks,
        "interpretation": "UNKNOWN means the API did not expose the setting; verify it in GitHub Settings. It is not a pass.",
    }
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    for item in checks:
        print(f'{item["status"]:7} {item["control"]}: {item["details"]}')
    print(f"\nReport written to {OUTPUT}")
    # REVIEW and UNKNOWN are informational states requiring manual verification.
    # Only explicit FAIL or ERROR states violate the documented audit contract.
    return 1 if summary["FAIL"] or summary["ERROR"] else 0


if __name__ == "__main__":
    raise SystemExit(main())

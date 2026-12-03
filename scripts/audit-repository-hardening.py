#!/usr/bin/env python3
"""Read-only GitHub repository hardening audit.

Uses only the Python standard library. Missing administrative API permissions are
reported as UNKNOWN, never interpreted as a passing control.
"""
from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

API = "https://api.github.com"
REPO = os.environ.get("GITHUB_REPOSITORY", "").strip()
TOKEN = os.environ.get("GITHUB_TOKEN", "").strip()
OUTPUT = Path(os.environ.get("AUDIT_OUTPUT", "reports/phase-5-hardening.json"))


class GitHubAPI:
    def get(self, path: str):
        request = urllib.request.Request(
            API + path,
            headers={
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                **({"Authorization": f"Bearer {TOKEN}"} if TOKEN else {}),
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=20) as response:
                return response.status, json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            try:
                detail = json.loads(exc.read().decode("utf-8"))
            except Exception:
                detail = {}
            return exc.code, detail
        except (urllib.error.URLError, TimeoutError) as exc:
            return 0, {"message": str(exc)}


def state_from_response(status: int, data):
    if status == 200:
        return "available", data
    if status in (401, 403, 404):
        return "unknown", {"http_status": status, "message": data.get("message", "Access unavailable")}
    return "error", {"http_status": status, "message": data.get("message", "Unexpected API response")}


def check(name, status, data, evaluator):
    state, payload = state_from_response(status, data)
    if state != "available":
        return {"control": name, "status": state.upper(), "details": payload}
    outcome, details = evaluator(payload)
    return {"control": name, "status": outcome, "details": details}


def main():
    if not REPO or "/" not in REPO:
        print("GITHUB_REPOSITORY must be set as owner/name.", file=sys.stderr)
        return 2

    api = GitHubAPI()
    checks = []

    status, repo_data = api.get(f"/repos/{REPO}")
    if status != 200:
        print(f"Cannot read repository metadata: HTTP {status}: {repo_data}", file=sys.stderr)
        return 2

    default_branch = repo_data.get("default_branch", "main")
    checks.append({
        "control": "Repository visibility",
        "status": "PASS" if repo_data.get("visibility") == "private" else "REVIEW",
        "details": {"visibility": repo_data.get("visibility"), "expected": "private"},
    })
    checks.append({
        "control": "Default branch",
        "status": "PASS" if default_branch else "FAIL",
        "details": {"default_branch": default_branch},
    })
    checks.append({
        "control": "Delete branch on merge",
        "status": "PASS" if repo_data.get("delete_branch_on_merge") else "REVIEW",
        "details": {"enabled": repo_data.get("delete_branch_on_merge")},
    })
    checks.append({
        "control": "Automatic merge",
        "status": "REVIEW" if repo_data.get("allow_auto_merge") else "PASS",
        "details": {"enabled": repo_data.get("allow_auto_merge")},
    })

    status, branch = api.get(f"/repos/{REPO}/branches/{default_branch}")
    checks.append(check(
        "Default branch protection",
        status,
        branch,
        lambda d: ("PASS" if d.get("protected") else "FAIL",
                   {"protected": d.get("protected"), "branch": default_branch}),
    ))

    status, protection = api.get(f"/repos/{REPO}/branches/{default_branch}/protection")
    def evaluate_protection(data):
        required = data.get("required_pull_request_reviews") or {}
        checks_obj = data.get("required_status_checks") or {}
        restrictions = data.get("restrictions")
        fields = {
            "required_pull_request_reviews": bool(required),
            "required_status_checks": bool(checks_obj),
            "conversation_resolution": bool(data.get("required_conversation_resolution", {}).get("enabled")),
            "force_push_restricted": data.get("allow_force_pushes", {}).get("enabled") is False,
            "deletion_restricted": data.get("allow_deletions", {}).get("enabled") is False,
        }
        missing = [key for key, value in fields.items() if not value]
        return ("PASS" if not missing else "FAIL", {"controls": fields, "missing": missing})
    checks.append(check("Branch protection policy details", status, protection, evaluate_protection))

    status, workflow_permissions = api.get(f"/repos/{REPO}/actions/permissions/workflow")
    checks.append(check(
        "GitHub Actions workflow token default",
        status,
        workflow_permissions,
        lambda d: ("PASS" if d.get("default_workflow_permissions") == "read"
                   and d.get("can_approve_pull_request_reviews") is False else "REVIEW",
                   {"default_workflow_permissions": d.get("default_workflow_permissions"),
                    "can_approve_pull_request_reviews": d.get("can_approve_pull_request_reviews")}),
    ))

    status, actions_permissions = api.get(f"/repos/{REPO}/actions/permissions")
    checks.append(check(
        "GitHub Actions allowed actions",
        status,
        actions_permissions,
        lambda d: ("REVIEW" if d.get("enabled") is False else "PASS",
                   {"enabled": d.get("enabled"), "allowed_actions": d.get("allowed_actions")}),
    ))

    status, security = api.get(f"/repos/{REPO}")
    if status == 200:
        security_status, security_data = api.get(f"/repos/{REPO}/security-and-analysis")
        checks.append(check(
            "Repository security features",
            security_status,
            security_data,
            lambda d: ("REVIEW", {
                key: (value or {}).get("status") if isinstance(value, dict) else value
                for key, value in d.items()
            }),
        ))

    status, dependabot = api.get(f"/repos/{REPO}/automated-security-fixes")
    checks.append(check(
        "Dependabot security updates",
        status,
        dependabot,
        lambda d: ("PASS" if d.get("enabled") else "REVIEW", {"enabled": d.get("enabled")}),
    ))

    report = {
        "schema_version": 1,
        "repository": REPO,
        "default_branch": default_branch,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": {key: sum(c["status"] == key for c in checks)
                    for key in ("PASS", "FAIL", "REVIEW", "UNKNOWN", "ERROR")},
        "checks": checks,
        "interpretation": "UNKNOWN means the API did not expose the setting; verify it in GitHub Settings. It is not a pass.",
    }
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    for item in checks:
        print(f'{item["status"]:7} {item["control"]}: {item["details"]}')
    print(f"\nReport written to {OUTPUT}")
    return 1 if report["summary"]["FAIL"] or report["summary"]["ERROR"] else 0


if __name__ == "__main__":
    raise SystemExit(main())

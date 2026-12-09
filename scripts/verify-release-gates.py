#!/usr/bin/env python3
"""Require successful push workflow runs for the exact release commit."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

CORE_WORKFLOWS = {
    "CI",
    "Security",
    "Software Bill of Materials",
}
REQUIRED_WORKFLOWS = {
    "CI": ".github/workflows/ci.yml",
    "Security": ".github/workflows/security.yml",
    "Software Bill of Materials": ".github/workflows/sbom.yml",
    "Container Security": ".github/workflows/container-security.yml",
}
MAIN_BRANCH = "main"


def verify_release_gates(
    data: object,
    commit_sha: str,
    require_container: bool = False,
) -> dict[str, str]:
    if isinstance(data, list):
        pages = data
    elif isinstance(data, dict):
        pages = [data]
    else:
        raise ValueError("GitHub Actions response must contain workflow_runs.")
    workflow_runs: list[dict] = []
    for page in pages:
        if not isinstance(page, dict) or not isinstance(page.get("workflow_runs"), list):
            raise ValueError("Every GitHub Actions response page must contain workflow_runs.")
        workflow_runs.extend(run for run in page["workflow_runs"] if isinstance(run, dict))
    if len(commit_sha) != 40 or any(ch not in "0123456789abcdef" for ch in commit_sha.lower()):
        raise ValueError("Commit SHA must be a full 40-character hexadecimal value.")

    required = set(REQUIRED_WORKFLOWS) if require_container else set(CORE_WORKFLOWS)

    latest: dict[str, dict] = {}
    for run in workflow_runs:
        if not isinstance(run, dict):
            continue
        if str(run.get("head_sha", "")).lower() != commit_sha.lower():
            continue
        if run.get("event") != "push" or run.get("head_branch") != MAIN_BRANCH:
            continue
        name = run.get("name")
        if name not in required:
            continue
        workflow_path = run.get("path", "").split("@", 1)[0]
        if workflow_path != REQUIRED_WORKFLOWS[name]:
            continue
        created = run.get("created_at", "")
        if not isinstance(created, str) or not created:
            raise ValueError(f"Workflow run '{name}' has no creation timestamp.")
        previous = latest.get(name)
        current_key = (
            created,
            int(run.get("run_attempt", 1)) if str(run.get("run_attempt", 1)).isdigit() else 0,
            int(run.get("id", 0)) if str(run.get("id", 0)).isdigit() else 0,
        )
        previous_key = (
            previous.get("created_at", ""),
            int(previous.get("run_attempt", 1)) if str(previous.get("run_attempt", 1)).isdigit() else 0,
            int(previous.get("id", 0)) if str(previous.get("id", 0)).isdigit() else 0,
        ) if previous else None
        if previous is None or current_key > previous_key:
            latest[name] = run

    missing = sorted(required - latest.keys())
    if missing:
        raise ValueError("Missing push workflow runs for tagged commit: " + ", ".join(missing))

    failed: list[str] = []
    results: dict[str, str] = {}
    for name in sorted(required):
        run = latest[name]
        status = run.get("status")
        conclusion = run.get("conclusion")
        if status != "completed" or conclusion != "success":
            failed.append(f"{name} (status={status}, conclusion={conclusion})")
        results[name] = str(conclusion)
    if failed:
        raise ValueError("Release quality gate did not pass: " + "; ".join(failed))
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs-file", type=Path, required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--require-container", action="store_true")
    args = parser.parse_args()
    try:
        data = json.loads(args.runs_file.read_text(encoding="utf-8"))
        results = verify_release_gates(data, args.commit, args.require_container)
        print("Release quality gates passed:")
        for name in sorted(results):
            print(f"- {name}: {results[name]}")
        if not args.require_container:
            print("- Container Security: not applicable (no root Dockerfile)")
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
        print(f"Release quality gate FAILED: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Require the latest successful push workflow runs for a tagged commit."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REQUIRED_WORKFLOWS = {
    "CI",
    "Security",
    "Software Bill of Materials",
    "Container Security",
}


def verify_release_gates(data: object, commit_sha: str) -> dict[str, str]:
    if not isinstance(data, dict) or not isinstance(data.get("workflow_runs"), list):
        raise ValueError("GitHub Actions response must contain workflow_runs.")
    if len(commit_sha) != 40 or any(ch not in "0123456789abcdef" for ch in commit_sha.lower()):
        raise ValueError("Commit SHA must be a full 40-character hexadecimal value.")

    runs = data["workflow_runs"]
    latest: dict[str, dict] = {}
    for run in runs:
        if not isinstance(run, dict):
            continue
        if run.get("head_sha", "").lower() != commit_sha.lower() or run.get("event") != "push":
            continue
        name = run.get("name")
        if name not in REQUIRED_WORKFLOWS:
            continue
        created = run.get("created_at", "")
        if not isinstance(created, str) or not created:
            raise ValueError(f"Workflow run '{name}' has no creation timestamp.")
        if name not in latest or created > latest[name].get("created_at", ""):
            latest[name] = run

    missing = sorted(REQUIRED_WORKFLOWS - latest.keys())
    if missing:
        raise ValueError("Missing push workflow runs for tagged commit: " + ", ".join(missing))

    failed = []
    results = {}
    for name in sorted(REQUIRED_WORKFLOWS):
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
    args = parser.parse_args()
    try:
        data = json.loads(args.runs_file.read_text(encoding="utf-8"))
        results = verify_release_gates(data, args.commit)
        print("Release quality gates passed:")
        for name in sorted(results):
            print(f"- {name}: {results[name]}")
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
        print(f"Release quality gate FAILED: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

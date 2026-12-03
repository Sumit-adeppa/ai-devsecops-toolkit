#!/usr/bin/env python3
"""Static security policy checks for repository GitHub Actions workflows."""
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"
ACTION_REF = re.compile(r"^\s*(?:-\s*)?uses:\s*([^\s]+)@([0-9a-fA-F]{40})\s*(?:#.*)?$")
ERRORS = []


def display_path(path):
    try:
        return path.relative_to(ROOT).as_posix()
    except ValueError:
        return path.as_posix()


def report(path, message):
    ERRORS.append(f"{display_path(path)}: {message}")


def job_blocks(content):
    """Return top-level job blocks without evaluating workflow-controlled expressions."""
    lines = content.splitlines()
    jobs_index = next((i for i, line in enumerate(lines) if line == "jobs:"), None)
    if jobs_index is None:
        return []
    blocks = []
    current_name = None
    current_lines = []
    for line in lines[jobs_index + 1:]:
        if line and not line[0].isspace():
            break
        match = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", line)
        if match:
            if current_name is not None:
                blocks.append((current_name, "\n".join(current_lines)))
            current_name = match.group(1)
            current_lines = [line]
        elif current_name is not None:
            current_lines.append(line)
    if current_name is not None:
        blocks.append((current_name, "\n".join(current_lines)))
    return blocks


def checkout_steps(job_text):
    """Return every checkout action step block in a job."""
    steps = re.split(r"(?m)^[ ]{6}-[ ]+", job_text)
    return [
        step for step in steps
        if re.search(r"(?m)^\s*uses:\s*actions/checkout@", step)
    ]


def validate_workflow(path, content):
    if re.search(r"(?m)^\s*pull_request_target\s*:", content):
        report(path, "pull_request_target is prohibited; use pull_request.")
    if not re.search(r"(?m)^permissions:\s*$", content):
        report(path, "declare explicit workflow-level permissions.")

    blocks = job_blocks(content)
    if not blocks:
        report(path, "declare at least one job under jobs:.")
    for name, block in blocks:
        if not re.search(r"(?m)^[ ]{4}timeout-minutes:[ ]*[1-9][0-9]*[ ]*$", block):
            report(path, f"job '{name}' must set its own timeout-minutes value.")
        for step in checkout_steps(block):
            if not re.search(r"(?m)^[ ]{10}persist-credentials:[ ]*false[ ]*$", step):
                report(path, f"job '{name}' has a checkout step without persist-credentials: false.")

    for number, line in enumerate(content.splitlines(), 1):
        match = re.match(r"^\s*(?:-\s*)?uses:\s*", line)
        if not match:
            continue
        action = ACTION_REF.match(line)
        if not action:
            ERRORS.append(
                f"{display_path(path)}:{number}: pin every external action to a full 40-character commit SHA."
            )
            continue
        # Docker actions use a different immutable reference format and are not
        # used in this repository; require a full commit SHA for all action types.


def main():
    ERRORS.clear()
    files = sorted(WORKFLOWS.glob("*.yml")) + sorted(WORKFLOWS.glob("*.yaml"))
    if not files:
        print("No GitHub Actions workflow files found.")
        return 1
    for path in files:
        validate_workflow(path, path.read_text(encoding="utf-8"))
    if ERRORS:
        print("Workflow policy FAILED:")
        for error in ERRORS:
            print(f" - {error}")
        return 1
    print(f"Workflow policy PASSED for {len(files)} workflow files.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

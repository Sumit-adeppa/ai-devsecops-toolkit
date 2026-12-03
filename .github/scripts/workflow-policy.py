#!/usr/bin/env python3
"""Static security policy checks for repository GitHub Actions workflows."""
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / '.github' / 'workflows'
ACTION_REF = re.compile(r'^\s*(?:-\s*)?uses:\s*[^\s]+@([0-9a-fA-F]{40})\s*(?:#.*)?$')
ERRORS = []

def report(path, message):
    ERRORS.append(f'{path.relative_to(ROOT)}: {message}')

def main():
    files = sorted(WORKFLOWS.glob('*.yml')) + sorted(WORKFLOWS.glob('*.yaml'))
    if not files:
        print('No GitHub Actions workflow files found.')
        return 1
    for path in files:
        content = path.read_text(encoding='utf-8')
        if re.search(r'^\s*pull_request_target\s*:', content, re.MULTILINE):
            report(path, 'pull_request_target is prohibited; use pull_request.')
        if not re.search(r'^permissions:\s*$', content, re.MULTILINE):
            report(path, 'declare explicit workflow-level permissions.')
        if not re.search(r'^\s*timeout-minutes:\s*[1-9][0-9]*\s*$', content, re.MULTILINE):
            report(path, 'set an explicit timeout-minutes value.')
        for number, line in enumerate(content.splitlines(), 1):
            if re.match(r'^\s*(?:-\s*)?uses:\s*', line):
                if not ACTION_REF.match(line):
                    ERRORS.append(f'{path.relative_to(ROOT)}:{number}: pin every action to a full 40-character commit SHA.')
        if re.search(r'^\s*(?:-\s*)?uses:\s*actions/checkout@', content, re.MULTILINE):
            if not re.search(r'^\s*persist-credentials:\s*false\s*$', content, re.MULTILINE):
                report(path, 'checkout must set persist-credentials: false.')
    if ERRORS:
        print('Workflow policy FAILED:')
        for error in ERRORS:
            print(f' - {error}')
        return 1
    print(f'Workflow policy PASSED for {len(files)} workflow files.')
    return 0

if __name__ == '__main__':
    sys.exit(main())

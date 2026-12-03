# Development and Contribution Guide

## Scope

This guide applies to changes in this repository: GitHub Actions, Python utilities, scanner configuration, documentation, and optional local AI review.

## Branch and pull-request workflow

1. Start from the latest `main`.
2. Create a focused branch using the repository's naming conventions, such as `feat/`, `fix/`, `chore/`, `docs/`, or a phase-specific name.
3. Keep changes scoped to one logical outcome.
4. Add tests for behavior changes and update documentation for user-visible changes.
5. Run local validation.
6. Inspect the diff for credentials, private data, generated reports, and unrelated edits.
7. Open a pull request to `main`.
8. Review required checks and human review feedback before merging.

Do not push directly to `main` or assume an AI review is an approval.

## Local validation

Run checks relevant to the change:

```bash
python -m unittest discover -s tests -v
python .github/scripts/workflow-policy.py
python -m py_compile scripts/security_report.py scripts/audit-repository-hardening.py
```

For workflow changes, inspect triggers, permissions, timeouts, Action SHA pins, artifact retention, checkout credential persistence, expression injection risks, and secret exposure.

For report parser changes, add regression fixtures for valid, empty, malformed, and unexpected scanner output. Confirm conservative severity handling and secret redaction.

## Engineering practices

- Prefer Python standard library features unless a dependency is justified.
- Keep scanner parsers strict enough to reject malformed input.
- Use conservative severity mapping for unknown findings.
- Avoid printing secrets or sensitive scanner fields.
- Keep exceptions exact, narrow, justified, and time-limited.
- Keep network clients pinned to expected hosts and use HTTPS.
- Avoid adding workflow write permissions unless required.
- Do not execute untrusted pull-request code in privileged workflows.

## Documentation expectations

Update relevant files under `docs/` and the root README when appropriate. Document actual behavior, prerequisites, limitations, and operational risks. Do not describe skipped scanners or unverified repository settings as passing.

## Pull-request checklist

- [ ] Scope and rationale are clear.
- [ ] Tests added/updated and passing locally.
- [ ] Workflow policy check passes.
- [ ] No credentials, private keys, or raw sensitive reports are included.
- [ ] Scanner exclusions and exceptions are justified.
- [ ] Documentation reflects the implementation.
- [ ] CI and Security checks reviewed.
- [ ] Human review completed before merge.

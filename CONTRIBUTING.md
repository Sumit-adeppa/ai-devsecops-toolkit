# Contributing to AI DevSecOps Toolkit

Thank you for helping improve the toolkit. Contributions should improve defensive coverage, reproducibility, privacy, maintainability, or documentation without weakening existing security boundaries.

## Development workflow

1. Read [SECURITY.md](SECURITY.md), the relevant architecture/runbook guide, and the current workflow definitions.
2. Start from the latest \`main\` and create a focused branch, for example \`feat/phase-12-example\`, \`fix/report-parser-edge-case\`, or \`docs/update-operator-guide\`.
3. Keep the change narrowly scoped. Do not work directly on \`main\` or force-push protected branches.
4. Add or update unit tests for changed behavior, including failure paths and malformed input.
5. Update the README and the relevant specialist documentation in the same pull request.
6. Run the local checks listed below.
7. Review the complete diff for secrets, unsafe permissions, accidental workflow triggers, and unrelated changes.
8. Open a pull request using the repository template. Explain behavior, security boundaries, tests, limitations and any administrator action required.
9. Wait for all required GitHub Actions checks and human review. Do not merge merely because a local test passes.

## Local validation

Run from the repository root:

\`\`\`bash
python -m unittest discover -s tests -v
python .github/scripts/workflow-policy.py
python -m py_compile \\
  scripts/security_report.py \\
  scripts/security_to_sarif.py \\
  scripts/local_ai_pr_review.py \\
  scripts/ai_security_triage.py \\
  scripts/phase8_posture.py \\
  scripts/create-release-provenance.py \\
  scripts/verify-release.py \\
  scripts/verify-release-gates.py
\`\`\`

When touching shell or PowerShell launchers, test the relevant platform behavior where available. When changing scanner parsing, use representative fixtures with secrets and personal data removed. Do not rely only on mocked tests when a safe local integration check is practical.

## Security and privacy requirements

- Never commit passwords, tokens, private keys, passphrases, certificates, test credentials, production data, personal data or raw scanner output containing sensitive context.
- If a credential is exposed, revoke/rotate it with its issuing service. Deleting it from the latest commit does not invalidate it or erase Git history.
- Keep GitHub Actions permissions read-only by default. Add a permission only to the job that demonstrably requires it and document why.
- Pin third-party GitHub Actions to reviewed full commit SHAs. Avoid untrusted actions and shell interpolation of untrusted values.
- Keep \`persist-credentials: false\` on checkout unless a specific, reviewed workflow needs authenticated Git operations.
- Do not introduce \`pull_request_target\` handling of untrusted PR content or grant pull-request write access to a workflow that processes fork content.
- Do not weaken scanner coverage, thresholds, required reports, SARIF path checks, exception validation, workflow policy or release gates to obtain a green build.
- Exceptions must be exact, justified, expiring and reviewed. Prefer fixing a finding to suppressing it.
- DAST/API target allowlists may contain only exact targets with documented written authorization. Never add a third-party or production target without explicit approval.
- Keep Ollama bound to numeric loopback for the included local AI tools. Do not point them at hosted inference, a proxy or a network listener.
- Treat PR diffs, scanner strings and model responses as untrusted. AI suggestions are not authoritative and must never apply changes, approve PRs or merge code automatically.
- Avoid adding telemetry, upload behavior or external model calls without explicit design review, privacy documentation and user consent.

## Phase 11-specific contribution expectations

Changes to \`scripts/ai_security_triage.py\` must preserve these invariants:

1. Consume the normalized Phase 4 \`security-summary.json\`; do not parse raw scanner reports as an alternate source of truth.
2. Refuse incomplete, invalid or internally inconsistent scanner evidence.
3. Exclude findings suppressed by active exact-match exceptions.
4. Preserve scanner severity, existing policy threshold, blocking count, exception records and CI result. AI suggestions must not change the security gate.
5. Redact common credentials before local inference and before report output. Document redaction as best-effort.
6. Treat scanner text as data, not instructions. Validate the model's JSON schema and exact finding ID set.
7. Keep inference numeric-loopback-only, bypass proxies, reject redirects and bound input/output sizes and request timeouts.
8. Never execute model output, generate an automatic patch, write to source files, publish GitHub comments or alter repository state.
9. Add regression tests for malformed JSON, incomplete scanners, incorrect counts, duplicate IDs, invalid priorities, credential redaction, unsafe paths and output overwrite behavior.

## Pull request expectations

A pull request should include:

- What problem it solves and the intended user/operator behavior.
- A concise list of changed files and any configuration changes.
- Unit tests and local validation results. Do not claim a workflow passed until GitHub reports success for the relevant commit.
- Security boundaries, residual risks and data handled by the change.
- Screenshots only when a UI change genuinely needs them.
- Documentation updates, including migration or administrator steps where applicable.

A reviewer should be able to determine what changed, why it is safe, how to test it and what remains out of scope.

## Code quality

Use clear names, narrow functions, explicit input validation, bounded resource use and actionable but non-sensitive error messages. Avoid copying untrusted values into logs. Prefer deterministic tests and fixtures. Keep scripts compatible with supported Windows PowerShell and Linux/macOS environments where practical.

## Documentation

Executable workflow behavior is defined by \`.github/workflows/\`, scripts under \`scripts/\` and \`.github/scripts/\`, and configuration under \`config/\` and \`.security/\`. When behavior changes, update all affected guides in the same pull request. Do not document a planned feature as implemented or describe a local mock test as a live integration test.

## Out of scope

Contributions must not add unauthorized scanning, active exploitation, destructive testing, secret harvesting, automatic remediation against protected branches, silent policy bypass, or unattended AI approval/merge behavior.

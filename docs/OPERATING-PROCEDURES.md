# Operating Procedures

This guide provides repeatable maintainer procedures for ordinary changes, security findings, workflow failures, and repository audits. The workflow YAML and scripts remain authoritative.

## Pull-request review

1. Create a focused branch from the current `main`.
2. Keep each change limited to one logical task.
3. Add regression tests for changed behavior and update affected documentation.
4. Run relevant unit tests and static workflow-policy checks locally.
5. Inspect the complete diff, including generated files and configuration changes.
6. Confirm no credentials, private keys, raw scanner outputs, or production data are staged.
7. Open a pull request and wait for required CI and security checks.
8. Review scanner artifacts and resolve or explicitly disposition findings.
9. Obtain human approval before merging.

Automated and AI reviews are advisory. They do not replace source review, security judgment, or maintainer approval.

## Security finding handling

For each reported finding:

1. Identify the scanner, rule/advisory, affected path, severity, and evidence.
2. Confirm the finding against the original scanner output and current source.
3. Assess exploitability and impact in the actual application context.
4. Prefer code, dependency, or configuration remediation.
5. Add a policy exception only when remediation is not currently practical and the risk owner accepts the residual risk.
6. Use an exact scanner/rule/path match, a meaningful reason, and a finite expiry date.
7. Add or update regression tests where possible.
8. Rerun the relevant scanner and consolidated report.
9. Revisit exceptions before expiry and remove them when no longer needed.

Do not paste secret values into issues, pull-request comments, logs, or exception reasons. Rotate exposed credentials at their issuing service; deleting a value from the latest commit does not revoke it.

## Workflow failure triage

1. Open the failing workflow run and identify the first failing job and step.
2. Capture the workflow URL, commit SHA, tool version, exit code, and a short redacted log excerpt.
3. Determine whether the failure is a scanner finding, tool installation/runtime failure, malformed output, missing artifact, permission issue, timeout, or policy violation.
4. Fix the underlying cause. Do not convert a scanner failure into an empty report or disable a gate to obtain a green build.
5. Add a regression test when the failure exposes a parser or policy bug.
6. Rerun the relevant workflow and verify the result on the latest commit.

A missing scanner report is not equivalent to zero findings. A skipped local scanner is not a pass.

## Repository hardening review

Run the manual **Repository Hardening Audit** workflow. Review every PASS, FAIL, REVIEW, UNKNOWN, and ERROR state in its JSON artifact. Verify REVIEW and UNKNOWN directly in GitHub Settings; do not reinterpret them as PASS.

The audit is read-only. It does not configure branch protection, Actions permissions, secret scanning, Dependabot, or repository visibility. Those controls must be configured by an authorized repository administrator.

## DAST and API test procedure

Follow [DAST and API Security Testing](DAST-API-TESTING.md) and [Phase 6 readiness](PHASE-6-READINESS.md). Written authorization and a reviewed exact target are mandatory before dispatch. Do not broaden methods, rates, concurrency, or target scope through an ad hoc workflow input.

## Evidence and artifact handling

Treat scanner reports, SBOMs, hardening audit reports, and release artifacts as potentially sensitive metadata. Use configured artifact retention and repository access controls. Share only the minimum evidence needed for remediation and remove unnecessary local copies according to the project's retention practice.

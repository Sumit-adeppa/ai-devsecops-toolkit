# Phase 6: DAST and API Security Validation

## Status

**Phase 6 implementation was merged in PR #15 on 2026-12-08. The code and regression tests are in `main`; a separately authorized non-production scan and operational review remain outstanding.**

The merged increment hardens the manually dispatched OWASP ZAP passive-baseline and Schemathesis API workflows. No live target has been tested as part of the implementation.

The implementation adds:

- Human authorization attestation, approval reference, approver, non-production environment, active UTC test window, owner contact, stop conditions, and a written scope description.
- Strict HTTP(S) origin parsing and exact matching against `.security/allowed-targets.txt` before scanner requests.
- Explicit whole-origin confirmation for passive ZAP crawling.
- Repository-contained OpenAPI JSON/YAML validation, schema-size and operation-count limits, external-reference rejection, and approved GET-path filtering.
- Bounded Schemathesis execution: GET-only, one worker, up to 10 fuzzing examples per operation, a 10-minute job timeout, 2 requests per second, no redirects, a 5-second request timeout, and no retries.
- Aggregate-only ZAP and JUnit summaries. Raw scanner reports and run logs are not uploaded as workflow artifacts.
- Regression tests for authorization, origin parsing, time windows, schema containment, approved paths, and summary redaction.

The allowlist still contains no authorized live target by default, and no OpenAPI schema is included by default. Both workflows remain manual-dispatch only.

## Authorization and operational prerequisites

Before dispatch:

- Obtain written authorization from the system owner for the exact target and test window.
- Verify the approval record references that written approval and identifies the approver. Workflow inputs are human attestations, not cryptographic proof.
- Confirm the exact origin is added to `.security/allowed-targets.txt` through a reviewed change.
- Use an isolated staging/test environment with synthetic data wherever possible.
- Ensure the owner contact, monitoring, and stop conditions are valid and staffed.
- For ZAP, explicitly confirm that the whole origin may be passively crawled.
- For Schemathesis, commit a reviewed OpenAPI schema containing no secrets or sensitive customer data and provide a JSON array of 1-10 exact approved GET paths.

An allowlist entry and confirmation checkbox do not independently establish authorization. A human must verify the written approval and scope. No live scan is run as part of code implementation or CI.

## Workflow boundaries

### OWASP ZAP

`.github/workflows/dast-baseline.yml` runs the passive baseline only. It requires whole-origin approval and uses short output mode. Raw scan logs are kept on the runner and the workflow uploads only an aggregate JSON summary with seven-day retention.

### Schemathesis

`.github/workflows/api-contract-test.yml` accepts a repository-relative OpenAPI schema path and a JSON array of approved API paths. It rejects schemas outside the checkout, external `$ref` values, unapproved paths, and paths without GET operations.

The workflow uses the `examples`, `coverage`, and bounded `fuzzing` phases. `--max-examples 10` limits generated examples per operation in fuzzing; it does not limit predetermined examples and coverage cases. The job is capped at 10 minutes. The Schemathesis `--max-time` option is not used because it belongs to the separate `st fuzz` command, not `st run`.

GET-only testing does not guarantee that a particular GET handler is free of side effects. Use synthetic data and a controlled non-production environment.

## Acceptance checklist

- [x] Authorization, target, environment, scope, and test-window inputs are explicitly validated.
- [x] Exact-origin matching rejects credentials, paths, query strings, fragments, invalid ports, and look-alike hostnames.
- [x] Workflow validation executes before the scanner step.
- [x] OpenAPI path traversal and symlink escapes are rejected.
- [x] API checks are constrained to approved GET paths.
- [x] Scanner execution has bounded request rate, concurrency, runtime, redirects, retries, and fuzzing examples.
- [x] Raw scanner reports/logs are excluded from uploaded artifacts; only aggregate summaries are retained.
- [x] Regression tests have been added for positive and negative input cases.
- [x] CI passed on the pre-merge PR head (run 48022216621). The PR-triggered Security workflow was not recorded as completed in the implementation session; verify the merged-main checks before operational use.
- [ ] A human reviewer verifies workflow changes, scanner versions, permissions, output handling, and residual risk.
- [ ] A separately authorized staging run is reviewed after the PR is approved and merged.

Phase 6 must remain **in progress** until the remaining review, CI, and authorized operational validation criteria are met.

## Out of scope

Authenticated DAST, state-changing HTTP methods, active attack scans, production tests, and third-party systems are not enabled by this implementation. They require separate written authorization, a distinct test plan and threat model, dedicated test accounts, monitoring, explicit stop conditions, and human review.

## Source files

- `.github/scripts/phase6_validation.py`
- `.github/scripts/phase6_report.py`
- `.github/workflows/dast-baseline.yml`
- `.github/workflows/api-contract-test.yml`
- `tests/test_phase6_validation.py`
- `tests/test_phase6_report.py`
- `.security/allowed-targets.txt`
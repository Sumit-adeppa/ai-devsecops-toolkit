# Phase 6: DAST and API Security Validation Readiness

## Status

Phase 6 is a planned expansion, not a completed implementation. The repository currently contains manually dispatched OWASP ZAP passive-baseline and Schemathesis API contract workflows. Their presence does not mean a target has been tested or that Phase 6 is complete.

At the inspected documentation-branch state:

- `.security/allowed-targets.txt` contains no authorized live target.
- No OpenAPI schema is included by default.
- ZAP is configured for passive baseline checks, not active exploitation.
- Schemathesis is bounded to GET operations, one worker, up to 10 examples, a 60-second time budget, and a request rate of 2 per second.
- Authenticated DAST and active penetration-testing workflows are not enabled.

## Objectives for a future implementation

1. Make authorization, scope, environment, and test-window requirements explicit and auditable.
2. Validate the target origin against the reviewed exact-origin allowlist before any request is sent.
3. Validate that an API schema is a repository-contained JSON/YAML file and matches the approved API.
4. Keep request methods, concurrency, rate, examples, and runtime bounded by default.
5. Preserve useful reports without exposing credentials, tokens, personal data, or secret matches.
6. Distinguish workflow execution success from security acceptance and human review.
7. Add regression tests for invalid origins, missing authorization inputs, malformed schemas, path traversal, and unsafe option combinations.

## Mandatory preconditions

Before running either existing workflow:

- Obtain written authorization from the system owner.
- Record the exact origin, approved environment, scope, test window, permitted behavior, rate limits, contacts, and stop conditions.
- Prefer isolated staging with synthetic data and dedicated test accounts.
- Confirm operational monitoring and a response contact are available.
- Add only the specifically approved origin through a reviewed repository change.
- For API tests, commit the reviewed OpenAPI schema in the repository and confirm it contains no secrets or sensitive customer data.

An allowlist entry is a technical guardrail, not evidence of authorization. Do not test a system merely because its origin appears in the file.

## Acceptance criteria

Phase 6 should not be marked complete until applicable criteria are evidenced in a reviewed pull request:

- [ ] Scope and authorization inputs are explicit and validated.
- [ ] No network request occurs before target validation succeeds.
- [ ] Exact-origin matching rejects paths, queries, fragments, credentials, unexpected ports, and look-alike hostnames.
- [ ] Schema paths cannot escape the checked-out repository.
- [ ] Safe method, worker, rate, example, and time limits are enforced by executable workflow configuration.
- [ ] Reports use approved retention and do not expose credentials or sensitive values.
- [ ] Negative tests cover missing/invalid inputs and boundary cases.
- [ ] CI and Security workflows pass on the proposed commit.
- [ ] A human reviewer verifies workflow changes, permissions, tool versions, output handling, and residual risk.
- [ ] A real run is performed only after written authorization and uses the approved staging target.

## Out of scope unless separately approved

Authenticated scans, state-changing HTTP methods, active attack scans, production testing, and tests against third-party infrastructure are not authorized by this document. Any such capability requires a separate threat model, written test plan, explicit approval, dedicated credentials, monitoring, stop criteria, and human review.

## Source of truth

- `.github/workflows/dast-baseline.yml`
- `.github/workflows/api-contract-test.yml`
- `.security/allowed-targets.txt`

When these files change, update this guide and [DAST and API Security Testing](DAST-API-TESTING.md) in the same pull request.

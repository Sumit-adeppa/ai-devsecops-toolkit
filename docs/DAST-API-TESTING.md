# DAST and API Security Testing

## Workflow entry points

- `.github/workflows/dast-baseline.yml`: manually dispatched OWASP ZAP passive baseline.
- `.github/workflows/api-contract-test.yml`: manually dispatched Schemathesis GET-only API contract checks.

Both validate authorization and exact target scope before making requests. Neither runs automatically on pushes or pull requests. No authorized live origin or OpenAPI schema is supplied by default.

## Authorization requirements

Before dispatch:

1. Obtain written authorization from the system owner for the exact origin and test window.
2. Add only the approved origin to `.security/allowed-targets.txt` through a reviewed change.
3. Use a controlled non-production environment with synthetic data.
4. Record the approval reference, approver, owner contact, test window, approved scope, and stop conditions.
5. Ensure monitoring and an operational contact are available during the approved window.

The `authorization_confirmed` input is an attestation only. It does not prove that written authorization exists. A human reviewer must independently verify it. Production and third-party targets are not permitted by these workflow choices.

## OWASP ZAP passive baseline

The ZAP workflow requires:

- `target`: exact HTTP(S) origin in the allowlist.
- `authorization_confirmed`: explicit boolean confirmation.
- `approval_record`: JSON object with `reference` and `approved_by`.
- `environment`: staging, test, development, or local.
- `window_start` and `window_end`: ISO-8601 timestamps with timezone.
- `operational_controls`: JSON object with `owner_contact` and `stop_conditions`.
- `approved_scope`: human-readable approved scope.
- `whole_origin_confirmed`: explicit confirmation that the entire origin may be passively crawled.

ZAP uses baseline/passive checks only. Short output mode suppresses example URLs, raw scan logs are kept on the runner, and only an aggregate summary is uploaded. The artifact is retained for seven days.

## Schemathesis API contract checks

The API workflow requires:

- `target`: exact allowlisted origin.
- `schema_path`: repository-relative OpenAPI JSON/YAML file.
- `authorization_confirmed`, `approval_record`, `environment`, `window_start`, `window_end`, `operational_controls`, and `approved_scope`.
- `approved_api_paths`: JSON array of 1-10 exact OpenAPI path strings.

The validator requires each selected path to exist in the schema and define a GET operation. It rejects schemas outside the checkout, oversized schemas, excessive path/operation counts, and external references.

Execution is limited to GET, one worker, at most 10 fuzzing examples per selected operation, a 10-minute job timeout, 2 requests per second, no redirects, a 5-second request timeout, and zero retries. Only an aggregate JUnit summary is uploaded, with seven-day retention.

GET-only behavior is not a guarantee that an application endpoint has no side effects. Use synthetic data and non-production systems.

## Reporting and limitations

- Raw scan logs and scanner reports are not uploaded as artifacts.
- Aggregate summaries contain counts, not request URLs, response bodies, evidence, or finding descriptions.
- An aggregate summary is not a security acceptance decision; human triage is still required.
- No live target is configured in the default allowlist.
- No OpenAPI schema is included by default.
- Active scans, authenticated scans, production testing, and third-party testing are out of scope.

See [Phase 6 implementation and readiness](PHASE-6-READINESS.md) for acceptance criteria and remaining review requirements.
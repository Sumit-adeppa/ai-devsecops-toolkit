# DAST and API Security Testing

## Existing workflows

- `.github/workflows/dast-baseline.yml`: OWASP ZAP passive baseline.
- `.github/workflows/api-contract-test.yml`: Schemathesis API contract checks.

Both are manually dispatched and require an exact origin in `.security/allowed-targets.txt`. The base repository allowlist contains comments/examples only. No live target is configured by default.

## Authorization gate

Before testing:
1. Obtain written authorization from the system owner.
2. Confirm the exact origin, environment, allowed behavior, time window, and point of contact.
3. Prefer isolated staging with synthetic data.
4. Agree on monitoring and a stop procedure.
5. Add only the approved exact origin through a reviewed change.

An allowlist entry is a technical guardrail, not proof of permission. Do not test third-party or production systems without explicit authorization and an approved test plan.

## ZAP passive baseline

The workflow accepts an HTTP(S) origin, rejects credentials, path, query, and fragment components, and checks for an exact allowlist match. It runs ZAP baseline/passive checks with bounded execution settings.

This is not an active attack scan, authenticated scan, or full penetration test. It still sends requests to the target, so authorization and staging approval are mandatory.

## Schemathesis contract checks

The API workflow requires:
- An exact allowlisted origin.
- An OpenAPI JSON or YAML schema file committed in the repository.
- A repository-relative path that resolves inside the checkout.

The workflow is configured for GET-only checks, one worker, at most 10 examples, a 60-second time budget, and a request rate of 2 per second. GET-only does not guarantee that a particular API's GET handlers are free of side effects. Use staging and synthetic data.

The default input path is `openapi.yaml`, but no OpenAPI schema is included in the base repository tree. Add a schema only after confirming it describes the authorized API and contains no credentials or private customer data.

## Readiness and limitations

- Target allowlist: no real target configured in base repository.
- OpenAPI schema: no schema file present in base repository.
- ZAP passive workflow: implemented; live execution awaits approved target.
- Schemathesis workflow: implemented; live execution awaits approved target and schema.
- Active DAST/authenticated testing: not enabled.

Any expansion beyond passive and bounded GET-only defaults needs a separate written plan, explicit scope, dedicated test accounts, disposable data, request limits, monitoring, stop criteria, and human review.

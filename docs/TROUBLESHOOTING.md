# Troubleshooting

This guide covers common local and GitHub Actions failures. The workflow YAML and script implementations remain the source of truth.

## Scanner is reported as SKIP locally

**Likely cause:** The scanner executable is not installed or is not available on PATH.

**Resolution:** Install the scanner from its official project source, open a new terminal if PATH changed, verify the executable, and rerun the platform-specific launcher. A skipped scanner is not a successful scan.

## Python tests fail

Run from the repository root:

```bash
python --version
python -m unittest discover -s tests -v
```

Use Python 3.10 or newer. Inspect the first failing test and traceback, then fix the underlying issue. Do not remove or weaken a regression test solely to make CI green.

## Consolidated report exits with code 2

The report utility returns code 2 for report or policy validation errors. Check for:
- Missing required scanner reports when `--require-all` is enabled.
- Malformed JSON or a scanner output schema the parser does not recognize.
- Invalid `config/security-policy.json`.
- Invalid or expired exception entries.

Inspect `reports/raw/`, validate the JSON files, and compare them with the scanner versions pinned in the workflow. Add parser fixtures and regression tests when upgrading a scanner.

## Consolidated report exits with code 1

At least one active finding meets or exceeds the configured severity threshold. Review the original scanner output, validate the finding, remediate it, and rerun the workflow. Prefer a code/configuration fix over an exception.

## Workflow policy validation fails

Run:

```bash
python .github/scripts/workflow-policy.py
```

Check for explicit workflow permissions, job-level timeouts, checkout steps with `persist-credentials: false`, full 40-character commit SHA Action references, and prohibited `pull_request_target` usage. This script is a static guardrail, not a complete YAML parser or full GitHub Actions security analysis.

## DAST workflow rejects the target

Use an exact HTTP(S) origin, for example `https://staging.example.test`, without a path, query, fragment, username, or password. Confirm the exact origin appears as a non-comment line in `.security/allowed-targets.txt`.

Only add an origin after obtaining written authorization from the system owner. An allowlist entry is not proof of authorization.

## API contract workflow cannot find the schema

The schema must be a committed `.json`, `.yaml`, or `.yml` file inside the checked-out repository. Supply a repository-relative path without parent-directory traversal. The default `openapi.yaml` input is not usable until the project adds that file.

## Repository hardening audit reports UNKNOWN or REVIEW

These states mean the audit could not verify a setting or requires human judgment. They are not PASS. Check the relevant GitHub Settings page and rerun with a least-privilege read-only credential only if the required API endpoint needs additional permissions.

## Container scan is not applicable

The current workflow looks for a root-level `Dockerfile`. A Dockerfile nested under a service directory is not automatically included. If the repository adopts multiple images, add a reviewed build matrix for the actual Dockerfile locations.

## Release workflow rejects a tag

The release workflow requires a valid version tag whose commit is reachable from `origin/main`. Merge the intended, reviewed change into `main` before creating the release tag.

## Workflow artifact is missing

Inspect the failed scanner/job step first. The consolidated report requires the expected individual scanner artifacts. If a scanner fails before writing its report, the artifact upload or report aggregation can also fail. Fix the original scanner error rather than treating the missing artifact as an empty scan.

## Still blocked?

Record the workflow run URL, failing job and step, tool version, exit code, and redacted log excerpt. Do not paste tokens, credentials, private keys, or raw secret matches into an issue or pull request.

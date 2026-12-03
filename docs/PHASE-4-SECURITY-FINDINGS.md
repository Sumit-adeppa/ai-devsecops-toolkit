# Phase 4: Security findings management

## What this phase adds

Phase 4 normalizes results from Semgrep, Gitleaks, OSV-Scanner, Trivy, Checkov, and zizmor. The Security workflow collects each scanner's JSON report, produces a consolidated JSON and Markdown summary, and applies one severity threshold.

## Default blocking policy

`config/security-policy.json` defaults to blocking HIGH and CRITICAL findings. Lower severities remain visible for triage. The normalizer maps Semgrep/SARIF ERROR to HIGH, WARNING to MEDIUM, and NOTE to INFO. Gitleaks findings are HIGH. OSV entries with a numeric CVSS base score use that score; entries containing only a CVSS vector are conservatively marked HIGH until reviewed. Checkov findings without a severity value are MEDIUM.

The final report job fails when:
- An active finding meets or exceeds the configured threshold.
- A required scanner report is missing or invalid.
- An exception is malformed, expired, or too broad.
- Any scanner job fails, including a scanner installation or execution failure.

## Exception process

Exceptions are optional and the default allowlist is empty. Each exception must match exactly one scanner, rule identifier, and repository-relative path. Wildcards and parent-directory traversal are rejected. A meaningful reason and an expiry date in `YYYY-MM-DD` format are mandatory. Expired exceptions fail policy validation.

Example only:

```json
{
  "scanner": "semgrep",
  "rule_id": "python.security.example",
  "path": "src/example.py",
  "reason": "Reviewed false positive tracked in issue 123",
  "expires_on": "2099-12-31"
}
```

Do not add actual secret values or broad rules to the exception file. Prefer fixing the underlying issue instead of creating an exception.

## Report privacy and retention

The normalizer does not copy Gitleaks secret values, matched source lines, tokens, passwords, or author identity fields. Trivy secret matches are excluded. Gitleaks scanning uses redaction. Reports may still reveal repository paths, package names, advisories, and workflow findings, so they are retained as short-lived GitHub Actions artifacts for seven days and should be treated as sensitive metadata.

## Local execution

Python 3.10+ is required. Save scanner JSON reports in `reports/raw/` using each scanner's JSON output option, then run:

```bash
python scripts/security-report.py --input-dir reports/raw --policy config/security-policy.json
```

To require all six scanner reports:

```bash
python scripts/security-report.py --require-all
```

Run unit tests:

```bash
python -m unittest discover -s tests -v
```

Exit codes:
- `0`: no active findings meet the configured threshold and policy is valid.
- `1`: at least one active finding meets the threshold.
- `2`: invalid policy, expired exception, missing required report, or invalid scanner report.

## Limitations

- Normalized fields are a triage aid, not a replacement for original scanner output or manual review.
- Scanner JSON schemas can change. Review fixtures and parser tests when upgrading scanner versions.
- CVSS vectors are not re-scored by this script; unscored OSV findings default to HIGH for conservative triage.
- Absolute OSV paths are normalized to repository-relative paths when the checkout root can be identified.
- A clean report does not prove that a repository is secure.

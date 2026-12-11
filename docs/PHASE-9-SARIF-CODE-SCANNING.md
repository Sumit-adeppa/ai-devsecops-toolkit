# Phase 9: SARIF and GitHub Code Scanning Integration

## Objective

Publish the existing six-scanner security findings in GitHub Code Scanning by converting the privacy-conscious consolidated report into SARIF 2.1.0. The original consolidated JSON and Markdown reports remain the full audit record and continue to drive the HIGH/CRITICAL policy gate.

## Implementation

| File | Purpose |
|---|---|
| `scripts/security_to_sarif.py` | Validates the consolidated report and emits SARIF 2.1.0 |
| `tests/test_security_to_sarif.py` | Tests schema structure, rule mapping, locations, fingerprints, sanitization and fail-closed behavior |
| `.github/workflows/security.yml` | Generates, retains and uploads SARIF to GitHub Code Scanning |

## Data flow

1. Semgrep, Gitleaks, OSV-Scanner, Trivy, Checkov and zizmor run using their existing configurations and upload raw JSON.
2. The existing report normalizer validates the six scanner reports and creates consolidated JSON/Markdown output.
3. The SARIF converter accepts only a complete consolidated report with all six scanner statuses marked available and no report errors.
4. The converter writes six SARIF runs, one for each scanner, using stable scanner-specific automation IDs.
5. Exact-match, unexpired exceptions are excluded from SARIF so suppressed findings do not reappear as active Code Scanning alerts.
6. The SARIF file is retained as a seven-day artifact and uploaded to GitHub Code Scanning when the workflow event is eligible.

## SARIF behavior and guardrails

- Output schema version is **2.1.0**.
- CRITICAL/HIGH map to SARIF `error`, MEDIUM to `warning`, and LOW/INFO to `note`.
- Rule descriptors are deduplicated per scanner. Each result references its rule using `ruleId` and `ruleIndex`.
- The SARIF file omits synthetic fingerprints and supplies a repository-root URI base. The pinned GitHub upload action can derive its source-line fingerprint from the checked-out source, avoiding a metadata hash that would not represent the actual source line.
- File URIs must be repository-relative. Absolute paths, external URLs, control characters and parent traversal are rejected.
- Trivy's known `/work/` container mount is normalized to the repository-relative suffix. Other absolute paths remain rejected.
- Every active finding must have a safe file location. The converter refuses the complete SARIF upload rather than silently dropping a finding that GitHub could not display.
- Only explicitly selected normalized fields are included. SARIF does not serialize normalized finding titles or messages from any scanner; Semgrep messages may contain interpolated source values. Rule IDs, severities, repository-relative paths, line numbers, package identifiers and advisory metadata are retained where available. Raw secret values, Gitleaks matches, Trivy secret matches, author identities and arbitrary scanner fields are never copied.
- Findings covered by an exact-match, unexpired exception remain in the consolidated report but are excluded from SARIF.
- Missing/invalid scanner reports or consolidated report errors prevent SARIF generation. No partial/empty report is uploaded after an incomplete scan.
- The converter stops above 5,000 results for one scanner or when compressed output exceeds its 9 MB guardrail. It does not silently truncate findings.

## Workflow permissions and event handling

The Security workflow retains workflow-level `contents: read`. Only the consolidated report job receives `security-events: write`, which is needed for SARIF upload. No repository contents write, administration write or Actions write permission is added.

Code Scanning uploads are skipped for pull requests whose head repository differs from the base repository. Those runs can still retain a generated SARIF artifact when the report is complete. This avoids trying to publish code scanning results with a fork pull-request token that does not have the required write permission.

The repository is public. Availability of Code Scanning for private repositories depends on the repository's GitHub plan and feature configuration.

## Local execution

After creating a complete `reports/security-summary.json` using the existing report normalizer, run:

```bash
python scripts/security_to_sarif.py \
  --input-json reports/security-summary.json \
  --output-sarif reports/security-summary.sarif
```

The converter returns exit code 0 when the SARIF file is written, and exit code 2 when the source report is incomplete, malformed, unsafe to map, or exceeds the size/result limits.

## Validation and acceptance

The Phase 9 tests cover:

- SARIF 2.1.0 structure with six stable scanner runs.
- Severity and location mapping.
- Stable per-result fingerprints and deduplicated rule descriptors.
- Exact-match exception suppression.
- Exclusion of arbitrary extra fields and secret fixtures.
- End-to-end parsing of a Semgrep finding with a credential-like interpolated message, proving the expanded message is absent from SARIF.
- Repository path validation and Trivy mount normalization.
- Incomplete/malformed scanner reports and consolidated errors.
- Invalid scanner/severity values and CLI file output.

The Security workflow's Code Scanning upload step waits for GitHub processing. A successful local converter test or downloaded SARIF artifact alone does not prove GitHub accepted the analysis; verify the upload step in Actions and the resulting entries under Security → Code scanning.

## Limitations

SARIF includes only findings that can be safely associated with a repository file. The consolidated JSON/Markdown report remains the source of truth for all normalized findings, including findings that cannot be represented as source-located Code Scanning alerts. SARIF annotations supplement rather than replace the existing security threshold, scanner failures and consolidated report gate.

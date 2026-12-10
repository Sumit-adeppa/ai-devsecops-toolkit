# Security Operations Runbook

## Local checks

Run the platform-specific launcher:

```powershell
./scripts/security-check.ps1
```

```bash
bash scripts/security-check.sh
```

A missing scanner is reported as SKIP. SKIP is not a clean result. Install required tools and rerun; use the GitHub Actions run as the record for CI validation.

## Consolidated findings

The Security workflow collects Semgrep, Gitleaks, OSV-Scanner, Trivy, Checkov, and zizmor JSON reports. The normalizer is `scripts/security_report.py`; `scripts/security-report.py` is the compatibility launcher. Policy is in `config/security-policy.json`.

When scanner JSON reports are available in `reports/raw/`, run:

```bash
python scripts/security-report.py --input-dir reports/raw --policy config/security-policy.json
python scripts/security-report.py --require-all
```

Exit codes:
- `0`: valid policy and no active findings at or above the configured threshold.
- `1`: one or more active findings meet the threshold.
- `2`: invalid policy, malformed report, missing required report, or report validation error.

Unknown severities are treated conservatively as HIGH. OSV findings without numeric CVSS are also treated as HIGH. Secret values and Trivy secret matches are omitted from normalized findings.

## Exceptions

Prefer remediation over suppression. Exceptions must match exact scanner, rule ID, and repository-relative path. Wildcards and parent traversal are rejected. Each exception needs a reason and ISO expiry date (`YYYY-MM-DD`). Expired or malformed exceptions fail validation. Never put secret values into exception records.

## SBOM generation

Install Syft, then run:

```powershell
./scripts/generate-sbom.ps1
```

```bash
bash scripts/generate-sbom.sh
```

The output is `reports/sbom.cdx.json`. SBOMs disclose software inventory and should be handled as sensitive metadata.

## Repository hardening audit

The manual Repository Hardening Audit workflow runs `scripts/audit-repository-hardening.py` in read-only mode and uploads `reports/phase-5-hardening.json`.

- **PASS:** evidence supports the control.
- **FAIL:** evidence shows a required control is missing.
- **REVIEW:** human review is required.
- **UNKNOWN:** GitHub API access or plan limitations prevent verification.
- **ERROR:** unexpected API/network failure.

Use a least-privilege read-only token only when needed. Verify UNKNOWN and REVIEW controls directly in GitHub Settings. A successful script exit does not imply that every control is PASS.

## Suspected credential exposure

1. Revoke or rotate the credential at its issuing service.
2. Identify affected permissions and the potential exposure window.
3. Review relevant audit logs.
4. Remove the credential from source and prevent recurrence.
5. Assess Git history and workflow artifacts.
6. Notify affected owners through the appropriate private channel.

Removing a secret from the latest commit does not revoke it or erase historical copies. Never commit raw scanner reports, private keys, production data, or tokens.


## Continuous repository security posture (Phase 8)

Run **Actions → Security Posture Monitoring → Run workflow** to request a live ruleset audit, or let the weekly schedule run. The workflow checks active branch rulesets against `config/repository-security-baseline.json` and uploads a `phase-8-security-posture` JSON artifact with 30-day retention.

Interpret the audit result as follows:

- **PASS:** all configured ruleset requirements are satisfied and bypass metadata is visible with no always-bypass actor.
- **FAIL:** one or more configured controls are missing or below the baseline.
- **REVIEW:** bypass is configured or GitHub hides bypass details from the read-only caller.
- **UNKNOWN:** ruleset details could not be read or were incomplete.
- **ERROR:** an unexpected API or response error prevented evaluation.

Only PASS exits successfully. REVIEW and UNKNOWN are not passes. The Phase 8 workflow does not change repository settings; remediate findings manually through GitHub Settings and rerun the audit. It evaluates repository rulesets; use the Phase 5 Repository Hardening Audit for classic branch protection and other settings.

For live ruleset access, configure the repository-scoped `REPOSITORY_AUDIT_TOKEN` secret with **Administration: read** permission. Do not use a token with write access. Without the secret, the workflow falls back to `GITHUB_TOKEN` with `contents: read`, and restricted API responses become UNKNOWN.

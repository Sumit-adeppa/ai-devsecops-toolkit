# GitHub Actions Workflow Reference

The YAML files in `.github/workflows/` are the executable source of truth. This guide describes the current workflow configuration on `main` and the Phase 9 SARIF integration under review.

| Workflow | Trigger | Purpose |
|---|---|---|
| CI | Push to main/feat/fix/chore, PR to main, manual | Detect supported root manifests, run repository tests and detected project checks |
| Security | Push, PR, weekly schedule, manual | Run six scanners, consolidate findings, generate SARIF and upload eligible results to GitHub Code Scanning |
| Container Security | Push, PR, manual | Build and scan a root-level Dockerfile image, if present |
| Software Bill of Materials | Push, PR, manual | Generate a CycloneDX JSON repository SBOM |
| Authorized DAST Baseline | Manual only | Run OWASP ZAP passive baseline against an exact allowlisted origin |
| Authorized API Contract Test | Manual only | Run bounded Schemathesis checks against an allowlisted API and checked-in schema |
| Repository Hardening Audit | Manual or relevant PR paths | Phase 5 read-only repository settings audit, including classic branch protection |
| Security Posture Monitoring | Weekly schedule, manual dispatch, pushes to main/feat/feature/fix and relevant PR changes | Phase 8 ruleset baseline validation, scheduled drift audit and JSON evidence artifact |
| Release | Push of a version tag | Verify exact-commit CI/security gates, create provenance and SBOM, sign checksums, and publish a no-overwrite signed release bundle |

## CI

The CI workflow checks for root-level Maven, Gradle, npm, Python, and Go manifests. It runs the matching tests when configured. Gradle requires a committed wrapper for reproducible CI; npm requires a lockfile. The repository Python unit tests and workflow policy script are also run.

## Security

The Security workflow executes:
- Semgrep for static analysis.
- Gitleaks for exposed secrets across Git history.
- OSV-Scanner for dependency vulnerabilities.
- Trivy for filesystem vulnerabilities, misconfiguration, and secrets.
- Checkov for infrastructure-as-code checks.
- zizmor for GitHub Actions workflow analysis.

Scanner JSON reports are uploaded for seven days. A report job normalizes findings, applies the configured severity threshold and exact-match exceptions, and fails for blocking findings, invalid/missing required reports, or scanner job failures.

The report job retains the consolidated JSON/Markdown report and existing policy gate, then creates a SARIF 2.1.0 file only when all six scanner reports are valid and complete. It stores the SARIF file as a seven-day artifact and publishes it through a pinned `github/codeql-action/upload-sarif` action. Only the report job receives `security-events: write`; scanner jobs remain read-only. Fork pull requests skip Code Scanning upload. See [Phase 9](PHASE-9-SARIF-CODE-SCANNING.md).

## SBOM and container workflows

The repository SBOM workflow uses Syft and validates CycloneDX JSON before uploading a 14-day artifact. Container Security only builds an image when a root-level `Dockerfile` exists; it then runs Trivy and generates an image SBOM. A missing root Dockerfile means the image scan is not applicable to that repository layout, not that container security passed.

## DAST and API workflows

Both are manually dispatched and require a target origin to match `.security/allowed-targets.txt`. The DAST workflow uses ZAP passive baseline. The API workflow requires an OpenAPI schema file in the checkout and uses bounded GET-only Schemathesis checks. Written authorization is required before dispatch.

## Repository audit and release

The repository hardening audit uses a read-only GitHub API client. Results can be PASS, FAIL, REVIEW, UNKNOWN, or ERROR. UNKNOWN means the setting could not be verified and must not be counted as PASS.

The Phase 8 Security Posture Monitoring workflow reads active branch rulesets that apply to the actual default branch and compares their rules with `config/repository-security-baseline.json`. Push/PR events validate the script, baseline, unit tests and workflow policy; the live audit runs weekly or by manual dispatch. The audit is read-only and uploads `phase-8-security-posture` for 30 days. Configure the optional `REPOSITORY_AUDIT_TOKEN` Actions secret with repository Administration: read permission to inspect rulesets. With no suitable token, the report records UNKNOWN. Bypass metadata hidden from a read-only caller is reported as REVIEW. Only PASS is a passing audit state. Phase 8 does not replace the Phase 5 classic branch-protection audit. See [Phase 8](PHASE-8-SECURITY-POSTURE-MONITORING.md).

The release workflow is tag-triggered. The tagged commit must be reachable from `main`, and the latest push runs for CI, Security, and SBOM must succeed for that exact commit. Container Security is also required when a root-level Dockerfile exists. The workflow creates a source archive, a CycloneDX SBOM from that archive, a provenance manifest, a public signing key, a SHA-256 manifest, and an RSA-SHA256 signature. It verifies the complete bundle, expected source commit and trusted key fingerprint before publishing, and refuses to overwrite an existing GitHub Release for the tag. This no-overwrite check is not a replacement for GitHub `v*` tag rulesets or immutable-release settings. See [Release Operations](RELEASE-OPERATIONS.md).

## Permissions and operational notes

Workflows generally use `contents: read`. Release automation requires write permission to publish the release. Checkout steps disable persisted credentials, jobs set timeouts, and third-party Actions are pinned to full commit SHAs. Confirm actual workflow check names in GitHub before configuring branch protection required checks.

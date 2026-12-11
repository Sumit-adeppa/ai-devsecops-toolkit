# Scanner coverage

| Tool | Purpose | Default behavior |
|---|---|---|
| Semgrep CE | SAST and insecure code patterns | Runs default ruleset; findings fail the job |
| Gitleaks | Secrets in Git history | Redacted output; findings fail the job |
| OSV-Scanner | Known vulnerable dependencies | Scans manifests and lockfiles |
| Trivy | Filesystem vulnerabilities, secrets, and misconfiguration | HIGH/CRITICAL findings fail the job |
| Checkov | IaC and container configuration | Runs when IaC-like files exist; currently soft-fail for initial adoption |
| zizmor | GitHub Actions workflow security | Audits workflow files |
| OWASP ZAP | DAST | Manual, passive baseline only, exact allowlisted origin |
| Syft | SBOM | CycloneDX JSON repository and container-image inventory artifacts |
| Trivy image | Container security | HIGH/CRITICAL vulnerability and secret scan for root Dockerfile builds |
| Schemathesis | API contract testing | Manual, allowlist-gated, GET-only, rate-limited OpenAPI checks |

## Local execution

Install the scanners you need, then run:

- Linux/macOS: `bash scripts/security-check.sh`
- Windows PowerShell: `./scripts/security-check.ps1`

A missing scanner is reported as SKIP, not PASS. The CI workflow installs its scanner versions explicitly. Review upstream release notes before upgrading pinned versions.

## Known limits

- Dependency coverage depends on supported manifests and lockfiles.
- Static analysis cannot prove the absence of vulnerabilities.
- Checkov is initially soft-fail to support gradual adoption; review its findings and tighten policy after establishing a baseline.
- DAST passive baseline does not replace authenticated testing, manual penetration testing, or an approved active test plan.
- Nuclei, authenticated DAST, and active penetration testing are not enabled in the current workflows.

## Supply-chain and API checks

- `sbom.yml` creates a CycloneDX JSON SBOM and uploads it as a 14-day artifact.
- `container-security.yml` builds and scans only when a root-level Dockerfile exists; absence of a Dockerfile is reported as not applicable.
- `api-contract-test.yml` is manually dispatched, requires an allowlisted origin and an in-repository OpenAPI schema, and uses GET-only operations with one worker and a low request rate.
- See [Phase 2 documentation](PHASE-2-SUPPLY-CHAIN-API-TESTING.md) for authorization and safety boundaries.
\n## Consolidated findings (Phase 4)\n\nThe Security workflow uploads JSON from Semgrep, Gitleaks, OSV-Scanner, Trivy, Checkov, and zizmor, then builds a consolidated JSON and Markdown report. The default threshold blocks HIGH and CRITICAL findings. Scanner execution failures, missing or malformed reports, and invalid/expired exceptions fail the final job.\n\nThe normalizer excludes Gitleaks secret values and Trivy secret matches from the summary. Reports are retained as seven-day workflow artifacts. See [Phase 4 security findings management](PHASE-4-SECURITY-FINDINGS.md).\n

## Consolidated findings and SARIF (Phases 4 and 9)

The Security workflow uploads JSON from Semgrep, Gitleaks, OSV-Scanner, Trivy, Checkov and zizmor, then builds a consolidated JSON/Markdown report. The default threshold blocks HIGH and CRITICAL findings. Scanner failures, missing or malformed reports, and invalid/expired exceptions fail the consolidated policy job.

The normalizer excludes Gitleaks secret values and Trivy secret matches from the consolidated report. Phase 9 converts complete reports to SARIF 2.1.0 and publishes source-located findings to GitHub Code Scanning using a dedicated report-job permission. SARIF is blocked for incomplete reports, unsafe paths, and result/size overflow. Exact-match unexpired exceptions are excluded. The seven-day SARIF artifact is retained for review. See [Phase 4](PHASE-4-SECURITY-FINDINGS.md) and [Phase 9](PHASE-9-SARIF-CODE-SCANNING.md).

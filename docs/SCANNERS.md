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
- Nuclei, Schemathesis, and CycloneDX are planned extension points, not claimed as active checks in the current workflows.

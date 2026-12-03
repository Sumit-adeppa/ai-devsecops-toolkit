# AI DevSecOps Toolkit

A private-repository-first, local-AI-oriented toolkit for repeatable CI, application security testing, dependency hygiene, infrastructure scanning, and human-reviewed AI pull-request assistance.

> **Status:** Foundation implementation. The workflows and scripts are committed to the feature branch. They still require execution in GitHub Actions and validation against a representative application before this toolkit can be called production-ready.

## Principles

- **Defensive and authorized testing only.** Dynamic testing is opt-in and restricted to exact origins listed in `.security/allowed-targets.txt`.
- **Local AI by default.** The optional PR review configuration targets Ollama. No hosted LLM API key is required.
- **Least privilege.** Workflows use read-only repository permissions and checkout without persisted credentials.
- **Human approval.** AI output is advisory. It must never merge code, alter protected branches, or replace a security review.
- **No secrets in Git.** Use short-lived credentials through environment variables or a secret manager.
- **Transparent scan status.** A skipped local scanner is not a passing scan.

## Included capabilities

| Capability | Tool | Current implementation |
|---|---|---|
| CI | Native GitHub Actions | Detects common Java, Node.js, Python, and Go manifests and runs available tests |
| SAST | Semgrep Community Edition | `p/default` rules in CI and local scripts |
| Secret scanning | Gitleaks | Scans Git history with redacted output |
| Dependency vulnerabilities | OSV-Scanner | Scans supported manifests and lockfiles |
| Filesystem/config scan | Trivy | Vulnerability, misconfiguration, and secret scanners |
| IaC scan | Checkov | Scans IaC when present; initially soft-fail for baseline adoption |
| GitHub Actions audit | zizmor | Audits workflow files |
| DAST | OWASP ZAP | Manual workflow, passive baseline, exact-origin allowlist |
| Local AI PR assistance | Ollama + PR-Agent | Example local configuration; human-in-the-loop only |\n| SBOM | Anchore Syft | CycloneDX JSON repository SBOM uploaded as an artifact |\n| Container security | Trivy + Syft | Builds root Dockerfile when present, scans image, and emits image SBOM |\n| API contract testing | Schemathesis | Manual, allowlist-gated, GET-only, rate-limited OpenAPI checks |

**Not enabled:** Nuclei, authenticated DAST, and active penetration testing. These require separate scope, authorization, and an approved test plan.

## Repository layout

```text
.github/
  workflows/
    ci.yml
    security.yml
    dast-baseline.yml\n    sbom.yml\n    container-security.yml\n    api-contract-test.yml
  pull_request_template.md
.security/
  allowed-targets.txt
config/
  .pr_agent.toml
docs/
  LOCAL-AI-PR-REVIEW.md
  SCANNERS.md
scripts/
  security-check.sh
  security-check.ps1
.gitleaks.toml
.semgrepignore
SECURITY.md
CONTRIBUTING.md
docker-compose.ai.yml
```

## Quick start

### 1. Run CI

Push a feature branch and open a pull request to `main`. The CI workflow detects supported manifests and runs the corresponding tests.

- Java: Maven tests or Gradle wrapper tests.
- Node.js: `npm ci` and the package test script, if defined.
- Python: installs `requirements.txt` or `pyproject.toml`; runs pytest when a `tests/` directory exists.
- Go: `go test ./...`.

For Gradle, commit the Gradle wrapper. For Node.js, commit the lockfile used by `npm ci`.

### 2. Run security checks locally

Install the scanners you want to use, then run:

**Linux/macOS**
```bash
bash scripts/security-check.sh
```

**Windows PowerShell**
```powershell
./scripts/security-check.ps1
```

The scripts report missing tools as `SKIP`. Install skipped tools before treating the scan set as complete. Read [Scanner coverage](docs/SCANNERS.md) for scope and limitations.

### 3. Enable authorized passive DAST

1. Obtain written authorization for the target.
2. Add the exact origin (scheme + host + optional port, no path) to `.security/allowed-targets.txt`.
3. Commit the allowlist change for review.
4. In GitHub Actions, manually run **Authorized DAST Baseline** and provide the exact allowlisted origin.

The workflow runs the OWASP ZAP baseline/passive scan. It does not run an active attack scan. Do not add production or third-party targets without explicit authorization.

### 4. Generate a CycloneDX SBOM\n\nRun `bash scripts/generate-sbom.sh` on Linux/macOS or `./scripts/generate-sbom.ps1` in PowerShell. The output is `reports/sbom.cdx.json`. The `Software Bill of Materials` workflow also generates and uploads an SBOM artifact on pushes and pull requests.\n\n### 5. Run container scanning\n\nThe `Container Security` workflow builds and scans a root-level `Dockerfile` when one exists. It does not push images to a registry. If no root Dockerfile is present, the job reports that the scan is not applicable.\n\n### 6. Run authorized API contract checks\n\nThe manual `Authorized API Contract Test` workflow requires an exact allowlisted API origin and an OpenAPI JSON/YAML file committed in the repository. It runs GET-only checks with a single worker, low request rate, and a bounded time budget. Obtain written authorization and use a staging environment with synthetic data. See [Phase 2 documentation](docs/PHASE-2-SUPPLY-CHAIN-API-TESTING.md).\n\n### 7. Optional local AI PR review

See [Local AI PR Review](docs/LOCAL-AI-PR-REVIEW.md). The example uses Ollama on loopback and a local PR-Agent configuration. Hardware suitability is machine-dependent. Never expose the Ollama endpoint publicly or give an AI agent unattended write/merge permissions.

## GitHub repository hardening checklist

Configure these settings in repository settings after reviewing team requirements:

- [ ] Keep repository private if source confidentiality is required.
- [ ] Protect `main`: require pull requests, required CI/security checks, and at least one approval where practical.
- [ ] Require conversation resolution and dismiss stale approvals after new commits.
- [ ] Restrict force pushes and branch deletion on protected branches.
- [ ] Enable secret scanning / push protection if available on the current plan.
- [ ] Enable Dependabot alerts and security updates.
- [ ] Use a least-privilege GitHub App or fine-grained token; avoid long-lived personal access tokens.
- [ ] Review Actions permissions; keep workflow token read-only by default.
- [ ] Pin third-party Actions to reviewed full commit SHAs and update them through reviewed dependency updates.

The repository automation cannot verify every account-level setting. Check them directly in GitHub.

## Important limitations

- A green scan is not proof that software is secure.
- Scanner coverage depends on supported file formats, manifests, rules, and versions.
- Checkov is currently soft-fail to support initial adoption; review findings and tighten policy after a baseline is established.
- ZAP baseline is passive and unauthenticated in this implementation. It is not a complete penetration test.\n- Schemathesis is manual and GET-only by default. GET requests can still trigger side effects in a misdesigned API.\n- Container scanning only runs for a root-level Dockerfile; monorepos need an explicit reviewed build matrix.\n- SBOM artifacts are retained for 14 days and should be treated as potentially sensitive inventory data.
- The current CI detects root-level project manifests. Monorepos with nested manifests may need dedicated matrix jobs.
- GitHub plan and repository settings can affect availability of native security features.
- The local AI model setting is a starting point. Select a model appropriate for your system memory and performance.

## Security reporting

See [SECURITY.md](SECURITY.md) for responsible reporting and authorized testing boundaries. See [CONTRIBUTING.md](CONTRIBUTING.md) before proposing changes.

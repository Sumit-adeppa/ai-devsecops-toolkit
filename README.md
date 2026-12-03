# AI DevSecOps Toolkit

A private-repository-first toolkit for repeatable CI, defensive application security checks, dependency and infrastructure scanning, software inventory generation, release integrity, and optional local AI-assisted pull-request review.

> **Project status:** Phases 2 through 5 have implementation documentation in this repository. Phase 6 is the next planned expansion. Existing passive DAST and API contract workflows are present, but no live target is allowlisted and no OpenAPI schema is checked in by default. This toolkit is not a security certification or a substitute for an authorized penetration test.

## Principles

- **Authorized testing only:** Dynamic tests are manual and restricted to exact origins in `.security/allowed-targets.txt`.
- **Least privilege:** Workflows declare minimal permissions and checkout without persisted credentials.
- **Human review:** AI output is advisory. It must not merge code or replace engineering/security approval.
- **Secret hygiene:** Never commit credentials, private keys, test tokens, or production data.
- **Honest scan status:** SKIP, UNKNOWN, and REVIEW are not PASS.

## Capabilities

| Area | Tool or implementation | Workflow / entry point |
|---|---|---|
| CI | GitHub Actions; detects root-level Maven, Gradle, npm, Python, and Go manifests | `.github/workflows/ci.yml` |
| SAST | Semgrep Community Edition | `.github/workflows/security.yml` |
| Secret detection | Gitleaks, redacted output | `.github/workflows/security.yml` |
| Dependency vulnerabilities | OSV-Scanner | `.github/workflows/security.yml` |
| Filesystem, vulnerabilities, misconfiguration, secrets | Trivy | `.github/workflows/security.yml` |
| IaC scanning | Checkov, currently invoked with soft-fail | `.github/workflows/security.yml` |
| GitHub Actions security | zizmor and repository workflow policy script | `.github/workflows/security.yml`, `.github/scripts/workflow-policy.py` |
| Consolidated findings | Python report normalizer and severity policy gate | `scripts/security_report.py` |
| SBOM | Anchore Syft, CycloneDX JSON | `.github/workflows/sbom.yml` |
| Container scanning | Trivy image scan and Syft image SBOM when root Dockerfile exists | `.github/workflows/container-security.yml` |
| DAST | OWASP ZAP passive baseline | `.github/workflows/dast-baseline.yml` |
| API contract testing | Schemathesis, bounded GET-only checks | `.github/workflows/api-contract-test.yml` |
| Repository hardening | Read-only GitHub settings audit | `.github/workflows/repository-hardening.yml` |
| Release integrity | Source archive, SHA-256 manifest, SBOM, GitHub Release | `.github/workflows/release.yml` |
| Local AI PR review | Ollama and PR-Agent example configuration | `docker-compose.ai.yml`, `config/.pr_agent.toml` |

**Not enabled:** Nuclei, authenticated DAST, state-changing API testing, and active penetration testing. These require separate authorization, scope, and an approved test plan.

## Repository structure

```text
.github/
  scripts/
  workflows/
.security/
config/
docs/
scripts/
tests/
README.md
CONTRIBUTING.md
SECURITY.md
.gitleaks.toml
.semgrepignore
docker-compose.ai.yml
```

See [docs/README.md](docs/README.md) for the complete documentation index.

## Quick start

### Clone

```bash
git clone https://github.com/Sumit-adeppa/ai-devsecops-toolkit.git
cd ai-devsecops-toolkit
```

This is a private repository; GitHub authentication and repository access are required.

### Run local security checks

Windows PowerShell:

```powershell
./scripts/security-check.ps1
```

Linux/macOS:

```bash
bash scripts/security-check.sh
```

The scripts report missing tools as SKIP. Install scanners required for your assessment before treating the scanner set as complete.

### Run repository tests and workflow policy

```bash
python -m unittest discover -s tests -v
python .github/scripts/workflow-policy.py
```

Python 3.10+ is required for the reporting and audit utilities.

### Generate a CycloneDX SBOM

PowerShell: `./scripts/generate-sbom.ps1`

Linux/macOS: `bash scripts/generate-sbom.sh`

Output: `reports/sbom.cdx.json`. Treat SBOMs as potentially sensitive software inventory.

## Workflow summary

- **CI:** runs repository tests and detected root-level project checks. Gradle requires a committed wrapper; npm requires a lockfile for `npm ci`.
- **Security:** runs six scanners, uploads individual JSON artifacts, then creates a consolidated report. The default policy blocks HIGH and CRITICAL active findings. Scanner failures and missing/invalid required reports fail the workflow.
- **SBOM:** generates and validates CycloneDX JSON; artifact retention is 14 days.
- **Container Security:** only builds/scans a root-level `Dockerfile`; no Dockerfile means not applicable, not a passing image scan.
- **DAST/API:** manual only; requires written authorization and an exact allowlisted origin. API contract checks additionally require an in-repository OpenAPI file.
- **Repository Hardening Audit:** read-only settings audit; UNKNOWN and REVIEW results require manual verification.
- **Release:** tag commit must be reachable from `main`; assets include source archive, checksum manifest, and SBOM.

For detailed triggers, artifacts, and constraints, see [Workflow Reference](docs/WORKFLOWS.md).

## Authorized DAST and API testing

1. Obtain written authorization from the system owner.
2. Use a dedicated staging environment with synthetic data where possible.
3. Add the exact approved origin to `.security/allowed-targets.txt` through a reviewed change.
4. For API contract tests, add the correct OpenAPI JSON/YAML schema inside the repository.
5. Manually dispatch the appropriate workflow and monitor its bounded run.

The current ZAP workflow is passive baseline only. Schemathesis is configured for bounded GET-only checks. These checks still send requests and are not permission to test arbitrary systems.

## Documentation

Start at [docs/README.md](docs/README.md). Key guides:

- [Project overview](docs/PROJECT-OVERVIEW.md)
- [Architecture and data flows](docs/ARCHITECTURE.md)
- [Getting started](docs/GETTING-STARTED.md)
- [Workflow reference](docs/WORKFLOWS.md)
- [Configuration reference](docs/CONFIGURATION.md)
- [Scanner coverage](docs/SCANNERS.md)
- [Security operations](docs/SECURITY-OPERATIONS.md)
- [Operating procedures](docs/OPERATING-PROCEDURES.md)
- [DAST and API testing](docs/DAST-API-TESTING.md)
- [Phase 6 readiness and acceptance criteria](docs/PHASE-6-READINESS.md)
- [Release operations](docs/RELEASE-OPERATIONS.md)
- [Threat model](docs/THREAT-MODEL.md)
- [Troubleshooting](docs/TROUBLESHOOTING.md)
- [Phase 2: Supply chain and API testing](docs/PHASE-2-SUPPLY-CHAIN-API-TESTING.md)
- [Phase 3: Release governance](docs/PHASE-3-RELEASE-GOVERNANCE.md)
- [Phase 4: Security findings](docs/PHASE-4-SECURITY-FINDINGS.md)
- [Phase 5: Repository hardening](docs/PHASE-5-REPOSITORY-HARDENING.md)
- [Local AI PR review](docs/LOCAL-AI-PR-REVIEW.md)

## Repository hardening checklist

Configure and verify these controls in GitHub Settings:

- [ ] Protect `main`; require pull requests and suitable status checks.
- [ ] Require conversation resolution and review handling appropriate to the team.
- [ ] Restrict force pushes and branch deletion.
- [ ] Keep Actions default token permissions read-only.
- [ ] Prevent Actions from approving pull requests.
- [ ] Enable Dependabot alerts/security updates and available secret protections.
- [ ] Restrict who can create release tags and publish releases.
- [ ] Review collaborators, tokens, and environment secrets periodically.

The audit workflow cannot verify every setting under every GitHub plan/permission combination. UNKNOWN is not PASS; confirm unresolved controls directly in GitHub Settings. See [Phase 5 documentation](docs/PHASE-5-REPOSITORY-HARDENING.md).

## Limitations

- A green scan does not prove the application is secure.
- Scanner coverage depends on supported file formats, manifests, rules, and tool versions.
- Checkov is currently run with soft-fail in the Security workflow; review its findings rather than interpreting the job status alone as a clean IaC result.
- Passive ZAP is not authenticated DAST or a full penetration test.
- GET-only API testing can still trigger side effects in an API that violates HTTP semantics.
- Container scanning only covers a root-level Dockerfile in the current workflow.
- CI detects root-level manifests; monorepos with nested manifests may need dedicated matrix jobs.
- SBOMs and scanner reports can reveal sensitive inventory and repository details.
- Release checksums detect changes relative to the manifest but do not independently authenticate the publisher.
- GitHub plan and permission settings can affect native security feature availability.

## Security and contributions

Read [SECURITY.md](SECURITY.md) for vulnerability reporting and [CONTRIBUTING.md](CONTRIBUTING.md) before proposing changes. Only test systems you own or are explicitly authorized to assess.

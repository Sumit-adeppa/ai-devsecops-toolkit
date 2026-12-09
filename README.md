# AI DevSecOps Toolkit

A private-repository-first DevSecOps toolkit for repeatable CI, defensive application security checks, dependency and infrastructure scanning, software inventory generation, release integrity, repository-hardening audits, and optional local AI-assisted pull-request review.

> **Development status:** Phases 1–5 are in `main`. Phase 6 was merged in PR #15; a separately authorized non-production DAST/API run remains outstanding. Phase 7 release signing and provenance are being reviewed on `phase-7/release-signing-provenance` and are **not yet merged**. This README distinguishes merged capabilities from pending Phase 7 work.

## Project goals

- Detect common insecure source patterns and exposed secrets.
- Identify known dependency vulnerabilities and infrastructure misconfigurations.
- Run repeatable CI checks for supported project manifests.
- Normalize scanner output into a consistent report with a configurable severity gate.
- Generate CycloneDX software bills of materials (SBOMs).
- Build and scan a root-level container image when a Dockerfile is present.
- Provide bounded, manually dispatched API contract checks and a passive DAST baseline for explicitly authorized targets.
- Audit selected GitHub repository security settings without modifying them.
- Package reviewed commits with source archives, signed checksums, provenance, and an SBOM.
- Support optional local AI-assisted pull-request review while retaining human approval and merge control.

## Capabilities and implementation status

| Phase | Capability | Implementation |
|---|---|---|
| **Phase 1: CI and baseline security** | Continuous integration and baseline security scanning | GitHub Actions CI and security workflows |
| **Phase 2: Supply-chain and API security** | CycloneDX SBOM, container image scanning, bounded OpenAPI contract testing | Anchore Syft, Trivy, Schemathesis |
| **Phase 3: Release governance** | Workflow policy checks, Dependabot for GitHub Actions, tagged release integrity | Python workflow-policy checker, Dependabot configuration, release workflow |
| **Phase 4: Security findings management** | Six-scanner JSON aggregation, severity normalization, exact-match exceptions, consolidated JSON/Markdown reports | `scripts/security_report.py`, `config/security-policy.json` |
| **Phase 5: Repository hardening** | Read-only GitHub settings audit and administrator hardening guidance | `scripts/audit-repository-hardening.py`, `.github/workflows/repository-hardening.yml` |
| **Phase 6: DAST and API validation** | Authorization/scope validation, exact-origin allowlisting, passive ZAP, bounded approved-path Schemathesis checks | Merged in PR #15; live validation still requires written authorization |
| **Phase 7: Release integrity** | RSA-SHA256 signed checksums, release provenance, exact-commit workflow gates, offline consumer verification | Implemented on `phase-7/release-signing-provenance`; CI passed 67 tests including a real OpenSSL signing/verification test. Security scan and signed-tag release validation remain prerequisites; not merged |

### Security scanners

| Tool | Purpose | Current behavior |
|---|---|---|
| Semgrep Community Edition | Static application security testing | Findings fail the scanner job |
| Gitleaks | Secret detection across Git history | Redacted output; findings fail the scanner job |
| OSV-Scanner | Known dependency vulnerabilities | Scans supported manifests and lockfiles |
| Trivy | Filesystem vulnerabilities, secrets, and misconfiguration | HIGH/CRITICAL findings fail the scanner job |
| Checkov | Infrastructure-as-code checks | Currently soft-fail during initial adoption; findings still require review |
| zizmor | GitHub Actions workflow security | Audits workflow definitions |

The Security workflow collects scanner JSON reports and runs the consolidated policy gate. The default policy blocks active HIGH and CRITICAL findings. Scanner execution failures, missing or invalid required reports, and invalid or expired exceptions also fail the consolidated job. Checkov's soft-fail setting means its findings must be reviewed separately rather than treated as a blocking gate.

### Additional integrations

- **SBOM:** Syft generates CycloneDX JSON repository and container-image inventories.
- **Container security:** Trivy scans a locally built image when a root-level `Dockerfile` exists. The workflow does not push the image to a registry.
- **API contract testing:** Schemathesis is manually dispatched, allowlist-gated, and restricted to GET operations with bounded examples, time, workers, and request rate.
- **DAST:** OWASP ZAP passive baseline workflow is manually dispatched and requires an exact allowlisted origin.
- **Release integrity in `main`:** The current tag workflow validates that the tagged commit is reachable from `main`, then creates a source archive, SHA-256 checksum manifest, CycloneDX SBOM, and GitHub Release assets. The baseline manifest is unsigned.
- **Phase 7 release integrity branch:** Adds an RSA-SHA256 signature, provenance manifest, trusted public-key fingerprint comparison, exact-commit CI/security gates, offline verification, and a no-overwrite release guard. CI has passed 67 tests, including a real OpenSSL cryptographic round trip. These changes are not active on `main` until reviewed and merged; the tag-triggered release, signing-secret setup, and `v*` tag protections still require maintainer validation.
- **Local AI review:** Optional Ollama and PR-Agent example configuration is provided. AI output is advisory and must not be granted unattended merge permissions.

## Phase 5 status and repository hardening

Phase 5 adds a **read-only audit** of selected GitHub repository controls. It reports:

- **PASS:** the API returned evidence that a control meets the expected setting.
- **FAIL:** the API returned evidence that a required control is missing.
- **REVIEW:** a human decision or manual verification is required.
- **UNKNOWN:** the workflow token or GitHub plan did not expose enough information to verify the control.
- **ERROR:** an unexpected API or network failure occurred.

The audit does not change repository settings. Repository administrators must configure and verify branch protection or rulesets, pull-request requirements, Actions permissions, Dependabot, available secret protections, collaborator access, and release/tag permissions in GitHub Settings.

**Phase 5 should not be described as fully hardened until its completion criteria in [Phase 5: Repository Hardening](docs/PHASE-5-REPOSITORY-HARDENING.md) have been verified.** In particular, UNKNOWN and REVIEW are not PASS, and a successful audit workflow run alone is not proof of completion.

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

See [docs/README.md](docs/README.md) for the documentation index and phase guides.

## Quick start

### Prerequisites

- Git and access to this private GitHub repository.
- Python 3.10 or newer for the reporting, workflow-policy, and repository-audit utilities.
- Optional local scanners: Semgrep, Gitleaks, OSV-Scanner, Trivy, Checkov, and zizmor.
- Anchore Syft for local SBOM generation.
- Docker for container workflows and optional local Ollama.
- A committed OpenAPI schema and an explicitly authorized staging target only when running API contract tests.

Install tools from their official project documentation. CI pins selected tool versions in workflow definitions.

### Clone

```bash
git clone https://github.com/Sumit-adeppa/ai-devsecops-toolkit.git
cd ai-devsecops-toolkit
```

This is a private repository; authenticate with GitHub and confirm repository access.

### Run local security checks

Windows PowerShell:

```powershell
./scripts/security-check.ps1
```

Linux/macOS:

```bash
bash scripts/security-check.sh
```

Unavailable tools are reported as `SKIP`. A skipped scanner is not a pass. Install every scanner required for your assessment and rerun.

### Run tests and workflow policy checks

```bash
python -m unittest discover -s tests -v
python .github/scripts/workflow-policy.py
python -m py_compile scripts/security_report.py scripts/audit-repository-hardening.py
```

Run commands from the repository root.

### Generate a CycloneDX SBOM

Install Syft first.

PowerShell:

```powershell
./scripts/generate-sbom.ps1
```

Linux/macOS:

```bash
bash scripts/generate-sbom.sh
```

Output: `reports/sbom.cdx.json`. Treat SBOMs as potentially sensitive software inventory. Do not commit generated reports unless an explicitly reviewed process requires it.

## GitHub Actions workflows

| Workflow | Purpose |
|---|---|
| CI | Runs repository tests and checks supported root-level Maven, Gradle, npm, Python, and Go manifests |
| Security | Runs six scanners and consolidates their reports |
| Software Bill of Materials | Generates and validates a CycloneDX JSON repository SBOM |
| Container Security | Builds and scans a root-level Dockerfile image when present |
| Authorized DAST Baseline | Manually runs OWASP ZAP passive baseline against an exact allowlisted origin |
| Authorized API Contract Test | Manually runs bounded Schemathesis checks against an allowlisted origin and repository-contained OpenAPI schema |
| Repository Hardening Audit | Manually runs a read-only GitHub repository settings audit; pull requests validate the code path |
| Release | Validates a version tag against `main` and creates source, checksum, and SBOM release assets |

CI currently detects root-level manifests. Nested projects in a monorepo may require explicit workflow matrix entries. Gradle requires a committed wrapper, and npm requires a lockfile for deterministic installation.

For exact triggers, artifacts, and constraints, see [Workflow Reference](docs/WORKFLOWS.md).

## Authorized API and DAST testing

Dynamic and API testing must only target systems that you own or are explicitly authorized to assess.

1. Obtain written authorization from the system owner.
2. Prefer a dedicated staging environment with synthetic data.
3. Add only the exact approved origin to `.security/allowed-targets.txt` through a reviewed change.
4. For API contract checks, commit the reviewed OpenAPI JSON/YAML schema inside the repository.
5. Manually dispatch the appropriate workflow and monitor its bounded run.

The current ZAP workflow is passive baseline only. Schemathesis uses bounded GET-only operations. These workflows still send network requests; an allowlist entry is a technical guardrail, not proof of authorization. Do not test arbitrary production or third-party systems.

## Documentation

Start with [Project Documentation](docs/README.md).

- [Project overview](docs/PROJECT-OVERVIEW.md)
- [Architecture and data flows](docs/ARCHITECTURE.md)
- [Getting started](docs/GETTING-STARTED.md)
- [Workflow reference](docs/WORKFLOWS.md)
- [Configuration reference](docs/CONFIGURATION.md)
- [Scanner coverage](docs/SCANNERS.md)
- [Security operations](docs/SECURITY-OPERATIONS.md)
- [Operating procedures](docs/OPERATING-PROCEDURES.md)
- [Threat model](docs/THREAT-MODEL.md)
- [Troubleshooting](docs/TROUBLESHOOTING.md)
- [Phase 2: Supply-chain and API security](docs/PHASE-2-SUPPLY-CHAIN-API-TESTING.md)
- [Phase 3: Release governance](docs/PHASE-3-RELEASE-GOVERNANCE.md)
- [Phase 4: Security findings management](docs/PHASE-4-SECURITY-FINDINGS.md)
- [Phase 5: Repository hardening](docs/PHASE-5-REPOSITORY-HARDENING.md)
- [Phase 6: DAST/API readiness](docs/PHASE-6-READINESS.md)
- [Phase 7: Release operations](docs/RELEASE-OPERATIONS.md)
- [Phase 7: Release integrity audit](docs/PHASE-7-RELEASE-INTEGRITY-AUDIT.md)
- [Local AI pull-request review](docs/LOCAL-AI-PR-REVIEW.md)
- [Contribution guide](CONTRIBUTING.md)
- [Security policy](SECURITY.md)

## Repository hardening checklist

Configure and verify these controls in GitHub Settings:

- [ ] Protect `main` with a branch rule or ruleset.
- [ ] Require pull requests and suitable status checks.
- [ ] Configure review and conversation-resolution requirements appropriate to the maintainer model.
- [ ] Restrict force pushes and branch deletion.
- [ ] Keep Actions default token permissions read-only.
- [ ] Prevent Actions from approving pull requests.
- [ ] Enable Dependabot alerts/security updates and available secret protections.
- [ ] Restrict who can create release tags and publish releases.
- [ ] Review collaborators, tokens, and environment secrets periodically.
- [ ] Rerun the read-only Phase 5 audit and investigate every FAIL, REVIEW, UNKNOWN, or ERROR.

GitHub plan and permission limitations may prevent the audit from verifying some controls. Verify unresolved items directly in Settings. See [Phase 5 documentation](docs/PHASE-5-REPOSITORY-HARDENING.md).

## Limitations

- A green scan does not prove that an application or repository is secure.
- Scanner coverage depends on supported file formats, manifests, rules, and tool versions.
- Checkov is currently soft-fail; review its findings rather than interpreting job success as a clean IaC result.
- Passive ZAP is not authenticated DAST or a full penetration test.
- GET-only API testing can still trigger side effects if an API violates HTTP semantics.
- Container scanning only covers a root-level Dockerfile in the current workflow.
- CI detects root-level manifests; nested monorepo projects may need dedicated matrix jobs.
- SBOMs and scanner reports can reveal sensitive inventory and repository details.
- The release workflow on `main` still publishes an unsigned checksum manifest. The Phase 7 branch adds signature and provenance controls, but those are not active until reviewed and merged. A passing branch CI run does not verify the production signing secrets, GitHub tag rulesets, immutable-release settings, or a real tag-triggered publication.
- GitHub plan and permission settings affect native security feature availability.
- Local scripts may report missing scanners as SKIP; skipped tools are not successful checks.

## Security and contributions

Read [SECURITY.md](SECURITY.md) for vulnerability reporting and [CONTRIBUTING.md](CONTRIBUTING.md) before proposing changes. Never commit credentials, private keys, test tokens, production data, or raw scanner reports. Only test systems you own or are explicitly authorized to assess.

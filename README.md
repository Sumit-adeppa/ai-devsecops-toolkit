# AI DevSecOps Toolkit

A GitHub Actions-based DevSecOps toolkit for continuous integration, application and dependency security scanning, infrastructure checks, software inventory generation, authorized DAST/API validation, repository-hardening audits, and release integrity.

The toolkit combines free and open-source security tools with policy-driven automation. It is designed to provide repeatable checks and useful evidence for developers and maintainers. A green pipeline is not a guarantee that software is secure.

## Project status

The implementation is maintained on the default `main` branch. **Phases 1–9 have been implemented and merged.** Phase 8 was merged through [PR #20](https://github.com/Sumit-adeppa/ai-devsecops-toolkit/pull/20) on December 10, 2026. Phase 7 was merged through [PR #16](https://github.com/Sumit-adeppa/ai-devsecops-toolkit/pull/16) on December 9, 2026.

| Phase | Scope | Status |
|---|---|---|
| **1. CI and baseline security** | GitHub Actions CI, baseline static analysis and secret detection | Implemented in `main` |
| **2. Supply-chain and API security** | CycloneDX SBOM, container scanning and bounded API contract testing | Implemented in `main` |
| **3. Release governance** | Workflow policy checks, Dependabot configuration and tagged release workflow | Implemented in `main` |
| **4. Security findings management** | Six-scanner report aggregation, severity normalization, exact-match exceptions and policy gate | Implemented in `main` |
| **5. Repository hardening** | Read-only audit of selected GitHub repository controls and administrator guidance | Implemented in `main`; manual settings review remains |
| **6. DAST and API validation** | Authorization/scope checks, exact-origin allowlisting, passive ZAP and bounded Schemathesis checks | Merged through [PR #15](https://github.com/Sumit-adeppa/ai-devsecops-toolkit/pull/15); live testing still requires written authorization |
| **7. Release integrity** | RSA-SHA256 signed checksums, release provenance, exact-commit workflow gates, offline verification and no-overwrite publishing | Merged through [PR #16](https://github.com/Sumit-adeppa/ai-devsecops-toolkit/pull/16); production signing setup and controlled release validation remain |
| **8. Continuous repository posture** | Versioned baseline, active ruleset drift detection, weekly read-only audit and retained JSON evidence | Merged through [PR #20](https://github.com/Sumit-adeppa/ai-devsecops-toolkit/pull/20); read-only token setup and live audit review remain |
| **9. SARIF and Code Scanning** | Convert six-scanner results to sanitized SARIF 2.1.0 and upload source-located alerts to GitHub Code Scanning | Merged into `main` through [PR #21](https://github.com/Sumit-adeppa/ai-devsecops-toolkit/pull/21) |
| **10. Privacy-first local AI PR review** | Retrieve PR diffs, redact common secrets, review with local Ollama and save a local advisory report | Implemented on `feat/phase-10-local-ai-pr-review`; all five GitHub Actions workflows passed; awaiting review and merge |

**Phase 7 validation:** PR #16 passed all four GitHub Actions checks: CI, Security, Software Bill of Materials and Container Security. CI ran **67 Python unit tests**, including a real OpenSSL RSA-3072 signing/verification integration test that confirms tampering is rejected. The Phase 7 code is merged; a production tag-triggered release has not yet been executed.

The release workflow will fail closed until its signing secrets and trusted fingerprint variable are configured. Repository administrators must also configure and verify release-tag protections and immutable-release settings where supported.

## What the toolkit does

- Runs repository tests and supported root-level project checks in GitHub Actions.
- Scans source code, Git history, dependencies, container filesystems and infrastructure-as-code.
- Consolidates scanner output into normalized JSON and Markdown reports, with SARIF 2.1.0 output for GitHub Code Scanning.
- Applies configurable severity thresholds and narrowly scoped, expiring finding exceptions.
- Generates CycloneDX software bills of materials for repository and container inventory.
- Runs manually dispatched, bounded DAST/API checks only against explicitly authorized and allowlisted targets.
- Audits selected GitHub repository security settings without changing them.
- Monitors default-branch repository rulesets against a version-controlled baseline on a weekly schedule and on demand.
- Packages source and SBOM release assets with signed checksums and provenance.
- Provides optional local AI-assisted pull-request review as advisory input only, using a tested CLI runner with secret redaction and loopback-only Ollama inference.

## Security tooling

| Tool | Purpose | Pipeline behavior |
|---|---|---|
| **Semgrep Community Edition** | Static application security testing (SAST) | Scanner findings are reported and treated as blocking according to the security workflow |
| **Gitleaks** | Secret detection in repository history | Redacted findings; detected secrets fail the scanner job |
| **OSV-Scanner** | Known dependency vulnerabilities | Scans supported dependency manifests and lockfiles |
| **Trivy** | Filesystem vulnerabilities, secrets and misconfiguration | HIGH/CRITICAL findings are blocking |
| **Checkov** | Infrastructure-as-code security checks | Currently configured as soft-fail during adoption; findings still require review |
| **zizmor** | GitHub Actions workflow security | Audits workflow definitions |

The Security workflow collects scanner reports and runs the consolidated policy gate. The default policy blocks active HIGH and CRITICAL findings. Scanner failures, missing or invalid required reports, and invalid or expired exceptions cause the consolidated job to fail. Checkov's soft-fail setting means a successful workflow does not by itself establish that IaC findings are absent or resolved.

Related documentation: [Scanner coverage](docs/SCANNERS.md), [Security operations](docs/SECURITY-OPERATIONS.md), [Configuration reference](docs/CONFIGURATION.md).

## GitHub Actions workflows

| Workflow | Trigger / purpose |
|---|---|
| **CI** | Push, pull request and manual. Enforces workflow policy, runs Python unit tests, and detects supported root-level Maven, Gradle, npm, Python and Go manifests. |
| **Security** | Push, pull request, weekly schedule and manual. Runs six scanners, consolidates findings, generates SARIF and publishes eligible results to GitHub Code Scanning. |
| **Software Bill of Materials** | Push, pull request and manual. Generates and validates a CycloneDX JSON repository SBOM. |
| **Container Security** | Push, pull request and manual. Builds and scans a root-level Dockerfile image when present. |
| **Authorized DAST Baseline** | Manual only. Runs OWASP ZAP passive baseline against an exact allowlisted origin. |
| **Authorized API Contract Test** | Manual only. Runs bounded Schemathesis checks against an allowlisted target and repository-contained OpenAPI schema. |
| **Repository Hardening Audit** | Manual and relevant pull-request paths. Runs the Phase 5 read-only GitHub settings audit or validates the audit code path. |
| **Security Posture Monitoring** | Weekly schedule, manual dispatch, push and relevant pull-request changes. Validates the Phase 8 audit and performs scheduled/on-demand ruleset drift checks. |
| **Release** | Version-tag push. Verifies exact-commit workflow gates, creates a source archive and SBOM, generates provenance, signs checksums, verifies the bundle and publishes without replacing an existing release. |

The CI workflow detects **root-level** manifests. Nested monorepo projects may need explicit workflow matrix entries. Gradle projects require a committed Gradle wrapper, and npm projects require a lockfile for deterministic installation.

Workflow definitions in `.github/workflows/` are the executable source of truth. See [Workflow Reference](docs/WORKFLOWS.md).

## Getting started

### Prerequisites

- Git and access to this GitHub repository.
- Python 3.10 or newer for repository scripts and unit tests.
- Optional local scanners: Semgrep, Gitleaks, OSV-Scanner, Trivy, Checkov and zizmor.
- Anchore Syft for local SBOM generation.
- Docker for container workflows and optional local Ollama.
- OpenSSL for release-signature verification.
- A reviewed OpenAPI schema and written authorization before running API contract tests.

Install tools using their official installation documentation. CI workflow files pin selected third-party Actions and scanner versions.

### Clone the repository

```bash
git clone https://github.com/Sumit-adeppa/ai-devsecops-toolkit.git
cd ai-devsecops-toolkit
```

### Run local repository checks

Run the Python unit tests and workflow policy check from the repository root:

```bash
python -m unittest discover -s tests -v
python .github/scripts/workflow-policy.py
```

Compile the main Python utilities:

```bash
python -m py_compile \
  scripts/security_report.py \
  scripts/security-report.py \
  scripts/audit-repository-hardening.py \
  scripts/security_to_sarif.py \
  scripts/local_ai_pr_review.py \
  scripts/create-release-provenance.py \
  scripts/verify-release.py \
  scripts/verify-release-gates.py
```

Run the optional scanner wrapper scripts:

**Windows PowerShell**
```powershell
./scripts/security-check.ps1
```

**Linux/macOS**
```bash
bash scripts/security-check.sh
```

Unavailable local tools may be reported as `SKIP`. A skipped scanner is not a pass. Install the scanner and rerun it when that check is required.

### Generate a repository SBOM

Install Syft first.

**Windows PowerShell**
```powershell
./scripts/generate-sbom.ps1
```

**Linux/macOS**
```bash
bash scripts/generate-sbom.sh
```

The generated file is `reports/sbom.cdx.json`. SBOMs and scanner reports can reveal software inventory and repository details; handle them as potentially sensitive artifacts.

## Authorized DAST and API testing

Dynamic and API testing must only be run against systems you own or are explicitly authorized to assess.

1. Obtain written authorization from the system owner, including the approved environment and testing window.
2. Prefer a dedicated staging environment with synthetic data.
3. Add only the exact approved origin to `.security/allowed-targets.txt` in a reviewed change.
4. For API contract testing, include the reviewed OpenAPI JSON/YAML schema in the repository and define the approved API paths/scope required by the workflow.
5. Manually dispatch the relevant workflow and monitor its bounded execution.

The ZAP workflow is a **passive baseline**, not a full penetration test or authenticated DAST. Schemathesis uses bounded GET-only operations. These workflows still send network requests; an allowlist is a technical guardrail, not proof of authorization. Do not test arbitrary production or third-party systems.

See [DAST and API testing](docs/DAST-API-TESTING.md) and [Phase 6 readiness](docs/PHASE-6-READINESS.md).

## Phase 7: signed release integrity

The Phase 7 release workflow is defined in `.github/workflows/release.yml`. It is triggered by a version-tag push. The tag must match `vMAJOR.MINOR.PATCH` (with an optional prerelease suffix) and point to a commit reachable from `main`.

Before publishing, the workflow requires successful push workflow runs for the **exact tagged commit**: CI, Security and Software Bill of Materials. Container Security is also required when a root-level `Dockerfile` exists.

The workflow then:

1. Creates a source archive from the exact tagged commit.
2. Generates a CycloneDX SBOM from the extracted source archive.
3. Generates `release-provenance.json` binding the repository, tag, source commit, workflow identity, builder run and artifact digests.
4. Signs `SHA256SUMS` using an encrypted RSA private key of at least 3072 bits.
5. Compares the derived public-key fingerprint to a separately configured repository Actions variable.
6. Verifies the checksum manifest, signature, provenance, expected repository/tag/commit, SBOM and trusted public-key fingerprint.
7. Refuses to publish when a GitHub Release already exists for the tag.

### Release assets

| Asset | Purpose |
|---|---|
| `ai-devsecops-toolkit-TAG.tar.gz` | Source archive for the exact tagged commit |
| `sbom.cdx.json` | CycloneDX SBOM for the packaged source |
| `release-provenance.json` | Release identity, builder metadata and subject digests |
| `release-signing-public.pem` | Public key corresponding to the release signing key |
| `SHA256SUMS` | SHA-256 checksums for the archive, SBOM, provenance and public key |
| `SHA256SUMS.sig` | RSA-SHA256 detached signature over `SHA256SUMS` |

### One-time GitHub signing configuration

A repository maintainer must configure the following values before the first signed release:

| GitHub Actions setting | Name | Contents |
|---|---|---|
| Secret | `RELEASE_SIGNING_PRIVATE_KEY` | Encrypted PEM private key (RSA 3072-bit or 4096-bit) |
| Secret | `RELEASE_SIGNING_KEY_PASSPHRASE` | Passphrase protecting the private key |
| Repository variable | `RELEASE_SIGNING_KEY_SHA256` | SHA-256 fingerprint of the public key's DER encoding |

Keep the private key and passphrase out of the repository, source archive, release assets, issues and pull-request discussions. Independently communicate and retain the expected public-key fingerprint through a trusted channel. Consumers must not trust a public key solely because it accompanies the downloaded release.

Also configure and verify a `v*` tag ruleset that limits who can create release tags and prevents tag updates/deletion where supported. Enable GitHub immutable releases where available for the repository and plan. The workflow's no-overwrite check does not replace these GitHub Settings controls.

### Verify a downloaded release

Obtain the expected repository, tag, full source commit SHA and trusted key fingerprint independently of the downloaded release bundle. Download all six release assets into one directory, then run the verifier from a trusted copy of the repository:

```bash
python scripts/verify-release.py \
  --archive ai-devsecops-toolkit-v1.2.3.tar.gz \
  --sbom sbom.cdx.json \
  --checksums SHA256SUMS \
  --provenance release-provenance.json \
  --signature SHA256SUMS.sig \
  --public-key release-signing-public.pem \
  --expected-repository Sumit-adeppa/ai-devsecops-toolkit \
  --expected-tag v1.2.3 \
  --expected-commit FULL_40_CHARACTER_COMMIT_SHA \
  --expected-key-sha256 TRUSTED_64_CHARACTER_PUBLIC_KEY_FINGERPRINT
```

Replace the example tag, commit and fingerprint with values obtained independently. Verification fails when the signature, checksum set, artifact digest, provenance identity, source commit or trusted fingerprint does not match. A valid signature proves that the bundle matches the signing key and expected metadata; it does not prove that the source code is free from vulnerabilities.

The repository test suite includes a real OpenSSL RSA-3072 integration test that signs and verifies a test bundle and confirms that a modified checksum manifest is rejected. The test uses a temporary test key; it does not use or require the production release key.

See [Release Operations](docs/RELEASE-OPERATIONS.md) for key generation, setup, release publishing, consumer verification, rotation and incident response.

## Repository hardening

Phase 5 includes a **read-only** audit of selected GitHub repository settings. The audit does not modify settings and may classify evidence as:

- **PASS:** the API returned evidence that the control meets the expected setting.
- **FAIL:** the API returned evidence that a required control is missing.
- **REVIEW:** a human decision or manual verification is required.
- **UNKNOWN:** permissions or GitHub plan limitations prevented verification.
- **ERROR:** an unexpected API or network failure occurred.

Configure and manually verify the relevant settings in GitHub, including:

- Protect `main` with a branch rule or ruleset.
- Require pull requests and suitable status checks.
- Configure review and conversation-resolution requirements for the maintainer model.
- Restrict force pushes and branch deletion.
- Keep Actions default token permissions read-only and prevent Actions from approving pull requests.
- Enable available Dependabot and secret-protection features.
- Restrict who can create release tags and publish releases.
- Review collaborators, access tokens and repository secrets periodically.
- Configure `v*` tag protection and immutable releases where supported.

**UNKNOWN** and **REVIEW** are not PASS. A successful audit workflow run alone does not prove that repository settings are hardened. See [Phase 5: Repository Hardening](docs/PHASE-5-REPOSITORY-HARDENING.md).

## Phase 8: continuous repository security posture

Phase 8 adds a version-controlled ruleset baseline and a scheduled, read-only audit of active repository branch rulesets that apply to the actual default branch. It checks pull-request enforcement, minimum approving reviews, required status checks, conversation resolution, branch-deletion restrictions and non-fast-forward restrictions. Always-bypass actors are flagged for human review when visible.

Phase 8 was merged into `main` through [PR #20](https://github.com/Sumit-adeppa/ai-devsecops-toolkit/pull/20) on December 10, 2026. The workflow runs every Monday at 06:17 UTC and can be run manually. It uploads a 30-day JSON report named `phase-8-security-posture`. For full ruleset visibility, a repository-scoped read-only `REPOSITORY_AUDIT_TOKEN` with permission to read repository rulesets is recommended. Without it, inaccessible ruleset data is reported as UNKNOWN and hidden bypass details as REVIEW. The workflow never changes repository settings.

See [Phase 8: Security Posture Monitoring](docs/PHASE-8-SECURITY-POSTURE-MONITORING.md).

## Phase 9: SARIF and GitHub Code Scanning

Phase 9 adds SARIF 2.1.0 generation to the existing six-scanner Security workflow. The consolidated JSON/Markdown report remains the full report and continues to enforce the existing HIGH/CRITICAL policy gate. The SARIF output provides source-located alerts in GitHub Code Scanning.

Phase 9 was merged into `main` through [PR #21](https://github.com/Sumit-adeppa/ai-devsecops-toolkit/pull/21). It emits six scanner-specific SARIF runs and repository-relative locations. GitHub's upload action derives source-based fingerprints. Exact-match, unexpired exceptions are excluded from active SARIF results. The converter uses static scanner-authored descriptions instead of normalized finding titles/messages, because Semgrep messages can contain interpolated source values. It fails closed when reports are incomplete, paths are unsafe, or result/size guardrails are exceeded.

**Phase 9 validation:** PR #21 passed CI with **109 Python unit tests**, Software Bill of Materials, Container Security, Security Posture Monitoring baseline validation, and the full six-scanner Security workflow. SARIF generation, artifact upload, GitHub Code Scanning upload and GitHub analysis processing all succeeded. The Semgrep-message disclosure review finding was fixed and its inline thread resolved before merge.

Only the consolidated report job receives `security-events: write`. Scanner jobs remain read-only. Code Scanning uploads are skipped for fork pull requests, while a generated SARIF file is retained as a seven-day workflow artifact. The uploader is pinned to a full commit SHA and waits for GitHub to process the upload.

Run the converter locally after generating a complete `reports/security-summary.json`:

```bash
python scripts/security_to_sarif.py \
  --input-json reports/security-summary.json \
  --output-sarif reports/security-summary.sarif
```

See [Phase 9: SARIF and Code Scanning](docs/PHASE-9-SARIF-CODE-SCANNING.md).

## Phase 10: privacy-first local AI pull-request review

Phase 10 adds a local command-line reviewer at `scripts/local_ai_pr_review.py`. It retrieves a pull-request diff with GitHub CLI, redacts common credential patterns, sends the redacted patch to Ollama on numeric loopback, and writes an advisory Markdown report locally. It is not a GitHub Actions workflow and does not post comments, change files, approve or merge pull requests.

The implementation is on `feat/phase-10-local-ai-pr-review` and is not yet merged. The Ollama endpoint is restricted to `127.0.0.1` or `::1`, bypasses environment proxy settings and rejects redirects. Input/output sizes and request timeouts are bounded. Common secrets are redacted from both the diff and model response. Redaction is best-effort and cannot guarantee that every sensitive value is removed.

Start Ollama and retrieve the example model:

```bash
docker compose -f docker-compose.ai.yml up -d
docker exec -it devsecops-ollama ollama pull qwen2.5-coder:7b
```

Authenticate GitHub CLI with read access to the target repository, then run:

```bash
python scripts/local_ai_pr_review.py \
  --repo Sumit-adeppa/ai-devsecops-toolkit \
  --pr 21
```

The default report is written to `reports/local-ai-pr-review/pr-21.md`. Existing reports are not overwritten unless `--overwrite` is explicitly provided. Review the report manually and run the project checks independently.

See [Phase 10: Local AI PR Review](docs/PHASE-10-LOCAL-AI-PR-REVIEW.md) and [Local AI PR Review setup](docs/LOCAL-AI-PR-REVIEW.md).

**Phase 10 validation:** CI passed with **128 Python unit tests**. Software Bill of Materials, Container Security, Security Posture Monitoring, and the full six-scanner Security workflow all passed. The Security workflow generated SARIF and GitHub Code Scanning confirmed that analysis processing completed. The local model integration itself is tested with mocked GitHub CLI/Ollama responses; a live local-model review was not run as part of CI.

## Documentation

Start with the [Project Documentation index](docs/README.md).

| Guide | Contents |
|---|---|
| [Project overview](docs/PROJECT-OVERVIEW.md) | Purpose, capabilities, phase status and non-goals |
| [Architecture](docs/ARCHITECTURE.md) | Components, trust boundaries and data flows |
| [Getting started](docs/GETTING-STARTED.md) | Prerequisites, local setup and first checks |
| [Workflow reference](docs/WORKFLOWS.md) | Workflow triggers, jobs, permissions and artifacts |
| [Configuration reference](docs/CONFIGURATION.md) | Policy, allowlist and scanner configuration |
| [Scanner coverage](docs/SCANNERS.md) | Scanner coverage, formats and limitations |
| [Security operations](docs/SECURITY-OPERATIONS.md) | Finding triage, exceptions, SBOMs and repository audit |
| [Operating procedures](docs/OPERATING-PROCEDURES.md) | Pull requests, workflow failures and evidence handling |
| [Threat model](docs/THREAT-MODEL.md) | Assets, trust boundaries, threats and mitigations |
| [DAST/API testing](docs/DAST-API-TESTING.md) | Authorization, allowlisting, ZAP and Schemathesis |
| [Phase 2](docs/PHASE-2-SUPPLY-CHAIN-API-TESTING.md) | Supply-chain and API test implementation |
| [Phase 3](docs/PHASE-3-RELEASE-GOVERNANCE.md) | Workflow policy and release governance |
| [Phase 4](docs/PHASE-4-SECURITY-FINDINGS.md) | Security finding aggregation and policy gates |
| [Phase 5](docs/PHASE-5-REPOSITORY-HARDENING.md) | Read-only repository hardening audit |
| [Phase 6](docs/PHASE-6-READINESS.md) | DAST/API controls and operational prerequisites |
| [Phase 7 audit](docs/PHASE-7-RELEASE-INTEGRITY-AUDIT.md) | Release integrity findings, merged remediation and remaining production validation |
| [Phase 8](docs/PHASE-8-SECURITY-POSTURE-MONITORING.md) | Continuous repository security posture and ruleset drift monitoring |
| [Phase 9](docs/PHASE-9-SARIF-CODE-SCANNING.md) | SARIF 2.1.0 generation, GitHub Code Scanning upload and safety boundaries |
| [Release operations](docs/RELEASE-OPERATIONS.md) | Signing setup, publishing, verification and key rotation |
| [Troubleshooting](docs/TROUBLESHOOTING.md) | Common failures and diagnostics |
| [Contribution guide](CONTRIBUTING.md) | Contribution workflow and expectations |
| [Security policy](SECURITY.md) | Vulnerability reporting |

## Limitations

- Passing CI or security scans does not prove that an application or repository is secure.
- Scanner coverage depends on supported file formats, manifests, rules and tool versions.
- Checkov is currently soft-fail; its findings require separate review.
- A passive ZAP baseline is not authenticated DAST or a full penetration test.
- GET-only API testing can still trigger side effects if an API violates HTTP semantics.
- Container scanning covers a root-level Dockerfile in the current workflow.
- CI detects root-level manifests; nested projects may require explicit workflow configuration.
- SBOMs and scanner reports can reveal sensitive inventory and repository details.
- Production release signing requires administrator-configured secrets, a trusted public-key fingerprint, tag protections and a controlled end-to-end test.
- GitHub plan and permission settings affect which native repository security features are available.
- Local scripts may report missing tools as `SKIP`; skipped tools are not successful checks.

## Security and contributions

Read [SECURITY.md](SECURITY.md) for vulnerability reporting and [CONTRIBUTING.md](CONTRIBUTING.md) before proposing changes.

Never commit credentials, private keys, passphrases, test tokens, production data or raw scanner reports. Only test systems you own or are explicitly authorized to assess.

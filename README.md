# AI DevSecOps Toolkit

A repository-centric DevSecOps toolkit for continuous integration, source and dependency security scanning, infrastructure checks, software inventory, authorized DAST/API validation, repository security posture audits, signed release integrity, GitHub Code Scanning, and privacy-first local AI assistance.

The project combines GitHub Actions with free and open-source security tools. Local Python utilities provide repeatable reporting, verification, and advisory workflows. A passing pipeline is evidence about the checks that ran, not a guarantee that software or a repository is secure.

## Project status

The default branch is \`main\`. Phases 1–10 are implemented and merged. Phase 10 was merged through [PR #22](https://github.com/Sumit-adeppa/ai-devsecops-toolkit/pull/22) on December 11, 2026. Phase 11 is being implemented on \`feat/phase-11-ai-security-triage\` and is not merged until its pull request is reviewed and accepted.

| Phase | Scope | Status |
|---|---|---|
| 1 | CI foundation, baseline SAST and secret detection | Merged |
| 2 | CycloneDX SBOM, container scanning and bounded API contract checks | Merged |
| 3 | Workflow policy, Dependabot configuration and release governance | Merged |
| 4 | Six-scanner report aggregation, severity normalization and exact expiring exceptions | Merged |
| 5 | Read-only GitHub repository hardening audit | Merged; manual settings review remains |
| 6 | Authorized DAST/API checks using passive ZAP and bounded Schemathesis | Merged; live use requires written authorization |
| 7 | Signed checksums, release provenance, exact-commit gates and offline verification | Merged; production signing configuration and controlled release validation remain |
| 8 | Scheduled read-only repository ruleset posture monitoring | Merged; read-only token setup and live audit review remain |
| 9 | Sanitized SARIF 2.1.0 generation and GitHub Code Scanning upload | Merged through [PR #21](https://github.com/Sumit-adeppa/ai-devsecops-toolkit/pull/21) |
| 10 | Local Ollama-assisted pull-request review with secret redaction | Merged through [PR #22](https://github.com/Sumit-adeppa/ai-devsecops-toolkit/pull/22) |
| 11 | Local AI security findings triage, exact duplicate candidates and remediation intelligence | Implementation in progress; review and merge pending |

### Project goals

- Run repeatable CI checks for supported root-level project manifests.
- Scan source code, Git history, dependencies, container filesystems, infrastructure configuration and GitHub Actions workflows.
- Consolidate scanner results into privacy-conscious JSON and Markdown.
- Enforce a configurable severity threshold and narrowly scoped, expiring exceptions.
- Generate CycloneDX software bills of materials.
- Run only manually dispatched DAST/API checks against explicitly authorized targets.
- Audit selected repository settings and branch rulesets without changing them.
- Publish sanitized source-located findings to GitHub Code Scanning.
- Package release source and SBOM evidence with signed checksums and provenance.
- Provide local AI assistance while retaining deterministic scanner gates and human decision-making.

## Architecture at a glance

\`\`\`text
GitHub push / pull request
        |
        +--> CI and unit tests
        +--> Six security scanners
        |       |
        |       v
        |   Consolidated JSON/Markdown
        |       |
        |       +--> Existing HIGH/CRITICAL policy gate
        |       +--> Sanitized SARIF --> GitHub Code Scanning
        |
        +--> CycloneDX SBOM
        +--> Container scan (when root Dockerfile exists)
        +--> Repository hardening / posture audits
        +--> Version-tagged signed release workflow

Developer workstation
        |
        +--> Phase 10: GitHub CLI PR diff --> redaction --> loopback Ollama
        |
        +--> Phase 11: complete consolidated report --> validation/redaction
                    --> exact duplicate candidates --> loopback Ollama
                    --> advisory JSON/Markdown triage reports
\`\`\`

GitHub Actions scanner workflows remain the source of authoritative scan and policy outcomes. Phase 10 and Phase 11 are optional local tools; neither is a GitHub Actions AI agent.

## Security tooling

| Tool | Purpose | Current behavior |
|---|---|---|
| Semgrep Community Edition | Static application security testing | Scanner report contributes to consolidated policy |
| Gitleaks | Secret detection in repository history | Secret values and matched content are not copied into normalized findings |
| OSV-Scanner | Known dependency vulnerabilities | Supported dependency manifests and lockfiles |
| Trivy | Filesystem vulnerabilities, secrets and misconfiguration | HIGH/CRITICAL scanner findings are configured as blocking |
| Checkov | Infrastructure-as-code security | Currently soft-fail during adoption; findings require review |
| zizmor | GitHub Actions workflow security | Audits workflow definitions |
| Anchore Syft | Software bill of materials | CycloneDX JSON output |
| OWASP ZAP | DAST baseline | Manual, passive baseline only |
| Schemathesis | API contract validation | Manual, allowlisted, bounded GET-only checks |
| Ollama | Local model inference for Phase 10/11 | Numeric loopback endpoint only for the included CLIs |

The Security workflow requires the six scanner jobs and the consolidated policy gate. Missing or malformed reports, invalid or expired exceptions, and scanner job failures fail the consolidated workflow. The default policy blocks active HIGH and CRITICAL findings. Checkov is configured as soft-fail, so a successful pipeline does not mean that all IaC findings are absent or fixed.

See [Scanner coverage](docs/SCANNERS.md), [Configuration](docs/CONFIGURATION.md), and [Security operations](docs/SECURITY-OPERATIONS.md).

## GitHub Actions workflows

| Workflow | Trigger and purpose |
|---|---|
| CI | Push, pull request and manual. Checks workflow policy and runs Python unit tests plus supported root-level project checks. |
| Security | Push, pull request, weekly schedule and manual. Runs six scanners, consolidated policy gate, SARIF conversion and eligible Code Scanning upload. |
| Software Bill of Materials | Push, pull request and manual. Generates and validates CycloneDX JSON. |
| Container Security | Push, pull request and manual. Builds/scans a root-level Dockerfile image when one exists. |
| Authorized DAST Baseline | Manual only. OWASP ZAP passive baseline against an exact allowlisted origin. |
| Authorized API Contract Test | Manual only. Bounded Schemathesis checks against an allowlisted target and repository-contained OpenAPI schema. |
| Repository Hardening Audit | Manual and relevant pull-request paths. Read-only selected GitHub settings audit. |
| Security Posture Monitoring | Weekly schedule, manual dispatch, push and relevant pull-request changes. Read-only default-branch ruleset drift monitoring. |
| Release | Version-tag push. Exact-commit workflow gate, source archive, SBOM, provenance, RSA-SHA256 checksum signature, verification and no-overwrite publishing. |

Third-party GitHub Actions are pinned to reviewed full commit SHAs in workflow definitions. Workflow YAML under \`.github/workflows/\` is the executable source of truth. See [Workflow Reference](docs/WORKFLOWS.md).

The CI workflow currently detects root-level Maven, Gradle, npm, Python and Go manifests. Nested monorepos may require explicit matrix configuration. Gradle projects need a committed wrapper; npm projects need a lockfile for deterministic installation.

## Getting started

### Prerequisites

- Git and access to this repository.
- Python 3.10 or newer for local scripts and tests.
- Optional local scanners: Semgrep, Gitleaks, OSV-Scanner, Trivy, Checkov and zizmor.
- Anchore Syft for local SBOM generation.
- Docker for container workflows and local Ollama.
- OpenSSL for release signature verification.
- GitHub CLI (\`gh\`) authenticated with repository read access for Phase 10.
- A reviewed OpenAPI schema and written authorization before running API contract tests.

Install tools using their official installation instructions. CI pins selected Actions and scanner versions.

### Clone

\`\`\`bash
git clone https://github.com/Sumit-adeppa/ai-devsecops-toolkit.git
cd ai-devsecops-toolkit
\`\`\`

### Run local checks

\`\`\`bash
python -m unittest discover -s tests -v
python .github/scripts/workflow-policy.py
\`\`\`

Compile the main Python utilities:

\`\`\`bash
python -m py_compile \\
  scripts/security_report.py \\
  scripts/security-report.py \\
  scripts/audit-repository-hardening.py \\
  scripts/security_to_sarif.py \\
  scripts/local_ai_pr_review.py \\
  scripts/ai_security_triage.py \\
  scripts/create-release-provenance.py \\
  scripts/verify-release.py \\
  scripts/verify-release-gates.py
\`\`\`

Run the optional scanner launchers:

**Windows PowerShell**

\`\`\`powershell
./scripts/security-check.ps1
\`\`\`

**Linux/macOS**

\`\`\`bash
bash scripts/security-check.sh
\`\`\`

Missing local tools may be reported as \`SKIP\`. A skipped scanner is not a pass. Install the tool and rerun when that check is required.

### Generate a repository SBOM

Install Syft first.

**Windows PowerShell**

\`\`\`powershell
./scripts/generate-sbom.ps1
\`\`\`

**Linux/macOS**

\`\`\`bash
bash scripts/generate-sbom.sh
\`\`\`

The generated output is \`reports/sbom.cdx.json\`. Scanner reports and SBOMs may reveal software inventory and repository details; handle them as potentially sensitive artifacts.

## Phase 4: consolidated security findings

The six scanner reports are normalized by \`scripts/security_report.py\`; \`scripts/security-report.py\` is the compatibility CLI. Policy is stored in \`config/security-policy.json\`.

The default policy uses a HIGH blocking threshold. Exceptions must match the exact scanner, rule ID and repository-relative path, include a reason, and have a future expiry date. Wildcards, parent traversal and expired exceptions are rejected.

Typical local invocation after collecting all six raw scanner reports:

\`\`\`bash
python scripts/security-report.py \\
  --input-dir reports/raw \\
  --policy config/security-policy.json \\
  --require-all
\`\`\`

Exit codes: \`0\` means no active findings at or above the configured threshold and no report errors; \`1\` means blocking findings; \`2\` means invalid policy, missing/invalid required report, or report validation error. Unknown severities and OSV findings without numeric CVSS are treated conservatively as HIGH.

## Phase 6: authorized DAST and API testing

Dynamic and API testing may only be run against systems you own or are explicitly authorized to assess.

1. Obtain written authorization from the system owner, including the approved environment and test window.
2. Prefer a dedicated staging environment with synthetic data.
3. Add only the exact approved origin to \`.security/allowed-targets.txt\` in a reviewed change.
4. For API contract testing, add a reviewed OpenAPI JSON/YAML schema inside the repository and define the approved API scope.
5. Manually dispatch the relevant workflow and monitor its bounded execution.

The ZAP workflow is a passive baseline, not a full penetration test or authenticated DAST. Schemathesis uses bounded GET-only operations. An allowlist is a technical guardrail, not proof of authorization. Do not test arbitrary production or third-party systems.

See [DAST/API Testing](docs/DAST-API-TESTING.md) and [Phase 6 Readiness](docs/PHASE-6-READINESS.md).

## Phase 7: signed release integrity

The release workflow runs on a version tag in the form \`vMAJOR.MINOR.PATCH\` (optional prerelease suffix) and requires that tag commit to be reachable from \`main\`. It checks successful CI, Security and SBOM push workflow runs for the exact commit; Container Security is also required when a root-level Dockerfile exists.

The workflow creates a source archive, CycloneDX SBOM, provenance metadata, SHA-256 manifest, RSA-SHA256 detached signature, and public key. It verifies the bundle before publishing and refuses to overwrite an existing GitHub Release.

Before the first production release, a maintainer must configure:

| GitHub Actions setting | Name | Purpose |
|---|---|---|
| Secret | \`RELEASE_SIGNING_PRIVATE_KEY\` | Encrypted PEM RSA private key, at least 3072-bit |
| Secret | \`RELEASE_SIGNING_KEY_PASSPHRASE\` | Private key passphrase |
| Repository variable | \`RELEASE_SIGNING_KEY_SHA256\` | Trusted SHA-256 fingerprint of public-key DER encoding |

Keep the private key and passphrase out of the repository and release assets. Independently communicate the expected key fingerprint through a trusted channel. Also configure and verify \`v*\` tag protections and immutable releases where supported.

See [Release Operations](docs/RELEASE-OPERATIONS.md) and [Phase 7 Release Integrity Audit](docs/PHASE-7-RELEASE-INTEGRITY-AUDIT.md). Production signing setup and a controlled tag-triggered release remain operational prerequisites.

## Phase 8: repository security posture

The Phase 8 workflow compares active rulesets applying to the default branch against \`config/repository-security-baseline.json\`. It checks pull-request requirements, minimum approving reviews, status checks, conversation resolution, branch deletion and non-fast-forward restrictions, and flags bypass actors for human review when visible.

The workflow runs weekly and manually, and uploads a 30-day JSON report named \`phase-8-security-posture\`. A repository-scoped read-only \`REPOSITORY_AUDIT_TOKEN\` with Administration: read may be required for full ruleset visibility. Inaccessible data is UNKNOWN; hidden bypass details are REVIEW. The workflow never changes repository settings.

See [Phase 8 documentation](docs/PHASE-8-SECURITY-POSTURE-MONITORING.md).

## Phase 9: SARIF and GitHub Code Scanning

Phase 9 converts the validated consolidated report into sanitized SARIF 2.1.0 and uploads eligible findings to GitHub Code Scanning. It emits scanner-specific runs and repository-relative locations, excludes findings covered by exact-match unexpired exceptions, rejects unsafe paths and incomplete scanner sets, and applies result/size limits without silent truncation.

Only the consolidated report job receives \`security-events: write\`; scanner jobs remain read-only. Upload is skipped for fork pull requests. The seven-day \`code-scanning-sarif\` artifact is retained for diagnostics. The consolidated JSON/Markdown report and existing policy gate remain authoritative.

Phase 9 was merged through [PR #21](https://github.com/Sumit-adeppa/ai-devsecops-toolkit/pull/21).

See [Phase 9 documentation](docs/PHASE-9-SARIF-CODE-SCANNING.md).

## Phase 10: privacy-first local AI pull-request review

The Phase 10 CLI, \`scripts/local_ai_pr_review.py\`, uses GitHub CLI to retrieve a PR diff, redacts common credential patterns, submits the redacted patch to Ollama bound to numeric loopback, and writes a local advisory Markdown report. It does not run as a GitHub Actions agent and does not publish comments, edit files, push commits, approve PRs or merge.

Start the local model service and pull the example model:

\`\`\`bash
docker compose -f docker-compose.ai.yml up -d
docker exec -it devsecops-ollama ollama pull qwen2.5-coder:7b
\`\`\`

Authenticate GitHub CLI with read access, then run:

\`\`\`bash
python scripts/local_ai_pr_review.py \\
  --repo Sumit-adeppa/ai-devsecops-toolkit \\
  --pr 21
\`\`\`

The default report is \`reports/local-ai-pr-review/pr-21.md\`. Existing reports are not overwritten unless \`--overwrite\` is supplied. PR-Agent configuration is a separate optional example and is not used by this read-only CLI.

Phase 10 was merged through [PR #22](https://github.com/Sumit-adeppa/ai-devsecops-toolkit/pull/22). Its CI validation passed 128 Python unit tests; the model interactions are mocked in CI, so a live local-model review is a separate operator test.

See [Phase 10 documentation](docs/PHASE-10-LOCAL-AI-PR-REVIEW.md).

## Phase 11: AI-assisted security findings triage

Phase 11 adds \`scripts/ai_security_triage.py\`, an optional local-only triage tool that consumes the complete \`reports/security-summary.json\` produced by Phase 4. It does not replace the consolidated scanner report, change scanner severity, change exception state, change the HIGH/CRITICAL policy gate, or feed back into CI's security decision.

It validates the normalized report and requires all six scanner statuses to be available with internally consistent counts. It excludes exception-suppressed findings from AI triage, re-applies best-effort credential redaction, validates repository-relative paths, assigns deterministic finding IDs, and groups only exact normalized-field duplicates as candidates. Similar-looking but non-identical findings are not silently merged.

The tool sends bounded sanitized metadata only to an Ollama endpoint on numeric loopback (\`127.0.0.1\` or \`::1\`). It bypasses environment proxies, refuses redirects, bounds input/prompt/response sizes and request timeouts, treats scanner text as untrusted data, and requires schema-conforming JSON output with exactly one result per finding ID. Invalid model output fails closed. The output is advisory and must be reviewed by a human.

Run it after the Security workflow has produced a complete consolidated report:

\`\`\`bash
python scripts/ai_security_triage.py \\
  --input-json reports/security-summary.json \\
  --output-json reports/ai-security-triage.json \\
  --output-markdown reports/ai-security-triage.md
\`\`\`

The default model is \`qwen2.5-coder:7b\`; the default Ollama URL is \`http://127.0.0.1:11434\`. The default batch limit is 60 active findings; the hard maximum is 100. The tool refuses to truncate larger reports. Use \`--max-findings\` only when the report fits the configured prompt guardrail. Existing outputs are preserved unless \`--overwrite\` is supplied. A complete report with zero active findings produces empty triage without calling the model.

The JSON and Markdown reports are written under \`reports/\`, which is ignored by Git. AI priority is a suggested work queue, not a CVSS score, scanner severity, exploitation assessment or CI gate. The implementation does not deduplicate approximate matches, create patches, run commands, edit source code, comment on PRs or merge changes.

See [Phase 11 documentation](docs/PHASE-11-AI-SECURITY-FINDINGS-TRIAGE.md).

## Documentation index

Start with [Project Documentation](docs/README.md).

| Guide | Contents |
|---|---|
| [Project overview](docs/PROJECT-OVERVIEW.md) | Capabilities, phases, non-goals and operational constraints |
| [Architecture](docs/ARCHITECTURE.md) | Components, data flows and trust boundaries |
| [Getting started](docs/GETTING-STARTED.md) | Local setup and first checks |
| [Workflow reference](docs/WORKFLOWS.md) | Workflow triggers, permissions, jobs and artifacts |
| [Configuration](docs/CONFIGURATION.md) | Policy, allowlists and local AI configuration |
| [Scanner coverage](docs/SCANNERS.md) | Scanner inputs, outputs and limitations |
| [Security operations](docs/SECURITY-OPERATIONS.md) | Scanner triage, reports, exceptions and audits |
| [Operating procedures](docs/OPERATING-PROCEDURES.md) | PRs, findings and evidence handling |
| [Threat model](docs/THREAT-MODEL.md) | Threats, trust boundaries and residual risks |
| [DAST/API testing](docs/DAST-API-TESTING.md) | Authorization and bounded testing controls |
| [Phase 6 readiness](docs/PHASE-6-READINESS.md) | DAST/API requirements and outstanding live validation |
| [Phase 7 audit](docs/PHASE-7-RELEASE-INTEGRITY-AUDIT.md) | Release integrity checks and operational prerequisites |
| [Phase 8](docs/PHASE-8-SECURITY-POSTURE-MONITORING.md) | Ruleset posture monitoring |
| [Phase 9](docs/PHASE-9-SARIF-CODE-SCANNING.md) | SARIF conversion and Code Scanning |
| [Phase 10](docs/PHASE-10-LOCAL-AI-PR-REVIEW.md) | Local AI pull-request review |
| [Phase 11](docs/PHASE-11-AI-SECURITY-FINDINGS-TRIAGE.md) | Local AI findings triage and remediation intelligence |
| [Release operations](docs/RELEASE-OPERATIONS.md) | Signing, publishing, verification and rotation |
| [Troubleshooting](docs/TROUBLESHOOTING.md) | Common failures and recovery |
| [Contributing](CONTRIBUTING.md) | Development and review expectations |
| [Security policy](SECURITY.md) | Vulnerability reporting and safe disclosure |

## Limitations and non-goals

- Passing CI or security scans does not prove that an application or repository is secure.
- Scanner coverage depends on supported file formats, manifests, rules and tool versions.
- Checkov is currently soft-fail; findings need separate review.
- A passive ZAP baseline is not authenticated DAST or a full penetration test.
- GET-only API checks can still trigger side effects if an API violates HTTP semantics.
- Container scanning is conditional on a root-level Dockerfile.
- CI detects root-level manifests; nested projects may require explicit configuration.
- SBOMs, normalized reports and triage reports can reveal inventory, source paths and security context.
- Credential redaction is pattern-based; custom, encoded, split or unusual secrets may remain.
- Local AI output may be wrong, incomplete or influenced by untrusted input.
- AI priority is advisory and cannot prove exploitability, runtime exposure or asset criticality.
- Production release signing, tag protections and immutable-release settings require administrator setup and controlled verification.
- GitHub plan and permission settings affect native repository security feature availability.
- Local scanner SKIP, audit UNKNOWN and REVIEW states are not successful validation.

## Security and contributions

Read [SECURITY.md](SECURITY.md) before reporting a vulnerability and [CONTRIBUTING.md](CONTRIBUTING.md) before proposing changes. Never commit credentials, private keys, passphrases, test tokens, production data, raw scanner reports or local AI reports. Test only systems you own or are explicitly authorized to assess.

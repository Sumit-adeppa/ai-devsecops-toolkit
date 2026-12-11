# AI DevSecOps Toolkit: Project Overview

## 1. Purpose

AI DevSecOps Toolkit is a repository-centric automation project for repeatable software delivery checks and defensive security validation. It combines GitHub Actions, open-source scanners, security-report normalization, CycloneDX software inventory, authorized DAST/API checks, repository-hardening audits, release-integrity checks, SARIF Code Scanning and optional local AI assistance.

Java Spring Boot microservices and React applications are intended application contexts. The toolkit itself is primarily implemented through Python utilities, shell/PowerShell scripts, configuration and GitHub Actions workflows.

## 2. Goals

1. Detect common insecure source patterns and exposed secrets.
2. Identify known dependency vulnerabilities and infrastructure misconfigurations.
3. Run reproducible CI checks for supported project manifests.
4. Normalize scanner output into consistent, privacy-conscious reports.
5. Generate CycloneDX software bills of materials.
6. Scan root-level container images when a Dockerfile is present.
7. Provide controlled, manually dispatched DAST and API contract checks.
8. Audit selected GitHub repository security settings without modifying them.
9. Publish sanitized, source-located scanner findings to GitHub Code Scanning using SARIF.
10. Package reviewed main-branch commits with signed checksums, provenance and an SBOM.
11. Offer optional local AI PR review and findings triage while retaining human approval and merge control.

## 3. Non-goals

The current implementation is not:

- A managed hosted security platform or vulnerability database.
- A guarantee that an application is secure or free from vulnerabilities.
- An unattended penetration-testing platform.
- An authorization mechanism for testing third-party systems.
- An authenticated DAST solution.
- A replacement for manual code review, threat modeling, incident response or a professional penetration test.
- An automated remediation or code-merging agent.
- A system that treats AI-generated priorities as scanner severity or policy decisions.

Nuclei, authenticated DAST and active penetration testing are not enabled in the current workflows.

## 4. Capability inventory

| Area | Implementation | Primary entry point |
|---|---|---|
| CI | GitHub Actions manifest detection, workflow-policy validation and unit tests | .github/workflows/ci.yml |
| SAST | Semgrep Community Edition | .github/workflows/security.yml |
| Secret detection | Gitleaks with redacted reporting | .github/workflows/security.yml |
| Dependency scanning | OSV-Scanner | .github/workflows/security.yml |
| Filesystem/configuration scanning | Trivy | .github/workflows/security.yml |
| IaC scanning | Checkov | .github/workflows/security.yml |
| Workflow security | zizmor and repository policy checker | .github/workflows/security.yml, .github/scripts/workflow-policy.py |
| Findings aggregation | Python normalizer and policy gate | scripts/security_report.py |
| SBOM | Anchore Syft, CycloneDX JSON | .github/workflows/sbom.yml |
| Container scan | Trivy image scan and Syft image SBOM | .github/workflows/container-security.yml |
| DAST | OWASP ZAP passive baseline | .github/workflows/dast-baseline.yml |
| API contract checks | Schemathesis, bounded GET-only run | .github/workflows/api-contract-test.yml |
| Repository settings audit | Read-only GitHub API audit | .github/workflows/repository-hardening.yml |
| Security posture monitoring | Versioned ruleset baseline and scheduled drift audit | .github/workflows/security-posture.yml, scripts/phase8_posture.py |
| SARIF and Code Scanning | SARIF 2.1.0 generation and upload | scripts/security_to_sarif.py, .github/workflows/security.yml |
| Release packaging and verification | Git archive, SBOM, provenance, RSA-SHA256 signature and offline verifier | .github/workflows/release.yml, scripts/verify-release.py |
| Local AI PR review | Local Ollama advisory review with redaction | scripts/local_ai_pr_review.py, docker-compose.ai.yml |
| Local AI findings triage | Complete normalized report validation, exact duplicate candidates, local advisory recommendations | scripts/ai_security_triage.py |
| PR-Agent example | Separate optional PR-Agent configuration | config/.pr_agent.toml, docs/LOCAL-AI-PR-REVIEW.md |

## 5. Project phases

- **Phase 2:** SBOM generation, container security and API contract testing.
- **Phase 3:** Workflow policy checks and release governance.
- **Phase 4:** Consolidated scanner findings, severity mapping and exception policy.
- **Phase 5:** Repository-level hardening audit and security configuration guidance.
- **Phase 6:** DAST/API validation controls were merged in PR #15. A separately authorized staging run remains outstanding; no target or OpenAPI schema is configured by default. See [Phase 6 readiness](PHASE-6-READINESS.md).
- **Phase 7:** Signed checksums, provenance, exact-commit workflow gates and offline consumer verification were merged through PR #16. Production signing secrets, the trusted public-key fingerprint, protected version tags and a controlled tag-triggered release still require maintainer setup and validation. See [Release Operations](RELEASE-OPERATIONS.md) and [Phase 7 audit](PHASE-7-RELEASE-INTEGRITY-AUDIT.md).
- **Phase 8:** Continuous repository security posture monitoring was merged through PR #20. Read-only token setup and live audit review remain. See [Phase 8](PHASE-8-SECURITY-POSTURE-MONITORING.md).
- **Phase 9:** SARIF 2.1.0 generation and GitHub Code Scanning integration were merged through PR #21. Six-scanner workflow validation and SARIF upload/processing succeeded. See [Phase 9](PHASE-9-SARIF-CODE-SCANNING.md).
- **Phase 10:** Privacy-first local AI PR review was merged through PR #22 on December 11, 2026. The CLI retrieves a PR diff with GitHub CLI, redacts common credentials, uses numeric loopback Ollama and writes an advisory report. It does not post comments, edit code, approve or merge PRs. CI passed 128 Python unit tests; local model interaction is mocked in CI. See [Phase 10](PHASE-10-LOCAL-AI-PR-REVIEW.md).
- **Phase 11:** Local AI-assisted security findings triage is implemented on feat/phase-11-ai-security-triage and awaits review/merge. It consumes a complete normalized report, excludes exception-suppressed findings, performs best-effort redaction and exact duplicate grouping, uses local Ollama and writes advisory JSON/Markdown. It does not change scanner severity, exceptions, policy outcomes or GitHub state. See [Phase 11](PHASE-11-AI-SECURITY-FINDINGS-TRIAGE.md).

Phase labels describe implementation increments, not independent security certifications. A phase is not operationally complete merely because workflow code exists; manual authorization, administrator settings or production validation may remain.

## 6. Current operational constraints

- The default branch is main.
- Phases 1–10 are merged into main; Phase 11 is under review on a separate branch.
- Phase 7 production signing setup and controlled release validation remain.
- Phase 8 read-only token setup and live ruleset audit review remain.
- Phase 6 live DAST/API testing requires explicit written authorization.
- CI and scanner workflows use read-only repository permissions by default.
- Third-party GitHub Actions are pinned to full commit SHAs in the current workflow files.
- DAST and API contract workflows require manual dispatch.
- .security/allowed-targets.txt contains examples/comments only until an authorized origin is added.
- The API workflow expects an OpenAPI JSON/YAML file inside the repository.
- Container scanning is not applicable unless a root-level Dockerfile exists.
- Local scanner scripts may report missing tools as SKIP; skipped checks are not passes.
- Repository audits may return UNKNOWN or REVIEW when GitHub permissions or plan capabilities prevent verification.
- Local AI tools require Ollama and compatible workstation resources. Their output is advisory only.

## 7. Source of truth

Workflow behavior is defined by YAML under .github/workflows/, scripts under scripts/ and .github/scripts/, and configuration under config/ and .security/. If documentation and executable configuration differ, verify the current code and update the guide in the same pull request.

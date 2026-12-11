# AI DevSecOps Toolkit: Project Overview

## 1. Purpose

AI DevSecOps Toolkit is a repository-centric automation project for repeatable software delivery checks and defensive security validation. It combines GitHub Actions, open-source scanners, security-report normalization, software inventory generation, release-integrity checks, repository-hardening audits, and optional local AI-assisted pull-request review.

The repository description identifies Java Spring Boot microservices and React applications as intended application contexts. The toolkit itself is primarily implemented through Python utilities, shell/PowerShell scripts, configuration, and GitHub Actions workflows.

## 2. Goals

1. Detect common insecure source patterns and exposed secrets.
2. Identify known dependency vulnerabilities and infrastructure misconfigurations.
3. Run reproducible CI checks for supported project manifests.
4. Normalize scanner output into a consistent, privacy-conscious report.
5. Generate CycloneDX software bills of materials (SBOMs).
6. Scan a root-level container image when a Dockerfile is present.
7. Provide controlled, manually dispatched DAST and API contract checks.
8. Audit selected GitHub repository security settings without modifying them.
9. Publish sanitized, source-located scanner findings to GitHub Code Scanning using SARIF.
10. Package reviewed main-branch commits with signed checksums, provenance and an SBOM.
11. Offer optional local AI review while retaining human approval and merge control.

## 3. Non-goals

The current implementation is not:
- A managed hosted security platform or vulnerability database.
- A guarantee that an application is secure or free from vulnerabilities.
- An unattended penetration-testing platform.
- An authorization mechanism for testing third-party systems.
- An authenticated DAST solution.
- A replacement for manual code review, threat modeling, incident response, or a professional penetration test.
- An automated code-merging agent.

Nuclei, authenticated DAST, and active penetration testing are not enabled in the current workflows.

## 4. Capability inventory

| Area | Implementation | Primary entry point |
|---|---|---|
| CI | GitHub Actions manifest detection and test execution | `.github/workflows/ci.yml` |
| SAST | Semgrep Community Edition | `.github/workflows/security.yml` |
| Secret detection | Gitleaks, with redacted reporting | `.github/workflows/security.yml` |
| Dependency scanning | OSV-Scanner | `.github/workflows/security.yml` |
| Filesystem and configuration scanning | Trivy | `.github/workflows/security.yml` |
| IaC scanning | Checkov | `.github/workflows/security.yml` |
| Workflow security | zizmor and a repository-specific policy checker | `.github/workflows/security.yml`, `.github/scripts/workflow-policy.py` |
| Findings aggregation | Python normalizer and policy gate | `scripts/security_report.py` |
| SBOM | Anchore Syft, CycloneDX JSON | `.github/workflows/sbom.yml` |
| Container scan | Trivy image scan and Syft image SBOM | `.github/workflows/container-security.yml` |
| DAST | OWASP ZAP passive baseline | `.github/workflows/dast-baseline.yml` |
| API contract checks | Schemathesis, GET-only bounded run | `.github/workflows/api-contract-test.yml` |
| Repository settings audit | Read-only GitHub API audit | `.github/workflows/repository-hardening.yml` |
| Security posture monitoring | Versioned default-branch ruleset baseline and scheduled drift audit | `.github/workflows/security-posture.yml`, `scripts/phase8_posture.py` |
| SARIF and Code Scanning | Convert normalized scanner findings to SARIF 2.1.0 and upload to GitHub Code Scanning | `scripts/security_to_sarif.py`, `.github/workflows/security.yml` |
| Release packaging and verification | Git archive, CycloneDX SBOM, provenance, RSA-SHA256 signature and offline verifier | `.github/workflows/release.yml`, `scripts/verify-release.py` |
| Local AI PR review | Local Ollama advisory review with pre-inference and report-output redaction | `scripts/local_ai_pr_review.py`, `docker-compose.ai.yml`, `docs/PHASE-10-LOCAL-AI-PR-REVIEW.md` |
| PR-Agent example | Separate optional PR-Agent local configuration | `config/.pr_agent.toml`, `docs/LOCAL-AI-PR-REVIEW.md` |

## 5. Project phases

The documentation records the repository's staged evolution:

- **Phase 2:** SBOM generation, container security, and API contract testing.
- **Phase 3:** Workflow policy checks and release governance.
- **Phase 4:** Consolidated scanner findings, severity mapping, and exception policy.
- **Phase 5:** Repository-level hardening audit and security configuration guidance.
- **Phase 6:** DAST/API validation controls were merged in PR #15; a separately authorized staging run remains outstanding. No live target or OpenAPI schema is configured by default. See [Phase 6 readiness](PHASE-6-READINESS.md).
- **Phase 7:** Signed checksums, provenance, exact-commit workflow gates and offline consumer verification were merged through [PR #16](https://github.com/Sumit-adeppa/ai-devsecops-toolkit/pull/16) on December 9, 2026. Production signing secrets, the trusted public-key fingerprint, protected version tags and a controlled tag-triggered release still require maintainer setup and validation. See [Release Operations](RELEASE-OPERATIONS.md) and [Phase 7 Release Integrity Audit](PHASE-7-RELEASE-INTEGRITY-AUDIT.md).
- **Phase 8:** Continuous repository security posture monitoring was merged through [PR #20](https://github.com/Sumit-adeppa/ai-devsecops-toolkit/pull/20). It adds a versioned baseline, active default-branch ruleset evaluation, weekly/manual audit execution, and JSON evidence. Read-only token setup and live audit review remain. See [Phase 8: Security Posture Monitoring](PHASE-8-SECURITY-POSTURE-MONITORING.md).
- **Phase 9:** SARIF 2.1.0 generation and GitHub Code Scanning integration were merged through PR #21. CI passed with 109 Python unit tests; the six-scanner Security workflow, SARIF upload/processing, SBOM and Container Security checks passed. A Semgrep interpolated-message disclosure finding was fixed and its review thread resolved before merge. See [Phase 9: SARIF and Code Scanning](PHASE-9-SARIF-CODE-SCANNING.md).
- **Phase 10:** A local-only AI pull-request reviewer is implemented on `feat/phase-10-local-ai-pr-review`. It retrieves a diff with GitHub CLI, redacts common credential patterns before inference and before report writing, sends prompts only to a numeric loopback Ollama endpoint, and produces an advisory local Markdown report. It does not post comments, edit code, approve or merge PRs. CI passed with 128 Python unit tests; SBOM, Container Security, Security Posture Monitoring and the full six-scanner Security workflow passed, including SARIF upload and processing. PR review and merge remain. See [Phase 10](PHASE-10-LOCAL-AI-PR-REVIEW.md).

The phase labels describe implementation increments, not independent security certifications. Phase 6 must not be marked complete based only on the presence of workflow files.

## 6. Current operational constraints

- The repository's default branch is `main`.
- Phases 1–9 are implemented and merged into `main`; production release setup for Phase 7 and live posture audit setup for Phase 8 remain outstanding.
- Phase 10 is on `feat/phase-10-local-ai-pr-review` and has not yet been merged.
- CI and security workflows use read-only repository permissions at workflow scope.
- Third-party GitHub Actions are pinned to full commit SHAs in the current workflow files.
- DAST and API contract workflows require manual dispatch.
- `.security/allowed-targets.txt` contains examples/comments only until an authorized origin is added.
- The API workflow expects an OpenAPI JSON/YAML file inside the checked-out repository.
- Container scanning is not applicable unless a root-level `Dockerfile` exists.
- Local scanner scripts report missing tools as `SKIP`; skipped tools must not be counted as passing.
- Repository settings audits may return `UNKNOWN` or `REVIEW` when GitHub permissions or plan capabilities prevent verification.

## 7. Source of truth

Workflow behavior is defined by the YAML files under `.github/workflows/`, scripts under `scripts/` and `.github/scripts/`, and configuration under `config/` and `.security/`. If this guide and executable configuration differ, verify the current code and update the documentation in the same pull request.

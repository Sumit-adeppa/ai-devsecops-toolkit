# Project Documentation

This directory is the documentation hub for **AI DevSecOps Toolkit**. It describes the repository's purpose, architecture, automation, scanner coverage, operational procedures, safety boundaries, and known limitations.

## Start here

| Guide | What it covers |
|---|---|
| [Project overview](PROJECT-OVERVIEW.md) | Purpose, capabilities, phase status, supported use cases, and non-goals |
| [Architecture](ARCHITECTURE.md) | Components, trust boundaries, data flows, and workflow relationships |
| [Getting started](GETTING-STARTED.md) | Prerequisites, local setup, Windows/Linux commands, and first checks |
| [Workflow reference](WORKFLOWS.md) | GitHub Actions triggers, jobs, artifacts, permissions, and expected behavior |
| [Configuration reference](CONFIGURATION.md) | Security policy, allowlist, scanner configuration, and safe changes |
| [Security operations](SECURITY-OPERATIONS.md) | Scanner execution, consolidated findings, exceptions, SBOMs, and repository audit |
| [Operating procedures](OPERATING-PROCEDURES.md) | Pull requests, finding triage, workflow failures, and evidence handling |
| [DAST and API testing](DAST-API-TESTING.md) | Authorization, exact-origin allowlisting, ZAP baseline, and Schemathesis |
| [Phase 6 readiness](PHASE-6-READINESS.md) | Implemented DAST/API controls, prerequisites, acceptance criteria, and remaining review requirements |
| [Release operations](RELEASE-OPERATIONS.md) | Signed release setup, provenance, consumer verification, and key rotation |
| [Phase 7 release-integrity audit](PHASE-7-RELEASE-INTEGRITY-AUDIT.md) | Release source-review findings, merged remediation and remaining production validation |
| [Phase 8 posture monitoring](PHASE-8-SECURITY-POSTURE-MONITORING.md) | Versioned repository security baseline, active ruleset drift detection and scheduled evidence |
| [Phase 9 SARIF and Code Scanning](PHASE-9-SARIF-CODE-SCANNING.md) | SARIF conversion, GitHub Code Scanning upload and security controls |
| [Phase 10 Local AI PR Review](PHASE-10-LOCAL-AI-PR-REVIEW.md) | Local-only AI review, secret redaction and advisory reports |
| [Troubleshooting](TROUBLESHOOTING.md) | Common failures, diagnostics, and safe recovery steps |

## Specialist guides

- [Scanner coverage](SCANNERS.md)
- [Threat model](THREAT-MODEL.md)
- [Phase 2: Supply-chain and API testing](PHASE-2-SUPPLY-CHAIN-API-TESTING.md)
- [Phase 3: Release governance](PHASE-3-RELEASE-GOVERNANCE.md)
- [Phase 4: Security findings management](PHASE-4-SECURITY-FINDINGS.md)
- [Phase 5: Repository hardening](PHASE-5-REPOSITORY-HARDENING.md)
- [Phase 8: Continuous Repository Security Posture Monitoring](PHASE-8-SECURITY-POSTURE-MONITORING.md)
- [Phase 9: SARIF and GitHub Code Scanning](PHASE-9-SARIF-CODE-SCANNING.md)
- [Local AI pull-request review](LOCAL-AI-PR-REVIEW.md)
- [Contribution guide](CONTRIBUTING-GUIDE.md)

## Documentation conventions

- Workflow names and file paths refer to the implementation inspected for this documentation change.
- **SKIP**, **UNKNOWN**, and **REVIEW** are not successful validation states.
- Live testing is restricted to systems owned by the project owner or explicitly authorized in writing.
- No document authorizes active exploitation, production testing, or access to third-party systems.
- Repository controls that automation cannot verify must be checked in GitHub Settings.
- When behavior changes, update the relevant documentation in the same pull request.

For contribution requirements, see [CONTRIBUTING.md](../CONTRIBUTING.md). For vulnerability reporting, see [SECURITY.md](../SECURITY.md).

## Phase index

- [Phase 2](PHASE-2-SUPPLY-CHAIN-API-TESTING.md): SBOM, container security, and API contract testing.
- [Phase 3](PHASE-3-RELEASE-GOVERNANCE.md): workflow policy and release governance.
- [Phase 4](PHASE-4-SECURITY-FINDINGS.md): normalized findings and policy gates.
- [Phase 5](PHASE-5-REPOSITORY-HARDENING.md): read-only repository hardening audit.
- [Phase 6 readiness](PHASE-6-READINESS.md): DAST/API controls are merged; authorized operational validation remains separate.
- [Phase 7 release-integrity audit](PHASE-7-RELEASE-INTEGRITY-AUDIT.md): implementation merged through PR #16; production signing setup and a controlled tag-triggered release remain.
- [Phase 8 security posture](PHASE-8-SECURITY-POSTURE-MONITORING.md): implementation merged through PR #20; read-only token setup and live audit remain.
- [Phase 9 SARIF](PHASE-9-SARIF-CODE-SCANNING.md): merged into `main` through PR #21; six-scanner SARIF generation and Code Scanning upload are enabled.
- [Phase 10 local AI PR review](PHASE-10-LOCAL-AI-PR-REVIEW.md): local Ollama-based advisory PR review with secret redaction, loopback-only inference and 128 passing unit tests; implementation is on `feat/phase-10-local-ai-pr-review` and awaiting review.

## Repository root references

- [Main README](../README.md)
- [Contribution guide](../CONTRIBUTING.md)
- [Security policy](../SECURITY.md)

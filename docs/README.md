# Project Documentation

This directory is the documentation hub for AI DevSecOps Toolkit. It covers project goals, architecture, workflows, scanner behavior, operational procedures, release integrity, local AI tools, security boundaries and known limitations.

## Start here

| Guide | What it covers |
|---|---|
| [Project overview](PROJECT-OVERVIEW.md) | Capabilities, project phases, non-goals and operational prerequisites |
| [Architecture](ARCHITECTURE.md) | Components, data flows and trust boundaries |
| [Getting started](GETTING-STARTED.md) | Prerequisites, local setup and first checks |
| [Workflow reference](WORKFLOWS.md) | GitHub Actions triggers, jobs, permissions and artifacts |
| [Configuration reference](CONFIGURATION.md) | Scanner policy, target allowlist, posture baseline and local AI configuration |
| [Security operations](SECURITY-OPERATIONS.md) | Scanner reports, policy gates, SBOMs, posture evidence and AI triage |
| [Operating procedures](OPERATING-PROCEDURES.md) | Pull requests, finding triage, workflow failures and evidence handling |
| [DAST and API testing](DAST-API-TESTING.md) | Authorization, exact-origin allowlisting, ZAP and Schemathesis |
| [Phase 6 readiness](PHASE-6-READINESS.md) | DAST/API controls, prerequisites and outstanding live validation |
| [Release operations](RELEASE-OPERATIONS.md) | Signed release setup, provenance, verification and key rotation |
| [Phase 7 release-integrity audit](PHASE-7-RELEASE-INTEGRITY-AUDIT.md) | Release-integrity findings and production validation |
| [Phase 8 posture monitoring](PHASE-8-SECURITY-POSTURE-MONITORING.md) | Ruleset baseline, drift detection and scheduled evidence |
| [Phase 9 SARIF and Code Scanning](PHASE-9-SARIF-CODE-SCANNING.md) | SARIF 2.1.0 generation, Code Scanning upload and safety controls |
| [Phase 10 local AI PR review](PHASE-10-LOCAL-AI-PR-REVIEW.md) | Local Ollama PR review, secret redaction and advisory reports |
| [Phase 11 AI findings triage](PHASE-11-AI-SECURITY-FINDINGS-TRIAGE.md) | Local-only triage, exact duplicate candidates and remediation guidance |
| [Troubleshooting](TROUBLESHOOTING.md) | Common failures, diagnostics and safe recovery |

## Specialist guides

- [Scanner coverage](SCANNERS.md)
- [Threat model](THREAT-MODEL.md)
- [Phase 2: Supply-chain and API testing](PHASE-2-SUPPLY-CHAIN-API-TESTING.md)
- [Phase 3: Release governance](PHASE-3-RELEASE-GOVERNANCE.md)
- [Phase 4: Security findings management](PHASE-4-SECURITY-FINDINGS.md)
- [Phase 5: Repository hardening](PHASE-5-REPOSITORY-HARDENING.md)
- [Local AI PR-Agent example](LOCAL-AI-PR-REVIEW.md)
- [Contribution guide](CONTRIBUTING-GUIDE.md)

## Documentation conventions

- Workflow names and file paths refer to the checked-in implementation.
- SKIP, UNKNOWN and REVIEW are not successful validation states.
- Live testing is restricted to systems owned by the project owner or explicitly authorized in writing.
- No document authorizes active exploitation, unauthorized production testing or access to third-party systems.
- Repository controls that automation cannot verify must be checked in GitHub Settings.
- When behavior changes, update the relevant documentation in the same pull request.
- A local AI report is advisory evidence, not a scanner result or a security certification.

For contribution requirements, see [CONTRIBUTING.md](../CONTRIBUTING.md). For vulnerability reporting, see [SECURITY.md](../SECURITY.md).

## Phase index

- [Phase 2](PHASE-2-SUPPLY-CHAIN-API-TESTING.md): SBOM, container security and API contract testing.
- [Phase 3](PHASE-3-RELEASE-GOVERNANCE.md): workflow policy and release governance.
- [Phase 4](PHASE-4-SECURITY-FINDINGS.md): normalized findings and policy gates.
- [Phase 5](PHASE-5-REPOSITORY-HARDENING.md): read-only repository hardening audit.
- [Phase 6 readiness](PHASE-6-READINESS.md): DAST/API controls are merged; authorized operational validation remains separate.
- [Phase 7 release-integrity audit](PHASE-7-RELEASE-INTEGRITY-AUDIT.md): merged through PR #16; production signing setup and a controlled tag-triggered release remain.
- [Phase 8 security posture](PHASE-8-SECURITY-POSTURE-MONITORING.md): merged through PR #20; read-only token setup and live audit review remain.
- [Phase 9 SARIF](PHASE-9-SARIF-CODE-SCANNING.md): merged through PR #21; six-scanner SARIF generation and Code Scanning upload are enabled.
- [Phase 10 local AI PR review](PHASE-10-LOCAL-AI-PR-REVIEW.md): merged through PR #22; local Ollama advisory PR review with redaction and human verification.
- [Phase 11 AI findings triage](PHASE-11-AI-SECURITY-FINDINGS-TRIAGE.md): local advisory triage of the complete normalized report; implementation is on feat/phase-11-ai-security-triage and awaits review and merge.

## Repository root references

- [Main README](../README.md)
- [Contribution guide](../CONTRIBUTING.md)
- [Security policy](../SECURITY.md)

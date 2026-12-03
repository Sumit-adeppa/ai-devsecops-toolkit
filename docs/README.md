# Project Documentation

This directory is the documentation hub for **AI DevSecOps Toolkit**. It describes the repository as it exists today, including its automation, scanner coverage, operational procedures, safety boundaries, and known limitations.

## Start here

| Guide | What it covers |
|---|---|
| [Project overview](PROJECT-OVERVIEW.md) | Purpose, capabilities, scope, status, and supported use cases |
| [Architecture](ARCHITECTURE.md) | Components, trust boundaries, data flows, and workflow relationships |
| [Getting started](GETTING-STARTED.md) | Prerequisites, local setup, Windows/Linux commands, and first checks |
| [Workflow reference](WORKFLOWS.md) | GitHub Actions triggers, jobs, artifacts, permissions, and expected behavior |
| [Security operations](SECURITY-OPERATIONS.md) | Scanner execution, consolidated findings, exceptions, SBOMs, and repository hardening |
| [DAST and API testing](DAST-API-TESTING.md) | Authorization, exact-origin allowlisting, ZAP baseline, and Schemathesis |
| [Troubleshooting](TROUBLESHOOTING.md) | Common failures, diagnostics, and safe recovery steps |
| [Configuration reference](CONFIGURATION.md) | Security policy, allowlist, scanner settings, and safe configuration changes |

## Existing specialist guides

- [Scanner coverage](SCANNERS.md)
- [Threat model](THREAT-MODEL.md)
- [Phase 2: Supply-chain and API testing](PHASE-2-SUPPLY-CHAIN-API-TESTING.md)
- [Phase 3: Release governance](PHASE-3-RELEASE-GOVERNANCE.md)
- [Phase 4: Security findings management](PHASE-4-SECURITY-FINDINGS.md)
- [Phase 5: Repository hardening](PHASE-5-REPOSITORY-HARDENING.md)
- [Local AI pull-request review](LOCAL-AI-PR-REVIEW.md)

## Documentation conventions

- Workflow names and file paths refer to the current repository implementation.
- A scanner result marked **SKIP**, **UNKNOWN**, or **REVIEW** is not a passing security result.
- Live testing is restricted to systems owned by the project owner or explicitly authorized in writing.
- No documentation authorizes active exploitation, production testing, or access to third-party systems.
- Repository-level settings that cannot be verified by the automation must be checked in GitHub Settings.

For contribution requirements, see [CONTRIBUTING.md](../CONTRIBUTING.md). For reporting vulnerabilities, see [SECURITY.md](../SECURITY.md).

## Project phase notes

- [Phase 2](PHASE-2-SUPPLY-CHAIN-API-TESTING.md): supply-chain and API testing foundation.
- [Phase 3](PHASE-3-RELEASE-GOVERNANCE.md): release governance controls.
- [Phase 4](PHASE-4-SECURITY-FINDINGS.md): normalized findings and policy gates.
- [Phase 5](PHASE-5-REPOSITORY-HARDENING.md): repository-level hardening and read-only settings audit.
- [Phase 6 readiness](DAST-API-TESTING.md): existing passive DAST/API contract workflows and prerequisites for an authorized live run.

## Repository root references

- [Main README](../README.md)
- [Contribution guide](../CONTRIBUTING.md)
- [Security policy](../SECURITY.md)

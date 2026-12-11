# Security Policy

## Purpose and scope

AI DevSecOps Toolkit is intended for defensive security validation of repositories and systems that you own or are explicitly authorized to assess. Its scanners, workflows, local AI tools and reports are guardrails; they are not a guarantee that an application or repository is secure.

This policy covers the repository code, GitHub Actions workflows, configuration, scanner/reporting utilities, release workflows and the local Phase 10/11 AI utilities.

## Supported use and testing boundaries

- Use DAST, API contract checks and other network tests only against systems for which you have explicit authorization.
- The default ZAP workflow is a passive baseline. Schemathesis checks are bounded and GET-only; GET can still trigger a side effect if the target violates HTTP semantics.
- Do not add production or third-party targets to \`.security/allowed-targets.txt\` without documented written authorization and a reviewed change.
- Do not use the toolkit for unauthorized access, exploitation, credential harvesting, persistence, evasion, denial of service or destructive tests.
- Keep local Ollama endpoints for the Phase 10/11 CLIs bound to numeric loopback. Do not expose model ports to public or untrusted networks.

## Reporting a vulnerability

**Do not publish suspected vulnerabilities, secrets or exploit details in a public issue, pull request or discussion.**

Use GitHub's private vulnerability reporting feature for this repository when it is enabled. Otherwise, contact the repository maintainers through a private GitHub channel. This document intentionally does not publish a personal email address or promise a response-time SLA.

Include, where safe:

- A concise summary and potential impact.
- Affected file, workflow, component, release or commit.
- Preconditions and a minimal, non-destructive reproduction.
- The environment and permissions required to reproduce the issue.
- Supporting logs or screenshots after removing secrets, personal data and customer information.
- A suggested mitigation, if known.

Do not include live credentials, private keys, personal data, production data, exploit payloads that could harm systems, or details that enable unauthorized exploitation. Share sensitive evidence only through the private reporting channel.

Please allow maintainers a reasonable opportunity to assess and address a report before public disclosure. Coordinate disclosure timing with affected maintainers and vendors. Do not threaten disclosure or access systems beyond what is necessary to validate an authorized report.

## Suspected credential exposure

If a token, password, private key or other credential is suspected to be exposed:

1. Revoke or rotate it at the issuing service immediately.
2. Determine its scope, privileges, owner and likely exposure window.
3. Review relevant audit logs and workflow artifacts.
4. Remove the exposed value from current source and prevent recurrence.
5. Assess Git history, forks, caches, releases, logs and downloaded artifacts. A new commit does not erase historical copies.
6. Notify the affected system owner through a private channel.

Never paste a live secret into an issue or AI prompt. Do not rely on redaction patterns to guarantee that a credential has been removed.

## Security design boundaries

- GitHub Actions use read-only permissions by default. Elevated permissions must be limited to the minimum job that requires them.
- The consolidated Security workflow requires all six scanner reports; invalid or missing required evidence fails the gate.
- The default blocking threshold is HIGH. Checkov is currently soft-fail, and its findings require separate review.
- SARIF publication requires safe, source-relative normalized findings and a complete scanner report. The uploader receives \`security-events: write\` only in the consolidated report job; fork PR uploads are skipped.
- Repository and ruleset posture audits are read-only. UNKNOWN and REVIEW are not PASS.
- Release signing relies on protected Actions secrets, an independently trusted public-key fingerprint, tag protections and immutable-release settings where supported.
- Phase 10 local PR review and Phase 11 AI findings triage use local Ollama on numeric loopback. Their inputs and outputs are untrusted and their recommendations are advisory only.
- Phase 11 does not change scanner severity, exceptions, consolidated policy results, source files, GitHub comments, approvals or merge state.
- Credential redaction is best-effort; it cannot guarantee removal of custom, encoded, split or unusual secrets.

## Data handling

Scanner reports, SBOMs, SARIF, AI prompts and AI reports may reveal source paths, package versions, advisories, security posture, repository structure or secrets that escaped detection. Store them as potentially sensitive information. Do not commit generated reports under \`reports/\` unless a reviewed, explicit need exists and sensitive data has been removed.

## Maintainer response

Maintainers should acknowledge reports through the private channel, reproduce safely, assess severity and scope, coordinate remediation, and communicate resolution or disclosure plans. No response-time or fix-time guarantee is made by this policy.

For contribution requirements, see [CONTRIBUTING.md](CONTRIBUTING.md). For architecture and operational limitations, see [docs/README.md](docs/README.md).

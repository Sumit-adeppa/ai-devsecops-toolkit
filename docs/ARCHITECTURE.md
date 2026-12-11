# Architecture and Data Flows

## High-level architecture

The toolkit is repository-centric. GitHub Actions orchestrates independent CI, scanner, SBOM, container, repository-audit and release workflows. Local Python utilities add report normalization, verification and optional AI assistance. Scanner and policy results remain authoritative security evidence.

    Developer change or manual dispatch
        |
        +--> CI and unit tests
        +--> Six security scanners
        |       |
        |       v
        |   Consolidated JSON/Markdown and policy gate
        |       |
        |       +--> Sanitized SARIF --> GitHub Code Scanning
        |
        +--> CycloneDX SBOM
        +--> Container scan when a root Dockerfile exists
        +--> Repository hardening and posture audits
        +--> Version-tagged signed release workflow

    Developer workstation
        |
        +--> Phase 10: GitHub CLI PR diff --> redaction --> loopback Ollama
        |                                           --> local advisory review
        |
        +--> Phase 11: complete consolidated report --> validation/redaction
                                                     --> exact duplicate candidates
                                                     --> loopback Ollama
                                                     --> advisory JSON/Markdown

## Components

- GitHub Actions: workflows in .github/workflows/ run on GitHub-hosted runners with job-scoped permissions.
- Local scripts: scanner/report launchers, report aggregation, SARIF conversion, repository audit, release verification, Phase 10 PR review and Phase 11 findings triage.
- Configuration: scanner policy, authorized target origins, repository security baseline and optional local AI configuration.
- Artifacts: scanner reports, normalized findings, SARIF, SBOMs, posture evidence, release assets and local AI reports. Treat security metadata as potentially sensitive.

## Security workflow data flow

1. GitHub Actions checks out source with read-only permissions.
2. Six scanner jobs run independently and emit JSON reports.
3. Reports are retained as workflow artifacts.
4. The consolidated report job downloads reports and normalizes the supported formats.
5. The policy script applies the configured severity threshold and exact exceptions.
6. The job writes JSON/Markdown summaries and returns an exit code.
7. The workflow fails on policy errors, blocking findings or scanner job failure.
8. The report job converts complete safe findings to SARIF and uploads eligible results to GitHub Code Scanning.

The six scanner reports are Semgrep, Gitleaks, OSV-Scanner, Trivy, Checkov and zizmor. Missing or malformed required reports are policy errors. Only the consolidated report job receives security-events: write; scanner jobs remain read-only. Fork pull requests skip SARIF upload.

## DAST/API data flow

1. A maintainer manually dispatches the workflow and supplies the exact target origin.
2. The workflow validates the origin and requires an exact allowlist match.
3. ZAP runs a passive baseline, or Schemathesis runs bounded GET-only API checks against an in-repository OpenAPI schema.
4. The workflow records its result and artifacts.

Written authorization is required before adding a target to the allowlist or dispatching either workflow. API checks are bounded by examples, time, workers and request rate.

## Repository security posture data flow

The Phase 8 workflow reads the repository default branch, paginates active branch rulesets, inspects their details and evaluates rulesets that match the default branch against config/repository-security-baseline.json. The report is uploaded as a 30-day workflow artifact. No repository Settings are modified. The Phase 5 classic branch-protection audit remains separate.

A repository-scoped token with Administration: read may be required. Inaccessible rulesets are UNKNOWN, not PASS. Bypass metadata hidden from a read-only caller is REVIEW.

## Phase 10 local AI PR review

The developer-run scripts/local_ai_pr_review.py uses GitHub CLI to retrieve a pull-request diff, redacts common credentials, sends the sanitized diff to Ollama on numeric loopback, redacts model output and writes a local Markdown report. It bypasses proxies, rejects redirects and bounds diff/response sizes and request duration. It does not publish comments, edit repository content, approve or merge PRs.

## Phase 11 local AI findings triage

The developer-run scripts/ai_security_triage.py reads only the complete Phase 4 reports/security-summary.json. It validates schema version, all six scanner states, count consistency, policy threshold and finding fields. It excludes findings carrying an active exception, redacts common credential patterns, validates relative paths, assigns deterministic finding IDs and groups exact normalized-field duplicates as candidates.

Only bounded sanitized metadata is sent to Ollama on numeric loopback. The client bypasses proxies and refuses redirects. Model output must be strict JSON containing exactly one triage result per active finding ID. The tool creates local JSON and Markdown reports. It does not modify the normalized report, severity, exception state, policy decision, source files or GitHub state. It has no GitHub Actions workflow or write token.

## Trust boundaries

1. Pull-request content and scanner-provided strings are untrusted input.
2. GitHub Actions and third-party scanners/actions are external dependencies.
3. Scanner artifacts and reports may reveal paths, package inventory, advisories and workflow details.
4. External targets must be owned by the project owner or explicitly authorized in writing.
5. Ollama prompts and outputs are untrusted. Keep the endpoint bound to loopback.
6. AI remediation suggestions are not executable instructions and require developer review.

See [Threat Model](THREAT-MODEL.md) for assets, threats, mitigations and residual risk.

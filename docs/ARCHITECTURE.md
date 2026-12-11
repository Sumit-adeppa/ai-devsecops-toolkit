# Architecture and Data Flows

## High-level architecture

The toolkit is repository-centric. GitHub Actions orchestrates independent validation jobs; local scripts provide equivalent or complementary checks; reports are generated as short-lived workflow artifacts.

```mermaid
flowchart TD
 A[Developer change or manual dispatch] --> B[GitHub repository]
 B --> C[CI workflow]
 B --> D[Security workflow]
 B --> E[SBOM workflow]
 B --> F[Container workflow]
 B --> G[Manual DAST workflow]
 B --> H[Manual API contract workflow]
 B --> I[Repository hardening audit]
 B --> J[Tag release workflow]
 B --> T[Scheduled/manual security posture audit]
 B --> AI[Developer-run local AI PR review]
 D --> K[Semgrep, Gitleaks, OSV, Trivy, Checkov, zizmor]
 K --> L[Raw scanner JSON artifacts]
 L --> M[Consolidated report and policy gate]
 M --> W[SARIF 2.1 conversion]
 W --> X[GitHub Code Scanning upload]
 E --> N[CycloneDX repository SBOM]
 F --> O[Trivy image scan and image SBOM]
 G --> P[OWASP ZAP passive baseline]
 H --> Q[Schemathesis bounded GET checks]
 I --> R[Read-only GitHub settings report]
 J --> S[Source archive, checksums, SBOM, release]
 T --> U[Read-only ruleset API]
 U --> V[Versioned baseline comparison and JSON evidence]
 AI --> AD[GitHub CLI read-only PR diff]
 AD --> RED[Credential redaction]
 RED --> OLL[Loopback-only Ollama]
 OLL --> REP[Local advisory Markdown report]
```

## Components

- **GitHub Actions:** workflows in `.github/workflows/` run on GitHub-hosted Ubuntu runners.
- **Local scripts:** PowerShell and shell launchers, report normalization, repository audit, SBOM generation and the Phase 10 local AI PR reviewer.
- **Configuration:** scanner policy, approved dynamic-test origins, scanner configuration, and local PR-Agent configuration.
- **Artifacts:** scanner reports, consolidated summaries, SBOMs, and hardening audit reports. Treat them as potentially sensitive inventory/security metadata.

## Security workflow data flow

```mermaid
sequenceDiagram
 participant G as GitHub Actions
 participant S as Scanner jobs
 participant A as Artifact storage
 participant R as Report job
 participant P as Policy script
 G->>S: Checkout source with read-only permissions
 S->>S: Run scanner and emit JSON
 S->>A: Upload report (7-day retention)
 G->>R: Aggregate after scanner jobs
 R->>A: Download scanner reports
 R->>P: Parse and normalize six report formats
 P->>P: Apply severity threshold and exact exceptions
 P-->>R: JSON/Markdown summary and exit code
 R-->>G: Fail on policy errors, blocking findings, or scanner job failures
```

The six scanner reports are Semgrep, Gitleaks, OSV-Scanner, Trivy, Checkov, and zizmor. Missing or malformed reports are policy errors when all reports are required. A scanner job failure also fails the overall Security workflow. Phase 9 converts a complete normalized report to SARIF 2.1.0 and uploads it to GitHub Code Scanning. The consolidated report job alone receives `security-events: write`; source scanners remain read-only. Fork pull requests do not upload SARIF.

## DAST/API data flow

```mermaid
flowchart TD
 A[Maintainer manually dispatches] --> B[Provide exact target origin]
 B --> C[Checkout repository]
 C --> D[Validate HTTP(S) origin]
 D --> E[Exact allowlist match]
 E --> F{Workflow}
 F -->|DAST| G[ZAP passive baseline]
 F -->|API| H[Validate in-repository OpenAPI path]
 H --> I[Schemathesis GET-only bounded checks]
 G --> J[Workflow result]
 I --> J
```

Written authorization is required before adding a target to the allowlist or dispatching either workflow. API checks require an OpenAPI schema in the repository and are bounded by examples, time, workers, and request rate.

## Repository security posture data flow

The Phase 8 workflow reads the repository's default branch, paginates active branch rulesets, inspects their details, and evaluates all rulesets that match the default branch against `config/repository-security-baseline.json`. The report is uploaded as a 30-day workflow artifact. No repository Settings are modified. The Phase 5 classic branch-protection audit remains a separate workflow.

A repository-scoped token with Administration: read may be required. Inaccessible rulesets are recorded as UNKNOWN, not PASS. Bypass metadata hidden from a read-only caller is reported as REVIEW.

## Trust boundaries

1. Pull-request content is untrusted until reviewed.
2. GitHub Actions and third-party tools are external dependencies.
3. Scanner artifacts may reveal paths, package inventory, advisories, and workflow details.
4. External targets must be owned by the project owner or explicitly authorized in writing.
5. Ollama/PR-Agent prompts and outputs are untrusted; keep Ollama bound to loopback.

See [Threat Model](THREAT-MODEL.md) for assets, threats, controls, and residual risk.


## Phase 10 local AI review flow

The developer-run `scripts/local_ai_pr_review.py` uses GitHub CLI to retrieve a pull-request diff, performs best-effort secret redaction, sends the redacted diff only to an Ollama service on numeric loopback, redacts the returned text again, and writes a local Markdown report. It bypasses proxy settings, rejects redirects, and bounds diff/response sizes and request duration. The feature does not run inside GitHub Actions and cannot publish comments, edit repository content, approve or merge pull requests. The report is advisory; human review and CI remain authoritative.

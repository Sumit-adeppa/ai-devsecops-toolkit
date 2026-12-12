# Security Operations Runbook

## Local checks

Run the platform-specific launcher:

    ./scripts/security-check.ps1
    bash scripts/security-check.sh

A missing scanner is reported as SKIP. SKIP is not a clean result. Install required tools and rerun; use the GitHub Actions run as the record for CI validation.

Run repository tests and workflow policy checks:

    python -m unittest discover -s tests -v
    python .github/scripts/workflow-policy.py

## Consolidated findings

The Security workflow collects Semgrep, Gitleaks, OSV-Scanner, Trivy, Checkov and zizmor JSON reports. The normalizer is scripts/security_report.py; scripts/security-report.py is the compatibility launcher. Policy is in config/security-policy.json.

When scanner JSON reports are available in reports/raw/, run:

    python scripts/security-report.py --input-dir reports/raw --policy config/security-policy.json --require-all

Exit codes:

- 0: valid policy and no active findings at or above the configured threshold.
- 1: one or more active findings meet the threshold.
- 2: invalid policy, malformed report, missing required report or report validation error.

Unknown severities are treated conservatively as HIGH. OSV findings without numeric CVSS are also treated as HIGH. Secret values and Trivy secret matches are omitted from normalized findings.

## Exceptions

Prefer remediation over suppression. Exceptions must match exact scanner, rule ID and repository-relative path. Wildcards and parent traversal are rejected. Each exception needs a reason and ISO expiry date (YYYY-MM-DD). Expired or malformed exceptions fail validation. Never put secret values into exception records.

## SBOM generation

Install Syft, then run the PowerShell or shell SBOM launcher:

    ./scripts/generate-sbom.ps1
    bash scripts/generate-sbom.sh

The output is reports/sbom.cdx.json. SBOMs disclose software inventory and should be handled as sensitive metadata.

## Repository hardening audit

The manual Repository Hardening Audit workflow runs scripts/audit-repository-hardening.py in read-only mode and uploads reports/phase-5-hardening.json.

- PASS: evidence supports the control.
- FAIL: evidence shows a required control is missing.
- REVIEW: human review is required.
- UNKNOWN: GitHub API access or plan limitations prevent verification.
- ERROR: unexpected API/network failure.

Use a least-privilege read-only token only when needed. Verify UNKNOWN and REVIEW controls directly in GitHub Settings. A successful script exit does not imply that every control is PASS.

## Suspected credential exposure

1. Revoke or rotate the credential at the issuing service.
2. Identify affected permissions and the potential exposure window.
3. Review relevant audit logs.
4. Remove the credential from source and prevent recurrence.
5. Assess Git history and workflow artifacts.
6. Notify affected owners through the appropriate private channel.

Removing a secret from the latest commit does not revoke it or erase historical copies. Never commit raw scanner reports, private keys, production data or tokens.

## Continuous repository security posture (Phase 8)

Run Actions → Security Posture Monitoring → Run workflow to request a live ruleset audit, or let the weekly schedule run. The workflow checks active branch rulesets against config/repository-security-baseline.json and uploads a phase-8-security-posture JSON artifact with 30-day retention.

- PASS: configured ruleset requirements are satisfied and bypass metadata is visible without an always-bypass actor.
- FAIL: one or more configured controls are missing or below the baseline.
- REVIEW: bypass is configured or GitHub hides bypass details from the read-only caller.
- UNKNOWN: ruleset details could not be read or are incomplete.
- ERROR: unexpected API or response error prevented evaluation.

Only PASS exits successfully. REVIEW and UNKNOWN are not passes. The workflow does not change repository settings. For live ruleset access, configure REPOSITORY_AUDIT_TOKEN with Administration: read only. Do not use a token with write access.

## GitHub Code Scanning and SARIF (Phase 9)

The Security workflow converts a complete consolidated report into SARIF 2.1.0 and uploads it to GitHub Code Scanning. Review source-located alerts under Security → Code scanning. The seven-day code-scanning-sarif artifact is available from the workflow run for diagnostics.

SARIF upload requires the consolidated report job's security-events: write permission. Scanner jobs do not receive this permission. Upload is skipped for pull requests whose head repository differs from the base repository.

The converter blocks publication when any scanner report is missing/invalid or the consolidated report contains errors. It refuses unsafe/missing source paths and oversized output rather than silently omitting active findings. Exact-match, unexpired exceptions are excluded from active SARIF results. The consolidated JSON/Markdown report and existing HIGH/CRITICAL policy gate remain authoritative.

## Local AI pull-request review (Phase 10)

Start the local model service using docker-compose.ai.yml, which binds Ollama to loopback. Authenticate GitHub CLI with repository read access and run:

    python scripts/local_ai_pr_review.py --repo OWNER/REPOSITORY --pr NUMBER

The CLI reads the PR diff through GitHub CLI, redacts common credentials and sends the redacted patch to Ollama on numeric loopback. It writes a local advisory Markdown report. It does not publish comments, edit files, approve PRs or merge. Redaction is best-effort; review the PR contents and report manually.

## AI-assisted security findings triage (Phase 11)

Run the normal Security workflow first and obtain a complete reports/security-summary.json. Then run:

    python scripts/ai_security_triage.py \
      --input-json reports/security-summary.json \
      --output-json reports/ai-security-triage.json \
      --output-markdown reports/ai-security-triage.md

The CLI validates the consolidated report, requires six available scanner statuses, validates scanner/severity/summary counts and rejects report errors. It excludes findings carrying an active exact-match exception, redacts common credential patterns and validates relative paths before inference. It also validates strict JSON output containing exactly one result per active finding ID.

### Interpret the output

- Suggested priority (P0–P3): advisory work-queue ordering only; it is not CVSS, scanner severity or proof of exploitability.
- Confidence: model confidence in its recommendation, not proof that a vulnerability exists.
- Needs human context: indicates that more application, runtime or deployment context is needed.
- Exact duplicate candidates: only identical normalized fields are grouped. Similar findings are not automatically combined.
- Policy context: source scanner severity, active count, blocking count and threshold are preserved as evidence. The tool does not change the policy decision.

### Operational controls

- Ollama must run on numeric loopback (127.0.0.1 or ::1). Do not expose the port to public or untrusted networks.
- The client bypasses environment proxies and rejects redirects. No hosted model endpoint or new GitHub token is used.
- Default batch limit is 60 active findings; hard maximum is 100. Prompt and response sizes are bounded. Oversized input fails rather than being silently truncated.
- Reports are local under reports/ and ignored by Git. Treat them as sensitive.
- Existing output files are not overwritten unless --overwrite is explicitly supplied.
- Zero active findings produces empty triage reports without an Ollama call.
- AI recommendations are not automatically applied. Verify source locations, dependency versions, runtime exposure, asset criticality and remediation before acting.
- Do not interpret AI triage as a scanner, a policy gate, vulnerability verification or security certification.

The Phase 4 consolidated report, existing scanner policy and human review remain authoritative. See [Phase 11 guide](PHASE-11-AI-SECURITY-FINDINGS-TRIAGE.md).

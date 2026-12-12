# Configuration Reference

## Security policy

File: config/security-policy.json. The current policy uses a HIGH blocking threshold and an empty exception list. Exceptions must match an exact scanner, rule ID and repository-relative path, include a reason and have an ISO expiry date. Wildcards and parent traversal are rejected. Prefer remediation over suppression.

The Phase 4 normalized report is written to reports/security-summary.json and reports/security-summary.md after the Security workflow aggregates scanner outputs.

## Authorized target list

File: .security/allowed-targets.txt. This file is used by the manual ZAP and API workflows. Add only exact HTTP(S) origins after written authorization and review. The base list is intentionally empty apart from comments/examples.

## Scanner configuration

- .gitleaks.toml: Gitleaks configuration.
- .semgrepignore: Semgrep exclusions.
- config/security-policy.json: consolidated severity threshold and exceptions.
- config/repository-security-baseline.json: Phase 8 repository ruleset expectations.

Review exclusions carefully. A path ignored by a scanner is not covered by that scanner.

## GitHub Actions

Workflow triggers, permissions, timeouts, tool versions and artifacts are configured under .github/workflows/. The workflow policy checker is a static guardrail, not a complete security review. Repository controls such as branch protection, required reviews, allowed Actions, default token permissions, secret scanning, push protection and Dependabot are managed in GitHub Settings.

Scanner jobs are read-only by default. Only the consolidated report job receives security-events: write for SARIF publication. Do not add write permissions to scanner jobs to support local AI tools.

## Local AI services

docker-compose.ai.yml runs Ollama and binds its port to 127.0.0.1:11434. Do not change the binding to a public or untrusted network interface.

- Phase 10: scripts/local_ai_pr_review.py reads a PR diff through GitHub CLI and writes a local advisory report.
- Phase 11: scripts/ai_security_triage.py reads the complete Phase 4 normalized report and writes local advisory JSON/Markdown triage.
- config/.pr_agent.toml is a separate optional PR-Agent example. It is not used by the Phase 10/11 CLIs; PR-Agent may publish comments when configured with a write-capable token.

## Phase 11 defaults and options

The Phase 11 CLI defaults to:

| Setting | Default | Guardrail |
|---|---|---|
| Input report | reports/security-summary.json | Must be schema version 1, error-free and contain all six scanner reports |
| JSON output | reports/ai-security-triage.json | Local output; no overwrite by default |
| Markdown output | reports/ai-security-triage.md | Local output; no overwrite by default |
| Model | qwen2.5-coder:7b | Model identifier is validated |
| Ollama endpoint | http://127.0.0.1:11434 | Numeric loopback only; no custom path/query/fragment/userinfo |
| Timeout | 300 seconds | 10–900 seconds |
| Active findings | 60 | 1–100; oversized work is rejected, never silently truncated |
| Output overwrite | Disabled | --overwrite is required to replace existing reports |

The CLI takes no GitHub token and does not call an external model API. It excludes findings carrying an active exception and does not change scanner severity or policy outcomes.

## Safe configuration changes

1. State the control and reason for changing it.
2. Confirm the change does not silently disable scanner coverage or weaken a gate.
3. Add or update tests, including failure and malformed-input cases.
4. Run unit tests and workflow policy checks.
5. Review the complete diff and residual risk.
6. Submit a pull request for human review.

## Repository security posture baseline (Phase 8)

Policy file: config/repository-security-baseline.json.

The baseline is versioned policy for rulesets applying to the actual default branch. It requires an active matching branch ruleset with:

- A pull-request rule and at least one approving review.
- required_review_thread_resolution: true in pull-request rule parameters.
- Branch deletion and non-fast-forward restrictions.
- At least one named required status check.
- Human review when bypass actors are configured or GitHub hides bypass metadata from the read-only caller.

Change this baseline only through a reviewed pull request with a reason and risk explanation. Do not loosen a requirement simply to make the audit green.

The scheduled/manual audit uses REPOSITORY_AUDIT_TOKEN when configured. Use a repository-scoped fine-grained token with Administration: read only. Do not give the audit write access.

## SARIF and GitHub Code Scanning (Phase 9)

The Security workflow creates reports/security-summary.sarif from the validated reports/security-summary.json report. It uses SARIF 2.1.0 and the stable upload category ai-devsecops-toolkit/security. The SARIF file is retained as the seven-day code-scanning-sarif artifact.

Only the Security workflow's consolidated report job receives security-events: write. Keep scanner jobs read-only. Upload is skipped for pull requests from forks.

## Local AI pull-request review (Phase 10)

The tested local CLI is scripts/local_ai_pr_review.py. It uses GitHub CLI for read-only diff retrieval and Ollama for local inference. The tool accepts numeric loopback endpoints only, bypasses HTTP proxies, rejects redirects and applies request/response limits.

The CLI does not send GitHub tokens to the model and does not publish comments, approve pull requests, change repository files or merge. Credential redaction is best-effort. Reports are written under ignored reports/local-ai-pr-review/.

## Local AI findings triage (Phase 11)

The Phase 11 CLI is scripts/ai_security_triage.py. Input is the complete Phase 4 normalized report. The utility requires all six scanner statuses to be available and checks that scanner, severity, total, active, suppressed and blocking counts reconcile with the findings list.

It accepts only numeric loopback Ollama endpoints, bypasses environment proxies and rejects redirects. It does not need GitHub credentials or a new Actions secret. No GitHub workflow automatically sends scanner reports to AI. The report is advisory and cannot change policy, scanner severity, exceptions or CI results.

Generated triage reports are written under reports/, which is ignored by Git. Treat them as sensitive local security metadata. See [Phase 11 guide](PHASE-11-AI-SECURITY-FINDINGS-TRIAGE.md).

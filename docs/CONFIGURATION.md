# Configuration Reference

## Security policy

File: `config/security-policy.json`. The current policy uses a HIGH blocking threshold and an empty exception list. Exceptions must match an exact scanner, rule ID, and repository-relative path, include a reason, and have an ISO expiry date. Wildcards and parent traversal are rejected. Prefer remediation over suppression.

## Authorized target list

File: `.security/allowed-targets.txt`. This file is used by the manual ZAP and API workflows. Add only exact HTTP(S) origins after written authorization and review. The base list is intentionally empty apart from comments/examples.

## Scanner configuration

- `.gitleaks.toml`: Gitleaks configuration.
- `.semgrepignore`: Semgrep exclusions.
- `config/security-policy.json`: consolidated severity threshold and exceptions.

Review exclusions carefully. A path ignored by a scanner is not covered by that scanner.

## GitHub Actions

Workflow triggers, permissions, timeouts, tool versions, and artifacts are configured under `.github/workflows/`. The workflow policy checker is a static guardrail, not a complete security review. Repository controls such as branch protection, required reviews, allowed Actions, default token permissions, secret scanning, push protection, and Dependabot are managed in GitHub Settings.

## Local AI review

`docker-compose.ai.yml` and `config/.pr_agent.toml` provide an optional local Ollama/PR-Agent setup. Keep Ollama bound to loopback and do not grant unattended merge authority.

## Safe configuration changes

1. State the control and reason for changing it.
2. Confirm the change does not silently disable scanner coverage or weaken a gate.
3. Add or update tests where applicable.
4. Run unit tests and workflow policy checks.
5. Review the complete diff and residual risk.
6. Submit a pull request for human review.


## Repository security posture baseline (Phase 8)

Policy file: `config/repository-security-baseline.json`.

The baseline is versioned policy for rulesets applying to the actual default branch. It requires an active matching branch ruleset with:

- A pull-request rule and at least one approving review.
- `required_review_thread_resolution: true` in the pull-request rule parameters.
- Branch deletion and non-fast-forward restrictions.
- At least one named required status check.
- Human review when bypass actors are configured or GitHub hides bypass metadata from the read-only caller.

Change this baseline only through a reviewed pull request with a reason and risk explanation. Do not loosen a requirement simply to make the audit green.

The scheduled/manual audit uses the `REPOSITORY_AUDIT_TOKEN` Actions secret when configured. Use a repository-scoped fine-grained token with **Administration: read** only. The workflow token fallback is `GITHUB_TOKEN` with `contents: read`; if GitHub does not allow that token to inspect rulesets, the report is UNKNOWN and the workflow fails closed. Do not give the audit write access.


## SARIF and GitHub Code Scanning (Phase 9)

The Security workflow creates `reports/security-summary.sarif` from the validated `reports/security-summary.json` report. It uses SARIF 2.1.0 and the stable upload category `ai-devsecops-toolkit/security`. The SARIF file is retained as the seven-day `code-scanning-sarif` artifact.

Only the Security workflow's consolidated report job receives `security-events: write`. Keep scanner jobs read-only. The uploader is pinned to a full commit SHA. Upload is skipped for pull requests from forks. The workflow uses the GitHub Actions token with the job-scoped permission and does not require a separate personal access token or a new repository secret.


## Local AI pull-request review (Phase 10)

The tested local CLI is `scripts/local_ai_pr_review.py`. It uses GitHub CLI for read-only diff retrieval and Ollama for local inference. The tool accepts numeric loopback endpoints only, bypasses HTTP proxies, rejects redirects and applies request and response limits. Keep Docker Compose bound to `127.0.0.1`; do not expose Ollama to public or untrusted networks.

The CLI does not send GitHub tokens to the model and does not publish comments, approve pull requests, change repository files or merge. Best-effort credential redaction is applied to the diff before inference and to model output before report writing. It cannot guarantee detection of every secret. Reports are written under the ignored `reports/local-ai-pr-review/` directory.

The PR-Agent sample in `config/.pr_agent.toml` is a separate integration. When configured with a write-capable token, PR-Agent may publish comments. Do not reuse such a token for the Phase 10 read-only CLI.

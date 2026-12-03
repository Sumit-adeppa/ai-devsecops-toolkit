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

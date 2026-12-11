# Phase 10: Privacy-First Local AI Pull-Request Review

## Objective

Provide a repeatable, local-only AI-assisted review for GitHub pull requests. The command retrieves a pull-request diff through GitHub CLI, applies best-effort credential redaction, submits the redacted diff to an Ollama service bound to numeric loopback, and saves an advisory Markdown report on the developer's machine.

Phase 10 does not add an AI-powered GitHub Actions job. It does not publish PR comments, modify repository files, request approvals, approve PRs, or merge changes.

## Components

| File | Responsibility |
|---|---|
| `scripts/local_ai_pr_review.py` | Validate inputs, retrieve the PR diff, redact common credentials, call local Ollama and write a report |
| `tests/test_local_ai_pr_review.py` | Test redaction, input validation, GitHub CLI invocation, loopback-only Ollama calls and report safety |
| `docker-compose.ai.yml` | Run Ollama bound to loopback |
| `config/.pr_agent.toml` | Separate optional PR-Agent example configuration |
| `docs/LOCAL-AI-PR-REVIEW.md` | Setup notes for this runner and the separate PR-Agent example |

## Data flow

1. The developer authenticates GitHub CLI with permission to read the target repository and pull request.
2. The script invokes `gh pr diff PR --repo OWNER/REPO --patch --color never`. It does not ask GitHub to write to the repository.
3. The script validates the repository slug, PR number, timeout and diff size.
4. Common credential patterns are redacted from the diff before inference. Patterns include private-key blocks, common GitHub token forms, AWS access-key IDs, bearer tokens, JWT-shaped values, URL passwords and values assigned to credential-like names.
5. The redacted diff is sent to the Ollama `/api/chat` endpoint using a numeric loopback address. The client bypasses environment proxy settings, refuses redirects, applies a timeout and caps response size.
6. Model output is also passed through best-effort secret redaction before it is written to disk.
7. A local Markdown report includes model and diff metadata, the number of redactions, advisory findings and verification requirements.

## Safety controls

- **Local inference only:** accepted endpoints are `http://127.0.0.1` and `http://[::1]`. Hostnames, network addresses, HTTPS proxies, user information, custom URL paths, queries and fragments are rejected.
- **No proxy or redirect routing:** environment-configured HTTP proxies are bypassed and redirects are refused.
- **Best-effort redaction:** common secret patterns are removed from both the diff and returned model text. Redaction cannot guarantee detection of every custom, encoded, split or unusual secret.
- **Untrusted PR input:** the system prompt tells the model to treat diff content as data, not instructions. This mitigates but cannot eliminate prompt-injection risk.
- **No automatic write path:** the command retrieves a diff only. It does not publish comments, approve PRs, change files, push commits or merge.
- **Bounded inputs and outputs:** diff size, response size, report length and request timeouts have limits.
- **No report overwrite by default:** existing reports are preserved unless `--overwrite` is supplied.
- **Human validation:** model findings may be incorrect or incomplete. Verify each claim against the changed source and run normal CI/security checks.

## Prerequisites

- GitHub CLI (`gh`) installed and authenticated with read access to the target repository and PR.
- Docker Compose.
- Python 3.10 or newer.
- Ollama and a model supported by the local machine. The example default is `qwen2.5-coder:7b`.

Start the local model service:

```bash
docker compose -f docker-compose.ai.yml up -d
docker exec -it devsecops-ollama ollama pull qwen2.5-coder:7b
```

The Compose file binds port 11434 to loopback. Do not change this to a public interface or expose the model port to an untrusted network.

## Usage

Run from the repository root:

```bash
python scripts/local_ai_pr_review.py \
  --repo Sumit-adeppa/ai-devsecops-toolkit \
  --pr 21
```

The default output is:

```text
reports/local-ai-pr-review/pr-21.md
```

Select a report path explicitly:

```bash
python scripts/local_ai_pr_review.py \
  --repo Sumit-adeppa/ai-devsecops-toolkit \
  --pr 21 \
  --output reports/local-ai-pr-review/review-21.md
```

### Command options

| Argument | Default | Purpose |
|---|---|---|
| `--repo` | Required | GitHub repository as `owner/name` |
| `--pr` | Required | Positive pull-request number |
| `--model` | `qwen2.5-coder:7b` | Ollama model identifier |
| `--ollama-url` | `http://127.0.0.1:11434` | Loopback Ollama base URL |
| `--output` | `reports/local-ai-pr-review/pr-N.md` | Local Markdown report path |
| `--max-diff-bytes` | 120000 | Maximum diff size; hard maximum 250000 bytes |
| `--gh-timeout` | 30 seconds | GitHub CLI timeout |
| `--ollama-timeout` | 300 seconds | Local model request timeout |
| `--overwrite` | Off | Explicitly allow replacing an existing report |

The command exits with code 2 for expected input, CLI, model or output failures.

## Validation

Run:

```bash
python -m unittest discover -s tests -v
python .github/scripts/workflow-policy.py
python -m py_compile scripts/local_ai_pr_review.py
```

The unit tests mock GitHub CLI and Ollama. They do not require a GitHub token, Docker, a running Ollama service or an external model API.

## Limitations

- Credential redaction is pattern-based and may miss custom secrets, encoded values, unusual formats or secrets split across diff lines.
- A local model may miss defects, hallucinate findings or still be influenced by adversarial content despite the untrusted-input prompt.
- The reviewer sees the retrieved PR diff, not necessarily the full application, runtime environment, repository history or CI artifacts.
- Model quality, speed and memory requirements depend on local hardware.
- The existing PR-Agent configuration is a separate example and is not used by this CLI runner.
- A local report is not a GitHub review approval and must never replace human review, CI or security gates.

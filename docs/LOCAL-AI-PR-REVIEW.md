# Local AI Pull Request Review

The repository provides two separate optional local AI review examples. The tested Phase 10 CLI runner is documented in [Phase 10: Privacy-First Local AI Pull-Request Review](PHASE-10-LOCAL-AI-PR-REVIEW.md); it retrieves diffs with GitHub CLI, redacts common credentials, uses an Ollama endpoint restricted to numeric loopback, and writes an advisory report locally. It does not post PR comments or change GitHub state. The PR-Agent example below remains a separate optional setup.

Both approaches use Ollama on your own machine and do not require a hosted model API key. Model quality and speed depend on available RAM/VRAM; select a model compatible with your hardware.

## Start Ollama

```powershell
docker compose -f docker-compose.ai.yml up -d
docker exec -it devsecops-ollama ollama pull qwen2.5-coder:7b
```

The compose file configures an 8K token context window. Check that your hardware can support the selected model and context length. The local endpoint is bound to loopback at `http://localhost:11434`.

## Install and configure PR-Agent locally

Use an isolated Python environment and install a reviewed PR-Agent release. Configure it with `config/.pr_agent.toml`. Set `GITHUB_TOKEN` in the current shell with only the permissions required to read the target repository and publish PR comments. Do not put the token in the config file.

Example PowerShell session:

```powershell
$env:GITHUB_TOKEN = Read-Host "Enter a short-lived GitHub token"
$env:CONFIG_PATH = (Resolve-Path ".\\config\\.pr_agent.toml").Path
```

Run PR-Agent commands according to the installed release's CLI documentation, from the repository directory. Review every suggestion manually and run tests/security checks before applying changes. The PR-Agent example can publish comments when configured with write permissions; it is not the Phase 10 read-only CLI.

## Phase 10 CLI usage

Authenticate GitHub CLI with read access to the target repository, then run:

```bash
python scripts/local_ai_pr_review.py \
  --repo Sumit-adeppa/ai-devsecops-toolkit \
  --pr 21
```

The default local report path is `reports/local-ai-pr-review/pr-21.md`. See the [Phase 10 implementation guide](PHASE-10-LOCAL-AI-PR-REVIEW.md) for safety controls, all command options, test coverage and limitations.

## Hardware and privacy

- The example model is a starting point, not a guaranteed fit.
- Keep Ollama bound to loopback; do not expose port 11434 to the public internet.
- Local inference does not mean prompts are automatically safe to share. Review PR contents for credentials and personal data before sending them to the model.
- Do not enable an automated workflow that gives an AI agent write access to protected branches.

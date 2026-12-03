# Getting Started

## Prerequisites

- Git and access to this private GitHub repository.
- Python 3.10 or newer for the Python reporting and audit utilities.
- Optional local scanners: Semgrep, Gitleaks, OSV-Scanner, Trivy, Checkov, and zizmor.
- Anchore Syft for local SBOM generation.
- Docker for container workflows and optional local Ollama.
- A committed OpenAPI schema and an explicitly authorized staging target only when running API contract tests.

Install tools from their official project documentation. CI pins selected tool versions in workflow definitions.

## Clone

```bash
git clone https://github.com/Sumit-adeppa/ai-devsecops-toolkit.git
cd ai-devsecops-toolkit
```

Authenticate with GitHub and confirm access to the private repository.

## Local security scans

Windows PowerShell:

```powershell
./scripts/security-check.ps1
```

Linux/macOS:

```bash
bash scripts/security-check.sh
```

Unavailable tools are reported as `[SKIP]`. A skipped scanner is not a pass. Install any missing scanner required by your assessment and rerun.

## Tests and workflow policy

```bash
python -m unittest discover -s tests -v
python .github/scripts/workflow-policy.py
python -m py_compile scripts/security_report.py scripts/audit-repository-hardening.py
```

Run from the repository root. The policy script checks explicit workflow permissions, job timeouts, full-SHA Action references, checkout credential persistence, and prohibited `pull_request_target` usage.

## Generate an SBOM

Install Syft first.

PowerShell:

```powershell
./scripts/generate-sbom.ps1
```

Linux/macOS:

```bash
bash scripts/generate-sbom.sh
```

Output: `reports/sbom.cdx.json`. Treat this as sensitive software inventory and do not commit it unless a reviewed process requires it.

## Optional local AI review

See [Local AI PR Review](LOCAL-AI-PR-REVIEW.md). The setup is optional and hardware-dependent. Keep Ollama bound to loopback. Do not grant an AI agent unattended write or merge permissions.

## Contribution workflow

1. Create a focused feature branch from current `main`.
2. Implement the change and add or update tests and documentation.
3. Run relevant local checks.
4. Inspect the diff for secrets, generated reports, and unrelated changes.
5. Open a pull request to `main`.
6. Review CI, Security, and applicable workflow results before merging.

See [CONTRIBUTING.md](../CONTRIBUTING.md). Automated or AI review does not replace human review.

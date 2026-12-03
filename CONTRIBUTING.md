# Contributing

## Workflow
1. Create a feature branch from `main`.
2. Make focused changes and add tests or validation.
3. Run `scripts/security-check.ps1` (Windows) or `scripts/security-check.sh` (Linux/macOS).
4. Review every finding. Do not suppress a finding merely to obtain a green build.
5. Open a pull request using the repository template.

## Security requirements
- Never commit secrets or private keys.
- Pin third-party GitHub Actions to reviewed full commit SHAs.
- Prefer maintained scanner releases and record tool versions in reports.
- Keep DAST targets in `.security/allowed-targets.txt`; obtain written authorization first.
- AI suggestions are untrusted proposals. A human must inspect and test all generated changes.

## Code quality
Use clear names, fail safely, avoid unnecessary privileges, and document configuration changes. Keep scripts compatible with supported Windows PowerShell and Linux shell environments where practical.

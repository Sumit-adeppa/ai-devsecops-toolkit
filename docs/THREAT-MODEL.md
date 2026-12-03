# Threat Model

## Assets
- Source code and build artifacts.
- GitHub tokens, deployment credentials, and signing keys.
- Dependency manifests and lockfiles.
- DAST target inventory and test credentials.
- Pull-request comments and AI review context.

## Trust boundaries
- Pull requests and their source branches are untrusted input.
- Third-party scanner binaries and GitHub Actions are external dependencies.
- Ollama and PR-Agent are local optional components; their prompts and outputs are not trusted.
- DAST targets are external systems and must be explicitly authorized.

## Main threats and controls

| Threat | Control |
|---|---|
| Secret committed to Git | Gitleaks history scan, Trivy secret scanner, secret-safe contribution rules |
| Vulnerable dependency | OSV-Scanner and Dependabot updates |
| Insecure source pattern | Semgrep |
| IaC/container misconfiguration | Checkov and Trivy |
| Workflow token abuse | Read-only workflow permissions, checkout with persisted credentials disabled |
| Malicious PR content influencing automation | No privileged write token in CI; review all untrusted code and AI output |
| Unauthorized DAST | Manual dispatch, exact-origin allowlist, passive baseline only |
| Local model endpoint exposed | Ollama bound to loopback |
| Scanner false negatives | Multiple scanners, manual review, explicit scope and limitations |

## Residual risks
Static and dependency scanners can miss logic flaws, authorization bugs, runtime issues, and vulnerabilities outside their databases/rules. The baseline DAST workflow is unauthenticated and passive. Security owners must define application-specific threat models, test accounts, and an approved active-testing plan separately.

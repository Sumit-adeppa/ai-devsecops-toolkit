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
- Ollama and PR-Agent are local optional components; their prompts and outputs are not trusted. The Phase 10 CLI uses numeric loopback, bypasses proxies, refuses redirects and does not perform GitHub writes.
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
| Release archive/SBOM replaced or modified | RSA-SHA256 signature over checksums, provenance bound to the tag/source commit, and consumer verification against an independently trusted fingerprint |
| Release assets overwritten for a reused tag | Release workflow refuses existing releases; maintainers must also protect `v*` tags and configure immutable releases where available |
| Scanner false negatives | Multiple scanners, manual review, explicit scope and limitations |
| Repository ruleset drift | Versioned Phase 8 baseline, scheduled read-only ruleset evaluation, JSON evidence and maintainer review |
| SARIF leaks sensitive scanner data or upload token is overprivileged | Explicit normalized-field allowlist, secret redaction, safe relative paths, fork-upload restriction, pinned uploader and `security-events: write` limited to the report job |
| Local AI review sends secrets to an external endpoint or follows malicious PR instructions | Best-effort redaction before inference and report writing, untrusted-diff prompt boundary, numeric loopback Ollama URL, proxy bypass, redirect refusal, bounded inputs/outputs and human verification |

SARIF publication depends on a complete scan set and safe normalized source locations. Incomplete or malformed reports block SARIF generation; fork PRs skip upload. Scanner jobs remain read-only and only the consolidated report job receives `security-events: write`.

Repository posture monitoring depends on accurate policy-as-code, sufficient read-only API permissions and human review of REVIEW/UNKNOWN results. It is a drift detector for repository rulesets, not automatic remediation or a replacement for the Phase 5 classic branch-protection audit.

Phase 10 residual risks include missed or encoded secrets, custom credential formats, prompt-injection influence, model hallucinations and incomplete diff context. Redaction and prompt boundaries reduce risk but are not guarantees. AI findings are advisory only and must be checked by a developer.

## Residual risks
Static and dependency scanners can miss logic flaws, authorization bugs, runtime issues, and vulnerabilities outside their databases/rules. The baseline DAST workflow is unauthenticated and passive. Security owners must define application-specific threat models, test accounts, and an approved active-testing plan separately.

Release signing depends on the confidentiality of the private key, restricted control over Actions secrets and release workflows, and independent trust in the public-key fingerprint. A public key downloaded from the same release is not a trust anchor. GitHub tag rulesets and immutable-release settings must be verified by an administrator; the workflow's no-overwrite check does not enforce those Settings controls.

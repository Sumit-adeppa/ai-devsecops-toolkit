# Threat Model

## Assets

- Source code, build artifacts and release assets.
- GitHub tokens, deployment credentials and release signing keys.
- Dependency manifests, lockfiles and SBOMs.
- DAST target inventory and test credentials.
- Scanner reports, SARIF findings, vulnerability context and repository posture evidence.
- Pull-request diffs, local AI prompts, model outputs and AI-generated triage reports.

## Trust boundaries

- Pull requests and their source branches are untrusted input.
- Scanner output is untrusted data and may contain attacker-controlled strings.
- Third-party scanner binaries, GitHub Actions and model runtimes are external dependencies.
- Ollama and PR-Agent are optional local components; their prompts and outputs are not trusted.
- DAST targets are external systems and must be explicitly authorized.
- Local reports may contain sensitive code locations, package inventory, advisory information or credentials missed by redaction.

## Main threats and controls

| Threat | Control |
|---|---|
| Secret committed to Git | Gitleaks history scan, Trivy secret scanner and secret-safe contribution rules |
| Vulnerable dependency | OSV-Scanner and Dependabot updates |
| Insecure source pattern | Semgrep |
| IaC/container misconfiguration | Checkov and Trivy |
| Workflow token abuse | Read-only workflow permissions, full-SHA action pins and checkout without persisted credentials |
| Malicious PR content influencing automation | No privileged write token in CI; review untrusted PR content and AI output |
| Unauthorized DAST | Manual dispatch, exact-origin allowlist and passive baseline only |
| Local model endpoint exposed | Ollama bound to numeric loopback for included CLIs |
| Release archive/SBOM replacement | RSA-SHA256 signature, provenance and verification against an independently trusted fingerprint |
| Release overwrite for reused tag | Workflow refuses existing releases; maintainers must also protect version tags and configure immutable releases where supported |
| Scanner false negatives | Multiple scanners, manual review, explicit scope and limitations |
| Repository ruleset drift | Versioned Phase 8 baseline, scheduled read-only ruleset evaluation, JSON evidence and maintainer review |
| SARIF leaks sensitive scanner data or uploader is overprivileged | Explicit normalized-field allowlist, safe relative paths, fork-upload restriction and security-events: write limited to consolidated report job |
| Phase 10 sends PR secrets externally or is influenced by malicious diff instructions | Best-effort redaction, untrusted-diff prompt boundary, numeric loopback endpoint, proxy bypass, redirect refusal and human verification |
| Phase 11 sends scanner secrets externally or follows prompt injection in finding data | Complete normalized input validation, best-effort redaction, numeric loopback endpoint, proxy bypass, redirect refusal, bounded prompt, strict response schema and human verification |
| AI output changes policy or executes remediation | AI tools are local advisory CLIs; no severity/policy mutation, patch application, GitHub comment, approval or merge path |

## Phase 9 residual risks

SARIF publication depends on a complete scan set and safe normalized source locations. Incomplete or malformed reports block SARIF generation; fork PRs skip upload. Scanner jobs remain read-only and only the consolidated report job receives security-events: write.

## Phase 10 residual risks

Credential redaction may miss encoded, split, custom or unusual values. Prompt boundaries cannot eliminate prompt injection. Model output may hallucinate findings or omit defects, and the reviewer sees a PR diff rather than the whole runtime. Redaction and loopback controls reduce risk but are not guarantees.

## Phase 11 residual risks

Phase 11 sends sanitized normalized finding metadata to a local Ollama service. Credential patterns may be missed, and scanner messages may contain attacker-controlled instructions. Prompt isolation, redaction, bounded payloads, strict JSON response validation and numeric loopback reduce but do not eliminate these risks.

Suggested priority is not CVSS, exploitability or proof of real-world impact. Exact duplicate candidates use equality of normalized fields; the tool does not combine similar but non-identical findings. AI recommendations may be inaccurate or unsafe in the target application's context. A developer must verify affected code, dependency versions, runtime exposure, business impact and proposed validation.

Phase 11 cannot change scanner severities, policy thresholds, exceptions, CI results, source files or GitHub state. Its output must not be treated as a security gate or as a reason to suppress a finding.

## General residual risks

Static and dependency scanners can miss logic flaws, authorization bugs, runtime issues and vulnerabilities outside their databases/rules. The baseline DAST workflow is unauthenticated and passive. Security owners must define application-specific threat models, test accounts and an approved active-testing plan separately.

Release signing depends on private-key confidentiality, restricted control over Actions secrets and workflows, and independent trust in the public-key fingerprint. A public key downloaded from the same release is not a trust anchor. GitHub tag rulesets and immutable-release settings must be verified by an administrator; the workflow's no-overwrite check does not enforce those Settings controls.

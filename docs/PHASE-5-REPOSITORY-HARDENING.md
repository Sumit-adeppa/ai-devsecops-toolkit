# Phase 5: Repository Hardening

## Objective

Harden the private GitHub repository and establish a repeatable, read-only audit of repository-level controls. This phase does not change source-code security scanners or authorize scans against third-party systems.

## Implemented in this phase branch

- `scripts/audit-repository-hardening.py`: read-only GitHub REST API audit using Python's standard library.
- `.github/workflows/repository-hardening.yml`: manually triggered audit workflow with read-only token permissions.
- JSON report artifact for review and evidence retention.
- This guide documents controls that must be configured or verified in GitHub Settings.

## Audit semantics

- **PASS**: the API returned evidence that the control meets the stated expectation.
- **FAIL**: the API returned evidence that a required control is missing.
- **REVIEW**: the setting is readable but needs a human decision or is not at the recommended value.
- **UNKNOWN**: GitHub did not expose the endpoint to the workflow token or the plan does not expose the feature. UNKNOWN is never a pass.
- **ERROR**: unexpected API or network failure.

The audit exits non-zero for FAIL and ERROR. UNKNOWN and REVIEW remain visible in the report so missing permissions cannot be mistaken for success. Pull-request validation does not call the GitHub settings API and does not fail because a repository administrator has not yet configured branch rules.

## Required GitHub Settings for `main`

Open **Settings → Branches** (or repository rules, if available) and configure a rule targeting the exact default branch, `main`.

Recommended controls:

1. Require a pull request before merging.
2. Require at least one approving review where a second reviewer is available. For a solo-maintained repository, document the compensating review process rather than inventing a second approver.
3. Dismiss stale approvals when new commits are pushed.
4. Require approval of the most recent reviewable push where supported and appropriate.
5. Require conversation resolution.
6. Require these checks after confirming their exact names appear on a successful pull request:
   - CI
   - Security
   - Container Security
   - Software Bill of Materials
7. Restrict force pushes and branch deletion.
8. Require branches to be up to date before merging if the maintenance cost is acceptable.
9. Do not allow bypass for routine contributors. Keep any administrator bypass narrow and documented.

**Do not configure required check names until each check has completed successfully on a pull request.** GitHub may not offer a check as selectable until it has reported a result.

## Actions security settings

Open **Settings → Actions → General**:

- Set the default workflow token permission to **Read repository contents and packages** (read-only).
- Disable GitHub Actions from creating and approving pull requests.
- Restrict allowed actions to GitHub-owned actions and explicitly approved actions where feasible. This repository currently uses pinned third-party actions and container tools; verify each required dependency before restricting.
- Keep workflow-level permissions explicit and minimal. A workflow that publishes a GitHub Release may require write permission only in that release job.
- Review who can approve workflow runs from fork pull requests.
- Keep secrets scoped to the smallest environment or workflow that needs them. Never expose secrets to untrusted pull-request code.

## Security features

Open **Settings → Code security and analysis**:

- Enable Dependabot alerts and security updates where available.
- Enable secret scanning and push protection where available for this private repository and plan.
- Enable private vulnerability reporting if available.
- Review dependency graph availability and supported manifest coverage.
- Do not make this repository public to obtain a feature. If a feature is unavailable on the current plan, record it as a plan limitation and use the local scanners already included in this toolkit.

## Repository administration

- Keep repository visibility private if confidentiality is required.
- Enable automatic deletion of head branches after pull requests are merged.
- Keep release/tag creation limited to trusted maintainers.
- Use a fine-grained token or GitHub App with only the required repository permissions. Avoid long-lived broad personal access tokens.
- Review collaborators and outside collaborators periodically.
- Require signed commits only after contributor signing workflows are documented and tested.
- Keep a documented recovery owner and account recovery method.

## Run the audit

The workflow **Repository Hardening Audit** has two paths: pull requests run syntax and unit tests only; manual dispatch runs the read-only settings audit and uploads `phase-5-hardening-report`. The audit uses `GITHUB_TOKEN` by default. To inspect administrative branch-protection details, add an optional repository Actions secret named `REPOSITORY_AUDIT_TOKEN` containing a fine-grained, read-only token with repository Administration read access. The token is only used by the manual-dispatch job, never by pull-request code.

Local execution (requires a token with repository metadata read access; administrative settings may still return UNKNOWN):

```powershell
$env:GITHUB_REPOSITORY = "OWNER/REPOSITORY"
$env:GITHUB_TOKEN = "YOUR_FINE_GRAINED_READ_ONLY_TOKEN"
python scripts/audit-repository-hardening.py
```

Do not put the token in source control, command history, screenshots, or reports. Prefer the GitHub Actions workflow where possible.

Phase 8 adds scheduled ruleset drift detection while retaining this Phase 5 classic branch-protection and repository-settings audit. See [Phase 8: Continuous Repository Security Posture Monitoring](PHASE-8-SECURITY-POSTURE-MONITORING.md).

## Current known limitations to verify manually

- The GitHub connector previously reported `main` as `protected: false`.
- Reading detailed branch protection returned HTTP 403 for the connected integration.
- Listing repository rulesets returned a plan restriction for this private repository.
- These access failures do not prove that no UI-configured setting exists. Verify the Settings UI and rerun the audit with an appropriately scoped read-only credential if needed.

## Completion criteria

Phase 5 is complete only when:

- [ ] `main` is protected by a verified branch rule or ruleset.
- [ ] Pull requests are required and direct pushes are restricted.
- [ ] CI and Security are required checks; other checks are required only if they consistently run for every PR.
- [ ] Conversation resolution and stale-review handling are configured.
- [ ] Force pushes and branch deletion are restricted.
- [ ] Actions default token permissions are read-only.
- [ ] Actions cannot approve pull requests.
- [ ] Dependabot and available secret protections are enabled.
- [ ] The audit report contains no unexplained FAIL, REVIEW, or UNKNOWN results.
- [ ] A pull request validates the workflow and audit script before merge.

A successful audit workflow run alone does not mean the repository is hardened. The settings must be configured and evidenced.

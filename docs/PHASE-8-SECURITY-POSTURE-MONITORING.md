# Phase 8: Continuous Repository Security Posture Monitoring

## Objective

Add repeatable, read-only monitoring of repository branch rulesets against a checked-in security baseline. Phase 8 extends the manual Phase 5 repository-hardening audit with scheduled drift detection and a retained JSON evidence report.

The audit does not change GitHub repository settings and does not attempt automatic remediation.

## Implementation files

| File | Purpose |
|---|---|
| `scripts/phase8_posture.py` | Reads repository metadata and active branch rulesets, evaluates the default branch, and writes a JSON report |
| `config/repository-security-baseline.json` | Versioned policy for the default branch |
| `tests/test_phase8_posture.py` | Unit and API-client tests for selectors, rules, policy validation, permissions, and pagination |
| `.github/workflows/security-posture.yml` | Push/PR validation plus weekly and manual read-only audits |

## Baseline controls

The checked-in baseline currently requires the default branch to have:

| Control | Baseline |
|---|---|
| Pull-request rule | Required |
| Minimum approving reviews | 1 |
| Branch deletion | Restricted |
| Non-fast-forward updates | Restricted |
| Conversation resolution | Required |
| Named required status checks | At least 1 |
| Always-bypass actors | Human review required |

Treat this baseline as policy-as-code. Changes must be made through a reviewed pull request with a clear reason and risk explanation. Do not weaken the baseline merely to make an audit pass.

## Evaluation behavior

The script reads the repository's actual default-branch name. It retrieves all active branch rulesets, including paginated results, fetches each ruleset's detail, then identifies those that apply to the default branch. It supports GitHub's `~DEFAULT_BRANCH` and `~ALL` selectors, literal branch names, glob patterns, and exclusions. Rules from all matching active rulesets are aggregated before comparison with the baseline.

The ruleset evaluator reports:

- **PASS:** available ruleset evidence satisfies every configured baseline requirement and the bypass field is visible with no always-bypass actor.
- **FAIL:** readable evidence shows one or more baseline requirements are missing or below the configured minimum.
- **REVIEW:** bypass actors are configured with an always-bypass mode, or GitHub does not expose bypass-actor metadata to the read-only caller.
- **UNKNOWN:** GitHub does not expose the ruleset list or one or more active branch ruleset details, or the response omits information needed to establish scope.
- **ERROR:** an unexpected or malformed API response prevents reliable evaluation.

Only PASS returns exit code 0. FAIL, REVIEW, UNKNOWN, and ERROR return a non-zero exit code so a scheduled audit cannot appear successful while controls are missing or evidence is incomplete. Invalid local configuration or unavailable repository metadata returns exit code 2.

### Scope distinction

Phase 8 evaluates **repository rulesets**. It does not replace the Phase 5 classic branch-protection audit and does not infer classic branch protection from an absent ruleset. Run the **Repository Hardening Audit** workflow separately to inspect classic branch protection and other settings covered by Phase 5.

## Workflow operation

The **Security Posture Monitoring** workflow:

- Runs on pushes to `main`, `feat/**`, `feature/**`, and `fix/**` for validation.
- Validates relevant pull requests targeting `main`.
- Runs the live audit every Monday at 06:17 UTC.
- Supports manual execution through **Actions → Security Posture Monitoring → Run workflow**.
- Uploads `reports/phase-8-security-posture.json` as the `phase-8-security-posture` artifact when the report exists.
- Retains the artifact for 30 days.

Push and pull-request events run syntax, policy JSON, Phase 8 unit tests, and the repository workflow-security policy check. They do not execute the live repository-settings audit against untrusted pull-request code.

The scheduled/manual job runs the read-only audit and uploads the report even when the audit exits non-zero, provided the report was generated.

## Read-only API credential

For full ruleset visibility, configure a repository-scoped GitHub Actions secret named `REPOSITORY_AUDIT_TOKEN` using a fine-grained token with the minimum read-only repository permission required by GitHub's ruleset endpoints (Repository **Administration: read-only**). Do not grant Administration write or ruleset write access for this audit.

The workflow falls back to `GITHUB_TOKEN` if the secret is absent. The workflow token is intentionally limited to `contents: read`; GitHub may deny ruleset endpoints to that token. If access is denied or a ruleset cannot be inspected, the report records UNKNOWN and the workflow fails closed. GitHub may also omit bypass-actor details for a read-only caller; the report records REVIEW rather than assuming no bypass actors exist.

Keep the token out of source control, logs, issues, and report artifacts. Never copy it into a command-line argument.

## Run locally

Set the repository and token through your local environment, then run the script from the repository root.

**PowerShell**
```powershell
$env:GITHUB_REPOSITORY = "OWNER/REPOSITORY"
$env:GITHUB_TOKEN = "YOUR_READ_ONLY_TOKEN"
$env:AUDIT_POLICY = "config/repository-security-baseline.json"
$env:AUDIT_OUTPUT = "reports/phase-8-security-posture.json"
python scripts/phase8_posture.py
```

**Linux/macOS**
```bash
export GITHUB_REPOSITORY="OWNER/REPOSITORY"
export GITHUB_TOKEN="YOUR_READ_ONLY_TOKEN"
export AUDIT_POLICY="config/repository-security-baseline.json"
export AUDIT_OUTPUT="reports/phase-8-security-posture.json"
python scripts/phase8_posture.py
```

Do not place token values in shell history, source files, workflow outputs, or screenshots.

## Tests and acceptance criteria

The unit tests cover:

- Default-branch, literal, glob, and excluded selectors.
- Inactive rulesets and tag rulesets.
- Missing required rules, insufficient approving reviews, missing conversation-resolution parameter, and missing named status checks.
- Multiple applicable rulesets.
- Always-bypass actors and hidden bypass metadata.
- Malformed policy and ruleset responses.
- Ruleset-detail retrieval, inaccessible rulesets, and pagination.

The GitHub Actions push validation has passed for Python syntax, JSON baseline validation, Phase 8 unit tests, and the repository workflow-policy check.

Operational acceptance still requires:

- Configure `REPOSITORY_AUDIT_TOKEN` with the minimum read-only ruleset permission.
- Run the scheduled/manual audit and inspect its JSON artifact.
- Resolve FAIL results by changing GitHub Settings through an administrator-reviewed process.
- Review REVIEW and UNKNOWN results manually; neither means that a control passed.
- Keep classic branch-protection verification in the Phase 5 audit.

A successful unit-test job does not prove that the live repository audit has passed. A successful audit only means the checked-in baseline was satisfied by the evidence visible to that run.

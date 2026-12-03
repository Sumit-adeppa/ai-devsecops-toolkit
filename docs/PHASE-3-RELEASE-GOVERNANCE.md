# Phase 3: Release governance and integrity

## Dependabot configuration

The repository currently contains no root-level npm, Maven, Gradle, or Python dependency manifests. Dependabot is therefore configured only for GitHub Actions. Add another ecosystem only when its manifest and lockfile are committed at the configured directory.

## Workflow policy checks

Run `python .github/scripts/workflow-policy.py` to check repository workflow conventions:

- Explicit workflow-level permissions.
- Explicit job timeout.
- Third-party Actions pinned to full 40-character commit SHAs.
- Checkout configured with `persist-credentials: false`.
- No `pull_request_target` trigger.

These checks are a guardrail, not a complete semantic YAML or Actions security analyzer. The separate zizmor job remains part of the security workflow.

## Release process

Create a version tag only after the intended commit has been merged into `main`, for example `v1.0.0`. The release workflow:

1. Checks out full history.
2. Verifies that the tagged commit is reachable from `origin/main`.
3. Validates the version tag format.
4. Creates a deterministic Git archive from the tagged commit.
5. Produces a SHA-256 checksum file.
6. Generates and validates a CycloneDX JSON SBOM.
7. Creates a GitHub Release or refreshes its generated assets on rerun.

The workflow does not build, sign, or publish executable container images. Release assets are source archive, checksum manifest, and SBOM.

## Consumer verification

Download the source archive and `SHA256SUMS` from the same GitHub Release. On Linux/macOS, run `sha256sum -c SHA256SUMS` from the directory containing both files. On Windows PowerShell, calculate the archive digest with `Get-FileHash -Algorithm SHA256` and compare it with the matching line in `SHA256SUMS`.

## Limitations

- A checksum proves integrity relative to the checksum manifest; it does not independently authenticate who produced the release.
- The SBOM describes detected components and is not a security certification.
- The release workflow intentionally rejects tags whose commit is not reachable from `main`.
- Do not create release tags from unreviewed feature branches.
- Configure repository rules for tag creation and protected `main` separately in GitHub settings.

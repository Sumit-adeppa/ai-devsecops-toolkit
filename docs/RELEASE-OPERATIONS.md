# Release Operations

## Release mechanism

The release workflow is defined in `.github/workflows/release.yml` and is triggered by a version tag matching the workflow's configured pattern. It verifies that the tagged commit is reachable from `main` before packaging.

The workflow prepares:
- A source archive for the tagged commit.
- A SHA-256 checksum manifest.
- A CycloneDX SBOM generated with Syft.
- A GitHub Release containing the generated artifacts.

The release job needs write permission to publish a GitHub Release. Other workflows should retain read-only permissions unless a documented requirement justifies more.

## Maintainer procedure

1. Confirm the intended release commit is merged into `main`.
2. Review CI and Security workflow results for that commit.
3. Confirm release-blocking findings are resolved or handled under an approved exception.
4. Create and push a tag matching the workflow's configured version pattern.
5. Inspect the Release workflow run.
6. Download the archive, checksum manifest, and SBOM.
7. Verify the archive checksum against the manifest.
8. Review release notes and artifact contents.

Do not tag an unreviewed feature branch or a commit that is not reachable from `main`.

## Verification and handling

Use SHA-256 tooling available on the platform to compare the downloaded archive with the corresponding entry in the checksum manifest. Keep the manifest and artifact together during verification.

Treat the SBOM as software inventory metadata. It may disclose package names and versions, so distribute it according to repository access and disclosure policy.

## Failure handling

If tag ancestry validation fails, verify that the tag points to the intended merged commit. If SBOM generation or packaging fails, inspect the Actions log and rerun only after identifying the cause. Do not publish a manually assembled replacement without reviewing its provenance and integrity.

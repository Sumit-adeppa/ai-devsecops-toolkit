# Phase 7: Release Integrity Source Audit

## Executive summary

- **Project:** Sumit-adeppa/ai-devsecops-toolkit
- **Baseline revision:** `main` at `d29d56f652a7e272c22f81c4a8e926d7d9bee5a8`
- **Review mode:** Read-only static source review
- **Implementation branch:** `phase-7/release-signing-provenance`
- **Scope:** Release workflow, source archive/SBOM packaging, checksum publication, provenance generation, signature verification, release-gate evaluation, relevant tests and release documentation.
- **Excluded:** Application APIs/services, authentication and tenant authorization flows, full dependency review, deployed infrastructure, GitHub Settings, signing-secret configuration and runtime behavior.
- **Authorization basis:** User requested Phase 7 implementation and a source-security review of the connected repository.
- **Validation snapshot:** 2026-12-09, implementation head `ad3760c5fc8a878416b54ac88b85bc64d4750509`. GitHub CI passed all 67 unit tests, including a real OpenSSL RSA-3072 signing/verification integration test. The CI workflow-policy check passed. SBOM and Container Security workflows passed. At the time of this snapshot, the Security workflow was still running; completed scanner jobs (Semgrep, Gitleaks, OSV-Scanner, Trivy and zizmor) had passed, while Checkov was still in progress.
- **Not performed:** No production signing key was used, no version tag was pushed, no GitHub Release was published, and no repository Actions secrets, variables, tag rulesets or immutable-release settings were inspected.

The baseline release workflow produced a source archive, CycloneDX SBOM and SHA-256 manifest, but did not authenticate the manifest with a publisher signature. It also allowed release asset replacement for an existing version tag. The Phase 7 branch implements signed checksums, provenance, an offline verifier, exact-commit quality gates and no-overwrite publishing. Branch CI and cryptographic integration tests have passed, but the tag-triggered publication path, production signing-key configuration and GitHub administrator controls remain unvalidated. The implementation is not yet merged.

## Architecture and trust boundaries

**Baseline flow**

`maintainer creates version tag → Release workflow validates tag ancestry → git archive creates source bundle → Syft generates CycloneDX SBOM → SHA256SUMS is generated → GitHub Release assets are created or overwritten`

A checksum detects a mismatch against a separately trusted manifest. It does not authenticate the publisher when an artifact and its checksum manifest are delivered together and both can be replaced.

**Phase 7 flow**

`exact tagged commit → CI/Security/SBOM gate → source archive + SBOM → provenance manifest → SHA256SUMS → RSA-SHA256 signature → bundle self-verification → no-overwrite GitHub Release`

Consumers must independently obtain the expected public-key fingerprint and source commit. The public key downloaded alongside a release is not, by itself, a trust anchor.

## Coverage ledger

| Surface | Source inspected | Status | Notes |
|---|---|---|---|
| Release workflow | `.github/workflows/release.yml` on baseline and feature branch | reviewed | Tag ancestry, packaging, permissions, release gates and signing path inspected |
| Release provenance | `scripts/create-release-provenance.py` | reviewed | Builder metadata and archive/SBOM subject digests inspected |
| Consumer verification | `scripts/verify-release.py` | reviewed | Checksum, provenance, fingerprint, signature and expected-commit checks inspected |
| Release quality gates | `scripts/verify-release-gates.py` | reviewed | Exact-commit push-run selection and fail-closed behavior inspected |
| Unit tests and cryptographic integration | `tests/test_release_provenance.py`, `tests/test_release_gates.py`, `tests/test_release_crypto_integration.py` | passed | 67 tests passed in branch CI; the RSA-3072 integration test uses OpenSSL to sign, verify and reject a tampered checksum manifest |
| Release documentation | `docs/RELEASE-OPERATIONS.md`, `docs/WORKFLOWS.md` | reviewed | Setup, verification, rotation and operating limits inspected |
| GitHub tag rulesets and immutable releases | Repository Settings | blocked | Settings evidence unavailable in this static review |
| Signing secrets and fingerprint variable | GitHub Actions Settings | blocked | Secret values and access controls intentionally not inspected |
| Application authentication/authorization | Application service source | not reviewed | Outside this focused release-integrity scope |
| Unit-level cryptographic behavior | GitHub Actions CI, commit `ad3760c5fc8a878416b54ac88b85bc64d4750509` | passed | Real OpenSSL RSA-3072 signature round trip and tamper rejection executed in CI |\n| Tag-triggered release publication | GitHub Actions Release workflow | not run | Requires configured signing secrets/variable and an approved test tag; no release was published during this review |

## Confirmed findings

### SA-001: Release artifacts lack independent publisher authenticity verification

**Baseline verdict:** confirmed  
**Severity:** medium  
**Confidence:** high  
**Affected component:** `.github/workflows/release.yml`

**Evidence**

- On the baseline `main` revision, line 70 generates a plain checksum manifest:
  `sha256sum "ai-devsecops-toolkit-${GITHUB_REF_NAME}.tar.gz" sbom.cdx.json > SHA256SUMS`.
- Baseline publication does not sign the manifest.
- The baseline release path has no consumer verifier or independently trusted publisher-key fingerprint.

**Trust boundary:** A consumer needs evidence that the archive and SBOM were authorized by the project publisher, not simply that they match a checksum file shipped beside them.

**Source trace:** version tag → release workflow → source archive and SBOM → unsigned `SHA256SUMS` → GitHub Release assets.

**Impact and preconditions:** A party able to replace published release assets could provide a modified archive and matching modified checksum file. A consumer checking only the checksum downloaded from the same release cannot establish publisher authenticity. This finding does not imply that an unauthenticated internet user can modify the private repository or its assets. Repository write or release-publishing capability is a prerequisite.

**Counterevidence considered:** The baseline validates that the tag commit is reachable from `main` and generates SHA-256 checksums. These controls constrain the source commit and detect independent file corruption, but they do not authenticate the checksum publisher.

**Remediation in the Phase 7 branch:**

- Generate provenance binding repository, tag, source commit, workflow identity, builder run and archive/SBOM digests.
- Sign `SHA256SUMS` using an encrypted RSA private key held in GitHub Actions Secrets.
- Compare the public-key DER fingerprint with a separately configured repository variable.
- Verify the signature, exact checksum set, provenance, SBOM, expected repository/tag/commit and trusted key fingerprint before publishing.
- Provide an offline consumer verifier.

**Regression-test objective:** A changed archive, SBOM, checksum, signature, provenance identity, source commit or trusted key fingerprint must fail verification. A correctly signed bundle with the expected repository, tag, commit and key fingerprint must be accepted.

**Remediation status:** implemented in the feature branch; 67 branch CI tests passed, including real cryptographic signing and verification; not merged. The production tag-triggered workflow remains unvalidated pending signing setup and a controlled test release.

### SA-002: Existing release assets can be overwritten for a reused tag

**Baseline verdict:** confirmed  
**Severity:** medium  
**Confidence:** high  
**Affected component:** `.github/workflows/release.yml`

**Evidence**

- The baseline workflow checks whether a GitHub Release already exists.
- When it does, line 79 invokes `gh release upload "$GITHUB_REF_NAME" dist/* --clobber`, explicitly allowing asset replacement.

**Trust boundary:** Consumers expect a version tag to identify a stable release bundle.

**Impact and preconditions:** A subsequent release workflow execution using the same tag can replace already-published assets. An actor would need the ability to cause the release workflow to run for that tag and the workflow's release permissions; this is not an unauthenticated remote overwrite path.

**Counterevidence considered:** The baseline workflow validates tag ancestry, but that does not prevent assets for an existing release from being replaced.

**Remediation in the Phase 7 branch:** The workflow refuses to proceed when a GitHub Release already exists for the tag and uses create-only publication rather than `--clobber`. Tag rulesets and GitHub immutable-release settings remain administrator responsibilities.

**Regression-test objective:** An existing release must cause the release workflow to stop before asset upload. Publication for a new tag must not use an overwrite option.

**Remediation status:** implemented in the feature branch; GitHub Settings protections require separate administrative verification.

## Needs validation

### NV-001: Release-tag protection and immutable-release settings

**Unresolved fact:** Whether the repository restricts creation, update and deletion of `v*` tags, and whether GitHub's immutable-release feature is enabled and available for this repository's plan.

**Why it matters:** The workflow's no-overwrite check protects its own publishing path. A maintainer with sufficient repository permissions may still be able to move a tag or change release configuration unless GitHub Settings controls prevent it.

**Safe validation requirement:** A repository administrator should inspect tag rulesets and release settings, restrict `v*` tag creation to authorized maintainers, prevent tag update/deletion where supported, and enable immutable releases where available. Record the settings evidence in the repository's administrative hardening record.

No severity is assigned because the settings were not available to this static review.

## Remediation branch contents

- `.github/workflows/release.yml`: exact-commit workflow gates, archive-derived SBOM, RSA signing, bundle verification and no-overwrite publishing.
- `scripts/create-release-provenance.py`: provenance manifest generation.
- `scripts/verify-release.py`: offline release bundle verifier.
- `scripts/verify-release-gates.py`: exact-commit workflow result gate.
- `tests/test_release_provenance.py` and `tests/test_release_gates.py`: provenance, verification and gate tests.\n- `tests/test_release_crypto_integration.py`: real OpenSSL RSA-3072 signature verification and tamper-rejection integration test.
- `docs/RELEASE-OPERATIONS.md`: key setup, signing, consumer verification, rotation and operating guidance.

## Limitations and next steps

1. Review the feature branch and the release workflow permissions.
2. Configure `RELEASE_SIGNING_PRIVATE_KEY`, `RELEASE_SIGNING_KEY_PASSPHRASE` and `RELEASE_SIGNING_KEY_SHA256` through GitHub Settings. Keep the private key outside the repository.
3. Independently publish and retain the public-key fingerprint for consumers.
4. Configure and verify `v*` tag rules and immutable-release settings where supported.
5. Run focused release tests and workflow checks in an approved maintainer-controlled CI context after code review.
6. Perform a controlled end-to-end test with a non-production test tag and test signing key before enabling a production release key.
7. Do not mark Phase 7 complete until tests, workflow runs, signing setup and administrator settings have been verified.

This was a focused static review of release integrity, not a full repository audit, penetration test or proof of runtime security.

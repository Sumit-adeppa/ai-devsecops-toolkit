# Release Operations

## Release integrity model

The tag-triggered workflow is defined in `.github/workflows/release.yml`. A release tag must match `vMAJOR.MINOR.PATCH` (with an optional prerelease suffix) and point to a commit reachable from `main`.

Before publishing, the workflow requires successful push runs for the exact tagged commit:

- CI
- Security
- Software Bill of Materials
- Container Security when the repository contains a root-level `Dockerfile`

The workflow refuses to publish if a GitHub Release already exists for the tag. This is a no-overwrite publishing guard, not a substitute for GitHub tag protection or an immutable-release repository setting. It generates the source archive and a CycloneDX SBOM from the extracted archive, records provenance, signs the checksum manifest, verifies the complete bundle, and then publishes these assets:

| Asset | Purpose |
|---|---|
| `ai-devsecops-toolkit-TAG.tar.gz` | Exact source archive for the tagged commit |
| `sbom.cdx.json` | CycloneDX inventory for the source archive |
| `release-provenance.json` | Repository, tag, source commit, builder, workflow and subject digests |
| `release-signing-public.pem` | Public key corresponding to the release signing key |
| `SHA256SUMS` | SHA-256 digests for the archive, SBOM, provenance and public key |
| `SHA256SUMS.sig` | RSA-SHA256 detached signature over `SHA256SUMS` |

The private signing key is read from GitHub Actions Secrets and is never included in the source archive or release assets. The workflow uses RSA keys of at least 3072 bits and checks the key's public fingerprint against a separately configured repository variable.

## One-time signing setup

A repository maintainer with authority to administer release credentials must complete the setup before the first signed release.

1. Create an encrypted RSA private key of at least 3072 bits using the organization's approved key-management process. Keep the private key and passphrase in a secure, access-controlled location.
2. Export the corresponding PEM public key.
3. Calculate the SHA-256 fingerprint of the public key's DER encoding.
4. In GitHub repository Settings, configure these Actions values:
   - Secret `RELEASE_SIGNING_PRIVATE_KEY`: contents of the encrypted PEM private key.
   - Secret `RELEASE_SIGNING_KEY_PASSPHRASE`: passphrase for that private key.
   - Variable `RELEASE_SIGNING_KEY_SHA256`: lowercase or uppercase 64-character SHA-256 public-key fingerprint.
5. Independently communicate and retain the public-key fingerprint in a trusted channel. Consumers must not trust a public key solely because it was downloaded alongside the signature.
6. Create a tag ruleset for `v*` that restricts who may create release tags and prevents update/deletion where supported. Configure GitHub's immutable-release setting if it is available for this repository and plan. Keep `main` branch protection enabled and require the appropriate checks/reviews for merges.
7. Confirm repository Actions permissions and secret access are appropriately restricted. Do not grant secrets to untrusted pull-request workflows.

A common OpenSSL 3 procedure for generating a local key pair is shown below. Perform this on an appropriately secured workstation, not in a repository workflow or chat, and keep the private key out of the repository:

```bash
openssl genpkey -algorithm RSA -aes-256-cbc \
  -pkeyopt rsa_keygen_bits:3072 \
  -out release-signing-private.pem

openssl pkey -in release-signing-private.pem \
  -pubout -out release-signing-public.pem

openssl pkey -pubin -in release-signing-public.pem \
  -outform DER | sha256sum
```

OpenSSL prompts for the private-key passphrase during key generation and public-key export. Store the private PEM and passphrase only in the corresponding GitHub Secrets. Do not commit either file, place the passphrase in shell history, or send it in messages.

Private-repository GitHub plan capabilities can differ. This implementation uses repository-level Actions secrets and variables rather than depending on Environment secrets. An organization that supports protected deployment environments may add one as an additional approval boundary.

## Publishing procedure

1. Confirm the intended source commit is merged into `main`.
2. Confirm CI, Security, and SBOM runs passed for the exact commit; also confirm Container Security if a root-level Dockerfile exists.
3. Confirm release-blocking findings are resolved or handled under the approved exception process.
4. Verify the configured signing secrets and public-key fingerprint are present and consistent.
5. Create and push a new version tag matching the workflow pattern. Do not reuse an existing release tag.
6. Inspect the Release workflow. It must pass tag ancestry, workflow gates, SBOM generation, key fingerprint validation, signature generation, and local bundle verification before publishing.
7. Download all six release assets and verify them before distribution or use.

Do not tag an unreviewed feature branch or a commit that is not reachable from `main`.

## Automated release-integrity tests\n\nRun the full repository test suite from the repository root:\n\n```bash\npython -m unittest discover -s tests -v\n```\n\nThe suite includes `tests/test_release_crypto_integration.py`. When OpenSSL is available, this test creates an encrypted, temporary RSA-3072 test key, signs a test checksum manifest, verifies the intact bundle with the offline verifier, and confirms that changing the signed manifest is rejected. The temporary test key is not a production key and is not uploaded or stored in the repository. CI runs this test on the release-integrity branch.\n\nThis test validates the verifier's cryptographic integration; it does not execute the tag-triggered GitHub Release workflow or validate the production Actions secrets and repository settings.\n\n## Consumer verification

Obtain the expected repository, release tag, source commit and signing-key fingerprint independently of the downloaded bundle. In particular, compare the public-key fingerprint with the value communicated through the repository owner's trusted channel.

After downloading all release assets into one directory, run the verifier from the source repository or a trusted copy of the verifier:

```bash
python scripts/verify-release.py \
  --archive ai-devsecops-toolkit-v1.2.3.tar.gz \
  --sbom sbom.cdx.json \
  --checksums SHA256SUMS \
  --provenance release-provenance.json \
  --signature SHA256SUMS.sig \
  --public-key release-signing-public.pem \
  --expected-repository Sumit-adeppa/ai-devsecops-toolkit \
  --expected-tag v1.2.3 \
  --expected-commit FULL_40_CHARACTER_COMMIT_SHA \
  --expected-key-sha256 TRUSTED_64_CHARACTER_PUBLIC_KEY_FINGERPRINT
```

Replace the example tag, archive name, commit, and fingerprint with the release being checked. The verifier requires OpenSSL and checks the archive, SBOM, provenance, public-key fingerprint, checksum manifest, signature, repository, tag and exact source commit. A successful result verifies the bundle against the expected values supplied by the consumer; it is not a guarantee that the source code itself is secure.

Do not skip the independent fingerprint comparison. If an attacker could replace the public key, checksum manifest and signature together, the bundle alone would not establish which signing key the project owner intended consumers to trust.

## Key rotation and incident response

- Schedule key rotation with an overlap and communication plan.
- Publish the new public-key fingerprint through the independent trusted channel before using the new key for a release.
- Update the repository private-key and passphrase secrets, then update the fingerprint variable.
- Retain previous public keys and fingerprints so historical releases remain verifiable.
- Treat suspected private-key exposure as a release-signing incident: stop new releases, revoke tag/release publishing permissions as appropriate, notify consumers, rotate the key, and document affected release tags.
- Do not replace assets on an existing release tag. Publish a new version and document any superseded release.

## Failure handling

The workflow fails closed when the tag is not on `main`, quality-gate runs are missing or unsuccessful, signing secrets are absent, the key fingerprint does not match, the SBOM/provenance is invalid, signature verification fails, or a release already exists for the tag.

Do not bypass these checks by manually assembling or uploading replacement assets. Investigate the failure and publish a new tag only after the cause is understood.

## Operational limitations

- The signing private key is still a repository-level Actions secret. Repository administrators must restrict who can change secrets, variables, release workflows and `v*` tags.
- Tag ruleset and immutable-release settings are GitHub Settings controls and are not enforced by this workflow itself. A repository administrator must configure and verify them.
- Consumers must independently trust the expected public-key fingerprint.
- The verifier checks the provenance's identity fields and artifact digests; it is not a formal SLSA attestation or proof that every builder dependency is trustworthy.
- Runtime behavior, key provisioning, key recovery, and GitHub permission settings still require maintainer validation.

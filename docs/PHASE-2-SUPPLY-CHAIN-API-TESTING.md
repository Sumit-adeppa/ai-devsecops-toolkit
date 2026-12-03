# Phase 2: Supply-chain and API security integrations

## 1. CycloneDX SBOM

The `sbom.yml` workflow uses Anchore Syft to inventory packages in the repository and emits a CycloneDX JSON document. The document is validated and uploaded as a GitHub Actions artifact for 14 days.

Local generation:

- Linux/macOS: `bash scripts/generate-sbom.sh`
- Windows PowerShell: `./scripts/generate-sbom.ps1`

The output is written to `reports/sbom.cdx.json`. Reports are ignored by Git; do not commit generated inventory files unless a release process explicitly requires it.

## 2. Container image scanning

The `container-security.yml` workflow looks for a root-level `Dockerfile`. If present, it builds the image locally without pushing it to a registry, scans HIGH/CRITICAL vulnerabilities and secrets with Trivy, and creates an image SBOM with Syft.

If no root Dockerfile exists, the job reports that image scanning is not applicable. This is a skip, not evidence that a container image is secure. Monorepos with multiple Dockerfiles should add an explicit reviewed build matrix.

## 3. OpenAPI contract testing with Schemathesis

The `api-contract-test.yml` workflow is manual. It requires:
- An exact origin listed in `.security/allowed-targets.txt`.
- A repository-relative OpenAPI JSON/YAML schema file.

The current safe default runs GET operations only, with one worker, a 2 requests/second rate limit, a 60-second time budget, and a maximum of 10 generated examples. It runs examples and coverage phases only. It does not send POST, PUT, PATCH, or DELETE requests and does not accept arbitrary remote schema URLs.

Before adding a target to the allowlist, obtain written authorization and confirm that the environment is suitable for testing. Prefer an isolated staging environment with synthetic data. Do not add production systems or third-party services without explicit authorization.

### Expanding beyond GET-only tests

Write a separate approved test plan before enabling methods that can change server state. Use a dedicated test environment, disposable test data, a rollback plan, request limits, and credentials stored as GitHub Actions secrets. Do not put tokens in workflow inputs, schema files, logs, or committed configuration.

## 4. Scope and limitations

- An SBOM inventories detected components; it does not itself prove that components are safe.
- Container scans only run when the expected Dockerfile is present at repository root.
- Schemathesis coverage depends on schema completeness and the reachable API behavior.
- GET-only checks reduce state-changing behavior but can still trigger side effects if the API violates HTTP semantics.
- These workflows do not replace manual security review, threat modeling, or an authorized penetration test.

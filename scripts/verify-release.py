#!/usr/bin/env python3
"""Verify release checksums, provenance metadata, and an RSA-SHA256 signature."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

SHA_RE = re.compile(r"^[0-9a-f]{64}$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
TAG_RE = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$")


def sha256_file(path: Path) -> str:
    if not path.is_file() or path.is_symlink():
        raise ValueError(f"Expected a regular, non-symlink file: {path.name}")
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_checksums(path: Path) -> dict[str, str]:
    entries: dict[str, str] = {}
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line:
            continue
        digest, separator, filename = line.partition("  ")
        if not separator or not SHA_RE.fullmatch(digest):
            raise ValueError(f"Malformed SHA256SUMS entry on line {number}.")
        if (
            not filename
            or filename in {".", ".."}
            or "/" in filename
            or "\\" in filename
            or "\x00" in filename
        ):
            raise ValueError(f"Unsafe artifact filename in SHA256SUMS line {number}.")
        if filename in entries:
            raise ValueError(f"Duplicate artifact filename in SHA256SUMS: {filename}")
        entries[filename] = digest
    return entries


def public_key_sha256(path: Path) -> str:
    if not path.is_file() or path.is_symlink():
        raise ValueError("The public key must be a regular, non-symlink file.")
    try:
        key_details = subprocess.run(
            ["openssl", "rsa", "-pubin", "-in", str(path), "-noout", "-text"],
            check=True,
            capture_output=True,
            text=True,
        )
        size_match = re.search(r"Public-Key:\\s*\\((\\d+) bit\\)", key_details.stdout)
        if not size_match or int(size_match.group(1)) < 3072:
            raise ValueError("Release RSA public key must be at least 3072 bits.")
        result = subprocess.run(
            ["openssl", "pkey", "-pubin", "-in", str(path), "-outform", "DER"],
            check=True,
            capture_output=True,
        )
    except FileNotFoundError as exc:
        raise ValueError("OpenSSL is required to verify the release signature.") from exc
    except subprocess.CalledProcessError as exc:
        raise ValueError("The release public key is invalid or unreadable.") from exc
    return hashlib.sha256(result.stdout).hexdigest()


def verify_signature(checksums: Path, signature: Path, public_key: Path) -> None:
    if not signature.is_file() or signature.is_symlink():
        raise ValueError("The signature must be a regular, non-symlink file.")
    if not checksums.is_file() or checksums.is_symlink():
        raise ValueError("SHA256SUMS must be a regular, non-symlink file.")
    try:
        result = subprocess.run(
            [
                "openssl", "dgst", "-sha256", "-verify", str(public_key),
                "-signature", str(signature), str(checksums),
            ],
            check=False,
            capture_output=True,
            text=True,
        )
    except FileNotFoundError as exc:
        raise ValueError("OpenSSL is required to verify the release signature.") from exc
    if result.returncode != 0:
        raise ValueError("SHA256SUMS signature verification failed.")


def verify_release(
    archive: Path,
    sbom: Path,
    checksums: Path,
    provenance: Path,
    signature: Path,
    public_key: Path,
    expected_repository: str,
    expected_tag: str,
    expected_key_sha256: str,
    expected_commit: str,
) -> dict:
    expected_key_sha256 = expected_key_sha256.lower()
    if not re.fullmatch(r"[0-9a-f]{64}", expected_key_sha256):
        raise ValueError("Expected public-key fingerprint must be 64 hexadecimal characters.")
    if not TAG_RE.fullmatch(expected_tag):
        raise ValueError("Expected tag must follow the project's version-tag format.")
    if not COMMIT_RE.fullmatch(expected_commit):
        raise ValueError("Expected source commit must be a full 40-character SHA.")
    if archive.name != f"ai-devsecops-toolkit-{expected_tag}.tar.gz":
        raise ValueError("Archive filename does not match the expected release tag.")
    required_names = {
        archive.name,
        sbom.name,
        "release-provenance.json",
        "release-signing-public.pem",
    }
    if sbom.name != "sbom.cdx.json" or provenance.name != "release-provenance.json":
        raise ValueError("Unexpected SBOM or provenance filename.")
    if public_key.name != "release-signing-public.pem":
        raise ValueError("Unexpected release public-key filename.")
    if checksums.name != "SHA256SUMS" or signature.name != "SHA256SUMS.sig":
        raise ValueError("Unexpected checksum or signature filename.")

    if not provenance.is_file() or provenance.is_symlink():
        raise ValueError("Provenance must be a regular, non-symlink file.")
    manifest = json.loads(provenance.read_text(encoding="utf-8"))
    if not isinstance(manifest, dict) or manifest.get("schema_version") != 1:
        raise ValueError("Unsupported release provenance manifest.")
    if manifest.get("kind") != "ai-devsecops-toolkit.release-provenance":
        raise ValueError("Unrecognized release provenance manifest type.")
    if manifest.get("repository") != expected_repository:
        raise ValueError("Provenance repository does not match the expected repository.")
    if manifest.get("tag") != expected_tag or manifest.get("source_ref") != f"refs/tags/{expected_tag}":
        raise ValueError("Provenance tag/ref does not match the expected release.")
    if not isinstance(manifest.get("source_commit"), str) or not COMMIT_RE.fullmatch(manifest["source_commit"]):
        raise ValueError("Provenance source commit is not a full commit SHA.")
    if manifest["source_commit"] != expected_commit:
        raise ValueError("Provenance source commit does not match the independently expected release commit.")

    builder = manifest.get("builder")
    if not isinstance(builder, dict):
        raise ValueError("Provenance builder metadata is missing.")
    workflow_ref = f"{expected_repository}/.github/workflows/release.yml@refs/tags/{expected_tag}"
    if builder.get("workflow") != "Release" or builder.get("workflow_ref") != workflow_ref:
        raise ValueError("Provenance does not identify the expected tagged Release workflow.")
    if not isinstance(builder.get("workflow_sha"), str) or not COMMIT_RE.fullmatch(builder["workflow_sha"]):
        raise ValueError("Provenance workflow SHA is invalid.")
    if not isinstance(builder.get("sbom_generator"), str) or not builder["sbom_generator"]:
        raise ValueError("Provenance SBOM generator identity is missing.")
    if not isinstance(builder.get("sbom_generator_version"), str) or not builder["sbom_generator_version"]:
        raise ValueError("Provenance SBOM generator version is missing.")
    if not isinstance(builder.get("run_id"), int) or builder["run_id"] < 1:
        raise ValueError("Provenance run ID is invalid.")
    if not isinstance(builder.get("run_attempt"), int) or builder["run_attempt"] < 1:
        raise ValueError("Provenance run attempt is invalid.")

    signing = manifest.get("signing")
    if not isinstance(signing, dict) or signing.get("algorithm") != "RSA-SHA256":
        raise ValueError("Provenance signing algorithm is unsupported.")
    if (
        signing.get("signed_file") != "SHA256SUMS"
        or signing.get("signature_file") != "SHA256SUMS.sig"
        or manifest.get("checksum_manifest") != "SHA256SUMS"
        or manifest.get("public_key_file") != "release-signing-public.pem"
    ):
        raise ValueError("Provenance signature/checksum file relationships are invalid.")
    if signing.get("public_key_sha256") != expected_key_sha256:
        raise ValueError("Provenance public-key fingerprint does not match the trusted fingerprint.")

    subjects = manifest.get("subjects")
    if not isinstance(subjects, list) or len(subjects) != 2:
        raise ValueError("Provenance must contain exactly two subjects.")
    subject_map = {
        entry.get("name"): entry.get("sha256")
        for entry in subjects
        if isinstance(entry, dict)
    }
    if len(subject_map) != 2 or set(subject_map) != {archive.name, sbom.name}:
        raise ValueError("Provenance must identify exactly the release archive and SBOM.")

    expected_files = {
        archive.name: sha256_file(archive),
        sbom.name: sha256_file(sbom),
        provenance.name: sha256_file(provenance),
        public_key.name: sha256_file(public_key),
    }
    for name, digest in expected_files.items():
        if name in subject_map and subject_map[name] != digest:
            raise ValueError(f"Provenance digest mismatch for {name}.")

    if not checksums.is_file() or checksums.is_symlink():
        raise ValueError("SHA256SUMS must be a regular, non-symlink file.")
    checksums_map = parse_checksums(checksums)
    if set(checksums_map) != required_names:
        raise ValueError("SHA256SUMS must cover exactly the archive, SBOM, provenance, and public key.")
    for name, digest in expected_files.items():
        if checksums_map.get(name) != digest:
            raise ValueError(f"SHA256SUMS digest mismatch for {name}.")

    actual_fingerprint = public_key_sha256(public_key)
    if actual_fingerprint != expected_key_sha256:
        raise ValueError("Downloaded public key does not match the independently trusted fingerprint.")
    verify_signature(checksums, signature, public_key)

    try:
        sbom_data = json.loads(sbom.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("SBOM is not valid UTF-8 JSON.") from exc
    if not isinstance(sbom_data, dict) or sbom_data.get("bomFormat") != "CycloneDX":
        raise ValueError("SBOM is not a valid CycloneDX document.")
    if not isinstance(sbom_data.get("components", []), list):
        raise ValueError("SBOM components field is invalid.")

    return {
        "repository": expected_repository,
        "tag": expected_tag,
        "source_commit": manifest["source_commit"],
        "verified_files": sorted(required_names),
        "signing_key_sha256": actual_fingerprint,
        "signature_valid": True,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--sbom", type=Path, required=True)
    parser.add_argument("--checksums", type=Path, required=True)
    parser.add_argument("--provenance", type=Path, required=True)
    parser.add_argument("--signature", type=Path, required=True)
    parser.add_argument("--public-key", type=Path, required=True)
    parser.add_argument("--expected-repository", required=True)
    parser.add_argument("--expected-tag", required=True)
    parser.add_argument("--expected-commit", required=True)
    parser.add_argument("--expected-key-sha256", required=True)
    args = parser.parse_args()
    try:
        result = verify_release(
            args.archive, args.sbom, args.checksums, args.provenance,
            args.signature, args.public_key, args.expected_repository,
            args.expected_tag, args.expected_key_sha256, args.expected_commit,
        )
        print(json.dumps(result, indent=2))
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
        print(f"Release verification FAILED: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

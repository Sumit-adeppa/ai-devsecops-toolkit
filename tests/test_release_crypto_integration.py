"""End-to-end RSA-SHA256 release bundle verification using OpenSSL."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_script(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / filename)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load release script: {filename}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


CREATE = load_script("release_provenance_integration_create", "create-release-provenance.py")
VERIFY = load_script("release_provenance_integration_verify", "verify-release.py")


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL is required for the cryptographic integration test")
class ReleaseCryptoIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.env = os.environ.copy()
        self.env["RELEASE_TEST_PASSPHRASE"] = "test-only-release-passphrase"

        self.private_key = self.root / "release-signing-private.pem"
        self.public_key = self.root / "release-signing-public.pem"
        subprocess.run(
            [
                "openssl", "genpkey", "-algorithm", "RSA", "-aes-256-cbc",
                "-pkeyopt", "rsa_keygen_bits:3072",
                "-pass", "env:RELEASE_TEST_PASSPHRASE",
                "-out", str(self.private_key),
            ],
            env=self.env,
            check=True,
            capture_output=True,
        )
        subprocess.run(
            [
                "openssl", "pkey", "-in", str(self.private_key),
                "-passin", "env:RELEASE_TEST_PASSPHRASE",
                "-pubout", "-out", str(self.public_key),
            ],
            env=self.env,
            check=True,
            capture_output=True,
        )
        public_der = subprocess.run(
            [
                "openssl", "pkey", "-pubin", "-in", str(self.public_key),
                "-outform", "DER",
            ],
            check=True,
            capture_output=True,
        ).stdout
        self.fingerprint = hashlib.sha256(public_der).hexdigest()

        self.archive = self.root / "ai-devsecops-toolkit-v1.2.3.tar.gz"
        self.archive.write_bytes(b"real cryptographic integration test archive")
        self.sbom = self.root / "sbom.cdx.json"
        self.sbom.write_text(
            json.dumps({
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "components": [],
            }),
            encoding="utf-8",
        )
        self.provenance = self.root / "release-provenance.json"
        self.checksums = self.root / "SHA256SUMS"
        self.signature = self.root / "SHA256SUMS.sig"

        metadata = {
            "GITHUB_REPOSITORY": "Sumit-adeppa/ai-devsecops-toolkit",
            "GITHUB_REF_NAME": "v1.2.3",
            "GITHUB_REF": "refs/tags/v1.2.3",
            "GITHUB_SHA": "1" * 40,
            "GITHUB_WORKFLOW": "Release",
            "GITHUB_WORKFLOW_REF": (
                "Sumit-adeppa/ai-devsecops-toolkit/"
                ".github/workflows/release.yml@refs/tags/v1.2.3"
            ),
            "GITHUB_WORKFLOW_SHA": "2" * 40,
            "GITHUB_RUN_ID": "12345",
            "GITHUB_RUN_ATTEMPT": "1",
            "RUNNER_OS": "Linux",
            "RUNNER_ARCH": "X64",
            "SYFT_VERSION": "v1.54.1",
            "RELEASE_SIGNING_KEY_SHA256": self.fingerprint,
        }
        CREATE.create_provenance(
            self.archive, self.sbom, self.provenance, metadata
        )

        checksum_files = [
            self.archive,
            self.sbom,
            self.provenance,
            self.public_key,
        ]
        self.checksums.write_text(
            "".join(
                f"{CREATE.sha256_file(path)}  {path.name}\n"
                for path in checksum_files
            ),
            encoding="utf-8",
        )
        subprocess.run(
            [
                "openssl", "dgst", "-sha256", "-sign", str(self.private_key),
                "-passin", "env:RELEASE_TEST_PASSPHRASE",
                "-out", str(self.signature), str(self.checksums),
            ],
            env=self.env,
            check=True,
            capture_output=True,
        )

    def tearDown(self):
        self.temp.cleanup()

    def verify_bundle(self):
        return VERIFY.verify_release(
            self.archive,
            self.sbom,
            self.checksums,
            self.provenance,
            self.signature,
            self.public_key,
            "Sumit-adeppa/ai-devsecops-toolkit",
            "v1.2.3",
            self.fingerprint,
            "1" * 40,
        )

    def test_real_rsa_signature_accepts_intact_bundle_and_rejects_tampering(self):
        result = self.verify_bundle()
        self.assertTrue(result["signature_valid"])
        self.assertEqual(result["signing_key_sha256"], self.fingerprint)
        self.assertEqual(result["source_commit"], "1" * 40)

        # A checksum manifest with unchanged entries but altered bytes must
        # fail detached-signature verification, not merely checksum parsing.
        self.checksums.write_bytes(self.checksums.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "signature verification failed"):
            self.verify_bundle()


if __name__ == "__main__":
    unittest.main()

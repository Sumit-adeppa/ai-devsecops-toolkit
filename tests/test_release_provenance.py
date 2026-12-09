"""Unit tests for Phase 7 release provenance and offline verification."""
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def load_module(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / filename)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


CREATE = load_module("create_release_provenance", "create-release-provenance.py")
VERIFY = load_module("verify_release", "verify-release.py")


class ReleaseProvenanceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.archive = self.root / "ai-devsecops-toolkit-v1.2.3.tar.gz"
        self.archive.write_bytes(b"source archive bytes")
        self.sbom = self.root / "sbom.cdx.json"
        self.sbom.write_text(json.dumps({
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [],
        }), encoding="utf-8")
        self.output = self.root / "release-provenance.json"
        self.key_fingerprint = "a" * 64
        self.metadata = {
            "GITHUB_REPOSITORY": "Sumit-adeppa/ai-devsecops-toolkit",
            "GITHUB_REF_NAME": "v1.2.3",
            "GITHUB_REF": "refs/tags/v1.2.3",
            "GITHUB_SHA": "1" * 40,
            "GITHUB_WORKFLOW": "Release",
            "GITHUB_WORKFLOW_REF": "Sumit-adeppa/ai-devsecops-toolkit/.github/workflows/release.yml@refs/tags/v1.2.3",
            "GITHUB_WORKFLOW_SHA": "2" * 40,
            "GITHUB_RUN_ID": "12345",
            "GITHUB_RUN_ATTEMPT": "1",
            "RUNNER_OS": "Linux",
            "RUNNER_ARCH": "X64",
            "SYFT_VERSION": "v1.54.1",
            "RELEASE_SIGNING_KEY_SHA256": self.key_fingerprint,
        }

    def tearDown(self):
        self.temp.cleanup()

    def test_create_manifest_captures_release_identity_and_subject_digests(self):
        manifest = CREATE.create_provenance(
            self.archive, self.sbom, self.output, self.metadata
        )
        self.assertEqual(manifest["repository"], self.metadata["GITHUB_REPOSITORY"])
        self.assertEqual(manifest["tag"], "v1.2.3")
        self.assertEqual(manifest["source_commit"], "1" * 40)
        self.assertEqual(
            {entry["name"] for entry in manifest["subjects"]},
            {self.archive.name, self.sbom.name},
        )
        self.assertEqual(
            json.loads(self.output.read_text(encoding="utf-8")),
            manifest,
        )

    def test_rejects_mismatched_workflow_ref(self):
        metadata = dict(self.metadata, GITHUB_WORKFLOW_REF="untrusted/workflow.yml@refs/tags/v1.2.3")
        with self.assertRaisesRegex(ValueError, "workflow ref"):
            CREATE.create_provenance(self.archive, self.sbom, self.output, metadata)

    def test_rejects_non_cyclonedx_sbom(self):
        self.sbom.write_text(json.dumps({"bomFormat": "SPDX", "components": []}), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "CycloneDX"):
            CREATE.create_provenance(self.archive, self.sbom, self.output, self.metadata)

    def test_rejects_invalid_signing_fingerprint(self):
        metadata = dict(self.metadata, RELEASE_SIGNING_KEY_SHA256="not-a-fingerprint")
        with self.assertRaisesRegex(ValueError, "64-character"):
            CREATE.create_provenance(self.archive, self.sbom, self.output, metadata)

    def _build_signed_fixture(self):
        public_key = self.root / "release-signing-public.pem"
        public_key.write_text("test public key placeholder", encoding="utf-8")
        manifest = CREATE.create_provenance(
            self.archive, self.sbom, self.output, self.metadata
        )
        checksum_paths = [
            self.archive, self.sbom, self.output, public_key,
        ]
        checksums = self.root / "SHA256SUMS"
        checksums.write_text(
            "".join(f"{CREATE.sha256_file(path)}  {path.name}\n" for path in checksum_paths),
            encoding="utf-8",
        )
        signature = self.root / "SHA256SUMS.sig"
        signature.write_bytes(b"test signature placeholder")
        return public_key, checksums, signature, manifest

    def test_verifier_checks_manifest_hashes_trusted_key_and_signature(self):
        public_key, checksums, signature, manifest = self._build_signed_fixture()
        with (
            patch.object(VERIFY, "public_key_sha256", return_value=self.key_fingerprint),
            patch.object(VERIFY, "verify_signature", return_value=None),
        ):
            result = VERIFY.verify_release(
                self.archive, self.sbom, checksums, self.output, signature, public_key,
                "Sumit-adeppa/ai-devsecops-toolkit", "v1.2.3", self.key_fingerprint, "1" * 40,
            )
        self.assertTrue(result["signature_valid"])
        self.assertEqual(result["source_commit"], "1" * 40)

    def test_verifier_rejects_tampered_archive(self):
        public_key, checksums, signature, manifest = self._build_signed_fixture()
        self.archive.write_bytes(b"tampered archive")
        with patch.object(VERIFY, "public_key_sha256", return_value=self.key_fingerprint):
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                VERIFY.verify_release(
                    self.archive, self.sbom, checksums, self.output, signature, public_key,
                    "Sumit-adeppa/ai-devsecops-toolkit", "v1.2.3", self.key_fingerprint, "1" * 40,
                )

    def test_verifier_rejects_wrong_repository_or_tag(self):
        public_key, checksums, signature, manifest = self._build_signed_fixture()
        with self.assertRaisesRegex(ValueError, "repository"):
            VERIFY.verify_release(
                self.archive, self.sbom, checksums, self.output, signature, public_key,
                "someone/else", "v1.2.3", self.key_fingerprint, "1" * 40,
            )
        with self.assertRaisesRegex(ValueError, "tag"):
            VERIFY.verify_release(
                self.archive, self.sbom, checksums, self.output, signature, public_key,
                "Sumit-adeppa/ai-devsecops-toolkit", "v2.0.0", self.key_fingerprint, "1" * 40,
            )


    def test_verifier_rejects_unexpected_source_commit(self):
        public_key, checksums, signature, manifest = self._build_signed_fixture()
        with self.assertRaisesRegex(ValueError, "source commit"):
            VERIFY.verify_release(
                self.archive, self.sbom, checksums, self.output, signature, public_key,
                "Sumit-adeppa/ai-devsecops-toolkit", "v1.2.3", self.key_fingerprint, "2" * 40,
            )

    def test_verifier_requires_independently_supplied_public_key_fingerprint(self):
        public_key, checksums, signature, manifest = self._build_signed_fixture()
        with self.assertRaisesRegex(ValueError, "fingerprint"):
            VERIFY.verify_release(
                self.archive, self.sbom, checksums, self.output, signature, public_key,
                "Sumit-adeppa/ai-devsecops-toolkit", "v1.2.3", "b" * 64, "1" * 40,
            )



if __name__ == "__main__":
    unittest.main()

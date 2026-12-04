import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from guardianfx.signing import (
    SigningError,
    generate_keypair,
    public_key_fingerprint,
    sha256_hex,
    sign_bytes,
    verify_bytes,
)


class SigningTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.private = self.root / "release.pem"
        self.public = self.root / "release.pub.pem"
        generate_keypair(self.private, self.public)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_sign_and_verify_roundtrip(self) -> None:
        payload = b'{"version":"1.1.0"}'
        signature = sign_bytes(payload, self.private)
        self.assertTrue(verify_bytes(payload, signature, self.public))

    def test_tampered_payload_is_rejected(self) -> None:
        signature = sign_bytes(b"original", self.private)
        self.assertFalse(verify_bytes(b"tampered", signature, self.public))

    def test_malformed_signature_is_rejected(self) -> None:
        self.assertFalse(verify_bytes(b"payload", "not base64 !!", self.public))
        self.assertFalse(verify_bytes(b"payload", "", self.public))

    def test_wrong_key_is_rejected(self) -> None:
        other_private = self.root / "other.pem"
        other_public = self.root / "other.pub.pem"
        generate_keypair(other_private, other_public)
        signature = sign_bytes(b"payload", other_private)
        self.assertFalse(verify_bytes(b"payload", signature, self.public))

    def test_fingerprint_identifies_the_key(self) -> None:
        fingerprint = public_key_fingerprint(self.public)
        self.assertTrue(fingerprint.startswith("SHA256:"))
        self.assertEqual(len(fingerprint), len("SHA256:") + 64)
        self.assertEqual(fingerprint, public_key_fingerprint(self.public))

    def test_refuses_to_overwrite_a_key(self) -> None:
        with self.assertRaises(SigningError):
            generate_keypair(self.private, self.public)

    def test_missing_openssl_reports_actionable_error(self) -> None:
        with mock.patch.dict(os.environ, {"GUARDIANFX_OPENSSL": "openssl-that-is-not-installed"}):
            with self.assertRaises(SigningError) as caught:
                sign_bytes(b"payload", self.private)
        self.assertIn("OpenSSL", str(caught.exception))

    def test_missing_public_key_refuses_verification(self) -> None:
        with self.assertRaises(SigningError):
            verify_bytes(b"payload", "AAAA", self.root / "absent.pub.pem")

    def test_sha256_hex(self) -> None:
        self.assertEqual(sha256_hex(b""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")


if __name__ == "__main__":
    unittest.main()

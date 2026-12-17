import base64
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

try:
    import cryptography  # noqa: F401

    HAS_CRYPTO = True
except ImportError:
    HAS_CRYPTO = False


@unittest.skipUnless(HAS_CRYPTO, "需要 cryptography")
class VaultTests(unittest.TestCase):
    def test_one_character_passphrase_and_empty_rejected(self):
        from seal_installer.vault import Vault, VaultError

        with tempfile.TemporaryDirectory() as tmp:
            empty_path = Path(tmp) / "empty-vault.json"
            with self.assertRaisesRegex(VaultError, "至少 1 位"):
                Vault.create(empty_path, "")
            self.assertFalse(empty_path.exists())

            path = Path(tmp) / "vault.json"
            vault = Vault.create(path, "1")
            vault.set("apple-session", b"secret-session-bytes")
            vault.lock()
            reopened = Vault.unlock(path, "1")
            self.assertEqual(reopened.get("apple-session"), b"secret-session-bytes")

    def test_roundtrip_wrong_passphrase_and_lock(self):
        from seal_installer.vault import Vault, VaultError

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "vault.json"
            vault = Vault.create(path, "correct horse battery")
            vault.set("apple-session", b"secret-session-bytes")
            vault.set("signing-key", b"private-key-der")
            self.assertEqual(vault.get("apple-session"), b"secret-session-bytes")
            self.assertEqual(vault.names(), ["apple-session", "signing-key"])
            # 文件里不出现明文
            raw = path.read_bytes()
            self.assertNotIn(b"secret-session-bytes", raw)
            self.assertNotIn(b"private-key-der", raw)
            vault.lock()
            with self.assertRaises(VaultError):
                vault.get("apple-session")
            with self.assertRaises(VaultError):
                Vault.unlock(path, "wrong passphrase")
            reopened = Vault.unlock(path, "correct horse battery")
            self.assertEqual(reopened.get("signing-key"), b"private-key-der")
            self.assertTrue(reopened.delete("signing-key"))
            self.assertIsNone(reopened.get("signing-key"))


@unittest.skipUnless(HAS_CRYPTO, "需要 cryptography")
class ReleaseTests(unittest.TestCase):
    def _envelope(self, manifest):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
        )

        from seal_installer.release import canonical_json

        key = Ed25519PrivateKey.generate()
        signature = key.sign(canonical_json(manifest))
        envelope = {
            "manifest": manifest,
            "key_id": "test",
            "signature": base64.b64encode(signature).decode(),
        }
        public = key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        return json.dumps(envelope), public

    def test_verify_ok_tamper_rollback_expiry(self):
        from seal_installer.release import ReleaseError, verify_signed_manifest

        manifest = {
            "schema": 1,
            "sequence": 5,
            "expires_at": (datetime.now(timezone.utc) + timedelta(days=1)).isoformat(),
            "releases": [],
        }
        text, public = self._envelope(manifest)
        self.assertEqual(verify_signed_manifest(text, public, min_sequence=5), manifest)

        tampered = json.loads(text)
        tampered["manifest"]["sequence"] = 6
        with self.assertRaises(ReleaseError):
            verify_signed_manifest(json.dumps(tampered), public)

        with self.assertRaises(ReleaseError):
            verify_signed_manifest(text, public, min_sequence=6)

        expired_manifest = dict(manifest)
        expired_manifest["expires_at"] = (
            datetime.now(timezone.utc) - timedelta(days=1)
        ).isoformat()
        expired_text, expired_public = self._envelope(expired_manifest)
        with self.assertRaises(ReleaseError):
            verify_signed_manifest(expired_text, expired_public)


if __name__ == "__main__":
    unittest.main()

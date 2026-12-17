import base64
import json
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

try:
    import cryptography  # noqa: F401

    HAS_CRYPTO = True
except ImportError:
    HAS_CRYPTO = False

ROOT = Path(__file__).resolve().parent.parent


@unittest.skipUnless(HAS_CRYPTO, "需要 cryptography")
class BuildReleaseTests(unittest.TestCase):
    def test_build_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            key = tmp_path / "release-key.pem"
            subprocess.run(
                [sys.executable, str(ROOT / "scripts/build_release.py"), "keygen",
                 "--private-key", str(key)],
                check=True, capture_output=True, text=True,
            )
            self.assertEqual(oct(key.stat().st_mode & 0o777), "0o600")
            ipa = tmp_path / "Seal.ipa"
            import plistlib
            import zipfile

            with zipfile.ZipFile(ipa, "w") as archive:
                archive.writestr(
                    "Payload/Seal.app/Info.plist",
                    plistlib.dumps({"CFBundleIdentifier": "com.mjorb.seal"}),
                )
                archive.writestr(
                    "Payload/Seal.app/PlugIns/SealLiveActivity.appex/Info.plist",
                    plistlib.dumps(
                        {"CFBundleIdentifier": "com.mjorb.seal.LiveActivity"}
                    ),
                )
                archive.writestr("Payload/Seal.app/Seal", b"fake-binary" * 1000)
            out = tmp_path / "dist"
            result = subprocess.run(
                [sys.executable, str(ROOT / "scripts/build_release.py"), "build",
                 "--version", "0.1.0", "--sequence", "1",
                 "--base-url", "https://cdn.example.com/seal-installer",
                 "--manifest-url", "https://cdn.example.com/seal-installer/manifest.json",
                 "--ipa", str(ipa), "--ipa-version", "1.2.0", "--ipa-build", "120",
                 "--ipa-url", "https://cdn.example.com/seal/Seal-1.2.0.ipa",
                 "--private-key", str(key), "--out", str(out)],
                check=True, capture_output=True, text=True,
            )
            self.assertIn("sha256", result.stdout)
            install_sh = (out / "install.sh").read_text()
            self.assertNotIn("example.invalid", install_sh)
            self.assertIn("https://cdn.example.com/seal-installer", install_sh)
            self.assertNotIn('EXPECTED_SHA=""', install_sh)
            envelope = json.loads((out / "manifest.json").read_text())
            self.assertEqual(envelope["manifest"]["sequence"], 1)
            self.assertEqual(envelope["manifest"]["releases"][0]["version"], "1.2.0")
            with tarfile.open(out / "seal-installer.tar.gz") as tar:
                names = tar.getnames()
                config = tar.extractfile(
                    "seal-installer-0.1.0/seal_installer/config.py"
                ).read().decode()
            self.assertIn("seal-installer-0.1.0/bin/mjorb", names)
            self.assertIn("seal-installer-0.1.0/bin/seal", names)  # 旧名兼容
            self.assertIn('cp "$SRC/bin/mjorb" "$DOCS/bin/mjorb"', install_sh)
            self.assertIn('cp "$SRC/bin/seal" "$DOCS/bin/seal"', install_sh)
            self.assertIn("输入 mjorb 并按回车", install_sh)
            self.assertIn("cdn.example.com", config)
            self.assertNotIn("RELEASE_PUBLIC_KEY_B64: str | None = None", config)
            # 私钥不进产物
            self.assertNotIn(key.read_bytes()[:40].decode(errors="ignore"), config)


if __name__ == "__main__":
    unittest.main()

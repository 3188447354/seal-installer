import base64
import hashlib
import json
import re
import shutil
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
            self.assertIn("输入 seal 并按回车", install_sh)
            self.assertIn("cdn.example.com", config)
            self.assertNotIn("RELEASE_PUBLIC_KEY_B64: str | None = None", config)
            # 私钥不进产物
            self.assertNotIn(key.read_bytes()[:40].decode(errors="ignore"), config)


class InstallTemplateTests(unittest.TestCase):
    """install.sh 救援下载：重试 + Pages 镜像 b64 兜底，模板与根目录同步。"""

    @classmethod
    def setUpClass(cls):
        cls.template = (ROOT / "scripts/install.template.sh").read_text()
        cls.root_sh = (ROOT / "install.sh").read_text()

    def test_retry_and_mirror_fallback(self):
        for text in (self.template, self.root_sh):
            # 主地址与镜像各一个 shell 循环重试 3 次，不依赖 curl --retry
            self.assertEqual(text.count('while [ "$attempt" -le 3 ]'), 2)
            self.assertIsNone(re.search(r"^\s*curl[^\n]*--retry", text, re.M))
            # SHA 不一致/下载失败改走镜像，解码用 python3 脚本文件
            self.assertIn('"$BASE/seal-installer.tar.gz.b64"', text)
            self.assertIn('python3 "$WORK/decode_b64.py"', text)
            self.assertIn("base64.b64decode", text)
            # 镜像解码后照常验 SHA：镜像下载出现在第二次 verify_pkg 之前
            mirror_at = text.index("seal-installer.tar.gz.b64")
            self.assertLess(mirror_at, text.rindex("verify_pkg"))
            # a-Shell dash 约束：不用 cd/exit 命令，不用 python3 -c
            self.assertIsNone(re.search(r"^\s*(cd|exit)\b", text, re.M))
            self.assertIsNone(re.search(r"^\s*python3\s+-c\b", text, re.M))
            self.assertNotIn("python3 -c \"", text)

    def test_template_and_root_in_sync(self):
        # 根目录 install.sh 只允许与模板差注入的 BASE/TARBALL/EXPECTED_SHA
        normalized = self.root_sh.replace(
            "https://3188447354.github.io/seal-installer",
            "https://example.invalid/seal-installer",
        )
        normalized = re.sub(
            r'^  TARBALL="[^"]*"$',
            '  TARBALL="$BASE/seal-installer.tar.gz"',
            normalized, flags=re.M,
        )
        normalized = re.sub(
            r'^  EXPECTED_SHA="[^"]*"$',
            '  EXPECTED_SHA=""',
            normalized, flags=re.M,
        )
        self.assertEqual(normalized, self.template)

    def test_root_injected_values_consistent(self):
        sha = re.search(r'EXPECTED_SHA="([0-9a-f]{64})"', self.root_sh)
        self.assertIsNotNone(sha)
        version = re.search(
            r'__version__\s*=\s*"([^"]+)"',
            (ROOT / "seal_installer/__init__.py").read_text(),
        ).group(1)
        self.assertIn(f"/releases/download/v{version}/seal-installer.tar.gz",
                      self.root_sh)
        mirror = ROOT / "seal-installer.tar.gz.b64"
        if mirror.is_file():
            decoded = base64.b64decode(mirror.read_bytes())
            self.assertEqual(hashlib.sha256(decoded).hexdigest(), sha.group(1))

    @unittest.skipUnless(shutil.which("sh"), "需要 sh")
    def test_shell_syntax(self):
        for rel in ("scripts/install.template.sh", "install.sh"):
            result = subprocess.run(
                ["sh", "-n", str(ROOT / rel)], capture_output=True, text=True
            )
            self.assertEqual(result.returncode, 0, f"{rel}: {result.stderr}")


if __name__ == "__main__":
    unittest.main()

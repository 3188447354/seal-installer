"""自更新 / 记住口令 / 实时刷新版本快照。"""
import base64
import hashlib
import io
import json
import tarfile
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from seal_installer import remember, selfupdate
from seal_installer.release import canonical_json
from seal_installer.selfupdate import check_and_update, disk_version
from seal_installer.vault import Vault


def _keypair():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
    )
    from cryptography.hazmat.primitives import serialization

    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return key, public


def _tarball(version="9.9.9", extra=None):
    buf = io.BytesIO()
    files = {
        f"seal-installer-{version}/seal_installer/__init__.py":
            f'__version__ = "{version}"\n',
        f"seal-installer-{version}/seal_installer/page.html": "<html>new</html>",
        f"seal-installer-{version}/bin/mjorb": "#!/usr/bin/env python3\n# seal\n",
        f"seal-installer-{version}/bin/seal": "#!/usr/bin/env python3\n# seal\n",
    }
    files.update(extra or {})
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, text in files.items():
            data = text.encode()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _manifest(key, version, tarball, sequence=99):
    manifest = {
        "schema": 1,
        "sequence": sequence,
        "expires_at": (datetime.now(timezone.utc)
                       + timedelta(days=30)).isoformat(),
        "installer": {
            "version": version,
            "tarball_url": "https://example.com/seal-installer.tar.gz",
            "tarball_sha256": hashlib.sha256(tarball).hexdigest(),
            "tarball_size": len(tarball),
        },
        "releases": [],
    }
    envelope = {
        "manifest": manifest,
        "key_id": "test",
        "signature": base64.b64encode(
            key.sign(canonical_json(manifest))).decode(),
    }
    return json.dumps(envelope).encode()


class SelfUpdateTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.app = self.root / ".seal" / "app"
        (self.app / "seal_installer").mkdir(parents=True)
        (self.app / "seal_installer" / "__init__.py").write_text(
            '__version__ = "0.1.28"\n')
        (self.app / "seal_installer" / "page.html").write_text("old")
        self.bin = self.root / "Documents" / "bin" / "seal"
        self.key, self.public = _keypair()

    def tearDown(self):
        self.tmp.cleanup()

    def _fetcher(self, manifest_bytes, tarball):
        def fetch(url, limit, timeout):
            return manifest_bytes if "manifest.json" in url else tarball
        return fetch

    def _run(self, version="9.9.9", tarball=None, manifest=None):
        tarball = _tarball(version) if tarball is None else tarball
        manifest = manifest or _manifest(self.key, version, tarball)
        return check_and_update(
            ("https://example.com/manifest.json",), self.public, 1,
            app_dir=self.app, bin_path=self.bin,
            current_version="0.1.28",
            fetcher=self._fetcher(manifest, tarball))

    def test_update_swaps_package_and_bin(self):
        result = self._run()
        self.assertEqual(result.status, "updated")
        self.assertEqual(disk_version(self.app), "9.9.9")
        self.assertEqual(
            (self.app / "seal_installer" / "page.html").read_text(),
            "<html>new</html>")
        self.assertTrue(self.bin.is_file())
        mjorb = self.bin.parent / "mjorb"
        self.assertTrue(mjorb.is_file())
        self.assertIn("# seal", mjorb.read_text())
        self.assertIn("# seal", self.bin.read_text())

    def test_current_version_no_download(self):
        # 同版本只拉清单，绝不下载安装包
        tarball = _tarball("0.1.28")
        manifest = _manifest(self.key, "0.1.28", tarball)
        calls = []

        def fetch(url, limit, timeout):
            calls.append(url)
            return manifest if "manifest.json" in url else tarball

        result = check_and_update(
            ("https://example.com/manifest.json",), self.public, 1,
            app_dir=self.app, bin_path=self.bin,
            current_version="0.1.28", fetcher=fetch)
        self.assertEqual(result.status, "current")
        self.assertEqual(disk_version(self.app), "0.1.28")
        self.assertTrue(calls)
        self.assertTrue(all("manifest.json" in url for url in calls))

    def test_bad_signature_rejected(self):
        other_key, _ = _keypair()
        tarball = _tarball()
        result = self._run(tarball=tarball,
                           manifest=_manifest(other_key, "9.9.9", tarball))
        self.assertEqual(result.status, "unavailable")
        self.assertEqual(disk_version(self.app), "0.1.28")

    def test_bad_hash_rejected(self):
        tarball = _tarball()
        manifest = _manifest(self.key, "9.9.9", b"different")
        result = self._run(tarball=tarball, manifest=manifest)
        self.assertEqual(result.status, "failed")
        self.assertEqual(disk_version(self.app), "0.1.28")

    def test_path_traversal_ignored(self):
        tarball = _tarball(extra={
            "seal-installer-9.9.9/seal_installer/../../evil.txt": "x",
            "seal-installer-9.9.9/evil.txt": "x",
        })
        result = self._run(tarball=tarball)
        self.assertEqual(result.status, "updated")
        self.assertFalse((self.root / "evil.txt").exists())
        self.assertFalse((self.app / "evil.txt").exists())

    def test_no_network_unavailable_not_blocking(self):
        def fetch(url, limit, timeout):
            raise OSError("offline")
        result = check_and_update(
            ("https://example.com/manifest.json",), self.public, 1,
            app_dir=self.app, current_version="0.1.28", fetcher=fetch)
        self.assertEqual(result.status, "unavailable")


    def _run_curl(self, curl_fetcher, python_tarball=None,
                  on_progress=None):
        tarball = _tarball()
        manifest = _manifest(self.key, "9.9.9", tarball)

        def fetch(url, limit, timeout):
            if "manifest.json" in url:
                return manifest
            if python_tarball is None:
                raise AssertionError("不该走 Python 下载")
            return python_tarball

        result = check_and_update(
            ("https://example.com/manifest.json",), self.public, 1,
            app_dir=self.app, bin_path=self.bin,
            current_version="0.1.28", fetcher=fetch,
            curl_fetcher=curl_fetcher, on_progress=on_progress)
        return result, tarball

    def test_curl_success_first_no_python(self):
        calls, seen = [], []

        def curl(url, limit, deadline=None, on_percent=None,
                 expected_size=None):
            calls.append(url)
            for percent in (0, 55, 100):
                on_percent(percent)
            return _tarball()

        result, _ = self._run_curl(
            curl, on_progress=lambda status, version:
            seen.append(status))
        self.assertEqual(result.status, "updated")
        self.assertEqual(calls, ["https://example.com/seal-installer.tar.gz"])
        self.assertIn("percent:55", seen)
        self.assertIn("percent:100", seen)
        self.assertEqual(disk_version(self.app), "9.9.9")

    def test_curl_main_stall_switches_to_mirror(self):
        calls = []

        def curl(url, limit, deadline=None, on_percent=None,
                 expected_size=None):
            calls.append(url)
            if url.endswith(".b64"):
                return base64.b64encode(_tarball())
            raise selfupdate._StallTimeout("下载卡住")

        result, _ = self._run_curl(curl)
        self.assertEqual(result.status, "updated")
        # 主地址卡住立刻切镜像，不在主地址重试耗预算
        self.assertEqual(calls, [
            "https://example.com/seal-installer.tar.gz",
            "https://example.com/seal-installer.tar.gz.b64"])

    def test_curl_all_fail_falls_back_to_python(self):
        curl_calls, python_calls = [], []
        tarball = _tarball()
        manifest = _manifest(self.key, "9.9.9", tarball)

        def curl(url, limit, deadline=None, on_percent=None,
                 expected_size=None):
            curl_calls.append(url)
            raise ConnectionError("下载失败，连接没通")

        def fetch(url, limit, timeout):
            if "manifest.json" in url:
                return manifest
            python_calls.append(url)
            return tarball

        result = check_and_update(
            ("https://example.com/manifest.json",), self.public, 1,
            app_dir=self.app, bin_path=self.bin,
            current_version="0.1.28", fetcher=fetch,
            curl_fetcher=curl)
        self.assertEqual(result.status, "updated")
        self.assertTrue(curl_calls)
        self.assertEqual(python_calls,
                         ["https://example.com/seal-installer.tar.gz"])

    def test_curl_bad_bytes_never_swapped_in(self):
        def curl(url, limit, deadline=None, on_percent=None,
                 expected_size=None):
            return b"wrong bytes"

        result, _ = self._run_curl(curl, python_tarball=b"also wrong")
        self.assertEqual(result.status, "failed")
        self.assertEqual(disk_version(self.app), "0.1.28")
        self.assertEqual(
            (self.app / "seal_installer" / "page.html").read_text(),
            "old")

    def test_curl_command_stall_detection_not_hard_60(self):
        payload = b"x" * 4096
        seen_cmd, percents = [], []

        class FakePopen:
            def __init__(self, cmd, stdout=None, stderr=None):
                seen_cmd.extend(cmd)
                out = cmd[cmd.index("--output") + 1]
                Path(out).write_bytes(payload)
                self.stderr = io.BytesIO(b"##### 100%")

            def wait(self, timeout=None):
                return 0

        with mock.patch.object(selfupdate.shutil, "which",
                               return_value="/usr/bin/curl"), \
                mock.patch.object(selfupdate.subprocess, "Popen",
                                  FakePopen):
            data = selfupdate._curl_fetch(
                "https://example.com/seal-installer.tar.gz",
                1 << 20, on_percent=percents.append,
                expected_size=len(payload))
        self.assertEqual(data, payload)
        pairs = dict(zip(seen_cmd, seen_cmd[1:]))
        self.assertIn("--fail", seen_cmd)
        self.assertIn("--location", seen_cmd)
        self.assertIn("--progress-bar", seen_cmd)
        self.assertEqual(pairs["--connect-timeout"], "10")
        self.assertEqual(pairs["--speed-limit"], "1024")
        self.assertEqual(pairs["--speed-time"], "15")
        # 300 秒兜底，不是 60 秒硬杀正在下载的包
        self.assertEqual(pairs["--max-time"], "300")
        self.assertEqual(percents[-1], 100)

    def test_curl_missing_raises_for_fallback(self):
        with mock.patch.object(selfupdate.shutil, "which",
                               return_value=None):
            with self.assertRaises(FileNotFoundError):
                selfupdate._curl_fetch(
                    "https://example.com/seal-installer.tar.gz", 1024)

    def test_stall_guard_rate_not_total_duration(self):
        slow = selfupdate._StallGuard(now=0.0)
        slow.add(100, now=14.0)          # 宽限期内不判
        with self.assertRaises(selfupdate._StallTimeout):
            slow.add(100, now=16.0)      # 16 秒只下 200 字节
        fast = selfupdate._StallGuard(now=0.0)
        for step in range(1, 31):        # 2KB/s 下满 300 秒不判
            fast.add(20000, now=step * 10.0)
        self.assertEqual(fast.total, 600000)

    def test_python_fetch_reports_percent(self):
        payload = b"y" * 20000

        class Resp:
            status = 200
            headers = {}

            def __init__(self):
                self.pos = 0

            def geturl(self):
                return "https://example.com/seal-installer.tar.gz"

            def read1(self, size=65536):
                piece = payload[self.pos:self.pos + 5000]
                self.pos += len(piece)
                return piece

            read = read1

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        percents = []
        with mock.patch.object(selfupdate.urllib.request, "urlopen",
                               lambda req, timeout=None: Resp()):
            data = selfupdate._fetch(
                "https://example.com/seal-installer.tar.gz",
                1 << 20, 30.0, on_percent=percents.append,
                expected_size=len(payload))
        self.assertEqual(data, payload)
        self.assertEqual(percents[0], 0)
        self.assertEqual(percents[-1], 100)
        self.assertEqual(percents, sorted(percents))


class RememberTest(unittest.TestCase):
    def test_save_load_clear_default_off(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            self.assertFalse(remember.is_remembered(state))
            self.assertIsNone(remember.load(state))
            remember.save(state, "correct horse battery")
            self.assertTrue(remember.is_remembered(state))
            raw = (state / "remember-passphrase.json").read_text()
            self.assertNotIn("correct horse", raw)
            self.assertEqual(remember.load(state), "correct horse battery")
            remember.clear(state)
            self.assertFalse(remember.is_remembered(state))

    def test_vault_passphrase_memory_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "vault.json"
            vault = Vault.create(path, "password123")
            self.assertEqual(vault.passphrase, "password123")
            vault.lock()
            self.assertIsNone(vault.passphrase)
            vault = Vault.unlock(path, "password123")
            self.assertEqual(vault.passphrase, "password123")


class SnapshotVersionTest(unittest.TestCase):
    def test_snapshot_has_version_and_remember(self):
        from seal_installer.web import GuideBridge

        snap = GuideBridge("install").snapshot()
        self.assertTrue(snap["installer_version"])
        self.assertIs(snap["remember_passphrase"], False)

    def test_outcome_seq_increments(self):
        from seal_installer.web import GuideBridge

        bridge = GuideBridge("install")
        self.assertEqual(bridge.snapshot()["outcome_seq"], 0)
        bridge.begin("install")
        bridge.finish(None)
        snap = bridge.snapshot()
        self.assertEqual(snap["outcome_seq"], 1)
        self.assertGreater(snap["outcome_at"], 0)
        bridge.begin("install")
        bridge.fail("sign", "失败")
        self.assertEqual(bridge.snapshot()["outcome_seq"], 2)

    def test_reconcile_canonical_prefix_and_state(self):
        import time
        from types import SimpleNamespace

        from seal_installer.apps import AppRegistry
        from seal_installer.web import AppService

        with tempfile.TemporaryDirectory() as tmp:
            registry = AppRegistry(Path(tmp))
            seal = registry.ensure_seal_official(
                version="1.1.6", installed_at=int(time.time()),
                signed_id="com.mjorb.seal.OLDTEAM123")
            # 桌面换证书重签：后缀变了，版本 1.1.9
            removed = registry.reconcile_installed({
                "com.mjorb.seal.NEWTEAM456":
                    {"version": "1.1.9", "build": "9"}})
            self.assertEqual(removed, [])
            record = registry.get(seal.id)
            self.assertEqual(record.installed_version, "1.1.9")
            self.assertEqual(record.signed_id,
                             "com.mjorb.seal.NEWTEAM456")

            class FakeVault:
                def get(self, name):
                    return None

            service = AppService(
                SimpleNamespace(state_dir=Path(tmp)), FakeVault())
            service.registry.ensure_seal_official(
                version="1.1.6", installed_at=int(time.time()),
                signed_id="com.mjorb.seal.OLDTEAM123")
            service.installed_probe = lambda: (_ for _ in ()).throw(
                OSError("no route to host"))
            service.reconcile_installed_async(force=True)
            for _ in range(50):
                if not service._reconciling:
                    break
                time.sleep(0.02)
            self.assertEqual(service._reconcile_state["status"],
                             "unreachable")
            self.assertIn("未核对",
                          service._reconcile_state["message"])

    def test_appid_used_count_wd口径(self):
        # wd usedBundleIDCount：未过期 distinct（含扩展），
        # 大小写不敏感；已过期剔除（ApplePortalAppIDPolicy）
        from types import SimpleNamespace

        from seal_installer.orchestration import count_used_app_ids

        now = 1_800_000_000
        entry = lambda identifier, expires=0: SimpleNamespace(
            identifier=identifier, expires=expires)
        entries = [
            entry("com.mjorb.seal.TEAM123456"),
            entry("com.mjorb.seal.TEAM123456.SealTunnel"),
            entry("COM.MJORB.SEAL.TEAM123456"),  # 重复不双计
            entry("com.example.old", expires=now - 1),  # 已过期
            entry("com.example.app", expires=now + 86400),
        ]
        self.assertEqual(count_used_app_ids(entries, now=now), 3)
        self.assertEqual(count_used_app_ids([], now=now), 0)

    def test_portal_inventory_parses_apple_quota(self):
        # listAppIds 回复顶层 maxQuantity/availableQuantity 原值；
        # 缺失/负数/布尔一律未提供，不拿列表长度推算
        from seal_installer.vendor.baristore.apple import portal as pm

        portal = pm.Portal.__new__(pm.Portal)
        portal.call = lambda endpoint, team=None, body=None: {
            "appIds": [{"appIdId": "A1", "identifier": "com.a",
                        "name": "A"}],
            "maxQuantity": 10, "availableQuantity": 4}
        inventory = portal.app_id_inventory("TEAM")
        self.assertEqual(inventory.max_quantity, 10)
        self.assertEqual(inventory.available_quantity, 4)
        self.assertEqual(len(inventory.app_ids), 1)
        for reply in ({"appIds": []},
                      {"appIds": [], "availableQuantity": -1},
                      {"appIds": [], "availableQuantity": True}):
            portal.call = lambda e, t=None, b=None, r=reply: r
            self.assertIsNone(
                portal.app_id_inventory("TEAM").available_quantity)

    def test_page_markers(self):
        html = (Path(__file__).parent.parent
                / "seal_installer" / "page.html").read_text(encoding="utf-8")
        for marker in ("remember-switch", "set_remember_passphrase",
                       "knownInstallerVersion", "seal-restore",
                       "记住保险库口令", "同一容器里的其他脚本也能读到",
                       "padding:calc(20 * var(--u)) 8px",
                       "min-height:calc(92 * var(--u))", "sawRunning",
                       "outcomeInDrawer", "outcomeBaseline", "App ID 名额",
                       "refresh_list", "reconcile-note", "App 签名"):
            self.assertIn(marker, html)
        # 账号详情上方签名证书信息卡已移除
        self.assertNotIn('const card1 = el("div", "cert-card")', html)
        self.assertNotIn('const card2 = el("div", "cert-card")', html)
        # 应用列表无刷新按钮，只下拉刷新
        self.assertNotIn('id="refresh-list"', html)


if __name__ == "__main__":
    unittest.main()


class CommandAliasTest(unittest.TestCase):
    def test_old_seal_only_gets_mjorb(self):
        from seal_installer.cli import ensure_command_aliases

        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = Path(tmp) / "bin"
            bin_dir.mkdir()
            (bin_dir / "seal").write_text("#!/usr/bin/env python3\n")
            ensure_command_aliases(bin_dir)
            mjorb = bin_dir / "mjorb"
            self.assertTrue(mjorb.is_file())
            self.assertEqual(mjorb.read_text(), (bin_dir / "seal").read_text())
            self.assertEqual(oct(mjorb.stat().st_mode & 0o777), "0o755")

    def test_no_launcher_noop_and_prog_is_seal(self):
        from seal_installer.cli import build_parser, ensure_command_aliases

        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = Path(tmp) / "bin"
            bin_dir.mkdir()
            ensure_command_aliases(bin_dir)
            self.assertEqual(list(bin_dir.iterdir()), [])
        self.assertEqual(build_parser().prog, "seal")

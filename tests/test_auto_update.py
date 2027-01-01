"""后台自动更新：暂存→空闲换入→exec 重启，保解锁/会话，失败不砖。"""
import base64
import hashlib
import io
import json
import os
import tarfile
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from seal_installer import cli
from seal_installer.release import canonical_json
from seal_installer.selfupdate import (
    UpdateResult, apply_staged, disk_version, stage_update)
from seal_installer.vault import Vault
from seal_installer.web import GuideServer, exec_restart


def _keypair():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey)
    from cryptography.hazmat.primitives import serialization

    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return key, public


def _tarball(version="9.9.9", broken=False):
    buf = io.BytesIO()
    files = {
        f"seal-installer-{version}/seal_installer/__init__.py":
            f'__version__ = "{version}"\n',
        f"seal-installer-{version}/seal_installer/page.html": "<html>new</html>",
        f"seal-installer-{version}/bin/seal": "#!/usr/bin/env python3\n",
    }
    if broken:
        files[f"seal-installer-{version}/seal_installer/bad.py"] = "def broken(:\n"
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, text in files.items():
            data = text.encode()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _manifest(key, version, tarball,
              tarball_url="https://example.com/seal-installer.tar.gz"):
    manifest = {
        "schema": 1, "sequence": 99,
        "expires_at": (datetime.now(timezone.utc)
                       + timedelta(days=30)).isoformat(),
        "installer": {
            "version": version,
            "tarball_url": tarball_url,
            "tarball_sha256": hashlib.sha256(tarball).hexdigest(),
            "tarball_size": len(tarball),
        },
        "releases": [],
    }
    return json.dumps({
        "manifest": manifest,
        "signature": base64.b64encode(
            key.sign(canonical_json(manifest))).decode(),
    }).encode()


class StageApplyTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.app = self.root / ".seal" / "app"
        (self.app / "seal_installer").mkdir(parents=True)
        (self.app / "seal_installer" / "__init__.py").write_text(
            '__version__ = "0.1.78"\n')
        (self.app / "seal_installer" / "page.html").write_text("old")
        self.key, self.public = _keypair()

    def tearDown(self):
        self.tmp.cleanup()

    def _stage(self, tarball):
        manifest = _manifest(self.key, "9.9.9", tarball)
        return stage_update(
            ("https://example.com/manifest.json",), self.public, 1,
            app_dir=self.app, bin_path=self.root / "bin" / "seal",
            current_version="0.1.78",
            fetcher=lambda url, limit, timeout:
                manifest if "manifest.json" in url else tarball)

    def test_stage_does_not_swap_until_apply(self):
        result = self._stage(_tarball())
        self.assertEqual(result.status, "staged")
        # 暂存期间运行中文件原样，签名不被打断
        self.assertEqual(disk_version(self.app), "0.1.78")
        self.assertEqual(
            (self.app / "seal_installer" / "page.html").read_text(), "old")
        applied = apply_staged(result.staged)
        self.assertEqual(applied.status, "updated")
        self.assertEqual(disk_version(self.app), "9.9.9")

    def test_rotated_release_key_prompts_rerun_install(self):
        other_key, _other_public = _keypair()
        manifest = _manifest(other_key, "9.9.9", _tarball())
        result = stage_update(
            ("https://example.com/manifest.json",), self.public, 1,
            app_dir=self.app, current_version="0.1.78",
            fetcher=lambda url, limit, timeout: manifest)
        self.assertEqual(result.status, "failed")
        self.assertIn("重新跑安装命令", result.message)
        self.assertIn("curl -fsSL", result.message)

    def test_broken_package_rejected_old_kept(self):
        result = self._stage(_tarball(broken=True))
        self.assertEqual(result.status, "failed")
        self.assertEqual(disk_version(self.app), "0.1.78")
        self.assertFalse((self.root / ".seal" / ".update-staging").exists())


class AutoUpdateLoopTest(unittest.TestCase):
    def setUp(self):
        self.servers = []

    def tearDown(self):
        for server in self.servers:
            server.stop()

    def _server(self, *, phase="idle", apply_status="updated",
                interval=0.05, initial_delay=0.01):
        applied = threading.Event()
        restarted = threading.Event()
        staged = SimpleNamespace(version="9.9.9")

        def stager():
            return UpdateResult("staged", "9.9.9", staged=staged)

        def applier(item):
            applied.set()
            return UpdateResult(apply_status, "9.9.9")

        def restart(guide):
            restarted.set()
            return False  # 模拟 exec 失败：旧进程继续服务

        server = GuideServer(
            lambda mode, cb, cancelled: {}, "install",
            log_provider=lambda: [],
            update_stager=stager, update_applier=applier,
            restart_handler=restart,
            update_initial_delay=initial_delay, update_interval=interval,
            update_busy_wait=0.02,
        )
        server.bridge._phase = phase
        server.start()
        self.servers.append(server)
        return server, applied, restarted

    def test_idle_applies_and_restarts(self):
        _server, applied, restarted = self._server()
        self.assertTrue(applied.wait(5))
        self.assertTrue(restarted.wait(5))

    def test_busy_waits_until_idle(self):
        server, applied, restarted = self._server(phase="running")
        time.sleep(0.3)
        self.assertFalse(applied.is_set())  # 签名进行中不换入不重启
        server.bridge._phase = "done"
        self.assertTrue(applied.wait(5))
        self.assertTrue(restarted.wait(5))

    def test_apply_failure_no_restart_and_can_start(self):
        server, applied, restarted = self._server(apply_status="failed")
        self.assertTrue(applied.wait(5))
        time.sleep(0.2)
        self.assertFalse(restarted.is_set())
        self.assertFalse(server._restarting)
        # 失败保留旧版且不堵新任务
        self.assertTrue(server._start_queue([("check", None, None)]))


class VersionRowTest(unittest.TestCase):
    """我的页版本行：快照带当前版本+自动更新真实状态。"""

    def setUp(self):
        self.servers = []

    def tearDown(self):
        for server in self.servers:
            server.stop()

    def _wait_update(self, server, status, timeout=5):
        deadline = time.time() + timeout
        snap = {}
        while time.time() < deadline:
            snap = server.bridge.snapshot()
            if (snap.get("installer_update") or {}).get("status") == status:
                return snap
            time.sleep(0.02)
        return snap

    def test_busy_snapshot_reports_waiting_new_version(self):
        helper = AutoUpdateLoopTest()
        helper.servers = self.servers
        server, applied, _restarted = helper._server(phase="running")
        snap = self._wait_update(server, "waiting")
        self.assertTrue(snap.get("installer_version"))
        self.assertEqual(snap["installer_update"],
                         {"status": "waiting", "version": "9.9.9",
                          "reason": "busy"})
        self.assertFalse(applied.is_set())

    def test_apply_failure_snapshot_reports_failed(self):
        helper = AutoUpdateLoopTest()
        helper.servers = self.servers
        server, applied, _restarted = helper._server(
            apply_status="failed", interval=30)
        self.assertTrue(applied.wait(5))
        snap = self._wait_update(server, "failed")
        self.assertEqual(snap["installer_update"],
                         {"status": "failed", "version": "9.9.9", "reason": ""})

    def test_no_update_snapshot_idle(self):
        server = GuideServer(lambda mode, cb, cancelled: {}, "install",
                             log_provider=lambda: [])
        self.servers.append(server)
        snap = server.bridge.snapshot()
        self.assertTrue(snap["installer_version"])
        self.assertEqual(snap["installer_update"],
                         {"status": "idle", "version": "", "reason": ""})

    def test_page_version_row_and_wording(self):
        page = (Path(__file__).resolve().parent.parent
                / "seal_installer" / "page.html").read_text(encoding="utf-8")
        self.assertIn('id="me-installer-version"', page)
        self.assertIn("安装器版本", page)
        self.assertIn("有新版 ", page)
        self.assertIn("请删后台重新进，输入 seal 更新", page)
        self.assertIn(
            "删掉 a-Shell 后台，重新打开 a-Shell，"
            "输入 seal 回车即更新打开。", page)
        self.assertIn('id="update-banner"', page)
        self.assertIn("has-update", page)
        self.assertIn("state.installer_update", page)
        # 失败带原因并给同一条手动出路；不承诺安装器内更新
        self.assertIn('id="me-version-row"', page)
        self.assertIn("更新失败，请删后台重新进，输入 seal 更新", page)
        self.assertIn("请删后台重新进，输入 seal 打开", page)
        self.assertIn('action: "retry_update"', page)
        self.assertIn("upd.reason", page)
        for promised in ("点按立即更新", "点按重试", "点按重启生效",
                         "忙完自动更新", "下载中…", "安装中…"):
            self.assertNotIn(promised, page)


class HandoffTest(unittest.TestCase):
    def test_exec_restart_env_and_argv(self):
        captured = {}

        def fake_execv(exe, argv):
            captured["exe"] = exe
            captured["argv"] = argv
            captured["env"] = dict(os.environ)
            raise OSError("exec failed")

        with mock.patch("seal_installer.web.os.execv", fake_execv):
            ok = exec_restart("install", 18765, "boot-code", "pw123")
        self.assertFalse(ok)  # exec 失败返回 False，旧进程继续
        self.assertEqual(captured["argv"][-1], "install")
        self.assertEqual(captured["env"]["SEAL_HANDOFF_BOOTSTRAP"], "boot-code")
        self.assertEqual(captured["env"]["SEAL_HANDOFF_PORT"], "18765")
        self.assertEqual(captured["env"]["SEAL_HANDOFF_PASSPHRASE"], "pw123")
        self.assertEqual(captured["env"]["SEAL_SKIP_UPDATE"], "1")
        # 失败后交接变量清掉，不残留给子进程
        self.assertNotIn("SEAL_HANDOFF_PASSPHRASE", os.environ)
        self.assertNotIn("SEAL_HANDOFF_BOOTSTRAP", os.environ)

    def test_handoff_passphrase_unlocks_without_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            Vault.create(state / "vault.json", "pw123").lock()
            os.environ["SEAL_HANDOFF_PASSPHRASE"] = "pw123"
            vault = cli._open_vault(state)
            self.assertIsNotNone(vault)
            self.assertEqual(vault.passphrase, "pw123")
            self.assertNotIn("SEAL_HANDOFF_PASSPHRASE", os.environ)
            vault.lock()

    def test_handoff_bootstrap_code_preserved(self):
        os.environ["SEAL_HANDOFF_BOOTSTRAP"] = "same-code"
        server = GuideServer(lambda mode, cb, cancelled: {}, "install",
                             log_provider=lambda: [])
        try:
            self.assertEqual(server._bootstrap_code, "same-code")
            self.assertNotIn("SEAL_HANDOFF_BOOTSTRAP", os.environ)
            # 旧页面凭旧码能换新会话
            self.assertIsNotNone(server._exchange_bootstrap("same-code"))
        finally:
            server.stop()


class WakeCheckTest(unittest.TestCase):
    """页面打开/回前台/轮询主动唤醒，不等 60 秒周期。"""

    def setUp(self):
        self.servers = []

    def tearDown(self):
        for server in self.servers:
            server.stop()

    def test_wake_interrupts_long_initial_delay(self):
        helper = AutoUpdateLoopTest()
        helper.servers = self.servers
        server, applied, restarted = helper._server(
            interval=30, initial_delay=30)
        time.sleep(0.2)
        self.assertFalse(applied.is_set())  # 还在等首查周期
        self.assertTrue(server.request_update_check(force=True))
        self.assertTrue(applied.wait(5))
        self.assertTrue(restarted.wait(5))

    def test_request_throttled(self):
        helper = AutoUpdateLoopTest()
        helper.servers = self.servers
        server, applied, _restarted = helper._server(
            interval=30, initial_delay=30)
        server._update_last_check = time.monotonic()
        # 刚查过：普通轮询与回前台都不重复刷清单
        self.assertFalse(server.request_update_check())
        self.assertFalse(server.request_update_check(force=True))
        # 6 秒前查过：回前台可立即查，普通轮询仍节流
        server._update_last_check = time.monotonic() - 6
        self.assertFalse(server.request_update_check())
        self.assertTrue(server.request_update_check(force=True))

    def test_restart_failure_keeps_checking(self):
        checks = []
        staged = SimpleNamespace(version="9.9.9")

        def stager():
            checks.append(1)
            if len(checks) == 1:
                return UpdateResult("staged", "9.9.9", staged=staged)
            return UpdateResult("current", "9.9.9")

        server = GuideServer(
            lambda mode, cb, cancelled: {}, "install",
            log_provider=lambda: [],
            update_stager=stager,
            update_applier=lambda item: UpdateResult("updated", "9.9.9"),
            restart_handler=lambda guide: False,  # exec 没成
            update_initial_delay=0.01, update_interval=0.05,
            update_busy_wait=0.02,
        )
        server.start()
        self.servers.append(server)
        deadline = time.time() + 5
        while len(checks) < 3 and time.time() < deadline:
            time.sleep(0.02)
        # exec 失败后循环没死，后续版本仍能被查到
        self.assertGreaterEqual(len(checks), 3)
        self.assertFalse(server._restarting)

    def test_page_poll_wakes_update_check(self):
        page = (Path(__file__).resolve().parent.parent
                / "seal_installer" / "page.html").read_text(encoding="utf-8")
        self.assertIn('"/api/state" + (force ? "?wake=1" : "")', page)


class ManifestCacheBustTest(unittest.TestCase):
    def test_manifest_fetch_busts_cdn_cache(self):
        seen = []
        key, public = _keypair()
        tarball = _tarball()
        manifest = _manifest(key, "9.9.9", tarball)

        def fetcher(url, limit, timeout):
            seen.append(url)
            return manifest if "manifest.json" in url else tarball

        with tempfile.TemporaryDirectory() as tmp:
            app = Path(tmp) / ".seal" / "app"
            (app / "seal_installer").mkdir(parents=True)
            (app / "seal_installer" / "__init__.py").write_text(
                '__version__ = "0.1.79"\n')
            result = stage_update(
                ("https://example.com/manifest.json",), public, 1,
                app_dir=app, current_version="0.1.79", fetcher=fetcher)
        self.assertEqual(result.status, "staged")
        # Pages 给 manifest.json 带 10 分钟 CDN 缓存，必须绕开
        self.assertIn("manifest.json?_=", seen[0])

    def test_disk_newer_than_process_not_restaged(self):
        # exec 重启失败：磁盘 9.9.9、进程旧版，清单还是 9.9.9
        # 时按磁盘版判「已是最新」，不重复下载换入。
        key, public = _keypair()
        tarball = _tarball()
        manifest = _manifest(key, "9.9.9", tarball)
        with tempfile.TemporaryDirectory() as tmp:
            app = Path(tmp) / ".seal" / "app"
            (app / "seal_installer").mkdir(parents=True)
            (app / "seal_installer" / "__init__.py").write_text(
                '__version__ = "9.9.9"\n')
            result = stage_update(
                ("https://example.com/manifest.json",), public, 1,
                app_dir=app,
                fetcher=lambda url, limit, timeout:
                    manifest if "manifest.json" in url else tarball)
        self.assertEqual(result.status, "current")
        self.assertEqual(result.version, "9.9.9")


class DownloadRetryTest(unittest.TestCase):
    """真机下载被掐：重试+镜像兜底，失败带版本号和原因。"""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.app = self.root / ".seal" / "app"
        (self.app / "seal_installer").mkdir(parents=True)
        (self.app / "seal_installer" / "__init__.py").write_text(
            '__version__ = "0.2.0"\n')
        (self.app / "seal_installer" / "page.html").write_text("old")
        self.key, self.public = _keypair()
        # 换线路不再睡觉重试，测试不用 mock 间隔

    def tearDown(self):
        self.tmp.cleanup()

    def _stage(self, fetcher, tarball):
        manifest = _manifest(
            self.key, "9.9.9", tarball,
            tarball_url="https://github.com/x/y/releases/download/"
                        "v9.9.9/seal-installer.tar.gz")
        return stage_update(
            ("https://example.com/seal-installer/manifest.json",),
            self.public, 1, app_dir=self.app,
            bin_path=self.root / "bin" / "seal",
            current_version="0.2.0",
            fetcher=lambda url, limit, timeout:
                manifest if "manifest.json" in url
                else fetcher(url))

    def test_network_failure_retried_then_succeeds(self):
        tarball = _tarball()
        calls = []

        def fetcher(url):
            calls.append(url)
            if len(calls) < 3:
                raise ConnectionResetError("reset by peer")
            return tarball

        result = self._stage(fetcher, tarball)
        self.assertEqual(result.status, "staged")
        self.assertGreaterEqual(len(calls), 3)

    def test_mirror_fallback_when_github_blocked(self):
        tarball = _tarball()
        seen = []

        def fetcher(url):
            seen.append(url)
            if "github.com" in url:
                raise TimeoutError("timed out")
            if url.endswith(".b64"):
                # Pages 文本镜像：base64 编码的同一份 tarball
                return base64.encodebytes(tarball)
            return tarball

        result = self._stage(fetcher, tarball)
        self.assertEqual(result.status, "staged")
        self.assertTrue(any(u.endswith(
            "example.com/seal-installer/seal-installer.tar.gz.b64")
            for u in seen))

    def test_failure_carries_new_version_and_reason(self):
        tarball = _tarball()

        def fetcher(url):
            raise TimeoutError("timed out")

        result = self._stage(fetcher, tarball)
        self.assertEqual(result.status, "failed")
        # 版本行显示失败原因，并提示删后台输入 seal 更新
        self.assertEqual(result.version, "9.9.9")
        self.assertIn("超时", result.reason)
        self.assertIn("9.9.9", result.message)
        self.assertEqual(disk_version(self.app), "0.2.0")

    def test_failure_reason_wording(self):
        import urllib.error

        from seal_installer.selfupdate import failure_reason

        self.assertIn("HTTP 403", failure_reason(
            urllib.error.HTTPError("https://x", 403, "no", {}, None)))
        self.assertIn("超时", failure_reason(TimeoutError()))
        self.assertIn("空间", failure_reason(
            OSError(28, "No space left on device")))
        self.assertIn("校验", failure_reason(
            ValueError("安装包校验失败（SHA-256 不一致）")))


class ManualRetryTest(unittest.TestCase):
    def setUp(self):
        self.servers = []

    def tearDown(self):
        for server in self.servers:
            server.stop()

    def test_failed_snapshot_reason_and_tap_retries_immediately(self):
        calls = []

        def stager():
            calls.append(1)
            return UpdateResult(
                "failed", "9.9.9", "更新失败", reason="下载超时，网络不稳")

        server = GuideServer(
            lambda mode, cb, cancelled: {}, "install",
            log_provider=lambda: [], update_stager=stager,
            update_applier=lambda item: UpdateResult("updated", "9.9.9"),
            restart_handler=lambda guide: False,
            update_initial_delay=0.01, update_interval=30,
            update_busy_wait=0.02)
        server.start()
        self.servers.append(server)
        helper = VersionRowTest()
        snap = helper._wait_update(server, "failed")
        self.assertEqual(snap["installer_update"], {
            "status": "failed", "version": "9.9.9",
            "reason": "下载超时，网络不稳"})
        # 刚查过也在节流窗内：点按必须立即重试，不等 30 秒周期
        before = len(calls)
        status, data = server.handle_action({"action": "retry_update"})
        self.assertEqual(status, 200)
        deadline = time.time() + 5
        while len(calls) <= before and time.time() < deadline:
            time.sleep(0.02)
        self.assertGreater(len(calls), before)

    def test_restart_needed_state_and_tap_gives_manual_path(self):
        staged = SimpleNamespace(version="9.9.9")
        checks = []
        restarts = []

        def stager():
            checks.append(1)
            if len(checks) == 1:
                return UpdateResult("staged", "9.9.9", staged=staged)
            return UpdateResult("current", "9.9.9")

        def restart(guide):
            restarts.append(1)
            return False  # a-Shell exec 不可用

        server = GuideServer(
            lambda mode, cb, cancelled: {}, "install",
            log_provider=lambda: [], update_stager=stager,
            update_applier=lambda item: UpdateResult("updated", "9.9.9"),
            restart_handler=restart,
            update_initial_delay=0.01, update_interval=0.05,
            update_busy_wait=0.02)
        # 磁盘已是 9.9.9、进程还是旧版：restart_needed 不被
        # 下一轮「已是最新」冲掉
        with mock.patch("seal_installer.web._disk_version",
                        return_value="9.9.9"):
            server.start()
            self.servers.append(server)
            helper = VersionRowTest()
            snap = helper._wait_update(server, "restart_needed")
            self.assertEqual(snap["installer_update"]["version"], "9.9.9")
            self.assertIn("请删后台重新进，输入 seal 打开",
                          snap["installer_update"]["reason"])
            time.sleep(0.3)  # 多轮检查后仍在
            snap = server.bridge.snapshot()
            self.assertEqual(
                snap["installer_update"]["status"], "restart_needed")
            before = len(restarts)
            status, data = server.handle_action(
                {"action": "retry_update"})
            self.assertGreater(len(restarts), before)  # 点按再试 exec
            self.assertEqual(status, 500)
            self.assertIn("输入 seal 回车即更新打开", data["error"])


class UpdatePromptTest(unittest.TestCase):
    """有新版就提示手动更新；后台状态/忙时/暂存逻辑保留。"""

    def setUp(self):
        self.servers = []

    def tearDown(self):
        for server in self.servers:
            server.stop()

    def test_stage_progress_reports_available_then_downloading(self):
        helper = StageApplyTest()
        helper.setUp()
        try:
            seen = []
            tarball = _tarball()
            manifest = _manifest(helper.key, "9.9.9", tarball)
            result = stage_update(
                ("https://example.com/manifest.json",), helper.public, 1,
                app_dir=helper.app,
                bin_path=helper.root / "bin" / "seal",
                current_version="0.1.78",
                fetcher=lambda url, limit, timeout:
                    manifest if "manifest.json" in url else tarball,
                on_progress=lambda status, version:
                    seen.append((status, version)))
            self.assertEqual(result.status, "staged")
            self.assertEqual(seen, [("available", "9.9.9"),
                                    ("downloading", "9.9.9")])
        finally:
            helper.tearDown()

    def test_snapshot_passes_available_and_downloading(self):
        server = GuideServer(lambda mode, cb, cancelled: {}, "install",
                             log_provider=lambda: [])
        self.servers.append(server)
        for status in ("available", "downloading"):
            server._update_progress(status, "9.9.9")
            snap = server.bridge.snapshot()
            self.assertEqual(snap["installer_update"], {
                "status": status, "version": "9.9.9", "reason": ""})

    def test_tap_while_busy_queues_auto_update(self):
        helper = AutoUpdateLoopTest()
        helper.servers = self.servers
        server, applied, _restarted = helper._server(phase="running")
        snap = VersionRowTest()._wait_update(server, "waiting")
        self.assertEqual(snap["installer_update"]["reason"], "busy")
        status, data = server.handle_action({"action": "retry_update"})
        self.assertEqual(status, 200)
        self.assertEqual(data["message"],
                         "请删后台重新进，输入 seal 更新")
        self.assertFalse(applied.is_set())  # 签名进行中不打断
        server.bridge._phase = "done"
        self.assertTrue(applied.wait(5))  # 忙完自动换入

    def test_tap_staged_idle_applies_immediately(self):
        applied = threading.Event()
        staged = SimpleNamespace(version="9.9.9")

        def applier(item):
            applied.set()
            return UpdateResult("updated", "9.9.9")

        server = GuideServer(
            lambda mode, cb, cancelled: {}, "install",
            log_provider=lambda: [],
            update_stager=lambda: UpdateResult(
                "staged", "9.9.9", staged=staged),
            update_applier=applier,
            restart_handler=lambda guide: False,
            update_initial_delay=0.01, update_interval=30,
            update_busy_wait=30)  # 不点按要等 30 秒复查
        server.bridge._phase = "running"
        server.start()
        self.servers.append(server)
        VersionRowTest()._wait_update(server, "waiting")
        server.bridge._phase = "done"
        status, data = server.handle_action({"action": "retry_update"})
        self.assertEqual(status, 200)
        self.assertTrue(applied.wait(5))  # 点按唤醒，立即换入


if __name__ == "__main__":
    unittest.main()

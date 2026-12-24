"""seal 启动路径：每步有输出、更新总超时、失败有出路。

真机反馈：删 a-Shell 后台重开输入 seal 没反应，必须跑安装行。
根因是启动先静默自更新（下载重试链可挂十几分钟零输出），
页面打开成功终端也不打印。这里锁住逐步提示与总预算。
"""
import base64
import hashlib
import io
import json
import socket
import tarfile
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from seal_installer import cli, web
from seal_installer.release import canonical_json
from seal_installer.selfupdate import UpdateResult, check_and_update


def _keypair():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
    )

    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return key, public


def _tarball(version="9.9.9"):
    buf = io.BytesIO()
    files = {
        f"seal-installer-{version}/seal_installer/__init__.py":
            f'__version__ = "{version}"\n',
        f"seal-installer-{version}/seal_installer/page.html": "<html/>",
        f"seal-installer-{version}/bin/seal": "#!/usr/bin/env python3\n",
    }
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, text in files.items():
            data = text.encode()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _manifest(key, version, tarball):
    manifest = {
        "schema": 1, "sequence": 99,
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
    return json.dumps({
        "manifest": manifest,
        "signature": base64.b64encode(
            key.sign(canonical_json(manifest))).decode(),
    }).encode()


class StartupUpdateBudgetTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.app = self.root / ".seal" / "app"
        (self.app / "seal_installer").mkdir(parents=True)
        (self.app / "seal_installer" / "__init__.py").write_text(
            '__version__ = "0.2.12"\n')
        (self.app / "seal_installer" / "page.html").write_text("old")
        self.key, self.public = _keypair()
        self.tarball = _tarball()
        self.manifest = _manifest(self.key, "9.9.9", self.tarball)

    def tearDown(self):
        self.tmp.cleanup()

    def _run(self, fetcher, total_timeout):
        return check_and_update(
            ("https://example.com/manifest.json",), self.public, 1,
            app_dir=self.app, bin_path=self.root / "bin" / "seal",
            current_version="0.2.12", fetcher=fetcher,
            total_timeout=total_timeout)

    def test_manifest_slow_times_out_unavailable_with_reason(self):
        def fetch(url, limit, timeout):
            time.sleep(0.05)
            return self.manifest

        result = self._run(fetch, total_timeout=0.01)
        self.assertEqual(result.status, "unavailable")
        self.assertIn("检查更新超时", result.message)
        self.assertIn("检查更新超时", result.reason)

    def test_download_truncated_slow_times_out_failed_old_kept(self):
        calls = []

        def fetch(url, limit, timeout):
            calls.append(url)
            if "manifest.json" in url:
                return self.manifest
            time.sleep(0.05)  # 模拟下载被掐/滴水
            return self.tarball[:10]

        result = self._run(fetch, total_timeout=0.01)
        self.assertEqual(result.status, "failed")
        self.assertIn("超时", result.message)
        self.assertIn("用当前版打开", result.message)
        # 总预算到了就停，不再把主地址/镜像重试链走完
        self.assertLessEqual(len(calls), 2)
        self.assertIn(
            '"0.2.12"',
            (self.app / "seal_installer" / "__init__.py").read_text())


class CliStartupOutputTest(unittest.TestCase):
    def _capture(self, fn):
        out = io.StringIO()
        with redirect_stdout(out):
            value = fn()
        return value, out.getvalue()

    def test_self_update_prints_check_failure_and_install_line(self):
        seen = {}

        def fake_check(*args, **kwargs):
            seen.update(kwargs)
            kwargs["on_progress"]("available", "9.9.9")
            kwargs["on_progress"]("downloading", "9.9.9")
            kwargs["on_progress"]("percent:42", "9.9.9")
            kwargs["on_progress"]("retry", "9.9.9")
            kwargs["on_progress"]("percent:100", "9.9.9")
            return UpdateResult(
                "failed", "9.9.9",
                "更新到 9.9.9 失败（下载超时，网络不稳），用当前版打开。",
                reason="下载超时，网络不稳")

        with mock.patch.dict("os.environ", {}, clear=False), \
                mock.patch("seal_installer.selfupdate.check_and_update",
                           fake_check):
            import os
            os.environ.pop("SEAL_SKIP_UPDATE", None)
            value, text = self._capture(cli._self_update)
        self.assertFalse(value)
        self.assertEqual(seen.get("total_timeout"),
                         cli._STARTUP_UPDATE_TIMEOUT)
        self.assertIn("正在检查更新", text)
        self.assertIn("发现新版 9.9.9", text)
        self.assertIn("正在下载更新 9.9.9", text)
        self.assertIn("下载进度 [", text)
        self.assertIn("42%", text)
        self.assertIn("换一条重试", text)
        self.assertIn("100%", text)
        # 300 秒兜底 + 停滞判定，不是 60 秒硬杀
        self.assertEqual(cli._STARTUP_UPDATE_TIMEOUT, 300.0)
        self.assertIn("下载超时", text)
        self.assertIn("用当前版打开", text)
        self.assertIn("install.sh | sh", text)

    def test_self_update_new_version_prints_download_and_updated(self):
        def fake_check(*args, **kwargs):
            kwargs["on_progress"]("available", "9.9.9")
            kwargs["on_progress"]("downloading", "9.9.9")
            return UpdateResult("updated", "9.9.9", "已更新到 9.9.9。")

        with mock.patch("seal_installer.selfupdate.check_and_update",
                        fake_check):
            import os
            os.environ.pop("SEAL_SKIP_UPDATE", None)
            value, text = self._capture(cli._self_update)
        self.assertTrue(value)
        self.assertIn("正在下载更新 9.9.9", text)
        self.assertIn("已更新到 9.9.9", text)

    def test_version_command_never_downloads(self):
        with mock.patch.object(
                cli, "_self_update",
                side_effect=AssertionError("version 不许查更新")):
            value, text = self._capture(lambda: cli.main(["version"]))
        self.assertEqual(value, 0)
        self.assertIn("seal installer", text)

    def test_self_update_current_prints_latest(self):
        with mock.patch("seal_installer.selfupdate.check_and_update",
                        lambda *a, **k: UpdateResult("current", "0.2.12")):
            import os
            os.environ.pop("SEAL_SKIP_UPDATE", None)
            value, text = self._capture(cli._self_update)
        self.assertFalse(value)
        self.assertIn("正在检查更新", text)
        self.assertIn("已是最新版", text)

    def test_self_update_exception_never_silent(self):
        def boom(*args, **kwargs):
            raise RuntimeError("network exploded")

        with mock.patch("seal_installer.selfupdate.check_and_update", boom):
            import os
            os.environ.pop("SEAL_SKIP_UPDATE", None)
            value, text = self._capture(cli._self_update)
        self.assertFalse(value)
        self.assertIn("检查更新失败", text)
        self.assertIn("install.sh | sh", text)

    def test_restart_exec_failure_prints_way_out(self):
        with mock.patch.object(cli.os, "execv",
                               side_effect=OSError("exec denied")):
            value, text = self._capture(cli._restart_after_update)
        self.assertFalse(value)
        self.assertIn("正在以新版重新打开", text)
        self.assertIn("重启失败", text)
        self.assertIn("删掉 a-Shell 后台", text)
        self.assertIn("install.sh | sh", text)

    def test_main_exception_prints_install_line(self):
        with mock.patch.object(cli, "ensure_command_aliases", lambda: None), \
                mock.patch.object(cli, "_cmd_open",
                                  side_effect=RuntimeError("broken package")):
            value, text = self._capture(lambda: cli.main([]))
        self.assertEqual(value, 1)
        self.assertIn("启动失败", text)
        self.assertIn("install.sh | sh", text)

    def test_run_installer_vault_cancel_prints_way_out(self):
        config = SimpleNamespace(state_dir=Path("/tmp"))
        with mock.patch.object(cli, "_installer_config", lambda: config), \
                mock.patch.object(cli, "_open_vault", lambda state: None):
            value, text = self._capture(lambda: cli._run_installer("install"))
        self.assertEqual(value, 2)
        self.assertIn("正在解锁保险库", text)
        self.assertIn("页面未打开", text)
        self.assertIn("install.sh | sh", text)


class ServeStartupOutputTest(unittest.TestCase):
    def _capture(self, fn):
        out = io.StringIO()
        with redirect_stdout(out):
            value = fn()
        return value, out.getvalue()

    def test_port_occupied_falls_back_and_says_so(self):
        blocker = socket.socket()
        blocker.bind(("127.0.0.1", 0))
        blocker.listen(1)
        port = blocker.getsockname()[1]
        opened = []
        try:
            with mock.patch.object(web.GuideServer, "wait",
                                   lambda self, timeout=None: True):
                value, text = self._capture(lambda: web.serve(
                    lambda mode, cb, cancelled: {}, "install",
                    opener=lambda url: opened.append(url) or True,
                    port=port))
        finally:
            blocker.close()
        self.assertEqual(value, 0)
        self.assertTrue(opened)
        self.assertIn("正在启动页面服务", text)
        self.assertIn(f"端口 {port} 被旧进程占用", text)
        self.assertIn("已换端口", text)
        self.assertIn("正在打开浏览器页面", text)
        self.assertIn("页面已打开", text)

    def test_opener_failure_prints_manual_url(self):
        with mock.patch.object(web.GuideServer, "wait",
                               lambda self, timeout=None: True):
            value, text = self._capture(lambda: web.serve(
                lambda mode, cb, cancelled: {}, "install",
                opener=lambda url: False, port=0))
        self.assertEqual(value, 0)
        self.assertIn("浏览器没自动打开", text)
        self.assertIn("http://127.0.0.1:", text)

    def test_bind_failure_prints_reason_and_install_line(self):
        with mock.patch.object(web.GuideServer, "start",
                               side_effect=OSError("address in use")):
            value, text = self._capture(lambda: web.serve(
                lambda mode, cb, cancelled: {}, "install",
                opener=lambda url: True, port=18765))
        self.assertEqual(value, 1)
        self.assertIn("页面服务启动失败", text)
        self.assertIn("address in use", text)
        self.assertIn("install.sh | sh", text)


if __name__ == "__main__":
    unittest.main()

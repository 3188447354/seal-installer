"""独立入口测试：pair/login/check 模式、配对文件导入导出、iOS 版本门槛。"""

from __future__ import annotations

import base64
import http.client
import json
import plistlib
import tempfile
import threading
import time
import unittest
from pathlib import Path
from urllib.parse import urlsplit

from seal_installer import secret_store
from seal_installer.manifest import load_manifest, select_release
from seal_installer import orchestration
from seal_installer.orchestration import (
    MAX_PAIRING_FILE_BYTES,
    Callbacks,
    Context,
    Installer,
    InstallerConfig,
    StepError,
    VendorCore,
    darwin_to_ios_major,
    new_pairing_supported,
    pairing_route,
    parse_pairing_file,
)
from seal_installer.vendor.baristore.pairing import identity
from seal_installer.web import GuideServer
from tests.test_orchestration import FakeCore, FakeVault, make_installer


def pairing_bytes() -> bytes:
    host = identity.HostIdentity.generate()
    peer = identity.Peer("00008110-001234567890ABCD", "peer-id", "iPhone", "iPhone15,2")
    return identity.PairingRecord(host, peer).to_xml()


class ModeStepsTest(unittest.TestCase):
    def test_pair_login_check_step_subsets(self):
        for mode, expected in (
            ("pair", ["pair"]),
            ("login", ["login"]),
            ("check", ["doctor"]),
        ):
            with tempfile.TemporaryDirectory() as tmp:
                core, events = FakeCore(), []
                result = make_installer(tmp, core, events).run(mode)
                self.assertEqual(core.calls, expected, mode)
                self.assertEqual(result.mode, mode)

    def test_options_reach_context_and_secrets_cleared(self):
        seen = {}

        class Core(FakeCore):
            def login(self, ctx):
                seen["force_login"] = ctx.force_login
                seen["email"] = ctx.preset_email
                seen["password"] = ctx.preset_password
                super().login(ctx)

        with tempfile.TemporaryDirectory() as tmp:
            options = {
                "force_login": True,
                "email": "user@example.com",
                "password": "hunter2-secret",
            }
            make_installer(tmp, Core(), []).run("login", options=options)
            self.assertTrue(seen["force_login"])
            self.assertEqual(seen["email"], "user@example.com")
            self.assertEqual(seen["password"], "hunter2-secret")
            self.assertIsNone(options["password"])


class VersionGateTest(unittest.TestCase):
    def test_new_pairing_needs_27(self):
        self.assertFalse(new_pairing_supported("17.4"))
        self.assertFalse(new_pairing_supported("26.9"))
        self.assertTrue(new_pairing_supported("27.0"))
        self.assertTrue(new_pairing_supported("27.2"))
        # 版本读不到不误挡
        self.assertTrue(new_pairing_supported(""))
        self.assertTrue(new_pairing_supported("unknown"))

    def test_manifest_default_min_ios_is_174(self):
        text = json.dumps({
            "schema": 1,
            "releases": [{
                "version": "1.1.6", "build": 1, "size": 10,
                "sha256": "a" * 64,
                "urls": ["https://example.com/Seal.ipa"],
            }],
        })
        releases = load_manifest(text)
        self.assertEqual(releases[0].min_ios, "17.4")
        self.assertEqual(select_release(releases, "17.4").version, "1.1.6")
        # 版本读不到不挡下载
        self.assertEqual(select_release(releases, "").version, "1.1.6")


class PairingRouteTest(unittest.TestCase):
    def test_darwin_mapping(self):
        self.assertEqual(darwin_to_ios_major(23), 17)
        self.assertEqual(darwin_to_ios_major(24), 18)
        self.assertEqual(darwin_to_ios_major(25), 26)
        self.assertEqual(darwin_to_ios_major(26), 27)

    def test_route_by_version(self):
        self.assertEqual(pairing_route("27.2"), "broadcast")
        self.assertEqual(pairing_route("17.4"), "import")
        self.assertEqual(pairing_route("26.0"), "import")
        self.assertEqual(pairing_route(""), "both")
        self.assertEqual(pairing_route("unknown"), "both")

    def test_low_version_new_pairing_guides_to_import(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = Context(
                config=InstallerConfig(
                    state_dir=Path(tmp), offline_doctor=True,
                    ios_version="17.4",
                ),
                callbacks=Callbacks(),
                vault=FakeVault(),
                mode="install",
            )
            from seal_installer.vendor.baristore.device import session as sm

            original = sm.route
            sm.route = lambda: None
            try:
                with self.assertRaisesRegex(StepError, "导入配对文件"):
                    VendorCore().pair(ctx)
            finally:
                sm.route = original


class PairStepVerifyFirstTest(unittest.TestCase):
    """自动配对步先验证、主动重新配对真广播，两条路分开。

    回归一：安装/续签内部 pair 步已配对还广播等系统配对。
    回归二：0.1.54 把主动点「重新配对」也改成先验证，验证通
    直接 done，重新配对按钮等于没用。force_pair 只由重新配对
    入口（及它的重试）发 true。
    """

    def _run_pair(self, tmp, vault, open_session, force=False,
                  forbid_broadcast=False, flow_error=None,
                  callbacks=None, mode="pair"):
        from seal_installer.vendor.baristore.device import session as sm
        from seal_installer.vendor.baristore.pairing import flow

        broadcasts = []

        def fake_flow_run(on_event, cancelled):
            if forbid_broadcast:
                raise AssertionError("不该广播等配对")
            broadcasts.append(True)
            if flow_error is not None:
                raise flow_error
            return identity.PairingRecord.from_bytes(pairing_bytes())

        class Core(VendorCore):
            def _open_session(self, ctx, record):
                open_session(ctx, record)

        ctx = Context(
            config=InstallerConfig(
                state_dir=Path(tmp), offline_doctor=True,
                ios_version="27.0",
            ),
            callbacks=callbacks or Callbacks(),
            vault=vault,
            mode=mode,
            force_pair=force,
        )
        original_route, original_run = sm.route, flow.run
        sm.route = lambda: None
        flow.run = fake_flow_run
        try:
            Core().pair(ctx)
        finally:
            sm.route, flow.run = original_route, original_run
        return ctx, broadcasts

    def test_paired_and_verified_never_broadcasts(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = FakeVault()
            vault.set(secret_store.PAIRING_RECORD, pairing_bytes())
            ctx, broadcasts = self._run_pair(
                tmp, vault, lambda ctx, record: None)
            self.assertEqual(broadcasts, [])
            self.assertIsNotNone(ctx.pairing_record)

    def test_explicit_repair_broadcasts_even_when_old_verifies(self):
        # 主动点重新配对：旧配对明明能验证通也必须真广播，
        # 成功后新记录替换旧记录；验证只验新记录一次。
        with tempfile.TemporaryDirectory() as tmp:
            vault = FakeVault()
            old = pairing_bytes()
            vault.set(secret_store.PAIRING_RECORD, old)
            attempts = []
            ctx, broadcasts = self._run_pair(
                tmp, vault,
                lambda ctx, record: attempts.append(True),
                force=True)
            self.assertEqual(broadcasts, [True])
            self.assertEqual(len(attempts), 1)
            self.assertNotEqual(
                vault.get(secret_store.PAIRING_RECORD), old)
            self.assertIsNotNone(ctx.pairing_record)

    def test_explicit_repair_failure_keeps_old_record(self):
        # 重新配对广播失败/取消：旧配对原样保留，不两头落空。
        from seal_installer.vendor.baristore.pairing import flow

        with tempfile.TemporaryDirectory() as tmp:
            vault = FakeVault()
            old = pairing_bytes()
            vault.set(secret_store.PAIRING_RECORD, old)
            with self.assertRaises(StepError):
                self._run_pair(
                    tmp, vault, lambda ctx, record: None,
                    force=True,
                    flow_error=flow.Failed("timeout"))
            self.assertEqual(
                vault.get(secret_store.PAIRING_RECORD), old)

    def test_stale_record_broadcasts_after_verify_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = FakeVault()
            vault.set(secret_store.PAIRING_RECORD, pairing_bytes())
            attempts = []

            def open_session(ctx, record):
                attempts.append(True)
                if len(attempts) == 1:
                    raise StepError("pair", "设备不认这个配对")

            ctx, broadcasts = self._run_pair(
                tmp, vault, open_session,
                callbacks=Callbacks(ask_confirm=lambda t, m: True))
            self.assertEqual(broadcasts, [True])
            self.assertEqual(len(attempts), 2)
            self.assertIsNotNone(ctx.pairing_record)

    def test_generic_verify_failure_never_broadcasts(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = FakeVault()
            vault.set(secret_store.PAIRING_RECORD, pairing_bytes())

            def open_session(ctx, record):
                raise StepError("pair", "连接设备失败：boom")

            with self.assertRaisesRegex(StepError, "连接设备失败"):
                self._run_pair(tmp, vault, open_session,
                               forbid_broadcast=True)

    def test_no_record_broadcasts(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx, broadcasts = self._run_pair(
                tmp, FakeVault(), lambda ctx, record: None, force=False)
            self.assertEqual(broadcasts, [True])
            self.assertIsNotNone(ctx.pairing_record)

    def test_refresh_rejected_record_only_prompts_never_repairs(self):
        # 配对成功一次后续签永远不再要求配对：记录被设备明确
        # 拒绝也只提示去设备页重新配对，不弹窗问、不广播、
        # 不删记录（取消钮曾被提问卡堵死 10 分钟）。
        with tempfile.TemporaryDirectory() as tmp:
            vault = FakeVault()
            old = pairing_bytes()
            vault.set(secret_store.PAIRING_RECORD, old)

            def open_session(ctx, record):
                raise StepError("pair", "设备不认这个配对")

            def ask(t, m):
                raise AssertionError("续签不许弹重新配对提问")

            with self.assertRaisesRegex(StepError, "重新配对"):
                self._run_pair(
                    tmp, vault, open_session, mode="refresh",
                    forbid_broadcast=True,
                    callbacks=Callbacks(ask_confirm=ask))
            self.assertEqual(
                vault.get(secret_store.PAIRING_RECORD), old)

    def test_refresh_without_record_only_prompts(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(StepError, "先.*配对"):
                self._run_pair(
                    tmp, FakeVault(), lambda ctx, record: None,
                    mode="refresh", forbid_broadcast=True)

    def test_refresh_unreadable_record_only_prompts(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = FakeVault()
            vault.set(secret_store.PAIRING_RECORD, b"garbage")
            with self.assertRaisesRegex(StepError, "重新配对|导入"):
                self._run_pair(
                    tmp, vault, lambda ctx, record: None,
                    mode="refresh", forbid_broadcast=True)
            self.assertEqual(
                vault.get(secret_store.PAIRING_RECORD), b"garbage")

    def test_cancel_during_session_open_stops_at_once(self):
        # 找配对服务端口/握手最长几分钟：取消必须立刻生效，
        # 不能等搜索跑完（取消按钮点了没反应的根因）。
        from seal_installer.orchestration import CancelledError
        from seal_installer.vendor.baristore.device import session as sm
        from seal_installer.vendor.baristore.pairing import identity as ident

        with tempfile.TemporaryDirectory() as tmp:
            ctx = Context(
                config=InstallerConfig(state_dir=Path(tmp)),
                callbacks=Callbacks(), vault=FakeVault(),
                mode="refresh")
            record = ident.PairingRecord.from_bytes(pairing_bytes())
            original = sm.open_session
            sm.open_session = lambda record, progress=None: time.sleep(30)
            try:
                threading.Timer(0.2, ctx.cancelled.set).start()
                started = time.monotonic()
                with self.assertRaises(CancelledError):
                    VendorCore()._open_session(ctx, record)
                self.assertLess(time.monotonic() - started, 3)
            finally:
                sm.open_session = original

    def test_page_cancel_uses_server_running_state(self):
        page = (Path(__file__).parent.parent
                / "seal_installer" / "page.html").read_text(
                    encoding="utf-8")
        self.assertIn('lastState.phase === "running"', page)
        self.assertIn("正在取消…", page)


class PairingFileTest(unittest.TestCase):
    def test_valid_remote_pairing_file(self):
        normalized = parse_pairing_file(pairing_bytes())
        record = identity.PairingRecord.from_bytes(normalized)
        self.assertIsNotNone(record)
        # 二进制 plist 同样接受
        binary = plistlib.dumps(
            plistlib.loads(pairing_bytes()), fmt=plistlib.FMT_BINARY
        )
        self.assertIsNotNone(
            identity.PairingRecord.from_bytes(parse_pairing_file(binary))
        )
        # 只有 RemotePairing 四键（Seal 导出形态）也接受
        host = identity.HostIdentity.generate()
        remote_only = identity.remote_only_xml(host)
        self.assertIsNotNone(
            identity.PairingRecord.from_bytes(parse_pairing_file(remote_only))
        )

    def test_bad_files_rejected(self):
        for bad in (b"", b"not a plist", plistlib.dumps({"a": 1})):
            with self.assertRaises(ValueError):
                parse_pairing_file(bad)
        # 旧式 lockdown 配对文件明确拒绝
        lockdown = plistlib.dumps({
            "HostID": "x", "HostPrivateKey": b"k" * 100,
            "SystemBUID": "y",
        })
        with self.assertRaisesRegex(ValueError, "旧式"):
            parse_pairing_file(lockdown)
        # 公私钥对不上
        data = plistlib.loads(pairing_bytes())
        data["public_key"] = b"\x00" * 32
        with self.assertRaises(ValueError):
            parse_pairing_file(plistlib.dumps(data))
        # 超上限仍拒（防滥用边界保留）
        with self.assertRaisesRegex(ValueError, "16 MB"):
            parse_pairing_file(b"x" * (MAX_PAIRING_FILE_BYTES + 1))
        # 深嵌套/套娃不崩，判格式不对
        with self.assertRaises(ValueError):
            parse_pairing_file(b"[" * 100000)
        # 巨型假私钥不解码放大
        data = plistlib.loads(pairing_bytes())
        data["private_key"] = "A" * (2 * 1024 * 1024)
        with self.assertRaisesRegex(ValueError, "private_key"):
            parse_pairing_file(plistlib.dumps(data))

    def test_all_pairing_file_shapes(self):
        """iLoader 合并/SideStore/Seal/JSON/base64/hex/64 字节私钥全收。"""
        host = identity.HostIdentity.generate()
        base = host.base_dict()
        shapes = {
            # iLoader 导出：lockdown + RemotePairing 合并一份 plist
            "iloader_merged": plistlib.dumps({
                **base, "HostID": "H", "HostPrivateKey": b"k" * 100,
                "SystemBUID": "S", "EscrowBag": b"e" * 50,
                "UDID": "00008110-001234567890ABCD",
            }),
            # SideStore/StikDebug rp_pairing_file：二进制 plist 四键
            "binary_four_keys": plistlib.dumps(base, fmt=plistlib.FMT_BINARY),
            # Seal 导出：无 alt_irk
            "no_alt_irk": plistlib.dumps(
                {k: v for k, v in base.items() if k != "alt_irk"}),
            # alt_irk 空/长度不对：丢弃不拒整份
            "bad_alt_irk": plistlib.dumps({**base, "alt_irk": b""}),
            # 缺 public_key：由私钥推出
            "no_public": plistlib.dumps(
                {k: v for k, v in base.items() if k != "public_key"}),
            # 私钥 64 字节（种子+公钥）
            "private_64": plistlib.dumps({
                **base, "private_key": host.seed + host.public_key()}),
            # JSON 形态，密钥 base64 字符串
            "json_base64": json.dumps({
                "identifier": host.identifier,
                "public_key": base64.b64encode(
                    host.public_key()).decode(),
                "private_key": base64.b64encode(host.seed).decode(),
                "alt_irk": base64.b64encode(host.alt_irk).decode(),
            }).encode(),
            # hex 字符串密钥 + camelCase 键名
            "hex_camel": json.dumps({
                "identifier": host.identifier,
                "publicKey": host.public_key().hex(),
                "privateKey": host.seed.hex(),
                "altIRK": host.alt_irk.hex(),
            }).encode(),
            # 整份 base64 文本
            "whole_base64": base64.b64encode(plistlib.dumps(base)),
            # 一层嵌套
            "nested": plistlib.dumps({"pairing": base}),
        }
        for name, blob in shapes.items():
            with self.subTest(shape=name):
                record = identity.PairingRecord.from_bytes(
                    parse_pairing_file(blob))
                self.assertIsNotNone(record, name)
                self.assertEqual(record.host.identifier, host.identifier)
                self.assertEqual(record.host.seed, host.seed)
                self.assertEqual(record.host.public_key(),
                                 host.public_key())
        # 导出形态导回：remote_only 四键
        exported = identity.remote_only_xml(host)
        self.assertIsNotNone(identity.PairingRecord.from_bytes(
            parse_pairing_file(exported)))

    def test_large_merged_pairing_file_over_1mb(self):
        """合并配对文件超过 1 MB 也能导入（MJ 真机报障）。"""
        host = identity.HostIdentity.generate()
        merged = {
            **host.base_dict(), "HostID": "H",
            "HostPrivateKey": b"k" * 4096, "SystemBUID": "S",
            "EscrowBag": b"e" * (2 * 1024 * 1024),
            "UDID": "00008110-001234567890ABCD",
        }
        for blob in (
            plistlib.dumps(merged),  # XML：base64 后约 2.7 MB
            plistlib.dumps(merged, fmt=plistlib.FMT_BINARY),
            base64.b64encode(plistlib.dumps(merged)),  # 整份 base64
        ):
            self.assertGreater(len(blob), 1024 * 1024)
            normalized = parse_pairing_file(blob)
            record = identity.PairingRecord.from_bytes(normalized)
            self.assertIsNotNone(record)
            self.assertEqual(record.host.identifier, host.identifier)
            # 规范化记录只留四键，不把大块带进保险库
            self.assertLess(len(normalized), 4096)

    def test_pairing_error_categories(self):
        host = identity.HostIdentity.generate()
        base = host.base_dict()
        with self.assertRaisesRegex(ValueError, "格式不对"):
            parse_pairing_file(b"junk")
        with self.assertRaisesRegex(ValueError, "旧式.*lockdown"):
            parse_pairing_file(plistlib.dumps(
                {"HostID": "x", "HostPrivateKey": b"k" * 9}))
        with self.assertRaisesRegex(ValueError, "密钥不匹配"):
            parse_pairing_file(plistlib.dumps(
                {**base, "public_key": b"\x00" * 32}))
        with self.assertRaisesRegex(ValueError, "格式不对.*identifier"):
            parse_pairing_file(plistlib.dumps(
                {k: v for k, v in base.items() if k != "identifier"}))

    def _ctx(self, tmp, vault, candidate):
        return Context(
            config=InstallerConfig(state_dir=Path(tmp), offline_doctor=True),
            callbacks=Callbacks(),
            vault=vault,
            mode="pair",
            candidate_pairing=candidate,
        )

    def test_import_verify_failure_keeps_old_pairing(self):
        # 设备明确不认（不是这台的/已重置）：拒绝导入，旧配对保留。
        with tempfile.TemporaryDirectory() as tmp:
            vault = FakeVault()
            old = pairing_bytes()
            vault.set(secret_store.PAIRING_RECORD, old)
            core = VendorCore()
            core._open_session = lambda ctx, record: (_ for _ in ()).throw(
                StepError("pair", "配对文件格式没问题，但设备不认这个配对")
            )
            # route() 在本机可能无回环；绕过它只测候选验证/回滚逻辑
            from seal_installer.vendor.baristore.device import session as sm

            original = sm.route
            sm.route = lambda: None
            try:
                with self.assertRaises(StepError):
                    core.pair(self._ctx(tmp, vault, pairing_bytes()))
            finally:
                sm.route = original
            self.assertEqual(vault.get(secret_store.PAIRING_RECORD), old)

    def test_import_env_failure_still_stores_candidate(self):
        # 环境失败（服务没响应等）不丢文件：先存，签名续签时再验证。
        # 低版本验证连接脆弱，一次失败作废导入正是「导入失效」。
        with tempfile.TemporaryDirectory() as tmp:
            vault = FakeVault()
            vault.set(secret_store.PAIRING_RECORD, pairing_bytes())
            candidate = pairing_bytes()
            core = VendorCore()
            core._open_session = lambda ctx, record: (_ for _ in ()).throw(
                StepError("pair", "连接设备失败：pairing service does not answer")
            )
            from seal_installer.vendor.baristore.device import session as sm

            original = sm.route
            sm.route = lambda: None
            try:
                core.pair(self._ctx(tmp, vault, candidate))
            finally:
                sm.route = original
            stored = identity.PairingRecord.from_bytes(
                vault.get(secret_store.PAIRING_RECORD))
            expected = identity.PairingRecord.from_bytes(candidate)
            self.assertEqual(stored.host.identifier, expected.host.identifier)

    def test_import_without_route_still_stores_candidate(self):
        # 没 Wi-Fi/回环时导入也先存下，不被路线挡死。
        with tempfile.TemporaryDirectory() as tmp:
            vault = FakeVault()
            candidate = pairing_bytes()
            core = VendorCore()
            core._open_session = lambda ctx, record: self.fail(
                "无路线时不应尝试连接")
            from seal_installer.vendor.baristore.device import session as sm

            original = sm.route
            sm.route = lambda: sm.NO_VPN
            try:
                core.pair(self._ctx(tmp, vault, candidate))
            finally:
                sm.route = original
            stored = identity.PairingRecord.from_bytes(
                vault.get(secret_store.PAIRING_RECORD))
            expected = identity.PairingRecord.from_bytes(candidate)
            self.assertEqual(stored.host.identifier, expected.host.identifier)

    def test_import_verify_success_stores_candidate(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = FakeVault()
            vault.set(secret_store.PAIRING_RECORD, pairing_bytes())
            candidate = pairing_bytes()
            core = VendorCore()

            def fake_open(ctx, record):
                ctx.device_name = "iPhone"
                ctx.udid = record.peer.udid

            core._open_session = fake_open
            from seal_installer.vendor.baristore.device import session as sm

            original = sm.route
            sm.route = lambda: None
            try:
                core.pair(self._ctx(tmp, vault, candidate))
            finally:
                sm.route = original
            stored = identity.PairingRecord.from_bytes(
                vault.get(secret_store.PAIRING_RECORD)
            )
            expected = identity.PairingRecord.from_bytes(candidate)
            self.assertEqual(stored.host.identifier, expected.host.identifier)


class FakeAppService:
    def __init__(self, pairing=None):
        self.pairing = pairing

    def snapshot_extra(self):
        return {
            "apps": {"pending": [], "installed": []},
            "account": {"paired": bool(self.pairing), "logged_in": False,
                        "email": "", "key_ready": False,
                        "cert_serial": "", "cert_ready": False},
        }

    def export_pairing(self):
        return self.pairing

    def save_pairing_export(self, raw):
        self.saved = raw
        return "文件 App → 我的 iPhone → a-Shell → Seal → SealPairing.mobiledevicepairing"


def wait_for(predicate, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.02)
    return predicate()


class WebEntryTest(unittest.TestCase):
    def setUp(self):
        self.servers = []

    def tearDown(self):
        for server in self.servers:
            server.stop()

    def make(self, runner, app_service=None):
        server = GuideServer(
            runner, "install", log_provider=lambda: [],
            app_service=app_service,
        ).start()
        self.servers.append(server)
        code = urlsplit(server.url).query.split("=", 1)[1]
        conn = http.client.HTTPConnection("127.0.0.1", server.port, timeout=5)
        conn.request(
            "POST", "/api/bootstrap",
            body=json.dumps({"code": code}).encode(),
            headers={"Content-Type": "application/json", "X-Seal-Request": "1"},
        )
        data = json.loads(conn.getresponse().read())
        conn.close()
        return server, data["session"], data["csrf"]

    def post(self, server, session, csrf, path, body, raw=False):
        conn = http.client.HTTPConnection("127.0.0.1", server.port, timeout=5)
        payload = body if raw else json.dumps(body).encode()
        conn.request("POST", path, body=payload, headers={
            "Content-Type": "application/octet-stream" if raw else "application/json",
            "X-Seal-Request": "1", "X-Seal-Session": session,
            "X-Seal-CSRF": csrf,
        })
        response = conn.getresponse()
        data = response.read()
        conn.close()
        return response.status, data

    def test_pair_login_check_actions(self):
        calls = []

        def runner(mode, callbacks, cancelled, app=None, options=None):
            calls.append((mode, dict(options or {})))
            return {"mode": mode, "version": "", "expires": 0}

        server, session, csrf = self.make(runner)
        for payload in (
            {"action": "pair_only", "force": True},
            {"action": "check_connection"},
            {"action": "login_only", "email": "user@example.com",
             "password": "hunter2-secret"},
        ):
            status, _ = self.post(server, session, csrf, "/api/action", payload)
            self.assertEqual(status, 200, payload["action"])
            wait_for(lambda: server.bridge.phase == "done")
        self.assertEqual([c[0] for c in calls], ["pair", "check", "login"])
        self.assertTrue(calls[0][1]["force_pair"])
        self.assertTrue(calls[2][1]["force_login"])
        # 密码不进快照
        snapshot = json.dumps(server.bridge.snapshot(), ensure_ascii=False)
        self.assertNotIn("hunter2-secret", snapshot)
        # 缺邮箱/密码拒绝
        status, _ = self.post(server, session, csrf, "/api/action",
                              {"action": "login_only", "email": "", "password": "x"})
        self.assertEqual(status, 400)

    def test_login_draft_survives_page_reload_and_failure(self):
        def runner(mode, callbacks, cancelled, app=None, options=None):
            raise RuntimeError("login failed")

        server, session, csrf = self.make(runner)
        status, _ = self.post(server, session, csrf, "/api/action", {
            "action": "set_login_draft",
            "email": "user@example.com",
            "password": "draft-secret",
        })
        self.assertEqual(status, 200)
        status, body = self.post(server, session, csrf, "/api/action",
                                 {"action": "get_login_draft"})
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["email"], "user@example.com")
        self.assertEqual(json.loads(body)["password"], "draft-secret")
        # 草稿不进状态快照
        snapshot = json.dumps(server.bridge.snapshot(), ensure_ascii=False)
        self.assertNotIn("draft-secret", snapshot)
        # 登录失败后仍可恢复，成功后页面再清
        status, _ = self.post(server, session, csrf, "/api/action", {
            "action": "login_only", "email": "user@example.com",
            "password": "draft-secret",
        })
        self.assertEqual(status, 200)
        wait_for(lambda: server.bridge.phase == "failed")
        status, body = self.post(server, session, csrf, "/api/action",
                                 {"action": "get_login_draft"})
        self.assertEqual(json.loads(body)["password"], "draft-secret")
        status, _ = self.post(server, session, csrf, "/api/action",
                              {"action": "clear_login_draft"})
        self.assertEqual(status, 200)
        status, body = self.post(server, session, csrf, "/api/action",
                                 {"action": "get_login_draft"})
        self.assertEqual(json.loads(body)["password"], "")

    def test_export_pairing_requires_confirm(self):
        raw = pairing_bytes()
        server, session, csrf = self.make(
            lambda *a: {}, app_service=FakeAppService(raw)
        )
        status, _ = self.post(server, session, csrf, "/api/export-pairing", {})
        self.assertEqual(status, 400)
        status, body = self.post(
            server, session, csrf, "/api/export-pairing", {"confirmed": True}
        )
        self.assertEqual(status, 200)
        self.assertEqual(body, raw)

    def test_export_pairing_save_and_copy_modes(self):
        raw = pairing_bytes()
        service = FakeAppService(raw)
        server, session, csrf = self.make(
            lambda *a: {}, app_service=service
        )
        status, body = self.post(
            server, session, csrf, "/api/export-pairing",
            {"confirmed": True, "mode": "save"},
        )
        self.assertEqual(status, 200)
        self.assertIn("a-Shell", json.loads(body)["saved"])
        self.assertEqual(service.saved, raw)
        status, body = self.post(
            server, session, csrf, "/api/export-pairing",
            {"confirmed": True, "mode": "copy"},
        )
        self.assertEqual(status, 200)
        content = json.loads(body)["content"]
        # 复制出去的内容能原样导回
        self.assertIsNotNone(identity.PairingRecord.from_bytes(
            parse_pairing_file(content.encode())))

    def test_import_pairing_bad_and_valid(self):
        calls = []

        def runner(mode, callbacks, cancelled, app=None, options=None):
            calls.append((mode, bool((options or {}).get("candidate_pairing"))))
            return {"mode": mode, "version": "", "expires": 0}

        server, session, csrf = self.make(runner)
        status, body = self.post(
            server, session, csrf, "/api/import-pairing", b"junk", raw=True
        )
        self.assertEqual(status, 400)
        self.assertIn("不是配对文件", body.decode())
        original_max = orchestration.MAX_PAIRING_FILE_BYTES
        orchestration.MAX_PAIRING_FILE_BYTES = 1024
        try:
            status, _ = self.post(
                server, session, csrf, "/api/import-pairing",
                b"x" * 2048, raw=True,
            )
        finally:
            orchestration.MAX_PAIRING_FILE_BYTES = original_max
        self.assertEqual(status, 413)
        # 超过 1 MB 的合并配对文件经 HTTP 通道也能导入
        host = identity.HostIdentity.generate()
        large_merged = plistlib.dumps({
            **host.base_dict(), "HostID": "H",
            "EscrowBag": b"e" * (2 * 1024 * 1024),
        })
        self.assertGreater(len(large_merged), 1024 * 1024)
        status, _ = self.post(
            server, session, csrf, "/api/import-pairing",
            large_merged, raw=True,
        )
        self.assertEqual(status, 200)
        wait_for(lambda: server.bridge.phase == "done")
        self.assertEqual(calls, [("pair", True)])

    def test_page_device_wd_markers(self):
        page = (
            Path(__file__).resolve().parent.parent
            / "seal_installer" / "page.html"
        ).read_text(encoding="utf-8")
        for marker in (
            # wd PairingSettingsView：hero 状态卡文案
            "准备配对", "在这台 iPhone 上完成系统确认。",
            "待配对", "准备一份这台 iPhone 的配对文件。",
            "已配对", "可签名与续签",
            # 流程卡标题/进度/指南原文
            "在 iPhone 上配对", "使用电脑配对",
            "首次配对请连接 Wi‑Fi 并开启回环工具。",
            "开始设备配对", "电脑导出", "导入文件", "验证连接",
            "系统确认", "用数据线连接 iPhone 和电脑",
            "安装器仅支持 iOS 17.4 及以上。",
            # 检查按钮并入管理组，结果只显示一句
            "检查设备连接", "正在检查设备连接…", "check-detail",
            "重新配对", "重新导入配对文件", "导出配对文件",
            # 主动重新配对发 force=true 真广播；开始配对不发
            'startPairing(true)', 'startPairing(false)',
            'action({action: "pair_only", force: lastPairForce})', 
            "16 * 1024 * 1024", "配对文件超过 16 MB。",
            # 导出弹窗只留保存与取消；全部弹窗统一液态玻璃原生 alert
            "保存到文件 App", "--glass-alert", "border-radius:26px",
            "sys-alert-btns.stacked", "specs.length > 2",
            "hero-card", "pair-progress", "wd-action outline",
            "border-radius:12px",
        ):
            self.assertIn(marker, page)
        # 自创呈现已去掉：大绿字状态卡、配对步骤分组、常驻红字警告
        for gone in ("status-big", "配对步骤", "pair-steps",
                     "class=\"warn\"",
                     # doctor 技术明细不上页面：无诊断卡/逐项行
                     "设备连接诊断", "check-card", "check-lines",
                     "check-line", "diag-head",
                     # 导出弹窗删复制/下载与推荐句
                     "复制配对文件内容", "直接下载文件",
                     "推荐「保存到文件 App」",
                     "不能直接配对，请导入配对文件"):
            self.assertNotIn(gone, page)



class RowBorderTests(unittest.TestCase):
    """分组卡内行只留分隔线：行带圆角时底/顶边框两端上弯成内框。"""

    def test_rows_have_no_own_radius_or_frame(self):
        page = (
            Path(__file__).resolve().parent.parent
            / "seal_installer" / "page.html"
        ).read_text(encoding="utf-8")
        for row in (".app-row {", ".group-row {", ".account-row {",
                    ".meta-row {", ".phone-row {", ".signed-app {"):
            block = page.split(row, 1)[1].split("}", 1)[0]
            self.assertNotIn("border-radius", block, row)
            self.assertNotIn("border:", block, row)
            self.assertNotIn("background:", block, row)
        # 分隔线左缩进、直的
        self.assertIn(".group-row::after", page)
        self.assertIn("left:56px", page)
        self.assertIn(".app-row::after", page)
        self.assertIn("left:74px", page)
        # 卡片只外层一圈边
        for card in (".list {", ".group {", ".account-card {",
                     ".meta-card {", ".device-fields {", ".cert-card {"):
            block = page.split(card, 1)[1].split("}", 1)[0]
            self.assertIn("border:1px solid var(--line)", block, card)



class UiPolishTests(unittest.TestCase):
    """长按菜单/禁选中/左右分页/底栏胶囊/自适应标记。"""

    @classmethod
    def setUpClass(cls):
        cls.page = (Path(__file__).resolve().parent.parent
                    / "seal_installer" / "page.html").read_text(
            encoding="utf-8")

    def test_no_text_selection_or_callout(self):
        self.assertIn("-webkit-touch-callout:none", self.page)
        self.assertIn('"selectstart"', self.page)
        self.assertIn('"contextmenu"', self.page)
        # 输入框除外
        self.assertIn("input, textarea, pre.log", self.page)

    def test_context_menu_ios_style_and_delete_only(self):
        for marker in ("ctx-menu", "menu-scrim", "CTX_ICONS",
                       "backdrop-filter:blur(32px)",
                       "删除记录", "移除 IPA"):
            self.assertIn(marker, self.page)
        self.assertNotIn("查看详情", self.page)
        self.assertNotIn("⊖", self.page)

    def test_pager_swipe_and_tab_capsule(self):
        for marker in ("pager-viewport", "pager-track", "list-pending",
                       "list-installed", "attachPagerSwipe",
                       "touch-action:pan-y", "tab-capsule",
                       # 真机横滑：touch 事件兜底 + 滑动区撑满空白
                       '"touchstart"', '"touchmove"', "{passive: false}",
                       "min-height:max(340px",
                       "view-crossfade"):
            self.assertIn(marker, self.page)
        self.assertNotIn("官方包", self.page)

    def test_liquid_glass(self):
        for marker in ("--glass-bg", "saturate(190%)",
                       "inset 0 1px 0 var(--glass-hi)",
                       "scale(.88,.92)", "@supports not",
                       "prefers-color-scheme:dark"):
            self.assertIn(marker, self.page)

    def test_responsive_scaling(self):
        for marker in ("--u:clamp(.94", "--pad-x:20px;",
                       "env(safe-area-inset-left)",
                       "@media (max-width:389px)",
                       "@media (min-width:420px)"):
            self.assertIn(marker, self.page)


class AnnouncerVisibilityTest(unittest.TestCase):
    """系统开发者设置里看不到配对选项：广播不能停、坏 socket 要重开。"""

    def test_announces_every_second_full_duration(self):
        from seal_installer.vendor.baristore.pairing import announcer
        self.assertEqual(announcer.FAST_FOR, float("inf"))

    def test_broken_way_reopens_and_resends(self):
        from seal_installer.vendor.baristore.pairing import announcer, mdns
        ann = announcer.Announcer("/tmp", "Seal Installer")
        ann.ann = mdns.Announcement(
            "_remotepairing-pairable-host._tcp.local", "ID",
            "seal-x.local", ["192.168.1.2"], 50000, [("name", "Seal Installer")])

        class BrokenWay:
            id = "uni-wifi"
            failed = 0
            sent = 0
            reopened = False

            def send(self, packet):
                self.sent += 1
                if not self.reopened:
                    self.failed += 1
                    return "EPIPE (32) Broken pipe"
                return None

            def close(self):
                pass

            def open(self):
                self.reopened = True

        way = BrokenWay()
        ann.ways = [way]
        ann._send(120)
        self.assertTrue(way.reopened)
        self.assertEqual(way.sent, 2)

    def test_flow_announces_only_proven_ways_no_5353_bind(self):
        # 绑 5353 的 SO_REUSEPORT socket 会抢 mDNSResponder 的包，
        # 广播发了系统也看不到，这两路不用；其余路全走：真机验证
        # 过的是全路广播，砍到三路后系统仍不列选项，未绑接口的
        # socket 在 VPN 路由下可能不走 Wi-Fi 接口，srcbound/
        # boundif 强制从 Wi-Fi 接口发，不能丢。
        from seal_installer.vendor.baristore.pairing import flow, ways
        src = Path(flow.__file__).read_text()
        self.assertIn("ways.DEFAULT", src)
        self.assertNotIn("tuple(ways.WAYS)", src)
        for wid in ways.DEFAULT:
            self.assertNotIn("src_port", ways.WAYS[wid][1], wid)
        self.assertEqual(
            set(ways.DEFAULT),
            {wid for wid, (_, spec) in ways.WAYS.items()
             if "src_port" not in spec})
        for wid in ("uni-wifi-srcbound", "bc-subnet-srcbound",
                    "bc-subnet-boundif", "uni6-global"):
            self.assertIn(wid, ways.DEFAULT)
        self.assertIn("_local_network_probe()", src)

    def test_send_exception_does_not_kill_announcer(self):
        from seal_installer.vendor.baristore.pairing import announcer, mdns
        ann = announcer.Announcer("/tmp", "Seal Installer")
        ann.ann = mdns.Announcement(
            "_remotepairing-pairable-host._tcp.local", "ID",
            "seal-x.local", ["192.168.1.2"], 50000,
            [("name", "Seal Installer")])

        class ExplodingWay:
            id = "uni-wifi"
            failed = 0
            sent = 0

            def send(self, packet):
                raise AttributeError("NoneType has no sendto")

            def close(self):
                pass

            def open(self):
                raise OSError("cannot reopen")

        ann.ways = [ExplodingWay()]
        ann._send(120)  # 不抛，广播线程活着

    def test_packet_bytes_and_authtag(self):
        # 逐字节：header/PTR/SRV/TXT/A、cache-flush、authTag。
        from seal_installer.vendor.baristore.pairing import identity, mdns
        from seal_installer.vendor.baristore.pairing.siphash import siphash24
        self.assertEqual(siphash24(bytes(range(16)), bytes(range(15))),
                         0xA129CA6149BE45E5)
        ident = identity.HostIdentity(
            bytes(range(32)),
            "123E4567-E89B-12D3-A456-426614174000", bytes(range(16)))
        ann = mdns.Announcement(
            "_remotepairing-pairable-host._tcp.local", ident.identifier,
            "seal-123e4567.local", ["192.168.1.127"], 50000,
            ident.txt("Seal Installer"))
        flags, questions, records = mdns.parse(ann.packet(120))
        self.assertEqual(flags, 0x8400)
        self.assertEqual(questions, [])
        self.assertEqual([r[2] for r in records], [12, 33, 16, 1])
        self.assertEqual([r[3] for r in records],
                         [0x0001, 0x8001, 0x8001, 0x8001])
        self.assertTrue(all(r[4] == 120 for r in records))
        txt = records[2][5]
        for key in (b"name=Seal Installer", b"identifier=123E4567",
                    b"authTag=", b"model=Mac17,7", b"flags=1",
                    b"ver=26", b"minVer=17"):
            self.assertIn(key, txt)

    def test_pip_waiting_sentinel_not_drawn_as_code(self):
        page = Path("seal_installer/page.html").read_text()
        self.assertIn('code !== "waiting"', page)

    def test_pip_opens_before_play_without_await(self):
        page = Path("seal_installer/page.html").read_text()
        start = page.index("function startPip() {")
        body = page[start:page.index("function stopPip() {")]
        self.assertNotIn("await ", body)
        self.assertLess(body.index("webkitSetPresentationMode"),
                        body.index("video.play()"))
        self.assertIn("ensurePipStream();", page)
        self.assertNotIn('id="pip-video" muted autoplay', page)


class PairingCodeEarlyTest(unittest.TestCase):
    """配对码提前生成并稳定：不等系统 M1 才有码，页面/PiP 先显示，
    系统连接/重连用同一个码；错码立刻换新码显示。"""

    def _announcer(self, events):
        from seal_installer.vendor.baristore.pairing import announcer
        return announcer.Announcer(
            "/tmp", "Seal Installer",
            on_state=lambda st, text: events.append((st, text)))

    def test_code_issued_once_and_stable_across_reconnects(self):
        events = []
        ann = self._announcer(events)
        first = ann._issue()
        self.assertRegex(first, r"^\d{6}$")
        # 系统重连/重复 M1 不许换码：用户输的是页面上那个
        self.assertEqual(ann._issue(), first)
        self.assertEqual(ann.tries, 1)
        self.assertEqual([e for e in events if e[0] == "code"],
                         [("code", first)])

    def test_start_emits_code_before_any_device_connection(self):
        from seal_installer.vendor.baristore.pairing import announcer
        events = []
        ann = announcer.Announcer(
            tempfile.mkdtemp(), "Seal Installer",
            way_ids=("uni-wifi",),
            on_state=lambda st, text: events.append((st, text)),
            net_info={"wifi": {"addr": "127.0.0.1",
                               "broadcast": "127.255.255.255",
                               "iface": "en0", "ifindex": 1},
                      "v6": None, "inet6s": []})
        try:
            self.assertTrue(ann.start())
            # 还没有任何系统连接，码已经生成并发出给页面
            codes = [text for st, text in events if st == "code"]
            self.assertEqual(len(codes), 1)
            self.assertRegex(codes[0], r"^\d{6}$")
            self.assertEqual(ann.code, codes[0])
            self.assertEqual(ann._issue(), codes[0])
        finally:
            ann.stop()

    def test_wrong_code_immediately_issues_fresh_code(self):
        from seal_installer.vendor.baristore.pairing import host
        events = []
        ann = self._announcer(events)
        ann.identity = identity.HostIdentity.generate()
        old = ann._issue()
        events.clear()

        class FakeHost:
            def __init__(self, conn, ident, name, log):
                pass

            def accept(self, issue):
                raise host.WrongCode("nope")

        original = host.PairableHost
        host.PairableHost = FakeHost
        try:
            import socket as _socket
            left, right = _socket.socketpair()
            try:
                ann._session(left)
            finally:
                right.close()
        finally:
            host.PairableHost = original
        states = [st for st, _ in events]
        self.assertEqual(states[:2], ["wrong", "code"])
        self.assertNotEqual(ann.code, old)
        self.assertEqual(ann.tries, 2)
        self.assertEqual(events[1][1], ann.code)

    def test_page_pairing_card_not_hidden_by_reload_intent_loss(self):
        # 页面重载后 lastPairForce 归零、已配对状态还在：只要服务端
        # 说正在广播配对（pairing 有码），卡必须显示，不靠内存意图。
        page = Path("seal_installer/page.html").read_text()
        start = page.index("function renderPairing(pairing, state) {")
        body = page[start:page.index("async function submitAnswer")]
        self.assertNotIn("explicitRepair", body)
        self.assertNotIn("pairedNow", body)
        self.assertIn("pairing.code", body)

    def test_page_poll_has_timeout_and_inflight_guard(self):
        # 切后台挂起的 fetch 无超时会堆满连接，返回前台轮询/取消
        # 全排队没反应。轮询必须单飞+超时，回前台 abort 旧请求。
        page = Path("seal_installer/page.html").read_text()
        self.assertIn("pollInFlight", page)
        self.assertIn("AbortController", page)
        self.assertIn("timeoutMs", page)
        self.assertIn("poll(true)", page)

    def test_drawer_tip_and_sig_follow_pairing_code(self):
        page = Path("seal_installer/page.html").read_text()
        # 没码时不许说「输入此配对码」；抽屉重绘签名含码与步消息
        self.assertIn("state.pairing && state.pairing.code", page)
        self.assertIn("step.message", page)
        self.assertIn("pair_force", page)


class FreshPairingIdentityTest(unittest.TestCase):
    """有配对码但开发者模式没有 Pair with Seal Installer：系统已
    配对列表里已有旧身份，重新配对必须全新 identifier+名称，
    系统才会在「其他设备」列出，不归入已配对。"""

    def test_each_announcer_start_generates_fresh_identity(self):
        from seal_installer.vendor.baristore.pairing import announcer
        net = {"wifi": {"addr": "127.0.0.1",
                        "broadcast": "127.255.255.255",
                        "iface": "en0", "ifindex": 1},
               "v6": None, "inet6s": []}
        seen = []
        for _ in range(2):
            ann = announcer.Announcer(
                tempfile.mkdtemp(), "Seal Installer",
                way_ids=("uni-wifi",), net_info=net)
            try:
                self.assertTrue(ann.start())
                seen.append((ann.identity.identifier,
                             ann.identity.alt_irk,
                             ann.identity.seed,
                             dict(ann.ann.txt)["identifier"],
                             dict(ann.ann.txt)["authTag"],
                             ann.ann.instance, ann.ann.host))
            finally:
                ann.stop()
        # identifier/alt_irk/种子/authTag/实例名/主机名全不同：
        # 系统按 identifier+authTag 认已配对主机，任一复用都可能
        # 被归入已配对、不列其他设备。
        for i in range(len(seen[0])):
            self.assertNotEqual(seen[0][i], seen[1][i], i)

    def test_display_name_fresh_suffix_each_run(self):
        from seal_installer.vendor.baristore.pairing import flow
        names = {flow.fresh_display_name() for _ in range(20)}
        self.assertGreater(len(names), 1)
        for name in names:
            self.assertTrue(name.startswith("Seal Installer "), name)
            self.assertNotEqual(name, "Seal Installer")
        src = Path(flow.__file__).read_text()
        # 广播用的就是带后缀的新名，不是恒定名
        self.assertIn("fresh_display_name()", src)
        self.assertNotIn("Announcer(state.home(), DISPLAY_NAME", src)

    def test_page_copy_matches_suffixed_name(self):
        page = Path("seal_installer/page.html").read_text()
        # 名字带随机后缀，页面文案不能写死完整名对不上系统列表
        self.assertIn("Pair with Seal Installer 开头", page)


class QueryResponderKeepaliveTest(unittest.TestCase):
    """新身份名+9路广播仍无选项：突破口是应答系统提问本身
    （mDNSResponder 对自己提问的响应必收）+ 静音音频保活
    （上游真机验证的是静音循环声+PiP，只 PiP 会被暂停挂起，
    广播在设置页提问开着时根本没发）。"""

    def _ann(self):
        from seal_installer.vendor.baristore.pairing import announcer, mdns
        ann = announcer.Announcer("/tmp", "Seal Installer AB12")
        ann.ann = mdns.Announcement(
            "_remotepairing-pairable-host._tcp.local",
            "123E4567-E89B-12D3-A456-426614174000",
            "seal-123e4567.local", ["192.168.1.127"], 50000,
            [("name", "Seal Installer AB12")])
        ann.ways = []
        return ann

    def _query(self, qname, qtype=12, qclass=1, qid=0):
        import struct
        from seal_installer.vendor.baristore.pairing import mdns
        return (mdns.header(0, flags=0, questions=1)[:0]
                + struct.pack(">HHHHHH", qid, 0, 1, 0, 0, 0)
                + mdns.name(qname) + struct.pack(">HH", qtype, qclass))

    def test_settings_browse_question_gets_immediate_reply(self):
        from seal_installer.vendor.baristore.pairing import mdns
        ann = self._ann()
        sent = []
        ann._send = lambda ttl: sent.append(ttl)
        replies = ann._answer_query(
            self._query("_remotepairing-pairable-host._tcp.local"),
            ("192.168.1.127", 5353))
        self.assertEqual(sent, [120])  # 提问开着的当下全路再发
        self.assertEqual(len(replies), 1)
        dest, packet = replies[0]
        self.assertEqual(dest, ("192.168.1.127", 5353))
        flags, questions, records = mdns.parse(packet)
        self.assertEqual(flags, 0x8400)
        self.assertEqual([r[2] for r in records], [12, 33, 16, 1])

    def test_legacy_unicast_query_echoes_id_and_question(self):
        # 源端口非 5353 的 legacy 单播提问：响应须回同 id 并
        # 带回问题，否则提问方不认。
        import struct
        from seal_installer.vendor.baristore.pairing import mdns
        ann = self._ann()
        ann._send = lambda ttl: None
        replies = ann._answer_query(
            self._query("_remotepairing-pairable-host._tcp.local",
                        qid=0xBEEF),
            ("192.168.1.127", 54321))
        dest, packet = replies[0]
        self.assertEqual(dest, ("192.168.1.127", 54321))
        self.assertEqual(struct.unpack(">H", packet[:2])[0], 0xBEEF)
        flags, questions, records = mdns.parse(packet)
        self.assertEqual(len(questions), 1)
        self.assertEqual(questions[0][0],
                         "_remotepairing-pairable-host._tcp.local")

    def test_unrelated_and_response_packets_ignored(self):
        ann = self._ann()
        sent = []
        ann._send = lambda ttl: sent.append(ttl)
        self.assertEqual(ann._answer_query(
            self._query("_http._tcp.local"), ("192.168.1.9", 5353)), [])
        self.assertEqual(ann._answer_query(
            ann.ann.packet(120), ("192.168.1.9", 5353)), [])
        self.assertEqual(ann._answer_query(b"junk", ("192.168.1.9", 5353)), [])
        self.assertEqual(sent, [])

    def test_query_sockets_join_multicast_group(self):
        # 监听组播提问：绑组播地址+加组，不绑通配抢单播包。
        src = Path("seal_installer/vendor/baristore/pairing/"
                   "announcer.py").read_text()
        self.assertIn("224.0.0.251", src)
        self.assertIn("IP_ADD_MEMBERSHIP", src)
        self.assertIn("ff02::fb", src)

    def test_page_silent_audio_keepalive_and_rendered_video(self):
        page = Path("seal_installer/page.html").read_text()
        # 静音音频保活（上游真机验证形态），点配对手势内启动
        self.assertIn("startKeepaliveAudio", page)
        self.assertIn("AudioContext", page)
        start = page.index("function startPip() {")
        body = page[start:page.index("function stopPip() {")]
        self.assertIn("startKeepaliveAudio();", body)
        self.assertNotIn("await ", body)
        # video/canvas 常渲染在抽屉外：display:none/隐藏容器里
        # WebKit 停帧、PiP 变黑、保活失效（上游规则 5）
        self.assertNotIn("canvas.pip-source { display:none; }", page)
        self.assertIn('class="pip-fixed"', page)
        pair_card = page[page.index('id="pair-card"'):]
        pair_card = pair_card[:pair_card.index("</section>")]
        self.assertNotIn('id="pip-video"', pair_card)
        # 本地网络权限引导：权限被拒广播被静默丢弃，页面须明说
        self.assertIn("本地网络", pair_card)
        self.assertIn("a-Shell", pair_card)


class AnnouncerNetworkChangeTest(unittest.TestCase):
    """点配对后切 Wi-Fi/回环 VPN：广播不能钉死在点按时的旧
    地址上发、A 记录不能指空，否则开发者模式里没有选项。
    网络变了同身份/同名/同端口/同码重建投递与 A 记录；
    Wi-Fi 暂时没了保留旧路等它回来，不撤公告。"""

    def _net(self, addr):
        return {"wifi": {"addr": addr,
                         "broadcast": "127.255.255.255",
                         "iface": "en0", "ifindex": 1},
                "v6": None, "inet6s": []}

    def test_network_change_rebuilds_ways_and_a_record(self):
        from seal_installer.vendor.baristore.pairing import announcer
        events = []
        ann = announcer.Announcer(
            tempfile.mkdtemp(), "Seal Installer ABC123",
            way_ids=("uni-wifi",),
            on_state=lambda st, text: events.append((st, text)))
        ann._discover = lambda: self._net("127.0.0.1")
        try:
            self.assertTrue(ann.start())
            code, instance, host = ann.code, ann.ann.instance, ann.ann.host
            port, txt = ann.ann.port, list(ann.ann.txt)
            old_ways = list(ann.ways)
            self.assertEqual(ann.ann.addresses, ["127.0.0.1"])
            # 网络没变：不重建
            ann._refresh_net()
            self.assertEqual(ann.ways, old_ways)
            # Wi-Fi 地址变了：同身份/名/端口/码，换投递与 A 记录
            ann._discover = lambda: self._net("127.0.0.2")
            ann._refresh_net()
            self.assertEqual(ann.net.ip, "127.0.0.2")
            self.assertEqual(ann.ann.addresses, ["127.0.0.2"])
            self.assertEqual(
                (ann.code, ann.ann.instance, ann.ann.host,
                 ann.ann.port, ann.ann.txt),
                (code, instance, host, port, txt))
            self.assertNotEqual(ann.ways, old_ways)
            self.assertEqual(ann.ways[0].dests,
                             [("127.0.0.2", 5353)])
            # Wi-Fi 暂时没了：保留旧路与公告，等它回来再重建
            kept_ways, kept_ann = list(ann.ways), ann.ann
            ann._discover = lambda: {"wifi": None, "v6": None,
                                     "inet6s": []}
            ann._refresh_net()
            self.assertEqual(ann.ways, kept_ways)
            self.assertIs(ann.ann, kept_ann)
            ann._discover = lambda: self._net("127.0.0.3")
            ann._refresh_net()
            self.assertEqual(ann.ann.addresses, ["127.0.0.3"])
        finally:
            ann.stop()

    def test_dead_query_socket_dropped_and_reopen_scheduled(self):
        # 挂起/切网后提问 socket 已死：留在 select 集里空转且
        # 永远听不到系统提问。必须摘除并安排重开。
        from seal_installer.vendor.baristore.pairing import announcer
        ann = announcer.Announcer("/tmp", "Seal Installer ABC123")

        class DeadSock:
            closed = False

            def recvfrom(self, size):
                raise OSError(32, "Broken pipe")

            def close(self):
                self.closed = True

        sock = DeadSock()
        ann.query_socks = [sock]
        ann._drain_queries(sock)
        self.assertEqual(ann.query_socks, [])
        self.assertTrue(sock.closed)
        self.assertGreater(ann._query_reopen_at, 0)

    def test_display_name_suffix_six_hex(self):
        # 后缀 4 位配对多了会与已配对旧名撞名被归入已配对
        from seal_installer.vendor.baristore.pairing import flow
        for _ in range(20):
            self.assertRegex(flow.fresh_display_name(),
                             r"^Seal Installer [0-9A-F]{6}$")

    def test_page_keepalive_recovery_paths(self):
        page = Path("seal_installer/page.html").read_text()
        start = page.index("function startPip() {")
        body = page[start:page.index("function stopPip() {")]
        # PiP 不支持/开不了不能 return 掉静音音频+保活定时器
        self.assertNotIn("return;", body)
        self.assertIn("pipUnsupported = true", body)
        self.assertLess(body.index("startKeepaliveAudio();"),
                        body.index("webkitSetPresentationMode"))
        # 安装/续签触发广播的弹窗按钮在手势内补开保活
        self.assertIn("onClick: () => startPip()", page)
        # 页面重载后点配对卡任意处补开保活
        self.assertIn('$("pair-card").addEventListener("click"', page)
        # 广播中保活没开时明说先开画中画再切设置
        self.assertIn("切到系统设置前先点「开启画中画」保活", page)


if __name__ == "__main__":
    unittest.main()

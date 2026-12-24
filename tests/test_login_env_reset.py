"""重置登录环境 + 签后自动交接：清什么不清什么、自动打开、
失败原因透传、确认取消不生效。"""

import plistlib
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from seal_installer import secret_store
from seal_installer.accounts import (cert_entry, key_entry, route_entry,
                                     session_entry)
from seal_installer.orchestration import InstallResult, InstallerConfig
from seal_installer.vendor.baristore.apple import anisette
from seal_installer import web as web_mod
from seal_installer.web import AppService, GuideBridge, GuideServer
from tests.test_apps import FakeVault
from tests.test_seal_seed import make_ctx

EMAIL = "a@example.com"
LINK = ("seal://installer-handoff?"
        "id=123e4567-e89b-12d3-a456-426614174000&key=abc-DEF_123")


def _seed_vault(vault):
    vault.set(secret_store.ANISETTE_IDENTIFIER, b"\x01" * 16)
    vault.set(secret_store.ANISETTE_IDENTITY_PREFIX +
              "anisette-deadbeef.plist", b"adi-identity")
    vault.set(secret_store.ANISETTE_ROUTE, b"{}")
    vault.set(route_entry(EMAIL), b"{}")
    vault.set(secret_store.APPLE_URL_BAG, b"{}")
    # 不该清的
    vault.set(session_entry(EMAIL), b"session")
    vault.set(cert_entry(EMAIL), b"cert")
    vault.set(key_entry(EMAIL), b"key")
    vault.set(secret_store.PAIRING_RECORD, b"pairing")
    vault.set(secret_store.INSTALLER_RECORD, b"record")
    vault.set(secret_store.PROVISIONING_PROFILES, b"profiles")


class ResetLoginEnvironmentTest(unittest.TestCase):
    def test_clears_identity_only_keeps_account_cert_pairing(self):
        vault = FakeVault()
        _seed_vault(vault)
        cleared = secret_store.reset_login_environment(vault)
        self.assertEqual(set(cleared), {
            secret_store.ANISETTE_IDENTIFIER,
            secret_store.ANISETTE_IDENTITY_PREFIX +
            "anisette-deadbeef.plist",
            secret_store.ANISETTE_ROUTE,
            route_entry(EMAIL),
            secret_store.APPLE_URL_BAG,
        })
        for kept in (session_entry(EMAIL), cert_entry(EMAIL),
                     key_entry(EMAIL), secret_store.PAIRING_RECORD,
                     secret_store.INSTALLER_RECORD,
                     secret_store.PROVISIONING_PROFILES):
            self.assertIsNotNone(vault.get(kept), kept)

    def test_after_reset_inject_provisions_fresh_identity(self):
        # 重置后注入：无 ADI、无旧设备标识，下次登录全新 provision
        from seal_installer import orchestration

        vault = FakeVault()
        old_kid = b"\x01" * 16
        vault.set(secret_store.ANISETTE_IDENTIFIER, old_kid)
        vault.set(secret_store.ANISETTE_IDENTITY_PREFIX +
                  "anisette-deadbeef.plist",
                  plistlib.dumps({"keychain_identifier": old_kid,
                                  "adi_pb": b"old-adi"}))
        secret_store.reset_login_environment(vault)
        core = orchestration.VendorCore.__new__(
            orchestration.VendorCore)
        adv = {"client_info": "<MacBookPro16,2> <Mac OS X;26.7.1;25G241> "
                              "<com.apple.AuthKit/1 (com.apple.akd/1.0)>",
               "user_agent": "akd/1.0"}
        a = anisette.Anisette.for_claim(
            anisette.SERVERS[0], adv, anisette.ADVERTISED)
        a.adi_pb = b"stale-from-disk"
        gs = SimpleNamespace(anisette=a)
        core._inject_anisette_identity(
            SimpleNamespace(vault=vault), gs)
        # 磁盘残留 ADI 不算：注入后无旧标识、无 ADI，全新 provision
        self.assertNotEqual(gs.anisette.keychain_id, old_kid)
        self.assertIsNone(gs.anisette.adi_pb)

    def test_reset_deletes_plaintext_identity_files(self):
        # 明文身份文件不删，下次 guard 迁移会把身份复活进保险库
        vault = FakeVault()
        _seed_vault(vault)
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            (state / "anisette-deadbeef.plist").write_bytes(b"old")
            (state / "anisette-server").write_text("route")
            (state / "pairing.plist").write_bytes(b"keep")
            cleared = secret_store.reset_login_environment(
                vault, state)
            self.assertFalse((state / "anisette-deadbeef.plist").exists())
            self.assertFalse((state / "anisette-server").exists())
            self.assertTrue((state / "pairing.plist").exists())
            self.assertIn("file:anisette-deadbeef.plist", cleared)

    def test_action_requires_confirmation_and_clears_shared(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = InstallerConfig(state_dir=Path(tmp) / "state",
                                     offline_doctor=True)
            vault = FakeVault()
            _seed_vault(vault)
            service = AppService(config, vault)
            service.accounts.upsert(EMAIL, team_id="TEAM123456")
            reset_calls = []
            service.login_env_resetter = lambda: reset_calls.append(1)
            server = GuideServer.__new__(GuideServer)
            server.app_service = service
            server.bridge = GuideBridge()
            # 未确认（页面点取消不发请求；直调也拒绝）不生效
            status, _ = server.handle_action(
                {"action": "reset_login_environment"})
            self.assertEqual(status, 400)
            self.assertIsNotNone(
                vault.get(secret_store.ANISETTE_IDENTIFIER))
            self.assertEqual(reset_calls, [])
            status, data = server.handle_action(
                {"action": "reset_login_environment",
                 "confirmed": True})
            self.assertEqual(status, 200, data)
            self.assertIsNone(
                vault.get(secret_store.ANISETTE_IDENTIFIER))
            self.assertIsNotNone(vault.get(session_entry(EMAIL)))
            self.assertEqual(reset_calls, [1])
            # 账号记录还在
            self.assertTrue(service.accounts.accounts())

    def test_page_has_reset_row_and_confirm_copy(self):
        page = (Path(__file__).parent.parent
                / "seal_installer" / "page.html").read_text(
                    encoding="utf-8")
        self.assertIn('id="reset-login-env-row"', page)
        self.assertIn("重置登录环境", page)
        self.assertIn(
            "清登录身份环境，下次登录重新生成，不删账号和已签应用。",
            page)
        self.assertIn("reset_login_environment", page)
        # 添加账号页右上角也有重置入口（导航栏图标钮），
        # 与「我的」行、失败弹窗/抽屉共用同一确认流程
        self.assertIn(
            'right.setAttribute("aria-label", "重置登录环境")', page)
        self.assertIn('right.textContent = "重置环境"', page)
        self.assertGreaterEqual(page.count("confirmResetLoginEnv"), 5)
        # 登录失败弹窗带可直接点的重置按钮
        self.assertIn('{label: "重置登录环境", role: "default"', page)
        self.assertIn("can_reset_login_env", page)


class LoginFailureResetCopyTest(unittest.TestCase):
    """登录失败出路：环境/服务器/会话类给重新登录或重置；
    密码错误只确认密码重新登录，绝不推重置。"""

    def test_env_mismatch_offers_relogin_or_reset(self):
        message = ("Apple 不认当前登录身份（环境不匹配），"
                   "已自动换新身份重试仍失败。")
        fix = web_mod._fix_for("login", message)
        self.assertIn("请重新登录", fix)
        self.assertIn("重置登录环境", fix)
        self.assertTrue(web_mod._can_reset_login_env("login", message))

    def test_server_no_response_and_session_ended_offer_reset(self):
        for message in ("登录服务器没有响应：timeout",
                        "Apple 登录失败：-29004 environment mismatch",
                        "会话失效，请处理。",
                        "登录已失效。"):
            self.assertTrue(
                web_mod._can_reset_login_env("login", message), message)
            self.assertIn("重置登录环境",
                          web_mod._fix_for("login", message))

    def test_wrong_password_never_pushes_reset(self):
        message = "Apple ID 或密码不对，已停止。确认后重试。"
        fix = web_mod._fix_for("login", message)
        self.assertIn("确认密码后重新登录", fix)
        self.assertNotIn("重置", fix)
        self.assertFalse(web_mod._can_reset_login_env("login", message))

    def test_rate_limit_code_and_network_no_reset(self):
        for message in ("Apple 正在限制登录，已停止。",
                        "Apple 发不出验证码。",
                        "网络连接 Apple 时响应被截断（不是账号密码问题）。",
                        "Apple 登录服务无响应。"):
            self.assertFalse(
                web_mod._can_reset_login_env("login", message), message)
            self.assertNotIn("重置登录环境",
                             web_mod._fix_for("login", message))

    def test_bridge_error_carries_reset_flag(self):
        bridge = GuideBridge()
        bridge.fail("login", "Apple 不认当前登录身份（环境不匹配）。")
        error = bridge.snapshot()["error"]
        self.assertTrue(error["can_reset_login_env"])
        self.assertIn("重置登录环境", error["fix"])
        bridge.fail("login", "Apple ID 或密码不对，已停止。")
        error = bridge.snapshot()["error"]
        self.assertFalse(error["can_reset_login_env"])
        self.assertNotIn("重置", error["fix"])
        # 非登录步不给重置按钮
        self.assertFalse(web_mod._can_reset_login_env(
            "portal", "环境不匹配"))


class AutoHandoffTest(unittest.TestCase):
    def _result(self, **kw):
        base = dict(mode="install", main_id="com.mjorb.seal.TEAM123456",
                    version="1.0", expires=0, app_name="Seal",
                    cert_serial="1234", account_email=EMAIL,
                    is_seal=True)
        base.update(kw)
        return InstallResult(**base)

    def test_open_step_auto_opens_handoff_link(self):
        from seal_installer import orchestration
        from seal_installer.vendor.baristore import ashell

        events = []
        with tempfile.TemporaryDirectory() as tmp:
            ctx = make_ctx(tmp, events)
            ctx.handoff_url = LINK
            opened = []
            with mock.patch.object(
                    ashell, "open_url",
                    side_effect=lambda u: opened.append(u) or True):
                orchestration.VendorCore().open(ctx)
            self.assertEqual(opened, [LINK])
            self.assertTrue(ctx.handoff_opened)
            for event in events:
                self.assertNotIn("abc-DEF_123", event.message)

    def test_open_failure_keeps_link_for_button_fallback(self):
        from seal_installer import orchestration
        from seal_installer.vendor.baristore import ashell

        events = []
        with tempfile.TemporaryDirectory() as tmp:
            ctx = make_ctx(tmp, events)
            ctx.handoff_url = LINK
            with mock.patch.object(ashell, "open_url",
                                   return_value=False):
                orchestration.VendorCore().open(ctx)
            self.assertFalse(ctx.handoff_opened)
            self.assertEqual(ctx.handoff_url, LINK)
            self.assertTrue(any("打开 Seal" in e.message
                                for e in events))

    def test_handoff_success_no_cert_export_offer(self):
        bridge = GuideBridge()
        bridge.begin("install")
        bridge.finish(self._result(handoff_url=LINK,
                                   handoff_opened=True))
        snap = bridge.snapshot()["result"]
        self.assertTrue(snap["handoff_opened"])
        self.assertFalse(snap["cert_export"])
        self.assertIsNone(bridge.cert_export_offer())

    def test_handoff_failure_export_fallback_with_reason(self):
        bridge = GuideBridge()
        bridge.begin("install")
        bridge.finish(self._result(
            handoff_error="VendDocuments：refused；"
                          "VendContainer：AFC error 10"))
        snap = bridge.snapshot()["result"]
        self.assertTrue(snap["cert_export"])
        self.assertIn("VendContainer", snap["handoff_error"])
        self.assertIn("AFC error 10", snap["handoff_error"])
        self.assertIsNotNone(bridge.cert_export_offer())

    def test_page_skips_dialog_when_auto_opened(self):
        page = (Path(__file__).parent.parent
                / "seal_installer" / "page.html").read_text(
                    encoding="utf-8")
        self.assertIn("!state.result.handoff_opened", page)
        self.assertIn("state.result.handoff_error", page)
        self.assertIn("交接包没能写入 Seal（", page)


if __name__ == "__main__":
    unittest.main()

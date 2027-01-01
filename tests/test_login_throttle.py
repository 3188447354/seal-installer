import time
import unittest
from types import SimpleNamespace
from unittest import mock

from seal_installer import orchestration
from seal_installer.vendor.baristore.apple import anisette, gsa


class FakeVault:
    def __init__(self):
        self.data = {}

    def get(self, name):
        return self.data.get(name)

    def set(self, name, value):
        self.data[name] = value

    def delete(self, name):
        self.data.pop(name, None)


def make_ctx(vault):
    return SimpleNamespace(
        vault=vault,
        check_cancelled=lambda step: None,
        callbacks=SimpleNamespace(ask_code=lambda m, o: None),
        event=lambda *a: None,
        gs=None, account=None, email="", anisette_server="",
    )


class ServerListTest(unittest.TestCase):
    def test_upstream_server_defaults(self):
        self.assertEqual(anisette.SERVERS, [
            "https://ani.iloader.app",
            "https://mac-ani.jkcoxson.com",
            "https://ani.sidestore.io",
            "https://ani.sidestore.app",
        ])


class FreshLoginThrottleTest(unittest.TestCase):
    def _run(self, login_side_effect, vault=None):
        vault = vault or FakeVault()
        core = orchestration.VendorCore.__new__(orchestration.VendorCore)
        core._shared = {}
        core._inject_anisette_identity = lambda ctx, gs: None
        core._forget_anisette_identity = lambda ctx, gs: None
        core._capture_anisette_identity = lambda ctx, gs: None
        core._save_session = lambda ctx: None
        fake_gs = SimpleNamespace(
            anisette=SimpleNamespace(forget=lambda: None),
            anisette_lock=__import__("threading").Lock(),
        )
        calls = []

        def login_on(gs, email, password, ask):
            calls.append(1)
            raise login_side_effect

        with mock.patch.object(anisette, "attempts",
                               side_effect=lambda pref=None: iter(anisette.SERVERS)), \
             mock.patch.object(anisette, "advertised",
                               return_value={"client_info": "<MacBookPro18,3> <Mac OS X;26.6;25F84>"}), \
             mock.patch.object(gsa, "GrandSlam", return_value=fake_gs), \
             mock.patch.object(gsa, "login_on", side_effect=login_on), \
             mock.patch.object(orchestration.time, "sleep", lambda s: None):
            try:
                core._fresh_login(make_ctx(vault), "a@b.com", "pw")
            except orchestration.StepError as exc:
                return calls, vault, exc
        return calls, vault, None

    def test_service_refused_attempts_capped(self):
        # 两种声明（current-mac/advertised）轮换，
        # 服务拒绝不无限连打。
        calls, _, exc = self._run(gsa.ServiceRefused("HTTP 503"))
        self.assertLessEqual(len(calls), 6)
        self.assertIsNotNone(exc)

    def test_identity_refused_capped_at_ten_fresh_identities(self):
        # 上游：-29004 每台服务器最多换 5 个新身份、最多两台。
        calls, _, exc = self._run(gsa.IdentityRefused("-29004"))
        self.assertEqual(len(calls), 10)
        self.assertIn("账号本身没问题", str(exc))

    def test_stop_no_cooldown_immediate_retry(self):
        calls, vault, exc = self._run(gsa.Stop("429"))
        self.assertEqual(len(calls), 1)
        self.assertIn("限制登录", str(exc))
        self.assertNotIn("15 分钟", str(exc))
        # 无冷却拦截：马上再试会真的发请求（429 当次仍立即停，不连打）
        calls2, _, exc2 = self._run(gsa.Stop("429"), vault=vault)
        self.assertEqual(len(calls2), 1)
        self.assertIn("限制登录", str(exc2))


class PlistPost429Test(unittest.TestCase):
    def test_429_retried_upstream(self):
        src = __import__("inspect").getsource(gsa.GrandSlam.plist_post)
        self.assertIn("asking again", src)
        self.assertIn("r.status == 429 and delay", src)


if __name__ == "__main__":
    unittest.main()


class SavedPasswordTest(unittest.TestCase):
    """登录过的账号密码存保险库：重进续签自动重新登录，不输密码。"""

    def _core_ctx(self, vault, ask_text):
        core = orchestration.VendorCore.__new__(orchestration.VendorCore)
        core._shared = {}
        core._guard = lambda ctx: __import__("contextlib").nullcontext()
        core._resume_session = lambda ctx: False
        core._capture_team = lambda ctx: None
        ctx = SimpleNamespace(
            vault=vault, force_login=False, preset_email="a@b.com",
            target_email="", preset_password=None, mode="refresh",
            callbacks=SimpleNamespace(ask_text=ask_text),
            event=lambda *a: None, gs=None, account=None, email="",
            password=None, anisette_server="")
        return core, ctx

    def test_saved_password_used_and_resaved(self):
        from seal_installer import accounts, secret_store
        vault = FakeVault()
        secret_store.vault_set_json(
            vault, accounts.password_entry("a@b.com"),
            {"password": "saved-pw"})
        core, ctx = self._core_ctx(
            vault, lambda prompt, secret: self.fail("不该问密码"))
        seen = []
        core._fresh_login = lambda c, e, p: seen.append((e, p))
        core.login(ctx)
        self.assertEqual(seen, [("a@b.com", "saved-pw")])

    def test_typed_password_saved_for_next_time(self):
        from seal_installer import accounts, secret_store
        vault = FakeVault()
        core, ctx = self._core_ctx(vault, lambda prompt, secret: "typed-pw")
        core._fresh_login = lambda c, e, p: None
        core.login(ctx)
        saved = secret_store.vault_get_json(
            vault, accounts.password_entry("a@b.com"))
        self.assertEqual(saved["password"], "typed-pw")

    def test_stale_saved_password_cleared_and_reasked(self):
        from seal_installer import accounts, secret_store
        vault = FakeVault()
        secret_store.vault_set_json(
            vault, accounts.password_entry("a@b.com"),
            {"password": "old-pw"})
        core, ctx = self._core_ctx(vault, lambda prompt, secret: "new-pw")
        calls = []

        def fresh(c, e, p):
            calls.append(p)
            if p == "old-pw":
                raise orchestration.StepError(
                    "login", "Apple ID 或密码不对，已停止。确认后重试。")
        core._fresh_login = fresh
        core.login(ctx)
        self.assertEqual(calls, ["old-pw", "new-pw"])
        saved = secret_store.vault_get_json(
            vault, accounts.password_entry("a@b.com"))
        self.assertEqual(saved["password"], "new-pw")

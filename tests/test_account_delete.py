"""删账号彻底清：不残留、不被后台旧缓存复活、旧残留能清。

MJ 实测：删过的账号记录还留在列表显示「去验证」。根因是后台
补记线程（证书到期/名额）持有删除前的登记缓存，删除后
update_meta/_save_session 把整份旧登记写回保险库，账号复活但
会话已被删，于是显示去验证。
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from seal_installer import accounts as accounts_mod
from seal_installer import secret_store
from seal_installer.web import AppService
from tests.test_accounts import seed_account
from tests.test_orchestration import FakeVault


class DeleteThoroughTest(unittest.TestCase):
    def test_stale_background_registry_cannot_resurrect(self):
        vault = FakeVault()
        registry = seed_account(vault, "a@example.com", current=True)
        seed_account(vault, "b@example.com")
        # 后台线程在删除前载入的旧缓存
        stale = accounts_mod.AccountRegistry(vault)
        stale.accounts()
        self.assertTrue(registry.delete("b@example.com"))
        # 后台补记迟到写入：不能把删掉的账号写回来
        stale.update_meta("b@example.com", cert_expires=9999999999)
        stale.upsert("b@example.com", team_id="TEAMB")
        fresh = accounts_mod.AccountRegistry(vault)
        self.assertEqual(
            [a["email"] for a in fresh.public()], ["a@example.com"])
        self.assertIsNone(
            vault.get(accounts_mod.session_entry("b@example.com")))

    def test_delete_purges_all_entries_and_legacy(self):
        vault = FakeVault()
        registry = seed_account(vault, "a@example.com", current=True)
        vault.set(accounts_mod.route_entry("a@example.com"), b"route")
        vault.set(accounts_mod.cert_entry("a@example.com"), b"cert")
        # 旧单账号残留（同邮箱会话 + 路线 + 私钥 + legacy plist）
        secret_store.vault_set_json(
            vault, secret_store.APPLE_SESSION,
            {"email": "a@example.com", "xcode_token": "tok"})
        secret_store.vault_set_json(
            vault, secret_store.ANISETTE_ROUTE, {"server": "s"})
        vault.set(secret_store.SIGNING_KEY, b"legacy-key")
        vault.set(secret_store.APPLE_SESSION + "-legacy-plist", b"plist")
        secret_store.vault_set_json(
            vault, secret_store.INSTALLER_RECORD,
            {"main_id": "com.mjorb.seal.TEAMAAAAAA",
             "signing_email": "a@example.com", "team_id": "TEAMAAAAAA"})
        self.assertTrue(registry.delete("a@example.com"))
        for entry in (
                accounts_mod.session_entry("a@example.com"),
                accounts_mod.route_entry("a@example.com"),
                accounts_mod.key_entry("a@example.com"),
                accounts_mod.cert_entry("a@example.com"),
                secret_store.APPLE_SESSION,
                secret_store.ANISETTE_ROUTE,
                secret_store.SIGNING_KEY,
                secret_store.APPLE_SESSION + "-legacy-plist"):
            self.assertIsNone(vault.get(entry), entry)
        fresh = accounts_mod.AccountRegistry(vault)
        self.assertEqual(fresh.public(), [])
        self.assertEqual(fresh.current_email(), "")
        record = secret_store.vault_get_json(
            vault, secret_store.INSTALLER_RECORD) or {}
        self.assertNotEqual(record.get("signing_email"), "a@example.com")
        # 重启后旧单账号迁移也不能把删掉的账号迁回来
        self.assertEqual(
            accounts_mod.AccountRegistry(vault).public(), [])

    def test_residual_record_without_session_can_be_deleted(self):
        # 已残留形态：登记还在、会话没了（显示去验证），再删必须清掉
        vault = FakeVault()
        registry = accounts_mod.AccountRegistry(vault)
        registry.upsert("ghost@example.com", team_id="TEAMGHOST1")
        self.assertFalse(registry.public()[0]["logged_in"])
        self.assertTrue(registry.delete("ghost@example.com"))
        self.assertEqual(
            accounts_mod.AccountRegistry(vault).public(), [])
        # 残留条目不在登记里时删也清得掉（幂等彻底删）
        vault.set(accounts_mod.key_entry("ghost@example.com"), b"k")
        secret_store.vault_set_json(
            vault, accounts_mod.session_entry("ghost@example.com"),
            {"email": "ghost@example.com"})
        self.assertTrue(registry.delete("ghost@example.com"))
        self.assertIsNone(
            vault.get(accounts_mod.key_entry("ghost@example.com")))
        self.assertIsNone(
            vault.get(accounts_mod.session_entry("ghost@example.com")))

    def test_explicit_relogin_revives_deleted_account(self):
        vault = FakeVault()
        registry = seed_account(vault, "a@example.com", current=True)
        registry.delete("a@example.com")
        # 非显式 upsert（后台/恢复）不复活
        registry.upsert("a@example.com")
        self.assertEqual(registry.public(), [])
        # 用户重新添加登录（revive）才回来
        registry.upsert("a@example.com", revive=True)
        self.assertEqual(
            [a["email"] for a in registry.public()], ["a@example.com"])

    def test_delete_other_account_keeps_legacy_of_remaining(self):
        vault = FakeVault()
        registry = seed_account(vault, "a@example.com", current=True)
        seed_account(vault, "b@example.com")
        secret_store.vault_set_json(
            vault, secret_store.APPLE_SESSION,
            {"email": "a@example.com", "xcode_token": "tok"})
        vault.set(secret_store.SIGNING_KEY, b"legacy-key")
        registry.delete("b@example.com")
        # 旧条目属于 a，不能误删
        self.assertIsNotNone(vault.get(secret_store.APPLE_SESSION))
        self.assertIsNotNone(vault.get(secret_store.SIGNING_KEY))
        self.assertTrue(registry.has_session("a@example.com"))

    def test_service_delete_clears_portal_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = FakeVault()
            seed_account(vault, "a@example.com", current=True)
            service = AppService(
                SimpleNamespace(state_dir=Path(tmp)), vault)
            service._portal_apps["a@example.com"] = {"status": "ok"}
            self.assertTrue(service.delete_account("a@example.com"))
            self.assertNotIn("a@example.com", service._portal_apps)
            account = service.snapshot_extra()["account"]
            self.assertEqual(account["accounts"], [])
            self.assertEqual(account["email"], "")


class NoHandoffTest(unittest.TestCase):
    def test_page_has_no_bootstrap_handoff_button(self):
        page = (
            Path(__file__).resolve().parent.parent
            / "seal_installer" / "page.html"
        ).read_text(encoding="utf-8")
        self.assertNotIn("打开 Seal 完成交接", page)
        self.assertNotIn("seal://bootstrap?package=", page)
        self.assertNotIn("bootstrap_pending", page)

    def test_orchestration_writes_no_bootstrap_package(self):
        source = (
            Path(__file__).resolve().parent.parent
            / "seal_installer" / "orchestration.py"
        ).read_text(encoding="utf-8")
        self.assertNotIn("BOOTSTRAP_FILENAME", source)
        self.assertNotIn("encrypt_package", source)
        self.assertNotIn("vault_set_json(\n            ctx.vault,\n            secret_store.PENDING_BOOTSTRAP", source)


if __name__ == "__main__":
    unittest.main()

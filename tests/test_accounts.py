"""多 Apple ID：登记表、旧单账号迁移、续签选账号、删除隔离。"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from seal_installer import accounts as accounts_mod
from seal_installer import secret_store
from seal_installer.apps import AppRecord
from seal_installer.orchestration import StepError
from seal_installer.web import AppService
from tests.test_orchestration import FakeCore, FakeVault, make_installer


def seed_account(vault, email, *, current=False, key=b"key"):
    registry = accounts_mod.AccountRegistry(vault)
    registry.upsert(email, team_id="TEAM" + email[:1].upper(),
                    cert_serial="SERIAL-" + email)
    secret_store.vault_set_json(
        vault, accounts_mod.session_entry(email), {"email": email})
    if key:
        vault.set(accounts_mod.key_entry(email), key)
    if current:
        registry.set_current(email)
    return registry


class RegistryTest(unittest.TestCase):
    def test_legacy_single_account_migrates(self):
        vault = FakeVault()
        secret_store.vault_set_json(
            vault, secret_store.APPLE_SESSION,
            {"email": "Old@Example.com", "xcode_token": "tok"})
        secret_store.vault_set_json(
            vault, secret_store.ANISETTE_ROUTE, {"server": "s"})
        vault.set(secret_store.SIGNING_KEY, b"legacy-key")
        secret_store.vault_set_json(
            vault, secret_store.INSTALLER_RECORD,
            {"team_id": "ABC1234567", "cert_serial": "00AB"})
        registry = accounts_mod.AccountRegistry(vault)
        self.assertEqual(registry.current_email(), "old@example.com")
        self.assertTrue(registry.has_session("old@example.com"))
        self.assertTrue(registry.has_key("old@example.com"))
        self.assertEqual(registry.current()["team_id"], "ABC1234567")
        # 旧条目删掉，不留两份
        for legacy in (secret_store.APPLE_SESSION,
                       secret_store.ANISETTE_ROUTE,
                       secret_store.SIGNING_KEY):
            self.assertIsNone(vault.get(legacy))

    def test_multiple_accounts_isolated_and_delete(self):
        vault = FakeVault()
        registry = seed_account(vault, "a@example.com", current=True,
                                key=b"key-a")
        seed_account(vault, "b@example.com", key=b"key-b")
        registry.reload()
        self.assertEqual(
            [a["email"] for a in registry.public()],
            ["a@example.com", "b@example.com"])
        self.assertTrue(registry.public()[0]["current"])
        # 快照不带会话/私钥；序列号是签名证书页明示字段，要带
        for item in registry.public():
            self.assertIn("cert_serial", item)
            self.assertNotIn("session", item)
        self.assertEqual(
            vault.get(accounts_mod.key_entry("a@example.com")), b"key-a")
        self.assertEqual(
            vault.get(accounts_mod.key_entry("b@example.com")), b"key-b")
        # 切换 + 删除当前，顺延下一个且秘密删干净
        self.assertTrue(registry.set_current("b@example.com"))
        self.assertTrue(registry.delete("b@example.com"))
        self.assertEqual(registry.current_email(), "a@example.com")
        self.assertIsNone(vault.get(accounts_mod.session_entry("b@example.com")))
        self.assertIsNone(vault.get(accounts_mod.key_entry("b@example.com")))
        self.assertTrue(registry.has_session("a@example.com"))

    def test_legacy_key_adopted_by_first_account(self):
        vault = FakeVault()
        vault.set(secret_store.SIGNING_KEY, b"orphan-key")
        registry = accounts_mod.AccountRegistry(vault)
        registry.upsert("first@example.com")
        self.assertEqual(
            vault.get(accounts_mod.key_entry("first@example.com")),
            b"orphan-key")
        self.assertIsNone(vault.get(secret_store.SIGNING_KEY))


class RefreshAccountChoiceTest(unittest.TestCase):
    def _app(self, signing_email):
        return AppRecord(
            id="app1", source="upload", name="Demo", version="1.0",
            bundle_id="com.example.demo", installed_at=1,
            signed_id="com.example.demo.TEAM", team_id="TEAM",
            cert_serial="S", signing_email=signing_email)

    def test_refresh_uses_signing_account_not_current(self):
        with tempfile.TemporaryDirectory() as tmp:
            core, events = FakeCore(), []
            installer = make_installer(tmp, core, events)
            seed_account(installer.vault, "a@example.com", current=True)
            seed_account(installer.vault, "b@example.com")
            seen = {}

            class Core(FakeCore):
                def login(self, ctx):
                    seen["target"] = ctx.target_email
                    ctx.email = ctx.target_email

            installer.core = Core()
            installer.run("refresh", app=self._app("b@example.com"))
            self.assertEqual(seen["target"], "b@example.com")
            # 当前选中不被续签抢走
            registry = accounts_mod.AccountRegistry(installer.vault)
            self.assertEqual(registry.current_email(), "a@example.com")

    def test_refresh_deleted_signing_account_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            core, events = FakeCore(), []
            installer = make_installer(tmp, core, events)
            seed_account(installer.vault, "a@example.com", current=True)
            with self.assertRaises(StepError) as caught:
                installer.run("refresh", app=self._app("gone@example.com"))
            self.assertIn("重新添加", caught.exception.message)
            self.assertEqual(core.calls, [])  # 不偷偷换账号开跑

    def test_install_uses_current_account(self):
        with tempfile.TemporaryDirectory() as tmp:
            core, events = FakeCore(), []
            installer = make_installer(tmp, core, events)
            seed_account(installer.vault, "a@example.com")
            seed_account(installer.vault, "b@example.com", current=True)
            seen = {}

            class Core(FakeCore):
                def login(self, ctx):
                    seen["target"] = ctx.target_email
                    ctx.email = ctx.target_email

            installer.core = Core()
            app = self._app("")
            app.installed_at = 0
            installer.run("install", app=app)
            self.assertEqual(seen["target"], "b@example.com")


class WebAccountActionTest(unittest.TestCase):
    def test_snapshot_and_select_delete(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = FakeVault()
            seed_account(vault, "a@example.com", current=True)
            seed_account(vault, "b@example.com")
            service = AppService(
                SimpleNamespace(state_dir=Path(tmp)), vault)
            account = service.snapshot_extra()["account"]
            self.assertEqual(account["email"], "a@example.com")
            self.assertEqual(len(account["accounts"]), 2)
            self.assertTrue(service.select_account("b@example.com"))
            account = service.snapshot_extra()["account"]
            self.assertEqual(account["email"], "b@example.com")
            self.assertTrue(service.delete_account("b@example.com"))
            account = service.snapshot_extra()["account"]
            self.assertEqual(account["email"], "a@example.com")
            self.assertEqual(len(account["accounts"]), 1)

    def test_snapshot_backfills_team_from_installer_record(self):
        """单独登录旧版不写 Team：快照从安装记录 main_id 反推回填，
        签名抽屉默认 Bundle ID 才能追加 TeamID。"""
        with tempfile.TemporaryDirectory() as tmp:
            vault = FakeVault()
            service = AppService(
                SimpleNamespace(state_dir=Path(tmp)), vault)
            service.accounts.upsert("a@example.com")
            secret_store.vault_set_json(
                vault, secret_store.INSTALLER_RECORD,
                {"main_id": "com.mjorb.seal.CT8QZ7352B",
                 "signing_email": "a@example.com"})
            extra = service.snapshot_extra()
            self.assertEqual(
                extra["account"]["accounts"][0]["team_id"], "CT8QZ7352B")
            self.assertEqual(
                service.accounts.get("a@example.com")["team_id"],
                "CT8QZ7352B")

    def test_snapshot_backfills_team_from_old_registry_record(self):
        """MJ 旧数据形态：账号登记 team_id 空、保险库无安装记录，
        apps.json 登记只有 signed_id（com.mjorb.seal.CT8QZ7352B）、
        signing_email/team_id 都空。打开页面即应反推 Team，签名抽屉
        默认 Bundle ID 显示追加值，归属写回登记。"""
        with tempfile.TemporaryDirectory() as tmp:
            vault = FakeVault()
            service = AppService(
                SimpleNamespace(state_dir=Path(tmp)), vault)
            service.accounts.upsert("a@example.com")
            service.registry.ensure_seal_official(
                version="1.1.6", installed_at=1700000000,
                expires=1700604800,
                signed_id="com.mjorb.seal.CT8QZ7352B")
            extra = service.snapshot_extra()
            self.assertEqual(
                extra["account"]["accounts"][0]["team_id"], "CT8QZ7352B")
            # 已装 Seal 只在已安装，待安装无内置包
            self.assertEqual(extra["apps"]["pending"], [])
            seal = next(i for i in extra["apps"]["installed"]
                        if i["source"] == "seal")
            self.assertEqual(
                seal["signed_id"], "com.mjorb.seal.CT8QZ7352B")
            record = service.registry.get(seal["id"])
            self.assertEqual(record.signing_email, "a@example.com")
            self.assertEqual(record.team_id, "CT8QZ7352B")

    def test_page_account_list_markers(self):
        page = (
            Path(__file__).resolve().parent.parent
            / "seal_installer" / "page.html"
        ).read_text(encoding="utf-8")
        for marker in (
            "Apple ID 证书", "添加账号", "重新验证", "select_account",
            "delete_account", "还没有 Apple ID", "名称未记录",
            "已签名", "view-addaccount", "navbar", "无法再续签",
            "signing_email",
            # wd 长按菜单 + 删除系统弹窗 + 表单聚焦/禁用
            "复制邮箱", "重新验证 Apple ID", "删除 Apple ID？",
            "confirmDeleteAccount", "attachLongPress",
            "updateLoginButton", "enterkeyhint",
        ):
            self.assertIn(marker, page)
        self.assertNotIn("deleteAccountArmed", page)
        # 真机四处：页签下划线不被标签样式撑高、我的页无 +、
        # 行图标 SVG 非几何符号、值不全绿、导入 label 有描边样式
        self.assertIn(".tabs > div:not(.tab-ink)", page)
        self.assertIn(".tabs > .tab-ink", page)
        self.assertIn(
            '$("upload-button").classList.toggle("reserve-hidden", view !== "apps")',
            page)
        for glyph in ("▣", "⬢", "☰", "⧉"):
            self.assertNotIn(glyph, page)
        self.assertNotIn(".group-row .val.ok", page)
        self.assertIn(".wd-action.outline", page)
        self.assertNotIn("button.wd-action", page)


if __name__ == "__main__":
    unittest.main()

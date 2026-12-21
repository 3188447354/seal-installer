"""签名抽屉改 Bundle ID：校验、自定义身份、换账号、续签沿用。"""

from __future__ import annotations

import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

from seal_installer.identity import validate_bundle_id
from seal_installer.orchestration import (
    Callbacks,
    ConfigError,
    Context,
    Installer,
    InstallerConfig,
    StepError,
    VendorCore,
)
from seal_installer.seal_package import (
    BundleInfo,
    PackageInfo,
    bundle_entitlements,
    mapped_ids,
)
from seal_installer.web import AppService, GuideServer
from tests.test_apps import FakeVault, make_ipa
from tests.test_orchestration import FakeCore, make_installer


def fake_package(main_id="com.example.demo", ext_id="com.example.demo.Widget"):
    main = BundleInfo(
        dir="Payload/Demo.app", kind="app", original_id=main_id,
        name="Demo", version="1", build="1", executable="Demo",
        info={}, entitlements={},
    )
    ext = BundleInfo(
        dir="Payload/Demo.app/PlugIns/Widget.appex", kind="appex",
        original_id=ext_id, name="Widget", version="1", build="1",
        executable="Widget", info={}, entitlements={},
    )
    return PackageInfo(path=Path("demo.ipa"), main=main, extensions=[ext])


class ValidateBundleIDTest(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(validate_bundle_id(" com.example.app-1 "),
                         "com.example.app-1")
        self.assertEqual(validate_bundle_id("a.b"), "a.b")

    def test_invalid(self):
        for bad in ("", "single", ".com.example", "com.example.",
                    "com..example", "com.ex_ample", "-com.example",
                    "com.example-", "com.*.app", "com example.app",
                    "com.example/app", None, 123):
            with self.assertRaises(ValueError, msg=repr(bad)):
                validate_bundle_id(bad)


class MappedIDsCustomTest(unittest.TestCase):
    def test_upload_custom_and_extension_suffix(self):
        package = fake_package()
        ids = mapped_ids(package, "ABC1234567", seal=False,
                         main_id_override="org.me.custom")
        self.assertEqual(ids[package.main.dir], "org.me.custom")
        self.assertEqual(ids[package.extensions[0].dir],
                         "org.me.custom.Widget")

    def test_upload_default_appends_team(self):
        package = fake_package()
        ids = mapped_ids(package, "ABC1234567", seal=False)
        self.assertEqual(ids[package.main.dir],
                         "com.example.demo.ABC1234567")

    def test_seal_default_and_custom(self):
        package = fake_package(
            "com.mjorb.seal", "com.mjorb.seal.LiveActivity")
        ids = mapped_ids(package, "ABC1234567", seal=True)
        self.assertEqual(ids[package.main.dir], "com.mjorb.seal.ABC1234567")
        self.assertEqual(ids[package.extensions[0].dir],
                         "com.mjorb.seal.ABC1234567.LiveActivity")
        ids = mapped_ids(package, "ABC1234567", seal=True,
                         main_id_override="org.me.seal")
        self.assertEqual(ids[package.main.dir], "org.me.seal")
        self.assertEqual(ids[package.extensions[0].dir],
                         "org.me.seal.LiveActivity")

    def test_entitlements_follow_custom(self):
        package = fake_package()
        out = bundle_entitlements(
            package.main, team_id="ABC1234567",
            app_id_identifier="org.me.custom",
            profile_entitlements={"get-task-allow": True}, seal=False,
        )
        self.assertEqual(out["application-identifier"],
                         "ABC1234567.org.me.custom")


class OrchestrationBundleIDTest(unittest.TestCase):
    def test_invalid_bundle_id_stops_before_core(self):
        with tempfile.TemporaryDirectory() as tmp:
            core, events = FakeCore(), []
            app = SimpleNamespace(
                id="abc", source="upload", name="Demo", signed_id="",
                team_id="", cert_serial="", signing_email="", expires=0,
                version="1", ipa_path="demo.ipa",
            )
            with self.assertRaises(ConfigError):
                make_installer(tmp, core, events).run(
                    "install", app=app, options={"bundle_id": "bad id!"})
            self.assertEqual(core.calls, [])

    def test_custom_bundle_and_account_reach_context(self):
        with tempfile.TemporaryDirectory() as tmp:
            seen = {}

            class Core(FakeCore):
                def portal(self, ctx):
                    seen["bundle"] = ctx.custom_bundle_id
                    seen["account"] = ctx.target_email
                    super().portal(ctx)

            core, events = Core(), []
            app = SimpleNamespace(
                id="seal-official", source="seal", name="Seal",
                signed_id="", team_id="", cert_serial="",
                signing_email="", expires=0, version="1.1.6",
                ipa_path=None,
            )
            make_installer(tmp, core, events).run(
                "install", app=app,
                options={"bundle_id": "org.me.seal",
                         "account_email": "User@Example.com"})
            self.assertEqual(seen["bundle"], "org.me.seal")
            self.assertEqual(seen["account"], "user@example.com")


class PortalMainIDTest(unittest.TestCase):
    """VendorCore.portal 定身份：自定义优先、续签沿用登记、默认追加。"""

    def _portal_ctx(self, **kw):
        config = InstallerConfig(state_dir=Path("/tmp"), offline_doctor=True)
        ctx = Context(config=config, callbacks=Callbacks(),
                      vault=FakeVault(), **kw)
        ctx.gs = object()
        ctx.account = object()
        ctx.udid = "udid"
        ctx.email = "user@example.com"
        return ctx

    def _run_portal(self, ctx):
        from seal_installer.vendor.baristore.apple import portal as portal_mod

        class FakePortal:
            def __init__(self, gs, account):
                pass

            def ensure_device(self, *args):
                pass

        core = VendorCore()
        core._guard = lambda c: contextmanager(lambda: (yield))()
        core._select_team = lambda c, p: SimpleNamespace(
            id="ABC1234567", name="Team", free=True)
        core._certificate = lambda c, p, t: SimpleNamespace(
            serial="01", der=b"", key=None, machine_id="")
        core._registry = lambda c: SimpleNamespace(
            update_meta=lambda *a, **k: None)
        core._capture_anisette_identity = lambda c, gs: None
        core._save_session = lambda c: None
        core._try_profile_refresh = lambda c, p: True
        core._saved_team = lambda c: SimpleNamespace(
            id="ABC1234567", name="Team", free=True)
        core._local_certificate = lambda c: SimpleNamespace(
            serial="01", der=b"", key=None, machine_id="")
        original = portal_mod.Portal
        portal_mod.Portal = FakePortal
        try:
            core.portal(ctx)
        finally:
            portal_mod.Portal = original

    def test_refresh_upload_keeps_custom_signed_id(self):
        ctx = self._portal_ctx(
            mode="refresh", app_source="upload",
            app_record={"signed_id": "org.me.custom"})
        self._run_portal(ctx)
        self.assertEqual(ctx.main_id, "org.me.custom")

    def test_refresh_seal_keeps_registered_id(self):
        ctx = self._portal_ctx(mode="refresh", app_source="seal")
        ctx.record = {"main_id": "org.me.seal"}
        self._run_portal(ctx)
        self.assertEqual(ctx.main_id, "org.me.seal")

    def test_install_seal_custom_wins_over_default(self):
        ctx = self._portal_ctx(
            mode="install", app_source="seal",
            custom_bundle_id="org.me.seal")
        # package 为空会在定身份后停下，main_id 已是自定义值
        with self.assertRaises(StepError):
            self._run_portal(ctx)
        self.assertEqual(ctx.main_id, "org.me.seal")

    def test_install_seal_default_appends_team(self):
        ctx = self._portal_ctx(mode="install", app_source="seal")
        with self.assertRaises(StepError):
            self._run_portal(ctx)
        self.assertEqual(ctx.main_id, "com.mjorb.seal.ABC1234567")


class WebBundleIDTest(unittest.TestCase):
    def _service(self, tmp):
        config = InstallerConfig(state_dir=Path(tmp), offline_doctor=True)
        vault = FakeVault()
        service = AppService(config, vault)
        service.accounts.upsert("a@example.com", team_id="TEAMAAAAAA")
        service.accounts.upsert("b@example.com", team_id="TEAMBBBBBB")
        service.accounts.set_current("a@example.com")
        return service

    def test_snapshot_default_follows_current_account(self):
        with tempfile.TemporaryDirectory() as tmp:
            service = self._service(tmp)
            status, _ = service.accept_upload(make_ipa(Path(tmp) / "demo.ipa"))
            self.assertEqual(status, 200)
            pending = service.snapshot_extra()["apps"]["pending"]
            self.assertEqual([a["source"] for a in pending], ["upload"])
            demo = pending[0]
            self.assertEqual(demo["default_bundle_id"],
                             "com.example.demo.TEAMAAAAAA")
            self.assertTrue(demo["team_known"])
            service.select_account("b@example.com")
            pending = service.snapshot_extra()["apps"]["pending"]
            demo = pending[0]
            self.assertEqual(demo["default_bundle_id"],
                             "com.example.demo.TEAMBBBBBB")
            self.assertEqual(demo["signing_email"], "b@example.com")

    def test_install_action_custom_bundle_and_account_switch(self):
        with tempfile.TemporaryDirectory() as tmp:
            service = self._service(tmp)
            ipa = make_ipa(Path(tmp) / "demo.ipa")
            status, data = service.accept_upload(ipa)
            self.assertEqual(status, 200)
            app_id = data["app"]["id"]
            runs = []

            def runner(mode, callbacks, cancelled, app=None, options=None):
                runs.append((mode, getattr(app, "id", ""), options))
                return SimpleNamespace(
                    mode=mode, version="2.3.4", expires=1893456000,
                    profile_only=False, app_name="Demo",
                    main_id="org.me.custom", team_id="TEAMBBBBBB",
                    cert_serial="01", account_email="b@example.com",
                )

            server = GuideServer(
                runner, "install", log_provider=lambda: [],
                app_service=service)
            try:
                status, data = server.handle_action({
                    "action": "install_app", "app_id": app_id,
                    "bundle_id": "bad id!",
                })
                self.assertEqual(status, 400)
                self.assertEqual(runs, [])
                status, data = server.handle_action({
                    "action": "install_app", "app_id": app_id,
                    "bundle_id": "org.me.custom",
                    "account_email": "b@example.com",
                })
                self.assertEqual(status, 200, data)
                server._runner_thread.join(timeout=5)
                self.assertEqual(runs[0][2], {
                    "bundle_id": "org.me.custom",
                    "account_email": "b@example.com",
                })
                # 同时更新当前选中账号
                self.assertEqual(service.accounts.current_email(),
                                 "b@example.com")
                # 登记实际签名身份，续签沿用
                record = service.registry.get(app_id)
                self.assertEqual(record.signed_id, "org.me.custom")
            finally:
                server.stop()

    def test_page_sign_drawer_markers(self):
        page = (
            Path(__file__).resolve().parent.parent
            / "seal_installer" / "page.html"
        ).read_text(encoding="utf-8")
        for marker in ("签名并安装", "openSignDrawer", "pickSignAccount",
                       "signBundleTouched", "openBundleSubDrawer", "subdrawer"):
            self.assertIn(marker, page)
        self.assertNotIn("清空恢复默认", page)


if __name__ == "__main__":
    unittest.main()

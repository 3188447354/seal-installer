"""签名提速：步骤砍简、续签只更新描述文件、扩展共享主描述文件。"""

from __future__ import annotations

import datetime
import plistlib
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from seal_installer import accounts as accounts_mod
from seal_installer.accounts import AccountRegistry, cert_entry, key_entry
from seal_installer.orchestration import (
    MODE_STEPS,
    Callbacks,
    Context,
    InstallerConfig,
    VendorCore,
)
from seal_installer.seal_package import (
    BundleInfo,
    PackageInfo,
    bundle_entitlements,
    independent_extension_dirs,
)
from seal_installer.vendor.baristore import crypto
from tests.test_orchestration import FakeCore, FakeVault, make_installer
from tests.test_snapshot_options import TEAM, make_cert, make_detailed_ipa


class StepTrimTest(unittest.TestCase):
    def test_install_and_refresh_drop_doctor_download(self):
        self.assertNotIn("doctor", MODE_STEPS["install"])
        self.assertNotIn("download", MODE_STEPS["install"])
        self.assertNotIn("doctor", MODE_STEPS["refresh"])
        self.assertNotIn("download", MODE_STEPS["refresh"])
        # 续签不自动打开应用
        self.assertNotIn("open", MODE_STEPS["refresh"])
        self.assertEqual(MODE_STEPS["pair"], ("pair",))
        self.assertEqual(MODE_STEPS["check"], ("doctor",))

    def test_profile_only_refresh_is_pair_login_portal(self):
        with tempfile.TemporaryDirectory() as tmp:
            core, events = FakeCore(profile_only=True), []
            result = make_installer(tmp, core, events).run("refresh")
            self.assertEqual(core.calls, ["pair", "login", "portal"])
            self.assertTrue(result.profile_only)


class ExtensionShareTest(unittest.TestCase):
    def test_all_extensions_share_main_profile(self):
        main = BundleInfo(
            "Payload/Demo.app", "app", "com.example.demo", "Demo",
            "1", "1", "Demo", {}, {})
        ext = BundleInfo(
            "Payload/Demo.app/PlugIns/Widget.appex", "appex",
            "com.example.demo.Widget", "Widget", "1", "1", "Widget",
            {}, {"com.apple.developer.healthkit": True,
                 "com.apple.security.application-groups": ["group.x"]})
        package = PackageInfo(path=Path("demo.ipa"), main=main,
                              extensions=[ext])
        # 扩展能力再多也不单独注册 App ID、不占名额
        self.assertEqual(independent_extension_dirs(package), set())

    def test_shared_extension_drops_unauthorized_capability(self):
        # 共享主描述文件时扩展未授权能力降级去掉，不阻断签名
        ext = BundleInfo(
            "Payload/Seal.app/PlugIns/T.appex", "appex",
            "com.mjorb.seal.T", "T", "1", "1", "T", {},
            {"com.apple.developer.healthkit": True})
        profile = {
            "application-identifier": f"{TEAM}.com.mjorb.seal.{TEAM}",
            "com.apple.developer.team-identifier": TEAM,
            "get-task-allow": True,
        }
        entitlements = bundle_entitlements(
            ext, team_id=TEAM,
            app_id_identifier=f"com.mjorb.seal.{TEAM}",
            profile_entitlements=profile, seal=True, shared=True)
        self.assertNotIn("com.apple.developer.healthkit", entitlements)
        self.assertEqual(
            entitlements["application-identifier"],
            f"{TEAM}.com.mjorb.seal.{TEAM}")


class RefreshProfileOnlyTest(unittest.TestCase):
    """续签快路：只下载新描述文件装上，不查 Team/设备/证书/App ID 列表，
    不读安装包。"""

    def _ctx(self, tmp, *, portal_app_id="42"):
        key, cert_der = make_cert()
        vault = FakeVault()
        registry = AccountRegistry(vault)
        registry.upsert(
            "a@example.com", team_id=TEAM, team_name="Team",
            cert_serial="1234")
        vault.set(key_entry("a@example.com"), crypto.rsa_to_der(key))
        vault.set(cert_entry("a@example.com"), cert_der)
        ctx = Context(
            config=InstallerConfig(state_dir=Path(tmp),
                                   offline_doctor=True),
            callbacks=Callbacks(), vault=vault, mode="refresh",
            app_source="upload", app_name="Demo",
            app_record={
                "signed_id": f"com.example.demo.{TEAM}",
                "team_id": TEAM, "cert_serial": "1234",
                "signing_email": "a@example.com",
                "portal_app_id": portal_app_id,
            })
        ctx.gs = object()
        ctx.account = object()
        ctx.session = object()
        ctx.udid = "udid"
        ctx.email = "a@example.com"
        ctx.accounts = registry
        ctx.preset_ipa_path = Path(tmp) / "gone.ipa"  # 包不在也不影响
        return ctx, cert_der

    def _profile_bytes(self, cert_der, expires):
        return plistlib.dumps({
            "TeamIdentifier": [TEAM],
            "Entitlements": {
                "application-identifier":
                    f"{TEAM}.com.example.demo.{TEAM}",
                "com.apple.developer.team-identifier": TEAM,
                "get-task-allow": True,
            },
            "ExpirationDate": expires,
            "DeveloperCertificates": [cert_der],
            "ProvisionedDevices": ["udid"],
            "UUID": "profile-uuid",
        })

    def _run(self, ctx, cert_der, *, profile_error=None,
             device_profiles=None, ignore_same_uuid=False,
             install_noop=False, direct=False):
        from seal_installer.vendor.baristore.apple import portal as portal_mod
        from seal_installer.vendor.baristore.device import services

        calls = []
        profile_bytes = self._profile_bytes

        class FakePortal:
            def __init__(self, gs, account):
                pass

            def teams(self):
                calls.append("teams")
                return [SimpleNamespace(id=TEAM, name="Team", free=True)]

            def ensure_device(self, *args):
                calls.append("ensure_device")

            def certificates(self, team):
                calls.append("certificates")
                return []

            def app_id_inventory(self, team):
                calls.append("app_id_inventory")
                return SimpleNamespace(
                    app_ids=[SimpleNamespace(
                        id="42",
                        identifier=f"com.example.demo.{TEAM}",
                        name="Demo", features={}, expires=0)],
                    max_quantity=10, available_quantity=9)

            def add_app_id(self, team, identifier, name):
                calls.append(("add_app_id", identifier))
                return SimpleNamespace(
                    id="43", identifier=identifier, name=name,
                    features={}, expires=0)

            def profile(self, team, app):
                calls.append(("profile", app.id, app.identifier))
                if profile_error:
                    raise profile_error
                return profile_bytes(
                    cert_der, datetime.datetime(
                        2027, 1, 1, tzinfo=datetime.timezone.utc))

        core = VendorCore()
        core._guard = lambda c: contextmanager(lambda: (yield))()
        installed_profiles = []
        device = list(device_profiles or [])
        removed = []

        def fake_install(session, profile):
            installed_profiles.append(profile)
            if install_noop:
                return
            uuid = plistlib.loads(profile).get("UUID")
            if ignore_same_uuid and any(
                    plistlib.loads(p).get("UUID") == uuid
                    for p in device):
                return  # 设备静默不收同 UUID 的新描述文件
            device[:] = [
                p for p in device
                if plistlib.loads(p).get("UUID") != uuid]
            device.append(profile)

        def fake_remove(session, uuid):
            removed.append(uuid)
            device[:] = [
                p for p in device
                if plistlib.loads(p).get("UUID") != uuid]

        outcome = None
        with mock.patch.object(portal_mod, "Portal", FakePortal), \
                mock.patch.object(
                    services, "installed_apps",
                    lambda session: [{
                        "CFBundleIdentifier":
                            f"com.example.demo.{TEAM}"}]), \
                mock.patch.object(
                    services, "install_profile", fake_install), \
                mock.patch.object(
                    services, "installed_profiles",
                    lambda session: list(device), create=True), \
                mock.patch.object(
                    services, "remove_profile", fake_remove,
                    create=True):
            if direct:
                ctx.team = SimpleNamespace(
                    id=TEAM, name="Team", free=True)
                ctx.cert = core._local_certificate(ctx)
                ctx.main_id = f"com.example.demo.{TEAM}"
                outcome = core._try_profile_refresh(
                    ctx, FakePortal(None, None))
            else:
                core.portal(ctx)
        ctx._device_profiles = device
        ctx._removed_profiles = removed
        return calls, installed_profiles, outcome

    def test_refresh_only_downloads_and_installs_profile(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx, cert_der = self._ctx(tmp)
            calls, installed, _ = self._run(ctx, cert_der)
            self.assertTrue(ctx.profile_refreshed)
            self.assertEqual(len(installed), 1)
            # 只取描述文件：不查 Team/设备/证书/App ID 列表、不注册
            self.assertEqual(
                calls,
                [("profile", "42", f"com.example.demo.{TEAM}")])
            self.assertIsNone(ctx.package)

    def test_refresh_without_cached_portal_id_lists_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx, cert_der = self._ctx(tmp, portal_app_id="")
            calls, installed, _ = self._run(ctx, cert_der)
            self.assertTrue(ctx.profile_refreshed)
            self.assertEqual(ctx.portal_app_id, "42")
            self.assertIn("app_id_inventory", calls)
            self.assertNotIn("teams", calls)
            self.assertNotIn("certificates", calls)
            self.assertNotIn("ensure_device", calls)

    def test_refresh_verifies_new_profile_on_device(self):
        # 设备上已有同 UUID 旧描述文件且静默不收新装的：
        # 必须回读发现、删旧重装、再回读确认新到期才报成功，
        # 有效期同步进登记（列表显示靠它）。
        with tempfile.TemporaryDirectory() as tmp:
            ctx, cert_der = self._ctx(tmp)
            old = self._profile_bytes(
                cert_der, datetime.datetime(
                    2026, 6, 1, tzinfo=datetime.timezone.utc))
            calls, installed, outcome = self._run(
                ctx, cert_der, device_profiles=[old],
                ignore_same_uuid=True, direct=True)
            self.assertTrue(outcome)
            self.assertTrue(ctx.profile_refreshed)
            self.assertEqual(ctx._removed_profiles, ["profile-uuid"])
            on_device = [
                plistlib.loads(p) for p in ctx._device_profiles]
            self.assertEqual(len(on_device), 1)
            self.assertEqual(
                on_device[0]["ExpirationDate"],
                datetime.datetime(2027, 1, 1))
            expected = int(datetime.datetime(
                2027, 1, 1, tzinfo=datetime.timezone.utc).timestamp())
            self.assertEqual(ctx.expires, expected)
            self.assertEqual(ctx.app_record.get("expires"), expected)

    def test_refresh_not_success_when_device_keeps_old_profile(self):
        # 装完回读不到新描述文件：不许报续签成功，
        # 返回 False 走完整重装兜底。
        with tempfile.TemporaryDirectory() as tmp:
            ctx, cert_der = self._ctx(tmp)
            old = self._profile_bytes(
                cert_der, datetime.datetime(
                    2026, 6, 1, tzinfo=datetime.timezone.utc))
            calls, installed, outcome = self._run(
                ctx, cert_der, device_profiles=[old],
                install_noop=True, direct=True)
            self.assertFalse(outcome)
            self.assertFalse(ctx.profile_refreshed)


class InstallPortalTrimTest(unittest.TestCase):
    """安装门户步：扩展不注册、已有能力不重复请求、本机证书不查列表、
    设备已注册不重复查。"""

    def _run_install(self, tmp, *, profile_memory=True):
        from seal_installer.seal_package import (
            MEMORY_LIMIT_ENTITLEMENT, inspect_any_ipa)
        from seal_installer.vendor.baristore.apple import portal as portal_mod
        from seal_installer.vendor.baristore.device import services

        key, cert_der = make_cert()
        vault = FakeVault()
        registry = AccountRegistry(vault)
        registry.upsert(
            "a@example.com", team_id=TEAM, team_name="Team",
            cert_serial="1234", device_udid="udid")
        vault.set(key_entry("a@example.com"), crypto.rsa_to_der(key))
        vault.set(cert_entry("a@example.com"), cert_der)
        ctx = Context(
            config=InstallerConfig(state_dir=Path(tmp),
                                   offline_doctor=True),
            callbacks=Callbacks(), vault=vault, mode="install",
            app_source="upload", app_name="Demo", memory_limit="on")
        ctx.gs = object()
        ctx.account = object()
        ctx.session = object()
        ctx.udid = "udid"
        ctx.email = "a@example.com"
        ctx.accounts = registry
        path = make_detailed_ipa(Path(tmp) / "demo.ipa")
        ctx.preset_ipa_path = path
        calls = []

        class FakePortal:
            def __init__(self, gs, account):
                pass

            def teams(self):
                calls.append("teams")
                return [SimpleNamespace(id=TEAM, name="Team", free=True)]

            def ensure_device(self, *args):
                calls.append("ensure_device")

            def certificates(self, team):
                calls.append("certificates")
                return []

            def app_id_inventory(self, team):
                calls.append("app_id_inventory")
                return SimpleNamespace(
                    app_ids=[], max_quantity=10, available_quantity=9)

            def add_app_id(self, team, identifier, name):
                calls.append(("add_app_id", identifier))
                return SimpleNamespace(
                    id="new", identifier=identifier, name=name,
                    features={}, expires=0)

            def add_increased_memory(self, team, app):
                calls.append("add_memory")

            def profile(self, team, app):
                calls.append(("profile", app.identifier))
                entitlements = {
                    "application-identifier": f"{TEAM}.{app.identifier}",
                    "com.apple.developer.team-identifier": TEAM,
                    "get-task-allow": True,
                }
                if profile_memory:
                    entitlements[MEMORY_LIMIT_ENTITLEMENT] = True
                return plistlib.dumps({
                    "TeamIdentifier": [TEAM],
                    "Entitlements": entitlements,
                    "ExpirationDate": datetime.datetime(
                        2027, 1, 1, tzinfo=datetime.timezone.utc),
                    "DeveloperCertificates": [cert_der],
                    "ProvisionedDevices": ["udid"],
                    "UUID": "profile-uuid",
                })

        core = VendorCore()
        core._guard = lambda c: contextmanager(lambda: (yield))()
        with mock.patch.object(portal_mod, "Portal", FakePortal), \
                mock.patch.object(
                    services, "installed_apps", lambda session: []):
            core.portal(ctx)
        return ctx, calls

    def test_install_registers_main_only_and_skips_known_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx, calls = self._run_install(tmp)
            add_ids = [c[1] for c in calls
                       if isinstance(c, tuple) and c[0] == "add_app_id"]
            # 两个扩展共享主描述文件：只注册主 App 一个名额
            self.assertEqual(add_ids, [f"com.example.demo.{TEAM}"])
            self.assertEqual(
                ctx.app_id_identifiers, [f"com.example.demo.{TEAM}"])
            self.assertEqual(list(ctx.profiles), [ctx.package.main.dir])
            # 本机证书可用不查证书列表；设备已注册不重复查；
            # 描述文件已带内存能力不重复请求
            self.assertNotIn("certificates", calls)
            self.assertNotIn("ensure_device", calls)
            self.assertNotIn("add_memory", calls)


if __name__ == "__main__":
    unittest.main()


class SharedSessionTest(unittest.TestCase):
    """续签全部：复用刚建立的配对会话与登录，不重复握手。"""

    def test_pair_and_login_reuse_shared(self):
        import time as time_mod
        from seal_installer.vendor.baristore.device import (
            services, session as session_mod)

        core = VendorCore()
        core._guard = lambda c: contextmanager(lambda: (yield))()
        session = object()
        account = SimpleNamespace(
            email="a@example.com", token_fresh=lambda: True)
        core._shared = {
            "session": session, "pairing_record": object(),
            "udid": "udid", "device_name": "iPhone",
            "ios_version": "27.0", "at": time_mod.monotonic(),
            "gs": object(), "account": account,
            "anisette_server": "s", "login_at": time_mod.monotonic(),
        }
        with tempfile.TemporaryDirectory() as tmp:
            ctx = Context(
                config=InstallerConfig(state_dir=Path(tmp)),
                callbacks=Callbacks(), vault=FakeVault(),
                mode="refresh", target_email="a@example.com")
            with mock.patch.object(
                    session_mod, "route", lambda: None), \
                    mock.patch.object(
                        services, "developer_mode", lambda s: True):
                core.pair(ctx)
            self.assertIs(ctx.session, session)
            self.assertEqual(ctx.udid, "udid")
            core.login(ctx)
            self.assertIs(ctx.account, account)
            # close 不关共享会话，队列下一个还能用
            core.close(ctx)
            self.assertIs(core._shared["session"], session)

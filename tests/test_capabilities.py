"""Capability 自动开通：门户能开的开，开不了的降级剥掉继续签。

截图回归：Seal 测试版请求 com.apple.developer.healthkit，
描述文件没授权就整单停止签名。正确行为是先向门户开通
HEALTHKIT 再重取描述文件；开通失败只去掉该 entitlement，
不许停。App Group 必需核对保持不变（见 test_app_groups）。
"""

from __future__ import annotations

import datetime
import plistlib
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

from seal_installer.accounts import AccountRegistry
from seal_installer.orchestration import (
    Callbacks,
    Context,
    InstallerConfig,
    VendorCore,
)
from seal_installer.seal_package import (
    BundleInfo,
    PackageInfo,
    bundle_entitlements,
    requested_capabilities,
)
from tests.test_orchestration import FakeVault
from tests.test_snapshot_options import TEAM, make_cert, make_detailed_ipa

PROFILE = {
    "application-identifier": f"{TEAM}.com.mjorb.seal.{TEAM}",
    "com.apple.developer.team-identifier": TEAM,
    "get-task-allow": True,
}


def seal_main(entitlements):
    return BundleInfo(
        "Payload/Seal.app", "app", "com.mjorb.seal", "Seal 测试版",
        "1.1.36.24", "1", "Seal", {}, entitlements)


class DegradeEntitlementTest(unittest.TestCase):
    def test_seal_main_unauthorized_healthkit_degrades_not_stops(self):
        out = bundle_entitlements(
            seal_main({"com.apple.developer.healthkit": True}),
            team_id=TEAM,
            app_id_identifier=f"com.mjorb.seal.{TEAM}",
            profile_entitlements=PROFILE, seal=True, is_main=True)
        self.assertNotIn("com.apple.developer.healthkit", out)
        self.assertEqual(
            out["application-identifier"],
            f"{TEAM}.com.mjorb.seal.{TEAM}")

    def test_authorized_healthkit_kept(self):
        profile = dict(PROFILE, **{"com.apple.developer.healthkit": True})
        out = bundle_entitlements(
            seal_main({"com.apple.developer.healthkit": True}),
            team_id=TEAM,
            app_id_identifier=f"com.mjorb.seal.{TEAM}",
            profile_entitlements=profile, seal=True, is_main=True)
        self.assertIs(out["com.apple.developer.healthkit"], True)

    def test_wildcard_profile_keeps_requested_values(self):
        # associated-domains 的 profile 授权常是 ["*"]：签进去的
        # 必须是包请求的具体域名，不能把 "*" 原样签进去。
        profile = dict(PROFILE, **{
            "com.apple.developer.associated-domains": ["*"]})
        out = bundle_entitlements(
            seal_main({
                "com.apple.developer.associated-domains":
                    ["applinks:example.com"]}),
            team_id=TEAM,
            app_id_identifier=f"com.mjorb.seal.{TEAM}",
            profile_entitlements=profile, seal=True, is_main=True)
        self.assertEqual(
            out["com.apple.developer.associated-domains"],
            ["applinks:example.com"])

    def test_list_profile_intersects_requested(self):
        profile = dict(PROFILE, **{
            "com.apple.developer.networking.networkextension":
                ["packet-tunnel-provider", "app-proxy-provider"]})
        out = bundle_entitlements(
            seal_main({
                "com.apple.developer.networking.networkextension":
                    ["packet-tunnel-provider", "dns-proxy"]}),
            team_id=TEAM,
            app_id_identifier=f"com.mjorb.seal.{TEAM}",
            profile_entitlements=profile, seal=True, is_main=True)
        self.assertEqual(
            out["com.apple.developer.networking.networkextension"],
            ["packet-tunnel-provider"])


class RequestedCapabilitiesTest(unittest.TestCase):
    def test_mapping_covers_known_entitlements(self):
        main = seal_main({
            "com.apple.developer.healthkit": True,
            "com.apple.developer.homekit": True,
            "com.apple.developer.associated-domains": ["applinks:x"],
            "com.apple.developer.siri": True,
            "com.apple.developer.networking.wifi-info": True,
            "com.apple.developer.networking.networkextension":
                ["packet-tunnel-provider"],
            "com.apple.developer.networking.vpn.api": ["allow-vpn"],
            "aps-environment": "development",
            "inter-app-audio": True,
            "com.apple.developer.kernel.increased-memory-limit": True,
            "com.apple.security.application-groups": ["group.x"],
            "application-identifier": "OLD.com.mjorb.seal",
            "com.apple.developer.some-unknown-thing": True,
            "com.apple.developer.healthkit.access": ["health-records"],
        })
        ext = BundleInfo(
            "Payload/Seal.app/PlugIns/T.appex", "appex",
            "com.mjorb.seal.T", "T", "1", "1", "T", {},
            {"com.apple.developer.nfc.readersession.formats": ["TAG"]})
        package = PackageInfo(
            path=Path("seal.ipa"), main=main, extensions=[ext])
        caps = requested_capabilities(package)
        self.assertEqual(caps["com.apple.developer.healthkit"], "HEALTHKIT")
        self.assertEqual(caps["com.apple.developer.homekit"], "HOMEKIT")
        self.assertEqual(
            caps["com.apple.developer.associated-domains"],
            "ASSOCIATED_DOMAINS")
        self.assertEqual(caps["com.apple.developer.siri"], "SIRIKIT")
        self.assertEqual(
            caps["com.apple.developer.networking.wifi-info"],
            "ACCESS_WIFI_INFORMATION")
        self.assertEqual(
            caps["com.apple.developer.networking.networkextension"],
            "NETWORK_EXTENSIONS")
        self.assertEqual(
            caps["com.apple.developer.networking.vpn.api"], "PERSONAL_VPN")
        self.assertEqual(caps["aps-environment"], "PUSH_NOTIFICATIONS")
        self.assertEqual(caps["inter-app-audio"], "INTER_APP_AUDIO")
        self.assertEqual(
            caps["com.apple.developer.nfc.readersession.formats"],
            "NFC_TAG_READING")
        # 内存走既有专门流程、App Group 走注册绑定、拓扑键与
        # 无映射键不向门户请求（无映射的降级剥掉）。
        self.assertNotIn(
            "com.apple.developer.kernel.increased-memory-limit", caps)
        self.assertNotIn("com.apple.security.application-groups", caps)
        self.assertNotIn("application-identifier", caps)
        self.assertNotIn("com.apple.developer.some-unknown-thing", caps)
        self.assertNotIn("com.apple.developer.healthkit.access", caps)

    def test_false_and_empty_requests_skipped(self):
        package = PackageInfo(
            path=Path("seal.ipa"),
            main=seal_main({
                "com.apple.developer.healthkit": False,
                "com.apple.developer.associated-domains": [],
            }),
            extensions=[])
        self.assertEqual(requested_capabilities(package), {})


class PortalCapabilityTest(unittest.TestCase):
    """完整 portal 步：缺 capability 先开通再重取 profile；
    开通失败降级继续，不停。"""

    def _run(self, tmp, *, fail_caps=(), grant=True):
        from seal_installer.vendor.baristore.apple import portal as portal_mod

        _key, cert_der = make_cert()
        calls = {"caps": [], "profile": 0}
        granted = set()

        class FakePortal:
            def __init__(self, gs, account):
                pass

            def ensure_device(self, *args):
                pass

            def app_id_inventory(self, team):
                return SimpleNamespace(
                    app_ids=[], max_quantity=10, available_quantity=9)

            def add_app_id(self, team, identifier, name):
                return SimpleNamespace(
                    id="new", identifier=identifier, name=name,
                    features={}, expires=0)

            def add_capability(self, team, app, capability):
                calls["caps"].append(capability)
                if capability in fail_caps:
                    raise portal_mod.PortalError(
                        f"Apple refused {capability} (HTTP 403)")
                if grant:
                    granted.add(capability)

            def add_increased_memory(self, team, app):
                pass

            def profile(self, team, app):
                calls["profile"] += 1
                entitlements = {
                    "application-identifier": f"{TEAM}.{app.identifier}",
                    "com.apple.developer.team-identifier": TEAM,
                    "get-task-allow": True,
                }
                if "HEALTHKIT" in granted:
                    entitlements["com.apple.developer.healthkit"] = True
                if "HOMEKIT" in granted:
                    entitlements["com.apple.developer.homekit"] = True
                return plistlib.dumps({
                    "TeamIdentifier": [TEAM],
                    "Entitlements": entitlements,
                    "ExpirationDate": datetime.datetime(
                        2027, 1, 1, tzinfo=datetime.timezone.utc),
                    "DeveloperCertificates": [cert_der],
                    "ProvisionedDevices": ["udid"],
                    "UUID": "profile-uuid",
                })

        vault = FakeVault()
        registry = AccountRegistry(vault)
        registry.upsert("a@example.com")
        ctx = Context(
            config=InstallerConfig(
                state_dir=Path(tmp), offline_doctor=True),
            callbacks=Callbacks(), vault=vault,
            mode="install", app_source="upload")
        ctx.gs = object()
        ctx.account = object()
        ctx.udid = "udid"
        ctx.email = "a@example.com"
        ctx.accounts = registry
        from seal_installer.seal_package import inspect_any_ipa
        ctx.package = inspect_any_ipa(
            make_detailed_ipa(Path(tmp) / "demo.ipa"))
        ctx.package.main.entitlements = {
            "com.apple.developer.healthkit": True,
            "com.apple.developer.homekit": True,
            "com.apple.developer.some-unknown-thing": True,
        }
        events = []
        ctx.callbacks = Callbacks(
            on_event=lambda *a: events.append(a))
        core = VendorCore()
        core._guard = lambda c: contextmanager(lambda: (yield))()
        core._select_team = lambda c, p: SimpleNamespace(
            id=TEAM, name="Team", free=True)
        core._certificate = lambda c, p, t: SimpleNamespace(
            serial="1234", der=cert_der, key=None, machine_id="")
        core._capture_anisette_identity = lambda c, gs: None
        core._save_session = lambda c: None
        original = portal_mod.Portal
        portal_mod.Portal = FakePortal
        try:
            core.portal(ctx)
        finally:
            portal_mod.Portal = original
        return ctx, calls, events

    def test_missing_capabilities_enabled_then_profile_refetched(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx, calls, _events = self._run(tmp)
            self.assertEqual(
                sorted(calls["caps"]), ["HEALTHKIT", "HOMEKIT"])
            self.assertEqual(calls["profile"], 2)
            info = ctx.profiles[ctx.package.main.dir][1]
            self.assertTrue(
                info.entitlements["com.apple.developer.healthkit"])
            self.assertTrue(
                info.entitlements["com.apple.developer.homekit"])

    def test_capability_refused_degrades_and_continues(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx, calls, events = self._run(
                tmp, fail_caps=("HEALTHKIT", "HOMEKIT"))
            # 两个都试过、都拒：不抛错，profile 照常交付，
            # 签名时这两个 entitlement 降级剥掉。
            self.assertEqual(
                sorted(calls["caps"]), ["HEALTHKIT", "HOMEKIT"])
            self.assertTrue(ctx.profiles)
            info = ctx.profiles[ctx.package.main.dir][1]
            out = bundle_entitlements(
                ctx.package.main, team_id=TEAM,
                app_id_identifier=ctx.main_id,
                profile_entitlements=info.entitlements,
                seal=False, is_main=True)
            self.assertNotIn("com.apple.developer.healthkit", out)
            self.assertNotIn("com.apple.developer.homekit", out)
            text = " ".join(str(e) for e in events)
            self.assertIn("healthkit", text)

    def test_granted_but_profile_still_missing_degrades(self):
        # 门户说开通成功、重取 profile 仍没授权：不再连环请求，
        # 降级继续签。
        with tempfile.TemporaryDirectory() as tmp:
            ctx, calls, _events = self._run(tmp, grant=False)
            self.assertEqual(
                sorted(calls["caps"]), ["HEALTHKIT", "HOMEKIT"])
            self.assertEqual(calls["profile"], 2)
            self.assertTrue(ctx.profiles)


if __name__ == "__main__":
    unittest.main()

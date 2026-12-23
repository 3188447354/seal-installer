"""App Group：Seal 主应用与扩展签入同一共享组，不剥 entitlement。"""

from __future__ import annotations

import unittest
from pathlib import Path
from types import SimpleNamespace

from seal_installer.orchestration import VendorCore
from seal_installer.seal_package import (
    BundleInfo,
    PackageInfo,
    bundle_entitlements,
    mapped_app_groups,
    rewrite_info,
)

TEAM = "ABC1234567"
GROUP = f"group.com.mjorb.seal.widgets.{TEAM}"
PROFILE = {
    "application-identifier": f"{TEAM}.com.mjorb.seal.{TEAM}",
    "com.apple.developer.team-identifier": TEAM,
    "get-task-allow": True,
    "com.apple.security.application-groups": [GROUP],
}


def bundle(dir_, kind, original_id, groups=None):
    entitlements = {}
    if groups:
        entitlements["com.apple.security.application-groups"] = groups
    return BundleInfo(dir_, kind, original_id, "Seal", "1", "1",
                      "Seal", {}, entitlements)


class AppGroupEntitlementTest(unittest.TestCase):
    def test_seal_main_and_shared_extension_keep_same_group(self):
        main = bundle("Payload/Seal.app", "app", "com.mjorb.seal",
                      ["group.com.mjorb.seal.widgets"])
        ext = bundle(
            "Payload/Seal.app/PlugIns/SealLiveProcess.appex", "appex",
            "com.mjorb.seal.BoxLiveProcess",
            ["group.com.mjorb.seal.widgets"])
        tunnel = bundle(
            "Payload/Seal.app/PlugIns/SealTunnel.appex", "appex",
            "com.mjorb.seal.SealTunnel")
        for info, is_main, shared in (
                (main, True, False), (ext, False, True),
                (tunnel, False, True)):
            out = bundle_entitlements(
                info, team_id=TEAM,
                app_id_identifier=f"com.mjorb.seal.{TEAM}",
                profile_entitlements=PROFILE, seal=True,
                is_main=is_main, shared=shared)
            self.assertEqual(
                out["com.apple.security.application-groups"], [GROUP],
                info.dir)

    def test_mapped_group_name_matches_seal_policy(self):
        self.assertEqual(
            mapped_app_groups(
                ["group.com.mjorb.seal.widgets", GROUP], TEAM),
            [GROUP])

    def test_rewrite_info_writes_alt_app_groups(self):
        out = rewrite_info(
            {}, original_id="com.mjorb.seal",
            mapped_id=f"com.mjorb.seal.{TEAM}", is_main=True,
            seal=True, app_groups=[GROUP])
        self.assertEqual(out["ALTAppGroups"], [GROUP])


class RegisterAppGroupsTest(unittest.TestCase):
    def test_seal_registers_and_assigns_mapped_group(self):
        main = bundle("Payload/Seal.app", "app", "com.mjorb.seal",
                      ["group.com.mjorb.seal.widgets"])
        ext = bundle(
            "Payload/Seal.app/PlugIns/SealLiveProcess.appex", "appex",
            "com.mjorb.seal.BoxLiveProcess",
            ["group.com.mjorb.seal.widgets"])
        package = PackageInfo(path=Path("seal.ipa"), main=main,
                              extensions=[ext])
        events = []
        ctx = SimpleNamespace(
            package=package, main_id=f"com.mjorb.seal.{TEAM}",
            is_seal=True,
            event=lambda step, kind, msg: events.append(msg))
        app_id = SimpleNamespace(
            id="APP1", identifier=ctx.main_id,
            features={"APG3427HIY": True})
        calls = []

        class Portal:
            def group_id(self, team, group):
                calls.append(("group_id", team, group))
                return "GID1"

            def assign_group(self, team, app, group_id):
                calls.append(("assign", team, app.id, group_id))
                return True

        VendorCore._register_app_groups(
            SimpleNamespace(), ctx, Portal(), TEAM,
            {ctx.main_id.lower(): app_id},
            {main.dir: ctx.main_id})
        self.assertIn(("group_id", TEAM, GROUP), calls)
        self.assertIn(("assign", TEAM, "APP1", ["GID1"]), calls)


if __name__ == "__main__":
    unittest.main()

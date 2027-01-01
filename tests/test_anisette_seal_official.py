"""Anisette 用法：固定列表（自定义两台在前、官方在后）、声明身份原样、
设备标识稳定只重建 ADI、-23782 兼容身份重试、GSA 指纹头。"""
import plistlib
import threading
import unittest
from types import SimpleNamespace
from unittest import mock

from seal_installer import orchestration, secret_store
from seal_installer.vendor.baristore import state as vendor_state
from seal_installer.vendor.baristore.apple import anisette, gsa

LEGACY = {"client_info": "<MacBookPro13,3> <Mac OS X;10.12.6;16G29> "
                         "<com.apple.AuthKit/1 (com.apple.akd/1.0)>",
          "user_agent": "akd/1.0 CFNetwork/811.5.4 Darwin/16.7.0"}


class FixedServersOnlyTest(unittest.TestCase):
    def test_chosen_and_added_settings_ignored(self):
        with mock.patch.object(vendor_state, "settings", return_value={
                "anisette": "https://evil.example",
                "anisette_servers": ["https://evil2.example"]}):
            self.assertIsNone(anisette.chosen())
            self.assertEqual(anisette.added(), [])
            self.assertEqual(gsa.allowed_servers(), anisette.SERVERS)
            with mock.patch.object(gsa, "saved_route",
                                   return_value=("https://evil.example",
                                                 "advertised", LEGACY)):
                self.assertEqual(gsa.candidate_servers(None),
                                 anisette.SERVERS)


class AdvertisedIdentityTest(unittest.TestCase):
    def test_advertised_verbatim_only_macos_normalized(self):
        adv = {"client_info": " <MacBookPro13,3> <macOS;10.12.6;16G29> "
                              "<com.apple.AuthKit/1 (com.apple.akd/1.0)> ",
               "user_agent": " akd/1.0 CFNetwork/811.5.4 Darwin/16.7.0 "}
        info = anisette.claim_info(anisette.ADVERTISED, adv)
        self.assertEqual(info["client_info"],
                         "<MacBookPro13,3> <Mac OS X;10.12.6;16G29> "
                         "<com.apple.AuthKit/1 (com.apple.akd/1.0)>")
        self.assertEqual(info["user_agent"],
                         "akd/1.0 CFNetwork/811.5.4 Darwin/16.7.0")

    def test_current_mac_claim_is_upstream_first(self):
        # 对齐上游 BariStore：current-mac 先、advertised 后；
        # ADI 按该声明 provision。
        self.assertIn("MacBookPro18,3", anisette.CURRENT_MAC_CLIENT_INFO)
        self.assertTrue(anisette.fits(LEGACY, anisette.CURRENT_MAC))
        self.assertEqual(anisette.CLAIMS, (anisette.CURRENT_MAC, anisette.ADVERTISED))
        a = anisette.Anisette.for_claim(anisette.SERVERS[0], LEGACY,
                                        anisette.CURRENT_MAC)
        self.assertEqual(a.identity_info["client_info"],
                         anisette.CURRENT_MAC_CLIENT_INFO)

    def test_ua_fallback_only_when_server_sent_none(self):
        info = anisette.claim_info(anisette.ADVERTISED,
                                   {"client_info": LEGACY["client_info"],
                                    "user_agent": ""})
        self.assertEqual(info["user_agent"], "akd/1.0 CFNetwork/808.1.4")

    def test_advertised_xcode_identity_rejected(self):
        client = SimpleNamespace(get=lambda url, timeout=30: SimpleNamespace(
            ok=True,
            json=lambda: {
                "client_info": "<MacBookPro18,3> <Mac OS X;26.6;25F84> "
                               "<com.apple.dt.Xcode/1>",
                "user_agent": "akd/1.0",
            }))
        with self.assertRaisesRegex(RuntimeError, "Xcode 身份"):
            anisette.advertised(client, anisette.SERVERS[0])

    def test_compatible_only_for_legacy_identity(self):
        self.assertTrue(anisette.fits(LEGACY, anisette.COMPATIBLE_MAC))
        newer = {"client_info": "<MacBookPro18,3> <Mac OS X;26.6;25F84>",
                 "user_agent": ""}
        self.assertFalse(anisette.fits(newer, anisette.COMPATIBLE_MAC))
        info = anisette.claim_info(anisette.COMPATIBLE_MAC, LEGACY)
        self.assertIn("13.6.7;22G720", info["client_info"])
        self.assertEqual(info["user_agent"],
                         "akd/1.0 CFNetwork/1410.1 Darwin/22.6.0")


class IdentityStabilityTest(unittest.TestCase):
    def test_reset_adi_keeps_device_identifier(self):
        a = anisette.Anisette.for_claim(anisette.SERVERS[0], LEGACY,
                                        anisette.ADVERTISED)
        kid = a.keychain_id
        a.adi_pb = b"adi"
        with mock.patch("os.remove", side_effect=OSError):
            a.reset_adi()
        self.assertEqual(a.keychain_id, kid)
        self.assertIsNone(a.adi_pb)

    def test_forget_makes_brand_new_identity(self):
        a = anisette.Anisette.for_claim(anisette.SERVERS[0], LEGACY,
                                        anisette.ADVERTISED)
        kid = a.keychain_id
        a.adi_pb = b"adi"
        with mock.patch("os.remove", side_effect=OSError):
            a.forget()
        self.assertNotEqual(a.keychain_id, kid)
        self.assertEqual(len(a.keychain_id), 16)
        self.assertIsNone(a.adi_pb)

    def test_each_identity_has_own_serial_and_renew_shared(self):
        a = anisette.Anisette.for_claim(anisette.SERVERS[0], LEGACY,
                                        anisette.ADVERTISED)
        self.assertEqual(len(a.serial), 10)
        self.assertNotEqual(a.serial, anisette.SHARED)
        a.serial = anisette.SHARED
        with mock.patch.object(a, "_save"):
            self.assertTrue(a.renew_serial())
        self.assertNotEqual(a.serial, anisette.SHARED)
        old = a.serial
        with mock.patch("os.remove", side_effect=OSError):
            a.forget()
        self.assertNotEqual(a.serial, old)

    def test_same_advertised_identity_shares_adi_file_across_servers(self):
        a = anisette.Anisette.for_claim(anisette.SERVERS[0], LEGACY,
                                        anisette.ADVERTISED)
        b = anisette.Anisette.for_claim("https://ani.749863.xyz", LEGACY,
                                        anisette.ADVERTISED)
        c = anisette.Anisette.for_claim(anisette.SERVERS[0], LEGACY,
                                        anisette.COMPATIBLE_MAC)
        self.assertEqual(a.state_path(), b.state_path())
        # 兼容重试沿用同一 ADI 文件，不另建身份
        self.assertEqual(a.state_path(), c.state_path())
        self.assertNotIn("749863", a.state_path())


class GsaFingerprintTest(unittest.TestCase):
    def _gs(self):
        gs = gsa.GrandSlam.__new__(gsa.GrandSlam)
        gs.info = anisette.claim_info(anisette.ADVERTISED, LEGACY)
        return gs

    def test_base_headers_match_upstream(self):
        h = dict(self._gs().base_headers(False).pairs)
        self.assertEqual(h["X-Mme-Client-Info"], LEGACY["client_info"])
        self.assertEqual(h["User-Agent"], LEGACY["user_agent"])
        # 上游 BariStore 现版：Xcode 27.0、无 Connection 头
        self.assertEqual(h["X-Xcode-Version"], "27.0 (27A5218g)")
        self.assertEqual(h["X-Apple-App-Info"], "com.apple.gs.xcode.auth")
        # 应用身份只进 init/complete（gsa.APP），不进基础头
        self.assertNotIn("X-Apple-I-Client-Bundle-Id", h)
        self.assertEqual(gsa.APP["X-Apple-I-Client-Bundle-Id"],
                         "com.mjorb.seal")
        self.assertEqual(gsa.APP["X-Apple-Client-App-Name"], "Seal")
        self.assertNotIn("Connection", h)
        # 共享占位序列号已被 Apple -20970 拒：基础头不带序列号，
        # 每身份自己的序列号只进 provision 与 cpd
        self.assertNotIn("X-Apple-I-SRL-NO", h)

    def test_upstream_server_order_and_identity_budget(self):
        self.assertEqual(anisette.SERVERS[0],
                         "https://ani.749863.xyz")
        self.assertEqual(anisette.SERVERS[1:3], [
            "https://mac-ani.jkcoxson.com",
            "https://ani.iloader.app"])
        self.assertEqual(gsa.IDENTITIES, 5)

    def test_cpd_matches_upstream(self):
        headers = anisette.Headers("mid", "otp", "17106176",
                                   "device-id", "local-user", "ABC123XYZ0")
        self.assertEqual(dict(headers.pairs()), {
            "X-Mme-Device-Id": "device-id",
            "X-Apple-I-MD": "otp",
            "X-Apple-I-MD-M": "mid",
            "X-Apple-I-SRL-NO": "ABC123XYZ0"})
        cpd = headers.cpd()
        self.assertEqual(cpd["bootstrap"], "true")
        self.assertEqual(cpd["pbe"], "false")
        self.assertEqual(cpd["X-Apple-I-MD-M"], "mid")
        self.assertEqual(cpd["X-Apple-I-MD-LU"], "local-user")
        self.assertIn("X-Apple-I-Client-Time", cpd)
        # 应用身份必须同时进 cpd（capp/cbid），只带 HTTP 头会被
        # Apple 在 init 回 -20970（上游 BariStore 当前版做法）
        full = gsa.cpd(headers)
        self.assertEqual(full["capp"], "Seal")
        self.assertEqual(full["cbid"], "com.mjorb.seal")

    def test_plist_post_html_diagnostic_hides_body(self):
        gs = self._gs()
        body = b"<html>secret-token</html>"
        gs.http = SimpleNamespace(post=lambda *a, **kw: SimpleNamespace(
            status=503, ok=False,
            headers={"Content-Type": "text/html"},
            read=lambda: body))
        with self.assertRaises(gsa.GsaResponseError) as cm:
            gs.plist_post("https://gsa.apple.com/test", {})
        self.assertEqual(cm.exception.status, 503)
        self.assertEqual(cm.exception.response_kind, "html")
        self.assertNotIn("secret-token", str(cm.exception))

    def test_plist_post_non_plist_success_is_structured_error(self):
        gs = self._gs()
        gs.http = SimpleNamespace(post=lambda *a, **kw: SimpleNamespace(
            status=200, ok=True,
            headers={"Content-Type": "text/plain"},
            read=lambda: b"not a plist"))
        with self.assertRaises(gsa.GsaResponseError) as cm:
            gs.plist_post("https://gsa.apple.com/test", {})
        self.assertEqual(cm.exception.status, 200)
        self.assertEqual(cm.exception.response_kind, "other")

    def test_error_classification(self):
        with self.assertRaises(gsa.IdentityRefused) as cm:
            gsa.check({"Status": {"ec": -29004, "em": "environment mismatch"}})
        self.assertNotIsInstance(cm.exception, gsa.LegacyMacRefused)
        with self.assertRaises(gsa.LegacyMacRefused):
            gsa.check({"Status": {"ec": -23782, "em": "legacy"}})


class FakeVault:
    def __init__(self):
        self.data = {}
    def get(self, n):
        return self.data.get(n)
    def set(self, n, v):
        self.data[n] = v
    def delete(self, n):
        self.data.pop(n, None)
    def names(self):
        return list(self.data)


class FreshLoginClaimOrderTest(unittest.TestCase):
    def _run(self, side_effects):
        core = orchestration.VendorCore.__new__(orchestration.VendorCore)
        core._shared = {}
        core._inject_anisette_identity = lambda ctx, gs: None
        core._forget_anisette_identity = lambda ctx, gs: None
        core._capture_anisette_identity = lambda ctx, gs: None
        core._save_session = lambda ctx, revive=False: None
        resets = []
        fake_gs = SimpleNamespace(
            anisette=SimpleNamespace(forget=lambda: resets.append(1)),
            anisette_lock=threading.Lock())
        claims = []
        effects = list(side_effects)

        def make_gs(server, adv, claim, **kw):
            claims.append((server, claim))
            return fake_gs

        def login_on(gs, email, password, ask):
            effect = effects.pop(0)
            if isinstance(effect, Exception):
                raise effect
            return effect

        ctx = SimpleNamespace(
            vault=FakeVault(), check_cancelled=lambda s: None,
            callbacks=SimpleNamespace(ask_code=lambda m, o: None),
            event=lambda *a: None, gs=None, account=None, email="",
            anisette_server="")
        account = SimpleNamespace(email="a@b.com")
        with mock.patch.object(anisette, "advertised", return_value=LEGACY), \
             mock.patch.object(gsa, "GrandSlam", side_effect=make_gs), \
             mock.patch.object(gsa, "login_on", side_effect=login_on), \
             mock.patch.object(orchestration.time, "sleep", lambda s: None):
            try:
                core._fresh_login(ctx, "a@b.com", "pw")
                return claims, resets, None
            except orchestration.StepError as exc:
                return claims, resets, exc

    def test_first_attempt_current_mac_upstream_order(self):
        claims, _, exc = self._run([SimpleNamespace(email="a@b.com")])
        self.assertIsNone(exc)
        self.assertEqual(claims, [(anisette.SERVERS[0], "current-mac")])

    def test_legacy_refused_retries_compatible_same_server_no_reset(self):
        claims, resets, exc = self._run([
            gsa.IdentityRefused("-23782 legacy"),
            gsa.LegacyMacRefused("-23782"),
            SimpleNamespace(email="a@b.com")])
        self.assertIsNone(exc)
        self.assertEqual(claims, [(anisette.SERVERS[0], "current-mac"),
                                  (anisette.SERVERS[0], "advertised"),
                                  (anisette.SERVERS[0], "compatible-mac")])
        # current-mac 的 -23782 按 IdentityRefused forget 一次；
        # advertised 的 LegacyMacRefused 不重置、直接兼容重试。
        self.assertEqual(resets, [1])

    def test_29004_remakes_identity_up_to_five_per_server(self):
        # 上游：-29004 forget 换全新身份，同服务器同声明重试，
        # 每台 5 个、最多两台。
        claims, resets, exc = self._run([
            gsa.IdentityRefused("-29004 environment mismatch")] * 10)
        self.assertIsNotNone(exc)
        self.assertIn("账号本身没问题", str(exc))
        self.assertEqual(len(claims), 10)
        self.assertTrue(all(c == "current-mac" for _s, c in claims))
        self.assertEqual([s for s, _c in claims[:5]],
                         [anisette.SERVERS[0]] * 5)
        self.assertEqual([s for s, _c in claims[5:]],
                         [anisette.SERVERS[1]] * 5)
        self.assertEqual(len(resets), 10)


class VaultIdentityMigrationTest(unittest.TestCase):
    def _core_ctx_gs(self, vault):
        core = orchestration.VendorCore.__new__(orchestration.VendorCore)
        ctx = SimpleNamespace(vault=vault)
        a = anisette.Anisette.for_claim(anisette.SERVERS[0], LEGACY,
                                        anisette.ADVERTISED)
        return core, ctx, SimpleNamespace(anisette=a)

    def test_old_current_mac_adi_not_adopted_but_device_id_kept(self):
        vault = FakeVault()
        kid = bytes(range(16))
        vault.set(secret_store.ANISETTE_IDENTITY_PREFIX +
                  "anisette-mac-ani.jkcoxson.com-deadbeef.plist",
                  plistlib.dumps({"keychain_identifier": kid,
                                  "adi_pb": b"poisoned"}))
        core, ctx, gs = self._core_ctx_gs(vault)
        core._inject_anisette_identity(ctx, gs)
        self.assertEqual(gs.anisette.keychain_id, kid)
        self.assertIsNone(gs.anisette.adi_pb)

    def test_old_host_entry_same_identity_adi_adopted(self):
        vault = FakeVault()
        kid = bytes(range(16, 32))
        core, ctx, gs = self._core_ctx_gs(vault)
        import os
        filename = os.path.basename(gs.anisette.state_path())
        vault.set(secret_store.ANISETTE_IDENTITY_PREFIX +
                  "anisette-mac-ani.jkcoxson.com-" +
                  filename.removeprefix("anisette-"),
                  plistlib.dumps({"keychain_identifier": kid,
                                  "adi_pb": b"good-adi"}))
        core._inject_anisette_identity(ctx, gs)
        self.assertEqual(gs.anisette.keychain_id, kid)
        self.assertEqual(gs.anisette.adi_pb, b"good-adi")

    def test_user_agent_change_keeps_identifier_but_drops_adi(self):
        vault = FakeVault()
        kid = bytes(range(16))
        core, ctx, gs = self._core_ctx_gs(vault)
        import os
        filename = os.path.basename(gs.anisette.state_path())
        vault.set(secret_store.ANISETTE_IDENTITY_PREFIX + filename,
                  plistlib.dumps({
                      "keychain_identifier": kid,
                      "adi_pb": b"old-adi",
                      "client_info": LEGACY["client_info"],
                      "user_agent": "akd/1.0 CFNetwork/old",
                  }))
        core._inject_anisette_identity(ctx, gs)
        self.assertEqual(gs.anisette.keychain_id, kid)
        self.assertIsNone(gs.anisette.adi_pb)

    def test_capture_records_identity_pair(self):
        vault = FakeVault()
        core, ctx, gs = self._core_ctx_gs(vault)
        gs.anisette.adi_pb = b"adi"
        core._capture_anisette_identity(ctx, gs)
        import os
        filename = os.path.basename(gs.anisette.state_path())
        data = plistlib.loads(vault.get(
            secret_store.ANISETTE_IDENTITY_PREFIX + filename))
        self.assertEqual(data["serial"], gs.anisette.serial)
        self.assertEqual(data["client_info"], LEGACY["client_info"])
        self.assertEqual(data["user_agent"], LEGACY["user_agent"])

    def test_forget_clears_adi_keeps_identifier(self):
        vault = FakeVault()
        core, ctx, gs = self._core_ctx_gs(vault)
        gs.anisette.adi_pb = b"adi"
        core._capture_anisette_identity(ctx, gs)
        kid = gs.anisette.keychain_id
        core._forget_anisette_identity(ctx, gs)
        gs2 = SimpleNamespace(anisette=anisette.Anisette.for_claim(
            anisette.SERVERS[0], LEGACY, anisette.ADVERTISED))
        core._inject_anisette_identity(ctx, gs2)
        self.assertEqual(gs2.anisette.keychain_id, kid)
        self.assertIsNone(gs2.anisette.adi_pb)


if __name__ == "__main__":
    unittest.main()

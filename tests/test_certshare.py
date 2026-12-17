"""证书共用：p12 互导 + 新建前冲突拦截（不与桌面 Seal 抢证书）。"""

from __future__ import annotations

import base64
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from seal_installer import certshare
from seal_installer.accounts import AccountRegistry, cert_entry, key_entry
from seal_installer.orchestration import (
    Callbacks,
    CancelledError,
    Context,
    InstallerConfig,
    VendorCore,
)
from seal_installer.vendor.baristore import crypto
from seal_installer.web import AppService, GuideServer
from tests.test_apps import FakeVault
from tests.test_snapshot_options import make_cert

EMAIL = "a@example.com"


def portal_entry(cert_der, name="Seal", serial="1234"):
    return {"certContent": cert_der, "machineName": name,
            "serialNumber": serial, "machineId": "MID-1"}


class CertShareFileTest(unittest.TestCase):
    def _vault_with_cert(self):
        vault = FakeVault()
        AccountRegistry(vault).upsert(EMAIL, team_id="TEAM123456")
        key, cert_der = make_cert()
        vault.set(key_entry(EMAIL), crypto.rsa_to_der(key))
        vault.set(cert_entry(EMAIL), cert_der)
        return vault, key, cert_der

    def test_export_import_roundtrip_same_identity(self):
        vault, _key, cert_der = self._vault_with_cert()
        raw = certshare.export_p12(vault, EMAIL, "pw123456")
        opened_der, _k, serial, _name, expires = \
            certshare.open_import_p12(raw, "pw123456")
        self.assertEqual(opened_der, cert_der)
        self.assertEqual(serial, "1234")
        self.assertGreater(expires, 0)

    def test_export_requires_password_and_local_cert(self):
        vault = FakeVault()
        AccountRegistry(vault).upsert(EMAIL)
        with self.assertRaises(certshare.CertShareError):
            certshare.export_p12(vault, EMAIL, "")
        with self.assertRaises(certshare.CertShareError):
            certshare.export_p12(vault, EMAIL, "pw")

    def test_import_wrong_password_rejected(self):
        vault, _key, _der = self._vault_with_cert()
        raw = certshare.export_p12(vault, EMAIL, "right-pw")
        with self.assertRaises(certshare.CertShareError):
            certshare.open_import_p12(raw, "wrong-pw")


class CertificateGuardTest(unittest.TestCase):
    def _ctx(self, pick):
        config = InstallerConfig(state_dir=Path("/tmp"),
                                 offline_doctor=True)
        asked = []

        def ask_choice(title, message, options):
            asked.append((title, message, list(options)))
            return pick(options) if callable(pick) else pick

        ctx = Context(config=config,
                      callbacks=Callbacks(ask_choice=ask_choice),
                      vault=FakeVault())
        ctx.email = EMAIL
        ctx.team = SimpleNamespace(id="TEAM123456", free=True)
        return ctx, asked

    def test_existing_seal_cert_blocks_silent_create(self):
        _key, cert_der = make_cert()
        ctx, asked = self._ctx(lambda opts: opts[0])  # 取消去导入
        portal = SimpleNamespace(
            certificates=lambda team: [portal_entry(cert_der)],
            call=mock.Mock(side_effect=AssertionError("不许新建")))
        with self.assertRaises(CancelledError):
            VendorCore()._certificate(ctx, portal, "TEAM123456")
        self.assertEqual(asked[0][0], "检测到已有签名证书")
        self.assertIn("共用一张", asked[0][2][0])

    def test_create_only_after_explicit_choice(self):
        _key, cert_der = make_cert()
        ctx, _asked = self._ctx(lambda opts: opts[1])  # 仍新建
        # 本机私钥对上新建回来的证书：先把门户列表换成本机证书
        calls = []

        def certificates(team):
            if not calls:
                return [portal_entry(cert_der)]
            raw = ctx.vault.get(key_entry(EMAIL))
            mine = crypto.rsa_from_der(raw)
            return [portal_entry(cert_der),
                    {"certContent": cert_der, "machineName": "Seal Installer",
                     "serialNumber": "9999", "machineId": "MID-2",
                     "_key": mine}]

        # 新建证书本体与本机私钥配对的真证书
        from tests.test_snapshot_options import make_cert as _mc
        # 用本机私钥签一张证书冒充 Apple 签发
        def call(endpoint, team, body):
            calls.append((endpoint, body))
            return {"certRequest": {"certRequestId": "REQ1"}}

        portal = SimpleNamespace(certificates=certificates, call=call)
        # 第二次列表里 certificateId 对上 REQ1 即认领
        orig = certificates

        def certificates2(team):
            entries = orig(team)
            if calls:
                entries[1] = dict(entries[1], certificateId="REQ1")
            return entries

        portal.certificates = certificates2
        cert = VendorCore()._certificate(ctx, portal, "TEAM123456")
        self.assertEqual(cert.serial, "9999")
        self.assertEqual(calls[0][1]["machineName"], "Seal Installer")

    def test_full_quota_offers_import_before_revoke(self):
        _k1, der1 = make_cert()
        _k2, der2 = make_cert()
        ctx, asked = self._ctx(lambda opts: opts[0])  # 取消去导入
        portal = SimpleNamespace(
            certificates=lambda team: [portal_entry(der1),
                                       portal_entry(der2, serial="5678")],
            call=mock.Mock(side_effect=AssertionError("不许新建")),
            revoke=mock.Mock(side_effect=AssertionError("不许撤销")))
        with self.assertRaises(CancelledError):
            VendorCore()._certificate(ctx, portal, "TEAM123456")
        self.assertEqual(asked[0][0], "证书名额已满")
        self.assertIn("共用一张", asked[0][2][0])
        self.assertTrue(any("桌面 Seal" in o for o in asked[0][2]))

    def test_matching_local_key_reuses_without_asking(self):
        key, cert_der = make_cert()
        ctx, asked = self._ctx(lambda opts: opts[0])
        ctx.vault.set(key_entry(EMAIL), crypto.rsa_to_der(key))
        portal = SimpleNamespace(
            certificates=lambda team: [portal_entry(cert_der)],
            call=mock.Mock(side_effect=AssertionError("不许新建")))
        cert = VendorCore()._certificate(ctx, portal, "TEAM123456")
        self.assertEqual(cert.serial, "1234")
        self.assertEqual(asked, [])


class ImportCertificateTest(unittest.TestCase):
    def _setup(self, listed_der):
        vault = FakeVault()
        AccountRegistry(vault).upsert(EMAIL, team_id="TEAM123456")
        old_key, _old_der = make_cert()
        vault.set(key_entry(EMAIL), crypto.rsa_to_der(old_key))
        key, cert_der = make_cert()
        from seal_installer.vendor.baristore.sign import p12 as p12_mod

        raw = p12_mod.pkcs12(cert_der, key, "pw123456", "Seal")
        core = VendorCore()
        core._guard = lambda c: contextmanager(lambda: (yield))()
        core._resume_session = lambda c: True
        core._select_team = lambda c, p: SimpleNamespace(
            id="TEAM123456", name="Team", free=True)
        from seal_installer.vendor.baristore.apple import portal as portal_mod

        fake_portal = SimpleNamespace(
            certificates=lambda team: [portal_entry(listed_der)])
        patcher = mock.patch.object(
            portal_mod, "Portal", lambda gs, account: fake_portal)
        patcher.start()
        self.addCleanup(patcher.stop)
        config = InstallerConfig(state_dir=Path("/tmp"),
                                 offline_doctor=True)
        return core, config, vault, raw, key, cert_der, old_key

    def test_import_adopts_only_when_portal_lists_it(self):
        key, cert_der = make_cert()
        core, config, vault, raw, _k, _d, old_key = self._setup(cert_der)
        # _setup 内部又生成了一张；用它导出的 raw 对应证书重建门户
        opened_der, _ok, _s, _n, _e = certshare.open_import_p12(
            raw, "pw123456")
        from seal_installer.vendor.baristore.apple import portal as portal_mod

        fake_portal = SimpleNamespace(
            certificates=lambda team: [portal_entry(opened_der)])
        with mock.patch.object(portal_mod, "Portal",
                               lambda gs, account: fake_portal):
            result = core.import_certificate(
                config, vault, EMAIL, raw, "pw123456")
        self.assertTrue(result["ok"], result)
        self.assertEqual(vault.get(cert_entry(EMAIL)), opened_der)
        self.assertNotEqual(vault.get(key_entry(EMAIL)),
                            crypto.rsa_to_der(old_key))
        self.assertEqual(
            AccountRegistry(vault).get(EMAIL)["cert_serial"], "1234")

    def test_import_rejected_when_portal_does_not_list_it(self):
        _key, other_der = make_cert()
        core, config, vault, raw, _k, _d, old_key = self._setup(other_der)
        result = core.import_certificate(
            config, vault, EMAIL, raw, "pw123456")
        self.assertFalse(result["ok"])
        self.assertIn("查不到这张证书", result["error"])
        # 旧私钥原样保留
        self.assertEqual(vault.get(key_entry(EMAIL)),
                         crypto.rsa_to_der(old_key))


class WebCertShareTest(unittest.TestCase):
    def test_export_and_import_actions(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = InstallerConfig(state_dir=Path(tmp) / "state",
                                     offline_doctor=True)
            vault = FakeVault()
            service = AppService(config, vault)
            service.accounts.upsert(EMAIL, team_id="TEAM123456")
            key, cert_der = make_cert()
            vault.set(key_entry(EMAIL), crypto.rsa_to_der(key))
            vault.set(cert_entry(EMAIL), cert_der)
            status, data = service.export_certificate(EMAIL, "pw123456")
            self.assertEqual(status, 200, data)
            saved = Path(tmp) / "Seal" / "SealCertificate.p12"
            self.assertTrue(saved.exists())
            opened_der, _k, _s, _n, _e = certshare.open_import_p12(
                saved.read_bytes(), "pw123456")
            self.assertEqual(opened_der, cert_der)

            seen = {}
            service.cert_import_probe = lambda email, raw, pw: (
                seen.update(email=email, raw=raw, pw=pw) or {"ok": True})
            server = GuideServer.__new__(GuideServer)
            server.app_service = service
            server.bridge = SimpleNamespace(phase="idle")
            status, data = server.handle_action({
                "action": "import_certificate", "email": EMAIL,
                "password": "pw123456",
                "p12_base64": base64.b64encode(b"p12bytes").decode()})
            self.assertEqual(status, 200, data)
            self.assertEqual(seen["raw"], b"p12bytes")


if __name__ == "__main__":
    unittest.main()

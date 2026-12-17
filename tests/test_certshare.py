"""p12 私钥证书导入导出（口令/配对/门户核对）。"""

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

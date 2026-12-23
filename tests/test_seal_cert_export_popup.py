"""签/续签 Seal 成功后自动弹「导出证书给 Seal 使用」。"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from seal_installer import certshare
from seal_installer.accounts import cert_entry, key_entry
from seal_installer.orchestration import InstallResult, InstallerConfig
from seal_installer.vendor.baristore import crypto
from seal_installer.web import AppService, GuideBridge, GuideServer
from tests.test_apps import FakeVault
from tests.test_snapshot_options import make_cert

EMAIL = "a@example.com"


def _result(is_seal=True, serial="1234", mode="refresh"):
    return InstallResult(
        mode=mode, main_id="com.mjorb.seal.TEAM123456", version="1.0",
        expires=0, app_name="Seal", cert_serial=serial,
        account_email=EMAIL, is_seal=is_seal)


class CertExportOfferTest(unittest.TestCase):
    def test_seal_success_offers_export_other_app_does_not(self):
        bridge = GuideBridge()
        bridge.begin("refresh")
        bridge.finish(_result(is_seal=True))
        snap = bridge.snapshot()
        self.assertTrue(snap["result"]["cert_export"])
        self.assertEqual(bridge.cert_export_offer(),
                         {"email": EMAIL, "serial": "1234"})

        bridge.begin("refresh")
        self.assertIsNone(bridge.cert_export_offer())
        bridge.finish(_result(is_seal=False))
        self.assertFalse(bridge.snapshot()["result"]["cert_export"])
        self.assertIsNone(bridge.cert_export_offer())

    def test_page_popup_once_only_for_seal_result(self):
        page = (Path(__file__).parent.parent
                / "seal_installer" / "page.html").read_text(
                    encoding="utf-8")
        self.assertIn("导出证书给 Seal 使用", page)
        self.assertIn("保存到文件夹", page)
        self.assertIn("save_seal_certificate", page)
        self.assertIn("certExportShownSeq", page)
        self.assertIn("result.cert_export", page)


class SaveSealCertificateTest(unittest.TestCase):
    def _service(self, tmp):
        config = InstallerConfig(state_dir=Path(tmp) / "state",
                                 offline_doctor=True)
        vault = FakeVault()
        service = AppService(config, vault)
        service.accounts.upsert(EMAIL, team_id="TEAM123456")
        key, cert_der = make_cert()
        vault.set(key_entry(EMAIL), crypto.rsa_to_der(key))
        vault.set(cert_entry(EMAIL), cert_der)
        return service, cert_der

    def test_save_writes_no_password_p12_named_with_serial_tail(self):
        with tempfile.TemporaryDirectory() as tmp:
            service, cert_der = self._service(tmp)
            status, data = service.save_seal_certificate(EMAIL, "1234")
            self.assertEqual(status, 200, data)
            saved = Path(tmp) / "Seal" / "SealCertificate-1234.p12"
            self.assertTrue(saved.exists())
            opened_der, _k, serial, _n, _e = \
                certshare.open_import_p12(saved.read_bytes(), "")
            self.assertEqual(opened_der, cert_der)
            self.assertEqual(serial, "1234")
            self.assertIn("SealCertificate-1234.p12", data["saved"])
            self.assertIn("导入开发证书", data["saved"])
            self.assertIn("密码留空", data["saved"])

    def test_save_rejects_serial_mismatch_with_signing_cert(self):
        with tempfile.TemporaryDirectory() as tmp:
            service, _der = self._service(tmp)
            status, data = service.save_seal_certificate(EMAIL, "9999")
            self.assertEqual(status, 400, data)
            self.assertFalse(
                (Path(tmp) / "Seal" / "SealCertificate-9999.p12")
                .exists())

    def test_action_uses_offer_and_clears_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            service, _der = self._service(tmp)
            server = GuideServer.__new__(GuideServer)
            server.app_service = service
            server.bridge = GuideBridge()
            server.bridge.begin("refresh")
            server.bridge.finish(_result())
            status, data = server.handle_action(
                {"action": "save_seal_certificate"})
            self.assertEqual(status, 200, data)
            self.assertIsNone(server.bridge.cert_export_offer())
            # 关掉/保存后不重复：没有 offer 再点直接拒绝
            status, _data = server.handle_action(
                {"action": "save_seal_certificate"})
            self.assertEqual(status, 409)


if __name__ == "__main__":
    unittest.main()

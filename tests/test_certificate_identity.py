"""写入/导出/签名的证书必须是本机私钥配对、正在使用的那张。

截图场景：Seal 使用中证书 16EB…，另一张 33D2…私钥已保存但
签名记录 0 个；安装器写进去/导出的不是正在使用的那张。
根因类：序列号取登记表旧值、登录补记按登记序列号把别的证书
本体写进保险库、门户列表顺序压过当前账号私钥、CSR 只认
requestId 不认私钥配对、导出不核对登记序列号。
"""

from __future__ import annotations

import datetime
import plistlib
import unittest
from pathlib import Path
from unittest import mock

from seal_installer import certshare, orchestration
from seal_installer.accounts import AccountRegistry, cert_entry, key_entry
from seal_installer.orchestration import (
    Callbacks,
    Context,
    InstallerConfig,
    StepError,
    VendorCore,
)
from seal_installer.seal_package import PackageError, validate_profile
from seal_installer.vendor.baristore import crypto
from seal_installer.vendor.baristore.apple import portal as portal_mod
from tests.test_apps import FakeVault
from tests.test_certificate_reuse import FakePortal, entry

EMAIL = "a@example.com"
TEAM = "TEAM123456"


def make_cert(serial: int):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509.oid import NameOID

    key = crypto.rsa_generate(2048)
    name = x509.Name([x509.NameAttribute(
        NameOID.COMMON_NAME, f"Apple Development: t ({TEAM})")])
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(serial)
        .not_valid_before(datetime.datetime(
            2026, 1, 1, tzinfo=datetime.timezone.utc))
        .not_valid_after(datetime.datetime(
            2027, 12, 23, tzinfo=datetime.timezone.utc))
        .sign(key, hashes.SHA256())
    )
    return key, cert.public_bytes(serialization.Encoding.DER)


class CertificateIdentityTest(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.object(
            orchestration, "CERT_POLL_WAITS", (0,))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.core = VendorCore()

    def _ctx(self, vault, mode="install"):
        registry = AccountRegistry(vault)
        if registry.get(EMAIL) is None:
            registry.upsert(EMAIL, team_id=TEAM)
        ctx = Context(
            config=InstallerConfig(state_dir=Path("/tmp"),
                                   offline_doctor=True),
            callbacks=Callbacks(), vault=vault, mode=mode)
        ctx.email = EMAIL
        ctx.accounts = registry
        return ctx

    def _vault_pair(self, serial=0x16EB):
        vault = FakeVault()
        AccountRegistry(vault).upsert(EMAIL, team_id=TEAM)
        key, cert_der = make_cert(serial)
        vault.set(key_entry(EMAIL), crypto.rsa_to_der(key))
        vault.set(cert_entry(EMAIL), cert_der)
        return vault, key, cert_der

    def test_local_cert_serial_comes_from_der_not_stale_registry(self):
        vault, _key, cert_der = self._vault_pair(0x16EB)
        # 登记表还记着另一张（33D2），本体+私钥是正在使用的 16EB
        AccountRegistry(vault).update_meta(EMAIL, cert_serial="33D2")
        ctx = self._ctx(vault, mode="refresh")
        ctx.app_record = {"cert_serial": "16EB"}
        cert = self.core._local_certificate(ctx)
        self.assertIsNotNone(cert)
        self.assertEqual(cert.der, cert_der)
        self.assertEqual(cert.serial, "16EB")
        # 登记被自愈成与本体一致，不再写错序列号
        self.assertEqual(
            AccountRegistry(vault).get(EMAIL)["cert_serial"], "16EB")

    def test_capture_meta_never_writes_cert_without_local_key(self):
        vault, _key, in_use_der = self._vault_pair(0x16EB)
        _other_key, other_der = make_cert(0x33D2)
        # 登记序列号指向另一张，门户列表也把另一张排前面
        AccountRegistry(vault).update_meta(EMAIL, cert_serial="33D2")
        ctx = self._ctx(vault)
        portal = FakePortal([[
            entry(other_der, "33D2"), entry(in_use_der, "16EB")]])
        team = portal_mod.Team(TEAM, "t", "", True)
        self.core._capture_account_meta(ctx, portal, team)
        self.assertEqual(vault.get(cert_entry(EMAIL)), in_use_der)
        self.assertEqual(
            AccountRegistry(vault).get(EMAIL)["cert_serial"], "16EB")

    def test_portal_reuse_prefers_current_account_key(self):
        vault, _key, in_use_der = self._vault_pair(0x16EB)
        # 本机证书本体被旧补记写成了另一张，私钥仍是使用中的
        other_key, other_der = make_cert(0x33D2)
        vault.set(cert_entry(EMAIL), other_der)
        registry = AccountRegistry(vault)
        registry.upsert("b@example.com", team_id=TEAM)
        vault.set(key_entry("b@example.com"),
                  crypto.rsa_to_der(other_key))
        portal = FakePortal([[
            entry(other_der, "33D2"), entry(in_use_der, "16EB")]])
        cert = self.core._certificate(self._ctx(vault), portal, TEAM)
        self.assertEqual(cert.der, in_use_der)
        self.assertEqual(cert.serial, "16EB")
        self.assertEqual(portal.csr_calls, 0)
        self.assertEqual(vault.get(cert_entry(EMAIL)), in_use_der)

    def test_paired_local_cert_not_in_portal_list_no_new_csr(self):
        vault, _key, in_use_der = self._vault_pair(0x16EB)
        _other_key, other_der = make_cert(0x33D2)
        portal = FakePortal([[entry(other_der, "33D2")]])
        cert = self.core._certificate(self._ctx(vault), portal, TEAM)
        self.assertEqual(cert.der, in_use_der)
        self.assertEqual(cert.serial, "16EB")
        self.assertEqual(portal.csr_calls, 0)

    def test_csr_poll_requires_key_match_not_request_id(self):
        vault = FakeVault()
        AccountRegistry(vault).upsert(EMAIL, team_id=TEAM)
        key, in_use_der = make_cert(0x16EB)
        vault.set(key_entry(EMAIL), crypto.rsa_to_der(key))
        _other_key, other_der = make_cert(0x33D2)
        wrong = entry(other_der, "33D2")
        wrong["certificateId"] = "REQ-1"
        portal = FakePortal(
            [[], [wrong, entry(in_use_der, "16EB")]],
            csr_results=[{"certRequest": {"certRequestId": "REQ-1"}}])
        cert = self.core._certificate(self._ctx(vault), portal, TEAM)
        self.assertEqual(cert.der, in_use_der)
        self.assertEqual(cert.serial, "16EB")
        self.assertEqual(vault.get(cert_entry(EMAIL)), in_use_der)
        self.assertEqual(
            AccountRegistry(vault).get(EMAIL)["cert_serial"], "16EB")

    def test_export_refuses_when_registry_serial_is_other_cert(self):
        vault, _key, _der = self._vault_pair(0x33D2)
        # 登记/正在使用的是 16EB，本机存的却是 33D2：不许导错
        AccountRegistry(vault).update_meta(EMAIL, cert_serial="16EB")
        with self.assertRaises(certshare.CertShareError):
            certshare.export_p12(vault, EMAIL, "pw123456")

    def test_adopt_imported_refuses_serial_or_pair_mismatch(self):
        vault, key, cert_der = self._vault_pair(0x16EB)
        with self.assertRaises(certshare.CertShareError):
            certshare.adopt_imported(
                vault, EMAIL, cert_der, key, "33D2", "Seal", 0)
        other_key, _other_der = make_cert(0x33D2)
        with self.assertRaises(certshare.CertShareError):
            certshare.adopt_imported(
                vault, EMAIL, cert_der, other_key, "16EB", "Seal", 0)
        # 两次拒绝都没动原证书/私钥
        self.assertEqual(vault.get(cert_entry(EMAIL)), cert_der)
        self.assertEqual(vault.get(key_entry(EMAIL)),
                         crypto.rsa_to_der(key))

    def test_signing_certificate_verification(self):
        vault, key, cert_der = self._vault_pair(0x16EB)
        ctx = self._ctx(vault)
        ctx.cert = portal_mod.DevCert(cert_der, key, "16EB", "")
        self.core._verify_signing_certificate(ctx)  # 一致放行
        ctx.cert = portal_mod.DevCert(cert_der, key, "33D2", "")
        with self.assertRaises(StepError):
            self.core._verify_signing_certificate(ctx)
        other_key, _ = make_cert(0x33D2)
        ctx.cert = portal_mod.DevCert(cert_der, other_key, "16EB", "")
        with self.assertRaises(StepError):
            self.core._verify_signing_certificate(ctx)

    def test_validate_profile_serial_must_match_cert_der(self):
        _key, cert_der = make_cert(0x16EB)
        plist = {
            "UUID": "P1",
            "TeamIdentifier": [TEAM],
            "ExpirationDate": datetime.datetime(2030, 1, 1),
            "DeveloperCertificates": [cert_der],
            "ProvisionedDevices": ["UDID1"],
            "Entitlements": {
                "application-identifier": f"{TEAM}.com.example.demo",
            },
        }
        blob = b"cms" + plistlib.dumps(plist) + b"cms"
        info = validate_profile(
            blob, team_id=TEAM, app_id_identifier="com.example.demo",
            cert_der=cert_der, cert_serial="16EB", udid="UDID1")
        self.assertEqual(info.uuid, "P1")
        with self.assertRaises(PackageError):
            validate_profile(
                blob, team_id=TEAM,
                app_id_identifier="com.example.demo",
                cert_der=cert_der, cert_serial="33D2", udid="UDID1")


if __name__ == "__main__":
    unittest.main()

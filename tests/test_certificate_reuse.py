"""证书 7460 复用/导入现有 + 日志上海时区 + 空图标不误报。"""

from __future__ import annotations

import datetime
import unittest
from pathlib import Path
from unittest import mock

from seal_installer import orchestration
from seal_installer.accounts import AccountRegistry, cert_entry, key_entry
from seal_installer.orchestration import (
    Callbacks,
    Context,
    InstallerConfig,
    StepError,
    VendorCore,
)
from seal_installer.secret_store import SIGNING_KEY
from seal_installer.vendor.baristore import crypto
from seal_installer.vendor.baristore import log as vendor_log
from seal_installer.vendor.baristore.apple import portal as portal_mod
from tests.test_apps import FakeVault
from tests.test_snapshot_options import make_cert

EMAIL = "a@example.com"
TEAM = "TEAM123456"


def entry(cert_der, serial="AAAA01", name="Seal"):
    return {"certContent": cert_der, "machineName": name,
            "serialNumber": serial, "machineId": "MID-1"}


def make_expired_cert():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509.oid import NameOID

    key = crypto.rsa_generate(2048)
    name = x509.Name([x509.NameAttribute(
        NameOID.COMMON_NAME, f"Apple Development: t ({TEAM})")])
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(0x9999)
        .not_valid_before(datetime.datetime(
            2020, 1, 1, tzinfo=datetime.timezone.utc))
        .not_valid_after(datetime.datetime(
            2021, 1, 1, tzinfo=datetime.timezone.utc))
        .sign(key, hashes.SHA256())
    )
    return key, cert.public_bytes(serialization.Encoding.DER)


class FakePortal:
    """certificates 按队列返回（末项重复）；csr 为结果/异常队列。"""

    def __init__(self, cert_lists, csr_results=()):
        self.cert_lists = list(cert_lists)
        self.csr_results = list(csr_results)
        self.csr_calls = 0
        self.revoked = []

    def certificates(self, team):
        if len(self.cert_lists) > 1:
            return self.cert_lists.pop(0)
        return self.cert_lists[0]

    def call(self, endpoint, team, body):
        assert endpoint == "submitDevelopmentCSR"
        self.csr_calls += 1
        result = self.csr_results.pop(0) if self.csr_results else {}
        if isinstance(result, Exception):
            raise result
        return result

    def revoke(self, team, serial):
        self.revoked.append(serial)


def certs_full():
    return portal_mod.PortalError(
        "You already have a current iOS Development certificate or a "
        "pending certificate request.", portal_mod.CERTS_FULL)


class CertificateReuseTest(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.object(
            orchestration, "CERT_POLL_WAITS", (0,))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.core = VendorCore()

    def _ctx(self, vault, ask_choice=None):
        registry = AccountRegistry(vault)
        if registry.get(EMAIL) is None:
            registry.upsert(EMAIL, team_id=TEAM)
        callbacks = Callbacks()
        if ask_choice is not None:
            callbacks.ask_choice = ask_choice
        ctx = Context(
            config=InstallerConfig(state_dir=Path("/tmp"),
                                   offline_doctor=True),
            callbacks=callbacks, vault=vault)
        ctx.email = EMAIL
        ctx.accounts = registry
        return ctx

    def test_legacy_key_reuses_existing_cert_without_csr(self):
        vault = FakeVault()
        key, cert_der = make_cert()
        vault.set(SIGNING_KEY, crypto.rsa_to_der(key))
        portal = FakePortal([[entry(cert_der)]])
        cert = self.core._certificate(self._ctx(vault), portal, TEAM)
        self.assertEqual(cert.der, cert_der)
        self.assertEqual(portal.csr_calls, 0)
        # 认领到当前账号条目，旧条目删除，证书本体落保险库
        self.assertEqual(vault.get(key_entry(EMAIL)),
                         crypto.rsa_to_der(key))
        self.assertIsNone(vault.get(SIGNING_KEY))
        self.assertEqual(vault.get(cert_entry(EMAIL)), cert_der)

    def test_other_account_key_reuses_existing_cert(self):
        vault = FakeVault()
        registry = AccountRegistry(vault)
        registry.upsert(EMAIL, team_id=TEAM)
        registry.upsert("b@example.com", team_id=TEAM)
        current_key, _ = make_cert()
        vault.set(key_entry(EMAIL), crypto.rsa_to_der(current_key))
        other_key, cert_der = make_cert()
        vault.set(key_entry("b@example.com"),
                  crypto.rsa_to_der(other_key))
        portal = FakePortal([[entry(cert_der)]])
        cert = self.core._certificate(self._ctx(vault), portal, TEAM)
        self.assertEqual(cert.der, cert_der)
        self.assertEqual(portal.csr_calls, 0)
        self.assertEqual(vault.get(key_entry(EMAIL)),
                         crypto.rsa_to_der(other_key))
        # 原账号私钥保留（共用同一张证书）
        self.assertEqual(vault.get(key_entry("b@example.com")),
                         crypto.rsa_to_der(other_key))

    def test_7460_pending_cert_appears_on_relist_and_reuses(self):
        vault = FakeVault()
        key, cert_der = make_cert()
        vault.set(key_entry(EMAIL), crypto.rsa_to_der(key))
        _other_key, other_der = make_cert()
        portal = FakePortal(
            [[entry(other_der, "BBBB02")],
             [entry(other_der, "BBBB02"), entry(cert_der, "AAAA01")]],
            csr_results=[certs_full()])
        asked = []
        ctx = self._ctx(vault, ask_choice=lambda *a: asked.append(a))
        cert = self.core._certificate(ctx, portal, TEAM)
        self.assertEqual(cert.der, cert_der)
        self.assertEqual(portal.csr_calls, 1)
        self.assertEqual(asked, [])

    def test_7460_expired_cert_revoked_then_csr_succeeds(self):
        vault = FakeVault()
        key, cert_der = make_cert()
        vault.set(key_entry(EMAIL), crypto.rsa_to_der(key))
        _exp_key, expired_der = make_expired_cert()
        portal = FakePortal(
            [[entry(expired_der, "EXP001")],
             [entry(expired_der, "EXP001")],
             [],
             [entry(cert_der, "AAAA01")]],
            csr_results=[certs_full(), {"certRequest": {}}])
        asked = []
        ctx = self._ctx(vault, ask_choice=lambda *a: asked.append(a))
        cert = self.core._certificate(ctx, portal, TEAM)
        self.assertEqual(cert.der, cert_der)
        self.assertEqual(portal.revoked, ["EXP001"])
        self.assertEqual(portal.csr_calls, 2)
        self.assertEqual(asked, [])

    def test_7460_full_no_local_key_ask_none_gives_p12_guidance(self):
        vault = FakeVault()
        key, _der = make_cert()
        vault.set(key_entry(EMAIL), crypto.rsa_to_der(key))
        _k2, other_der = make_cert()
        portal = FakePortal([[entry(other_der, "BBBB02")]],
                            csr_results=[certs_full()])
        ctx = self._ctx(vault, ask_choice=lambda *a: None)
        with self.assertRaises(StepError) as raised:
            self.core._certificate(ctx, portal, TEAM)
        self.assertIn("p12", raised.exception.message)
        self.assertNotIn("已取消", raised.exception.message)

    def test_7460_no_listed_certs_is_pending_not_cancel(self):
        vault = FakeVault()
        key, _der = make_cert()
        vault.set(key_entry(EMAIL), crypto.rsa_to_der(key))
        portal = FakePortal([[]], csr_results=[certs_full()])
        asked = []
        ctx = self._ctx(vault, ask_choice=lambda *a: asked.append(a))
        with self.assertRaises(StepError) as raised:
            self.core._certificate(ctx, portal, TEAM)
        self.assertIn("处理中", raised.exception.message)
        self.assertEqual(asked, [])

    def test_7460_revoke_choice_then_retry_and_no_loop(self):
        vault = FakeVault()
        key, _der = make_cert()
        vault.set(key_entry(EMAIL), crypto.rsa_to_der(key))
        _k2, other_der = make_cert()
        portal = FakePortal([[entry(other_der, "BBBB02")]],
                            csr_results=[certs_full(), certs_full()])
        asks = []

        def ask(title, message, options):
            asks.append(options)
            return options[0]

        ctx = self._ctx(vault, ask_choice=ask)
        with self.assertRaises(StepError) as raised:
            self.core._certificate(ctx, portal, TEAM)
        self.assertEqual(len(asks), 1)  # 只问一次，不无限递归
        self.assertEqual(portal.revoked, ["BBBB02"])
        self.assertIn("p12", raised.exception.message)


class LogTimezoneTest(unittest.TestCase):
    def test_stamp_is_shanghai_local(self):
        # 2026-12-17T23:57:50Z = 上海 2026-12-18 07:57:50
        moment = datetime.datetime(
            2026, 12, 17, 23, 57, 50,
            tzinfo=datetime.timezone.utc).timestamp() + 0.706
        self.assertEqual(vendor_log.stamp(moment),
                         "07:57:50.706+08:00")


class EmptyIconPageTest(unittest.TestCase):
    def test_page_omits_icon_field_when_unchanged(self):
        page = (Path(__file__).parent.parent / "seal_installer"
                / "page.html").read_text(encoding="utf-8")
        self.assertIn(
            "if (signIconPng) lastInstallOptions.icon_png_base64",
            page)
        self.assertNotIn("icon_png_base64: signIconPng", page)


if __name__ == "__main__":
    unittest.main()

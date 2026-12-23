"""iOS 27 以下导入配对文件：解析形态、直连优先、UDID 兜底。

上游（StikDebug/AltLoad/idevice）低版本做法：文件先存、pair-verify
直连 10.7.0.1:49152、UDID 不只靠 RSD 属性。本文件守这三条。
"""

from __future__ import annotations

import plistlib
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest import mock

from seal_installer.orchestration import (
    Callbacks,
    Context,
    InstallerConfig,
    VendorCore,
    parse_pairing_file,
)
from seal_installer.vendor.baristore.device import session as sm
from seal_installer.vendor.baristore.pairing import identity
from tests.test_orchestration import FakeVault


def record_bytes(host=None, peer=None):
    host = host or identity.HostIdentity.generate()
    peer = peer or identity.Peer("00008110-001234567890ABCD", "p", "iPhone")
    return identity.PairingRecord(host, peer).to_xml(), host


class ParseShapesTest(unittest.TestCase):
    def test_pymobiledevice3_shape(self):
        host = identity.HostIdentity.generate()
        blob = plistlib.dumps({
            "public_key": host.public_key(),
            "private_key": host.seed,
            "host_identifier": host.identifier,
            "peer_alt_irk": b"\x03" * 16,
            "remote_unlock_host_key": "base64-escrow-bag==",
        }, fmt=plistlib.FMT_BINARY)
        record = identity.PairingRecord.from_bytes(parse_pairing_file(blob))
        self.assertEqual(record.host.identifier, host.identifier)
        self.assertEqual(record.host.seed, host.seed)
        self.assertEqual(record.peer.alt_irk, b"\x03" * 16)

    def test_deep_and_list_nesting(self):
        host = identity.HostIdentity.generate()
        for blob in (
            plistlib.dumps({"a": {"b": {"pairing": host.base_dict()}}}),
            plistlib.dumps({"files": [{"x": 1}, host.base_dict()]}),
        ):
            record = identity.PairingRecord.from_bytes(
                parse_pairing_file(blob))
            self.assertEqual(record.host.identifier, host.identifier)

    def test_identifier_uuid_bytes(self):
        host = identity.HostIdentity.generate()
        blob = plistlib.dumps({
            **host.base_dict(),
            "identifier": uuid.UUID(host.identifier).bytes,
        })
        record = identity.PairingRecord.from_bytes(parse_pairing_file(blob))
        self.assertEqual(record.host.identifier, host.identifier.upper())

    def test_der_and_pem_private_key(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ed25519

        host = identity.HostIdentity.generate()
        key = ed25519.Ed25519PrivateKey.from_private_bytes(host.seed)
        der = key.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption())
        pem = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()).decode()
        for private in (der, pem):
            blob = plistlib.dumps({**host.base_dict(),
                                   "private_key": private})
            record = identity.PairingRecord.from_bytes(
                parse_pairing_file(blob))
            self.assertEqual(record.host.seed, host.seed)


class OpenSessionTest(unittest.TestCase):
    def _record(self):
        raw, _host = record_bytes()
        return identity.PairingRecord.from_bytes(raw)

    def test_direct_connect_without_search(self):
        record = self._record()
        sentinel = object()
        with mock.patch.object(sm, "override_endpoint", return_value=None), \
                mock.patch.object(sm, "_saved_port", return_value=None), \
                mock.patch.object(sm, "Session",
                                  return_value=sentinel) as session, \
                mock.patch.object(sm, "endpoint") as endpoint:
            self.assertIs(sm.open_session(record), sentinel)
        session.assert_called_once_with(record, (sm.LOOPBACK, 49152))
        endpoint.assert_not_called()

    def test_direct_refused_falls_back_to_search(self):
        record = self._record()
        sentinel = object()
        calls = []

        def fake_session(rec, where):
            calls.append(where)
            if where[1] == 49152:
                raise sm.OpenError(sm.MOVED)
            return sentinel

        with mock.patch.object(sm, "override_endpoint", return_value=None), \
                mock.patch.object(sm, "_saved_port", return_value=None), \
                mock.patch.object(sm, "Session", side_effect=fake_session), \
                mock.patch.object(sm, "endpoint",
                                  return_value=(sm.LOOPBACK, 51234)):
            self.assertIs(sm.open_session(record), sentinel)
        self.assertEqual(calls, [(sm.LOOPBACK, 49152),
                                 (sm.LOOPBACK, 51234)])

    def test_not_paired_never_searches(self):
        record = self._record()
        with mock.patch.object(sm, "override_endpoint", return_value=None), \
                mock.patch.object(sm, "_saved_port", return_value=None), \
                mock.patch.object(sm, "Session",
                                  side_effect=sm.NotPaired()), \
                mock.patch.object(sm, "endpoint") as endpoint:
            with self.assertRaises(sm.NotPaired):
                sm.open_session(record)
        endpoint.assert_not_called()


class UdidFallbackTest(unittest.TestCase):
    def test_lockdown_values_fill_missing_rsd_properties(self):
        # 低版本 RSD 属性不带 UDID/名字/版本时，lockdown 兜底，
        # 不能因为属性缺失把已验证的导入判失败。
        raw, _host = record_bytes(peer=identity.Peer())
        record = identity.PairingRecord.from_bytes(raw)

        class FakeSession:
            udid = ""
            properties = {}

            def close(self):
                pass

        fake = FakeSession()
        values = {
            "UniqueDeviceID": "00008110-001234567890ABCD",
            "DeviceName": "MJ 的 iPhone",
            "ProductVersion": "18.5",
            "DeveloperModeStatus": 1,
        }
        with tempfile.TemporaryDirectory() as tmp:
            ctx = Context(
                config=InstallerConfig(state_dir=Path(tmp)),
                callbacks=Callbacks(), vault=FakeVault(), mode="pair")
            with mock.patch.object(sm, "open_session", return_value=fake), \
                    mock.patch(
                        "seal_installer.vendor.baristore.device.services"
                        ".lockdown_values", return_value=values):
                VendorCore()._open_session(ctx, record)
        self.assertEqual(ctx.udid, "00008110-001234567890ABCD")
        self.assertEqual(ctx.device_name, "MJ 的 iPhone")
        self.assertEqual(ctx.ios_version, "18.5")


if __name__ == "__main__":
    unittest.main()

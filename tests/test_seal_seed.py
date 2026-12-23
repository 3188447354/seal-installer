"""签 Seal 后用 Seal 现有入口预置配对与证书（不改 Seal、不写密码）。"""

import io
import plistlib
import tempfile
import unittest
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest import mock


class FakeVault:
    def __init__(self):
        self.data = {}

    def get(self, key):
        return self.data.get(key)

    def set(self, key, value):
        self.data[key] = value

    def delete(self, key):
        self.data.pop(key, None)


class FakeAfc:
    def __init__(self, files=None):
        self.files = dict(files or {})
        self.writes = []
        self.closed = False

    def read_file(self, path, limit):
        if path not in self.files:
            raise OSError("missing")
        return self.files[path][:limit]

    def mkdir(self, path):
        pass

    def write_file(self, path, fileobj, total):
        data = fileobj.read()
        assert len(data) == total
        self.files[path] = data
        self.writes.append(path)

    def close(self):
        self.closed = True


def make_ctx(tmp, events, mode="install"):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    from seal_installer.orchestration import Callbacks, Context, InstallerConfig

    ctx = Context(
        config=InstallerConfig(state_dir=Path(tmp)),
        callbacks=Callbacks(on_event=events.append),
        vault=FakeVault(),
        mode=mode,
    )
    ctx.main_id = "com.mjorb.seal.CT8QZ7352B"
    ctx.udid = "00008110-001234567890ABCD"
    ctx.session = object()
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(0xABC123)
        .not_valid_before(datetime.now(timezone.utc))
        .not_valid_after(datetime.now(timezone.utc) + timedelta(days=7))
        .sign(key, hashes.SHA256())
    )
    ctx.cert = SimpleNamespace(
        der=cert.public_bytes(serialization.Encoding.DER), key=key,
        serial="ABC123")
    ctx.profiles = {ctx.main_id: (b"profile-bytes", SimpleNamespace())}
    ctx.pairing_record = SimpleNamespace(
        host=SimpleNamespace(base_dict=lambda: {
            "public_key": b"\x02" * 32,
            "private_key": b"\x01" * 32,
            "identifier": "HOST-ID",
            "alt_irk": b"\x03" * 16,
        }),
        peer=SimpleNamespace(udid=ctx.udid),
    )
    return ctx


class SealSeedTest(unittest.TestCase):
    def _run(self, ctx, containers):
        from seal_installer import orchestration
        from seal_installer.vendor.baristore.device import services

        calls = []

        def app_container(session, bundle_id, documents_only):
            calls.append((bundle_id, documents_only))
            result = containers[documents_only]
            if isinstance(result, Exception):
                raise result
            return result

        with mock.patch.object(services, "app_container", app_container):
            orchestration.VendorCore().handoff(ctx)
        return calls

    def test_pairing_written_when_absent_and_cert_zip_dropped_once(self):
        events = []
        with tempfile.TemporaryDirectory() as tmp:
            ctx = make_ctx(tmp, events)
            container = FakeAfc()
            documents = FakeAfc()
            calls = self._run(ctx, {False: container, True: documents})

            self.assertEqual(
                calls,
                [("com.mjorb.seal.CT8QZ7352B", False),
                 ("com.mjorb.seal.CT8QZ7352B", True)])
            pairing = plistlib.loads(container.files[
                "/Library/Application Support/Seal/Pairing.plist"])
            self.assertEqual(pairing["private_key"], b"\x01" * 32)
            self.assertEqual(pairing["public_key"], b"\x02" * 32)
            self.assertEqual(pairing["identifier"], "HOST-ID")
            self.assertEqual(pairing["alt_irk"], b"\x03" * 16)
            self.assertEqual(pairing["UDID"], ctx.udid)

            payload = documents.files["/Inbox/SealCertificate.zip"]
            with zipfile.ZipFile(io.BytesIO(payload)) as archive:
                self.assertEqual(
                    sorted(archive.namelist()),
                    ["profile-0.mobileprovision", "seal.p12"])
                self.assertEqual(
                    archive.read("profile-0.mobileprovision"),
                    b"profile-bytes")
                self.assertTrue(archive.read("seal.p12"))

            # 同一张证书第二次不再放，避免每次打开 Seal 都弹导入。
            documents.writes.clear()
            container.files.clear()
            self._run(ctx, {False: container, True: documents})
            self.assertEqual(documents.writes, [])

    def test_existing_pairing_never_overwritten(self):
        events = []
        with tempfile.TemporaryDirectory() as tmp:
            ctx = make_ctx(tmp, events, mode="refresh")
            path = "/Library/Application Support/Seal/Pairing.plist"
            container = FakeAfc({path: b"existing"})
            self._run(ctx, {False: container, True: FakeAfc()})
            self.assertEqual(container.files[path], b"existing")
            self.assertEqual(container.writes, [])
            self.assertTrue(any("已有配对" in e.message for e in events))

    def test_refresh_does_not_drop_certificate(self):
        events = []
        with tempfile.TemporaryDirectory() as tmp:
            ctx = make_ctx(tmp, events, mode="refresh")
            documents = FakeAfc()
            calls = self._run(ctx, {False: FakeAfc(), True: documents})
            self.assertEqual(calls, [("com.mjorb.seal.CT8QZ7352B", False)])
            self.assertEqual(documents.writes, [])

    def test_non_seal_and_failures_do_not_block(self):
        events = []
        with tempfile.TemporaryDirectory() as tmp:
            ctx = make_ctx(tmp, events)
            ctx.app_source = "upload"
            ctx.app_bundle_id = "com.example.app"
            ctx.package = SimpleNamespace(
                main=SimpleNamespace(original_id="com.example.app"))
            calls = self._run(ctx, {False: FakeAfc(), True: FakeAfc()})
            self.assertEqual(calls, [])

            ctx = make_ctx(tmp, events)
            self._run(ctx, {False: OSError("denied"),
                            True: OSError("denied")})
            self.assertTrue(any("配对没能写入" in e.message
                                for e in events))
            self.assertTrue(any("证书没能放入" in e.message
                                for e in events))


if __name__ == "__main__":
    unittest.main()

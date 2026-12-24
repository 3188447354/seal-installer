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
        self.mkdirs = []
        self.dirs = {"/"}
        self.closed = False

    def read_file(self, path, limit):
        if path not in self.files:
            raise OSError("missing")
        return self.files[path][:limit]

    def read_dir(self, path):
        prefix = path.rstrip("/") + "/"
        names = {name[len(prefix):].split("/", 1)[0]
                 for name in self.files if name.startswith(prefix)}
        names.update(name[len(prefix):].split("/", 1)[0]
                     for name in self.dirs if name.startswith(prefix))
        if path not in self.dirs and not names:
            raise OSError("missing directory")
        return sorted(names)

    def mkdir(self, path):
        self.mkdirs.append(path)
        self.dirs.add(path)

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
    der = cert.public_bytes(serialization.Encoding.DER)
    ctx.cert = SimpleNamespace(der=der, key=key, serial="ABC123")
    profile = plistlib.dumps(
        {"DeveloperCertificates": [der], "TeamIdentifier": ["CT8QZ7352B"]},
        fmt=plistlib.FMT_XML)
    ctx.profile_bytes = profile
    ctx.profiles = {ctx.main_id: (profile, SimpleNamespace())}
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
        # 交接包每次签都写新包，种子断言只看配对/证书写入；
        # 交接包本身由 test_seal_handoff 覆盖。
        for result in containers.values():
            if isinstance(result, FakeAfc):
                result.writes = [w for w in result.writes
                                 if "seal-handoff-" not in w
                                 and not w.endswith("Pairing.plist")]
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
                 # p12、zip、交接包各开一条 Documents 通道
                 ("com.mjorb.seal.CT8QZ7352B", True),
                 ("com.mjorb.seal.CT8QZ7352B", True),
                 ("com.mjorb.seal.CT8QZ7352B", True)])
            pairing = plistlib.loads(container.files[
                "/Library/Application Support/Seal/Pairing.plist"])
            self.assertEqual(pairing["private_key"], b"\x01" * 32)
            self.assertEqual(pairing["public_key"], b"\x02" * 32)
            self.assertEqual(pairing["identifier"], "HOST-ID")
            self.assertEqual(pairing["alt_irk"], b"\x03" * 16)
            self.assertEqual(pairing["UDID"], ctx.udid)

            payload = documents.files["/InstallerHandoff/SealCertificate.zip"]
            with zipfile.ZipFile(io.BytesIO(payload)) as archive:
                self.assertEqual(
                    sorted(archive.namelist()),
                    ["certificate.p12", "profile-1.mobileprovision"])
                self.assertEqual(
                    archive.read("profile-1.mobileprovision"),
                    ctx.profile_bytes)
                p12 = archive.read("certificate.p12")
            # 回读：恰好一张证书，序列号与私钥都对上签名证书。
            from seal_installer import orchestration
            from seal_installer.vendor.baristore import crypto
            from seal_installer.vendor.baristore.sign import p12 as p12_mod

            self.assertEqual(orchestration._p12_bag_counts(p12), (1, 1))
            opened_der, opened_key = p12_mod.open_p12(p12, "")
            self.assertEqual(opened_der, ctx.cert.der)
            self.assertEqual(
                orchestration._der_serial(opened_der), "ABC123")
            self.assertEqual(crypto.rsa_to_der(opened_key),
                             crypto.rsa_to_der(ctx.cert.key))
            self.assertTrue(any("ABC123" in e.message for e in events))

            # Documents 根目录再放同一张配对证书的无口令 p12，
            # 供账号证书行「导入开发证书」直接选。
            root_p12 = documents.files["/SealCertificate.p12"]
            self.assertEqual(root_p12, p12)
            self.assertEqual(orchestration._p12_bag_counts(root_p12),
                             (1, 1))
            opened_der, opened_key = p12_mod.open_p12(root_p12, "")
            self.assertEqual(opened_der, ctx.cert.der)
            self.assertEqual(crypto.rsa_to_der(opened_key),
                             crypto.rsa_to_der(ctx.cert.key))
            self.assertTrue(any(
                "SealCertificate.p12" in e.message
                and "密码留空" in e.message
                and "删掉这个文件" in e.message for e in events))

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

    def test_refresh_drops_certificate_once(self):
        # 续签也补放（证书换了/格式修了能跟上），指纹标记防重复弹。
        events = []
        with tempfile.TemporaryDirectory() as tmp:
            ctx = make_ctx(tmp, events, mode="refresh")
            documents = FakeAfc()
            self._run(ctx, {False: FakeAfc(), True: documents})
            self.assertEqual(sorted(documents.writes),
                             ["/InstallerHandoff/SealCertificate.zip",
                              "/SealCertificate.p12"])
            documents.writes.clear()
            self._run(ctx, {False: FakeAfc(), True: documents})
            self.assertEqual(documents.writes, [])

    def test_p12_backfilled_when_zip_already_seeded(self):
        # 旧版只放过 zip：升级后同证书只补 p12 文件，不重放 zip。
        events = []
        with tempfile.TemporaryDirectory() as tmp:
            ctx = make_ctx(tmp, events, mode="refresh")
            documents = FakeAfc()
            self._run(ctx, {False: FakeAfc(), True: documents})
            for key in list(ctx.vault.data):
                if "p12" in key:
                    del ctx.vault.data[key]
            del documents.files["/SealCertificate.p12"]
            documents.writes.clear()
            self._run(ctx, {False: FakeAfc(), True: documents})
            self.assertEqual(documents.writes, ["/SealCertificate.p12"])
            self.assertIn("/SealCertificate.p12", documents.files)

    def test_changed_certificate_overwrites_p12(self):
        events = []
        with tempfile.TemporaryDirectory() as tmp:
            ctx = make_ctx(tmp, events, mode="refresh")
            documents = FakeAfc()
            self._run(ctx, {False: FakeAfc(), True: documents})
            old_p12 = documents.files["/SealCertificate.p12"]

            ctx2 = make_ctx(tmp, events, mode="refresh")
            ctx2.vault = ctx.vault
            documents.writes.clear()
            self._run(ctx2, {False: FakeAfc(), True: documents})
            self.assertIn("/SealCertificate.p12", documents.writes)
            self.assertNotEqual(documents.files["/SealCertificate.p12"],
                                old_p12)
            from seal_installer.vendor.baristore.sign import p12 as p12_mod
            opened_der, _key = p12_mod.open_p12(
                documents.files["/SealCertificate.p12"], "")
            self.assertEqual(opened_der, ctx2.cert.der)

    def test_p12_write_failure_does_not_block_zip(self):
        class PickyAfc(FakeAfc):
            def write_file(self, path, fileobj, total):
                if path.endswith("/SealCertificate.p12"):
                    raise OSError("denied")
                super().write_file(path, fileobj, total)

        events = []
        with tempfile.TemporaryDirectory() as tmp:
            ctx = make_ctx(tmp, events)
            documents = PickyAfc()
            # 两条通道都拒 p12：Documents 失败回退 VendContainer 也失败
            self._run(ctx, {False: documents, True: documents})
            self.assertEqual(documents.writes,
                             ["/InstallerHandoff/SealCertificate.zip"])
            self.assertTrue(any("证书文件没能放入" in e.message
                                for e in events))
            # 失败不记标记：下次签名只重试 p12，不重放 zip。
            documents2 = FakeAfc(dict(documents.files))
            self._run(ctx, {False: FakeAfc(), True: documents2})
            self.assertEqual(documents2.writes, ["/SealCertificate.p12"])

    def test_mismatched_key_never_seeded(self):
        # 私钥与证书对不上：不放 zip、不写标记，绝不把私钥写到
        # 另一张证书名下。
        from cryptography.hazmat.primitives.asymmetric import rsa

        events = []
        with tempfile.TemporaryDirectory() as tmp:
            ctx = make_ctx(tmp, events)
            ctx.cert.key = rsa.generate_private_key(
                public_exponent=65537, key_size=2048)
            documents = FakeAfc()
            self._run(ctx, {False: FakeAfc(), True: documents})
            self.assertEqual(documents.writes, [])
            self.assertTrue(any("对不上" in e.message for e in events))

    def test_wrong_claimed_serial_never_seeded(self):
        events = []
        with tempfile.TemporaryDirectory() as tmp:
            ctx = make_ctx(tmp, events)
            ctx.cert.serial = "33D2A215"
            documents = FakeAfc()
            self._run(ctx, {False: FakeAfc(), True: documents})
            self.assertEqual(documents.writes, [])

    def test_profiles_filtered_and_deduped(self):
        # 不含这张证书的描述文件剔除，重复的只留一份。
        events = []
        with tempfile.TemporaryDirectory() as tmp:
            ctx = make_ctx(tmp, events)
            other = plistlib.dumps(
                {"DeveloperCertificates": [b"\x30\x00"],
                 "TeamIdentifier": ["CT8QZ7352B"]},
                fmt=plistlib.FMT_XML)
            ctx.profiles = {
                "a": (other, SimpleNamespace()),
                "b": (ctx.profile_bytes, SimpleNamespace()),
                "c": (ctx.profile_bytes, SimpleNamespace()),
                "d": (b"not-a-profile", SimpleNamespace()),
            }
            documents = FakeAfc()
            self._run(ctx, {False: FakeAfc(), True: documents})
            payload = documents.files["/InstallerHandoff/SealCertificate.zip"]
            with zipfile.ZipFile(io.BytesIO(payload)) as archive:
                self.assertEqual(
                    sorted(archive.namelist()),
                    ["certificate.p12", "profile-1.mobileprovision"])
                self.assertEqual(
                    archive.read("profile-1.mobileprovision"),
                    ctx.profile_bytes)

    def test_no_matching_profile_still_drops_p12(self):
        # 描述文件对不上只挡 zip；账号证书行导入只需要 p12，照放。
        events = []
        with tempfile.TemporaryDirectory() as tmp:
            ctx = make_ctx(tmp, events)
            ctx.profiles = {ctx.main_id: (b"profile-bytes",
                                          SimpleNamespace())}
            documents = FakeAfc()
            self._run(ctx, {False: FakeAfc(), True: documents})
            self.assertEqual(documents.writes, ["/SealCertificate.p12"])
            self.assertTrue(any("没有这张证书" in e.message
                                for e in events))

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
            self.assertTrue(any("证书文件没能放入" in e.message
                                for e in events))


if __name__ == "__main__":
    unittest.main()

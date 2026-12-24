"""Seal 交接包：加密回读、字段、无会话降级、密钥不落盘。"""

import base64
import json
import tempfile
import unittest
from types import SimpleNamespace
from urllib.parse import parse_qs, urlparse

from seal_installer import handoff as handoff_mod
from seal_installer import secret_store
from seal_installer.accounts import session_entry
from tests.test_seal_seed import FakeAfc, make_ctx

EMAIL = "a@example.com"
TEAM = "CT8QZ7352B"


def _key_from_link(link):
    query = parse_qs(urlparse(link).query)
    raw = query["key"][0]
    return query["id"][0], base64.urlsafe_b64decode(
        raw + "=" * (-len(raw) % 4))


def _decrypt(envelope, key):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    plain = AESGCM(key).decrypt(
        base64.b64decode(envelope["nonce"]),
        base64.b64decode(envelope["ciphertext"]),
        envelope["id"].encode("utf-8"))  # AAD = id UTF-8
    return json.loads(plain.decode("utf-8"))


class HandoffPackageTest(unittest.TestCase):
    def test_envelope_fields_and_decrypt_roundtrip(self):
        payload = handoff_mod.build_payload(
            email=EMAIL, team_id=TEAM,
            session={"email": EMAIL, "adsid": "1",
                     "idms_token": "tok", "password": "secret-pw"},
            cert_serial="ABC123", p12=b"p12-bytes",
            profiles=[b"prof-1", b"prof-2"], pairing=b"pair-bytes")
        envelope, filename, link = handoff_mod.build_handoff_package(
            payload, "ABC123", now=1_700_000_000)
        self.assertEqual(
            set(envelope),
            {"v", "id", "created", "expires", "alg", "nonce",
             "ciphertext", "certSerial"})
        self.assertEqual(envelope["v"], 1)
        self.assertEqual(envelope["alg"], "AES-256-GCM")
        self.assertEqual(envelope["created"], 1_700_000_000)
        self.assertEqual(envelope["expires"], 1_700_000_600)
        self.assertEqual(envelope["certSerial"], "ABC123")
        self.assertEqual(filename,
                         "seal-handoff-%s.json" % envelope["id"])
        self.assertTrue(link.startswith("seal://installer-handoff?id="))
        package_id, key = _key_from_link(link)
        self.assertEqual(package_id, envelope["id"])
        self.assertEqual(len(key), 32)
        opened = _decrypt(envelope, key)
        self.assertEqual(opened["email"], EMAIL)
        self.assertEqual(opened["teamID"], TEAM)
        self.assertEqual(opened["session"]["idms_token"], "tok")
        self.assertNotIn("password", opened["session"])
        self.assertNotIn("secret-pw", json.dumps(opened))
        self.assertEqual(opened["certificate"]["serial"], "ABC123")
        self.assertEqual(
            base64.b64decode(opened["certificate"]["p12"]), b"p12-bytes")
        self.assertEqual(
            [base64.b64decode(p)
             for p in opened["certificate"]["profiles"]],
            [b"prof-1", b"prof-2"])
        self.assertEqual(base64.b64decode(opened["pairing"]), b"pair-bytes")
        # 密钥与明文都不在信封里
        body = json.dumps(envelope)
        self.assertNotIn(parse_qs(urlparse(link).query)["key"][0], body)
        self.assertNotIn(EMAIL, body)
        self.assertNotIn("tok", envelope["ciphertext"])


class HandoffWriteTest(unittest.TestCase):
    def _ctx(self, tmp, events, with_session=True):
        ctx = make_ctx(tmp, events)
        ctx.email = EMAIL
        ctx.team = SimpleNamespace(id=TEAM)
        if with_session:
            # 内存账号优先于保险库会话（字段以 _account_to_json 为准）
            ctx.account = SimpleNamespace(
                email=EMAIL, adsid="1", idms_token="tok",
                session_key=b"key", c=b"c", first_name="A",
                last_name="B", xcode_token="xt",
                xcode_expiry_ms=123)
        if with_session:
            secret_store.vault_set_json(
                ctx.vault, session_entry(EMAIL),
                {"email": EMAIL, "adsid": "1", "idms_token": "tok",
                 "session_key": "a2V5", "c": "Yw==",
                 "xcode_token": "xt", "xcode_expiry_ms": 123})
        return ctx

    def _run(self, ctx, documents, container=None):
        from unittest import mock

        from seal_installer import orchestration
        from seal_installer.vendor.baristore.device import services

        containers = {False: container if container is not None
                      else FakeAfc(), True: documents}

        def app_container(session, bundle_id, documents_only):
            return containers[documents_only]

        with mock.patch.object(services, "app_container", app_container):
            orchestration.VendorCore().handoff(ctx)
        return containers

    def _package(self, documents):
        names = [n for n in documents.files
                 if n.startswith("/Inbox/seal-handoff-")]
        self.assertEqual(len(names), 1, documents.files.keys())
        return names[0], json.loads(documents.files[names[0]])

    def test_handoff_written_with_session_and_key_not_persisted(self):
        events = []
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self._ctx(tmp, events)
            documents = FakeAfc()
            self._run(ctx, documents)
            name, envelope = self._package(documents)
            self.assertTrue(ctx.handoff_url.startswith(
                "seal://installer-handoff?id="))
            package_id, key = _key_from_link(ctx.handoff_url)
            self.assertEqual(package_id, envelope["id"])
            self.assertEqual(name, "/Inbox/seal-handoff-%s.json"
                             % envelope["id"])
            self.assertEqual(envelope["certSerial"], "ABC123")
            self.assertEqual(envelope["expires"] - envelope["created"],
                             600)
            opened = _decrypt(envelope, key)
            self.assertEqual(opened["email"], EMAIL)
            self.assertEqual(opened["teamID"], TEAM)
            self.assertEqual(opened["session"]["idms_token"], "tok")
            self.assertEqual(
                set(opened["session"]),
                {"email", "adsid", "idms_token", "session_key", "c",
                 "first_name", "last_name", "xcode_token",
                 "xcode_expiry_ms"})
            self.assertEqual(
                base64.b64decode(opened["session"]["session_key"]),
                b"key")
            self.assertEqual(opened["certificate"]["serial"], "ABC123")
            self.assertTrue(opened["certificate"]["p12"])
            self.assertEqual(len(opened["certificate"]["profiles"]), 1)
            self.assertTrue(opened["pairing"])
            # 密钥不落盘：包文件、保险库、事件文案里都没有
            key_text = parse_qs(urlparse(ctx.handoff_url).query)["key"][0]
            self.assertNotIn(key_text.encode(),
                             documents.files[name])
            for value in ctx.vault.data.values():
                self.assertNotIn(key_text, str(value))
            for event in events:
                self.assertNotIn(key_text, event.message)
                self.assertNotIn("installer-handoff", event.message)

    def test_no_session_degrades_to_cert_and_pairing(self):
        events = []
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self._ctx(tmp, events, with_session=False)
            documents = FakeAfc()
            self._run(ctx, documents)
            _name, envelope = self._package(documents)
            _id, key = _key_from_link(ctx.handoff_url)
            opened = _decrypt(envelope, key)
            self.assertEqual(opened["session"], {"email": EMAIL})
            self.assertEqual(opened["email"], EMAIL)
            self.assertEqual(opened["teamID"], TEAM)
            self.assertTrue(opened["certificate"]["p12"])
            self.assertTrue(opened["pairing"])

    def test_write_failure_prompts_without_link_or_blocking(self):
        class FailingAfc(FakeAfc):
            def write_file(self, path, fileobj, total):
                if "seal-handoff-" in path:
                    raise OSError("disk full")
                return super().write_file(path, fileobj, total)

        events = []
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self._ctx(tmp, events)
            documents = FailingAfc()
            # 两条通道都写不进才算失败（Documents 失败会回退容器）
            self._run(ctx, documents, container=FailingAfc())
            self.assertEqual(ctx.handoff_url, "")
            self.assertFalse(any("seal-handoff-" in n
                                 for n in documents.files))
            self.assertTrue(any("交接包没能写入 Seal" in e.message
                                for e in events))


class HandoffPageTest(unittest.TestCase):
    def test_snapshot_passes_valid_link_and_drops_bad(self):
        from seal_installer.orchestration import InstallResult
        from seal_installer.web import GuideBridge, redact_text

        link = ("seal://installer-handoff?"
                "id=123e4567-e89b-12d3-a456-426614174000&key=abc-DEF_123")
        result = InstallResult(
            mode="refresh", main_id="com.mjorb.seal.CT8QZ7352B",
            version="1.0", expires=0, app_name="Seal",
            cert_serial="ABC123", account_email=EMAIL, is_seal=True,
            handoff_url=link)
        bridge = GuideBridge()
        bridge.begin("refresh")
        bridge.finish(result)
        self.assertEqual(
            bridge.snapshot()["result"]["handoff_url"], link)
        # 日志脱敏仍盖住密钥
        self.assertNotIn("abc-DEF_123", redact_text("打开 " + link))

        result.handoff_url = "seal://installer-handoff?id=x&key=y z"
        bridge.begin("refresh")
        bridge.finish(result)
        self.assertEqual(bridge.snapshot()["result"]["handoff_url"], "")

    def test_page_has_open_seal_button(self):
        from pathlib import Path

        page = (Path(__file__).parent.parent
                / "seal_installer" / "page.html").read_text(
                    encoding="utf-8")
        self.assertIn("打开 Seal 完成导入", page)
        self.assertIn("result.handoff_url", page)



class DocumentsFallbackTest(unittest.TestCase):
    """真机：VendDocuments 被拒（Seal 未声明文件共享），配对走
    VendContainer 能写。证书/交接包须回退同一通道写 /Documents。"""

    def _ctx(self, tmp, events):
        ctx = make_ctx(tmp, events)
        ctx.email = EMAIL
        ctx.team = SimpleNamespace(id=TEAM)
        ctx.account = SimpleNamespace(
            email=EMAIL, adsid="1", idms_token="tok",
            session_key=b"key", c=b"c", first_name="A", last_name="B",
            xcode_token="xt", xcode_expiry_ms=123)
        return ctx

    def test_vend_documents_refused_falls_back_to_container(self):
        from unittest import mock

        from seal_installer import orchestration
        from seal_installer.vendor.baristore.device import services

        events, logs = [], []
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self._ctx(tmp, events)
            container = FakeAfc()

            def app_container(session, bundle_id, documents_only):
                if documents_only:
                    raise OSError(
                        "cannot open the container: "
                        "'InstallationLookupFailed'")
                return container

            with mock.patch.object(services, "app_container",
                                   app_container), \
                    mock.patch.object(orchestration, "_log",
                                      logs.append):
                orchestration.VendorCore().handoff(ctx)

            # 三样都落到容器通道的 /Documents 下，Inbox 自动建
            self.assertIn("/Documents/SealCertificate.p12",
                          container.files)
            self.assertIn("/Documents/Inbox/SealCertificate.zip",
                          container.files)
            handoff = [n for n in container.files
                       if n.startswith("/Documents/Inbox/seal-handoff-")]
            self.assertEqual(len(handoff), 1, container.files.keys())
            self.assertIn("/Documents", container.mkdirs)
            self.assertIn("/Documents/Inbox", container.mkdirs)
            self.assertTrue(ctx.handoff_url.startswith(
                "seal://installer-handoff?id="))
            self.assertFalse(any("没能" in e.message for e in events),
                             [e.message for e in events])
            # 失败日志含服务/路径/错误，不含文件内容与密钥
            joined = "\n".join(logs)
            self.assertIn("service=house_arrest/VendDocuments", joined)
            self.assertIn("path=/Inbox/seal-handoff-", joined)
            self.assertIn("InstallationLookupFailed", joined)
            key = parse_qs(urlparse(ctx.handoff_url).query)["key"][0]
            self.assertNotIn(key, joined)
            # 成功日志打清实际落点，且 Inbox 成功后不再写 InstallerHandoff
            self.assertIn(
                "certificate-zip write succeeded "
                "service=house_arrest/VendContainer "
                "path=/Documents/Inbox/SealCertificate.zip",
                joined)
            self.assertIn(
                "handoff-package write succeeded "
                "service=house_arrest/VendContainer "
                "path=/Documents/Inbox/seal-handoff-",
                joined)
            self.assertFalse(any("/InstallerHandoff/" in name
                                 for name in container.files))

    def test_both_channels_fail_logs_reason(self):
        from unittest import mock

        from seal_installer import orchestration
        from seal_installer.vendor.baristore.device import services

        events, logs = [], []
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self._ctx(tmp, events)

            def app_container(session, bundle_id, documents_only):
                raise OSError("AFC error 10 (operation 0xD)")

            with mock.patch.object(services, "app_container",
                                   app_container), \
                    mock.patch.object(orchestration, "_log",
                                      logs.append):
                orchestration.VendorCore().handoff(ctx)

            self.assertEqual(ctx.handoff_url, "")
            joined = "\n".join(logs)
            self.assertIn("handoff-package", joined)
            self.assertIn("VendDocuments", joined)
            self.assertIn("VendContainer", joined)
            self.assertIn("path=/Documents/InstallerHandoff/seal-handoff-", joined)
            # Codex 的 Inbox 路径两条通道先尝试，失败才回退
            self.assertIn("path=/Inbox/seal-handoff-", joined)
            self.assertIn("path=/Documents/Inbox/seal-handoff-", joined)
            self.assertLess(
                joined.index("path=/Inbox/seal-handoff-"),
                joined.index("path=/Documents/Inbox/seal-handoff-"))
            self.assertLess(
                joined.index("path=/Documents/Inbox/seal-handoff-"),
                joined.index("path=/InstallerHandoff/seal-handoff-"))
            self.assertLess(
                joined.index("path=/InstallerHandoff/seal-handoff-"),
                joined.index(
                    "path=/Documents/InstallerHandoff/seal-handoff-"))
            self.assertIn("AFC error 10", joined)
            self.assertIn("/InstallerHandoff/seal-handoff-", ctx.handoff_error)
            self.assertIn("/Inbox/seal-handoff-", ctx.handoff_error)
            self.assertLess(
                ctx.handoff_error.index("/Inbox/seal-handoff-"),
                ctx.handoff_error.index(
                    "/InstallerHandoff/seal-handoff-"))

    def test_inbox_failure_falls_back_to_installer_handoff(self):
        from unittest import mock

        from seal_installer import orchestration
        from seal_installer.vendor.baristore.device import services

        class InstallerHandoffOnlyAfc(FakeAfc):
            def write_file(self, path, fileobj, total):
                if "/Inbox/" in path:
                    raise OSError("AFC error 8 (operation 0xD)")
                return super().write_file(path, fileobj, total)

        events, logs = [], []
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self._ctx(tmp, events)
            documents = InstallerHandoffOnlyAfc()
            container = InstallerHandoffOnlyAfc()
            containers = {True: documents, False: container}

            with mock.patch.object(
                    services, "app_container",
                    lambda session, bundle_id, documents_only:
                    containers[documents_only]), \
                    mock.patch.object(orchestration, "_log",
                                      logs.append):
                orchestration.VendorCore().handoff(ctx)

            self.assertIn("/InstallerHandoff/SealCertificate.zip",
                          documents.files)
            handoff = [n for n in documents.files
                       if n.startswith("/InstallerHandoff/seal-handoff-")]
            self.assertEqual(len(handoff), 1, documents.files.keys())
            self.assertTrue(ctx.handoff_url.startswith(
                "seal://installer-handoff?id="))
            self.assertEqual(ctx.handoff_error, "")
            joined = "\n".join(logs)
            self.assertIn(
                "handoff-package write failed "
                "service=house_arrest/VendDocuments "
                "path=/Inbox/seal-handoff-", joined)
            self.assertIn(
                "handoff-package write failed "
                "service=house_arrest/VendContainer "
                "path=/Documents/Inbox/seal-handoff-", joined)
            self.assertIn(
                "handoff-package write succeeded "
                "service=house_arrest/VendDocuments "
                "path=/InstallerHandoff/seal-handoff-", joined)

    def test_mkdir_failure_is_logged_not_swallowed(self):
        from unittest import mock

        from seal_installer import orchestration
        from seal_installer.vendor.baristore.device import services

        class MkdirFailingAfc(FakeAfc):
            def mkdir(self, path):
                if path.endswith("/Inbox"):
                    raise OSError("AFC error 8 (operation 0x9)")
                return super().mkdir(path)

            def write_file(self, path, fileobj, total):
                if "/Inbox/" in path:
                    raise OSError("AFC error 8 (operation 0xD)")
                return super().write_file(path, fileobj, total)

        events, logs = [], []
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self._ctx(tmp, events)
            documents, container = MkdirFailingAfc(), MkdirFailingAfc()
            containers = {True: documents, False: container}

            with mock.patch.object(
                    services, "app_container",
                    lambda session, bundle_id, documents_only:
                    containers[documents_only]), \
                    mock.patch.object(orchestration, "_log",
                                      logs.append):
                orchestration.VendorCore().handoff(ctx)

            # mkdir 失败不吞：Inbox 两条通道的目录、服务、错误都进
            # 日志；随后回退 InstallerHandoff 写成功，交接仍可用。
            joined = "\n".join(logs)
            self.assertIn(
                "handoff-package mkdir failed "
                "service=house_arrest/VendDocuments "
                "path=/Inbox "
                "error=AFC error 8 (operation 0x9)", joined)
            self.assertIn(
                "handoff-package mkdir failed "
                "service=house_arrest/VendContainer "
                "path=/Documents/Inbox "
                "error=AFC error 8 (operation 0x9)", joined)
            self.assertIn(
                "handoff-package write succeeded "
                "service=house_arrest/VendDocuments "
                "path=/InstallerHandoff/seal-handoff-", joined)
            self.assertTrue(ctx.handoff_url.startswith(
                "seal://installer-handoff?id="))


class AfcChunkTest(unittest.TestCase):
    def test_write_file_chunks_at_1mib(self):
        import io as _io

        from seal_installer.vendor.baristore.device import services

        writes = []

        class RecordingAfc(services.Afc):
            def __init__(self):
                self.s, self.packet = None, 0

            def _op(self, op, header_payload, data=b""):
                if op == services.OP_OPEN:
                    return (7).to_bytes(8, "little")
                if op == services.OP_WRITE:
                    writes.append(len(data))
                return b""

        data = b"x" * (2 * (1 << 20) + 123)
        RecordingAfc().write_file(
            "/Documents/big.bin", _io.BytesIO(data), len(data))
        self.assertEqual(writes, [1 << 20, 1 << 20, 123])


if __name__ == "__main__":
    unittest.main()

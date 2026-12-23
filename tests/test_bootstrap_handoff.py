"""Bootstrap 交接交付链：签 Seal 自动生成迁移包 → house_arrest
写 Seal Documents → 页面按钮 seal://bootstrap 一次性密钥。
失败必须明说，不假装交接成功。"""

from __future__ import annotations

import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
from urllib.parse import parse_qs, urlsplit

from seal_installer import bootstrap_package, secret_store
from seal_installer.identity import is_seal_bundle_id
from seal_installer.orchestration import (
    Callbacks,
    ConfigError,
    Context,
    Installer,
    InstallerConfig,
)


class FakeVault:
    def __init__(self):
        self.entries: dict[str, bytes] = {}

    def get(self, name):
        return self.entries.get(name)

    def set(self, name, value):
        self.entries[name] = bytes(value)

    def delete(self, name):
        self.entries.pop(name, None)

    def names(self):
        return list(self.entries)

    def lock(self):
        pass


def make_ctx(tmp, events, **overrides):
    ctx = Context(
        config=InstallerConfig(state_dir=Path(tmp)),
        callbacks=Callbacks(on_event=events.append),
        vault=FakeVault(),
        mode="install",
        app_source="upload",
        app_bundle_id="com.mjorb.seal",
        app_name="Seal",
    )
    ctx.main_id = "com.mjorb.seal.ABC1234567"
    ctx.email = "mjorb@example.com"
    ctx.password = "secret-password"
    ctx.udid = "00008110-001234567890ABCD"
    ctx.package = SimpleNamespace(
        extensions=[SimpleNamespace(
            dir="Payload/Seal.app/PlugIns/LiveActivity.appex")],
        main=SimpleNamespace(
            dir="Payload/Seal.app", version="1.2.0", build="120",
            original_id="com.mjorb.seal"),
    )
    ctx.ids = {
        "Payload/Seal.app": ctx.main_id,
        "Payload/Seal.app/PlugIns/LiveActivity.appex":
            ctx.main_id + ".LiveActivity",
    }
    ctx.profiles = {
        "Payload/Seal.app": (b"profile", SimpleNamespace(uuid="prof-1")),
    }
    ctx.app_id_identifiers = [ctx.main_id]
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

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
        serial="ABC123", machine_id="machine-1",
    )
    ctx.pairing_record = SimpleNamespace(
        remote_only_xml=lambda: b"<plist>pairing</plist>",
        host=SimpleNamespace(alt_irk=b"\x01" * 16),
    )
    ctx.account = SimpleNamespace(
        email=ctx.email, adsid="12345", xcode_token="auth-token")
    ctx.team = SimpleNamespace(id="ABC1234567", name="Wan", free=True)
    ctx.gs = SimpleNamespace(anisette=SimpleNamespace(
        adi_pb=b"", keychain_id=b"", info={}))
    ctx.session = object()
    for name, value in overrides.items():
        setattr(ctx, name, value)
    return ctx


class FakeAfc:
    def __init__(self, store, corrupt=False):
        self.store = store
        self.corrupt = corrupt

    def mkdir(self, path):
        self.store.setdefault("mkdir", []).append(path)

    def write_file(self, path, f, total):
        data = f.read()
        assert len(data) == total
        self.store[path] = data

    def read_file(self, path, limit):
        data = self.store[path][:limit]
        return data + b"x" if self.corrupt else data

    def close(self):
        pass


def patch_services(test, **attrs):
    from seal_installer.vendor.baristore.device import services

    for name, value in attrs.items():
        patcher = mock.patch.object(services, name, value)
        patcher.start()
        test.addCleanup(patcher.stop)
    return services


class SealRecognitionTest(unittest.TestCase):
    def test_is_seal_bundle_id(self):
        self.assertTrue(is_seal_bundle_id("com.mjorb.seal"))
        self.assertTrue(is_seal_bundle_id("com.mjorb.seal.ABC1234567"))
        self.assertTrue(is_seal_bundle_id("COM.MJORB.SEAL"))
        self.assertFalse(is_seal_bundle_id("com.mjorb.seal.LiveActivity"))
        self.assertFalse(is_seal_bundle_id("com.example.seal"))
        self.assertFalse(is_seal_bundle_id(""))
        self.assertFalse(is_seal_bundle_id(None))

    def test_uploaded_seal_runs_handoff_without_manifest(self):
        calls = []

        class Core:
            def __getattr__(self, name):
                if name == "close":
                    return lambda ctx: None
                return lambda ctx, step=name: calls.append(step)

        with tempfile.TemporaryDirectory() as tmp:
            config = InstallerConfig(
                state_dir=Path(tmp), offline_doctor=True)
            installer = Installer(
                config, Callbacks(), FakeVault(), core=Core())
            app = SimpleNamespace(
                id="s1", source="upload", name="Seal",
                bundle_id="com.mjorb.seal", signed_id="",
                team_id="", cert_serial="", signing_email="",
                expires=0, version="1.2.0", portal_app_id="",
                ipa_path=str(Path(tmp) / "Seal.ipa"),
            )
            result = installer.run(
                "install", app=app,
                options={"defer_bootstrap_open": True})
            self.assertIn("handoff", calls)
            self.assertIn("open", calls)
            self.assertEqual(result.app_id, "s1")

    def test_uploaded_seal_rejects_custom_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = InstallerConfig(
                state_dir=Path(tmp), offline_doctor=True)
            installer = Installer(
                config, Callbacks(), FakeVault(), core=object())
            app = SimpleNamespace(
                id="s1", source="upload", name="Seal",
                bundle_id="com.mjorb.seal")
            with self.assertRaises(ConfigError):
                installer.run(
                    "install", app=app, options={"app_name": "改名"})


class HandoffDeliveryTest(unittest.TestCase):
    def test_handoff_writes_encrypted_package_and_ready_url(self):
        from seal_installer import orchestration

        events, store, seen = [], {}, []

        def app_container(session, bundle_id, documents_only):
            seen.append((bundle_id, documents_only))
            return FakeAfc(store)

        patch_services(self, app_container=app_container)
        with tempfile.TemporaryDirectory() as tmp:
            ctx = make_ctx(tmp, events)
            orchestration.VendorCore().handoff(ctx)
            self.assertEqual(ctx.bootstrap_status, "ready")
            self.assertEqual(seen, [(ctx.main_id, False)])
            path = "/Documents/" + bootstrap_package.BOOTSTRAP_FILENAME
            self.assertIn(path, store)
            envelope = store[path]
            # 包体加密：密码/令牌/配对不明文落 Documents
            self.assertNotIn(b"secret-password", envelope)
            self.assertNotIn(b"auth-token", envelope)
            self.assertNotIn(b"pairing", envelope)
            parts = urlsplit(ctx.bootstrap_url)
            self.assertEqual(
                (parts.scheme, parts.netloc), ("seal", "bootstrap"))
            query = parse_qs(parts.query)
            payload = bootstrap_package.decrypt_package(
                envelope, query["key"][0])
            self.assertEqual(payload["packageID"], query["package"][0])
            self.assertEqual(
                payload["target"]["bundleIdentifier"], ctx.main_id)
            self.assertEqual(
                payload["target"]["provisioningProfileUUID"], "prof-1")
            self.assertEqual(
                payload["identity"]["extensionProfileUUID"], "prof-1")
            secret = payload["account"]["secret"]
            self.assertEqual(secret["authToken"], "auth-token")
            self.assertEqual(secret["password"], "secret-password")
            self.assertTrue(secret["certificateP12"])
            self.assertEqual(
                secret["certificateP12"],
                secret["certificateP12BySerial"]["ABC123"])
            import base64
            self.assertEqual(
                base64.b64decode(payload["pairing"]["plistBase64"]),
                b"<plist>pairing</plist>")
            self.assertGreater(ctx.bootstrap_expires_at, 0)
            pending = secret_store.vault_get_json(
                ctx.vault, secret_store.PENDING_BOOTSTRAP)
            self.assertEqual(pending["url"], ctx.bootstrap_url)
            self.assertIsNone(ctx.password)

    def test_handoff_falls_back_to_vend_documents(self):
        from seal_installer import orchestration

        store = {}

        def app_container(session, bundle_id, documents_only):
            if not documents_only:
                raise RuntimeError("vend container refused")
            return FakeAfc(store)

        patch_services(self, app_container=app_container)
        with tempfile.TemporaryDirectory() as tmp:
            ctx = make_ctx(tmp, [])
            orchestration.VendorCore().handoff(ctx)
            self.assertEqual(ctx.bootstrap_status, "ready")
            self.assertIn(
                "/" + bootstrap_package.BOOTSTRAP_FILENAME, store)

    def test_handoff_write_failure_is_explicit_not_fake_success(self):
        from seal_installer import orchestration

        def refuse(session, bundle_id, documents_only):
            raise RuntimeError("house arrest refused")

        patch_services(self, app_container=refuse)
        events = []
        with tempfile.TemporaryDirectory() as tmp:
            ctx = make_ctx(tmp, events)
            orchestration.VendorCore().handoff(ctx)  # 不抛、不假装
            self.assertEqual(ctx.bootstrap_status, "failed")
            self.assertEqual(ctx.bootstrap_url, "")
            self.assertIn("交接没完成", ctx.bootstrap_error)
            self.assertIn("house arrest refused", ctx.bootstrap_error)
            self.assertIsNone(secret_store.vault_get_json(
                ctx.vault, secret_store.PENDING_BOOTSTRAP))
            self.assertTrue(any(
                "交接没完成" in e.message for e in events))

    def test_handoff_readback_mismatch_fails(self):
        from seal_installer import orchestration

        store = {}
        patch_services(
            self,
            app_container=lambda s, b, d: FakeAfc(store, corrupt=True))
        with tempfile.TemporaryDirectory() as tmp:
            ctx = make_ctx(tmp, [])
            orchestration.VendorCore().handoff(ctx)
            self.assertEqual(ctx.bootstrap_status, "failed")
            self.assertIn("回读不一致", ctx.bootstrap_error)

    def test_handoff_missing_session_fails_without_writing(self):
        from seal_installer import orchestration

        called = []
        patch_services(
            self,
            app_container=lambda s, b, d: called.append(b))
        with tempfile.TemporaryDirectory() as tmp:
            ctx = make_ctx(tmp, [])
            ctx.account = SimpleNamespace(
                email=ctx.email, adsid="12345", xcode_token="")
            orchestration.VendorCore().handoff(ctx)
            self.assertEqual(ctx.bootstrap_status, "failed")
            self.assertIn("账号会话", ctx.bootstrap_error)
            self.assertEqual(called, [])


class OpenDeliveryTest(unittest.TestCase):
    def _ready_ctx(self, tmp, events):
        ctx = make_ctx(tmp, events)
        ctx.bootstrap_status = "ready"
        ctx.bootstrap_url = "seal://bootstrap?package=p1&key=abc"
        ctx.bootstrap_expires_at = 1893456000
        secret_store.vault_set_json(
            ctx.vault, secret_store.PENDING_BOOTSTRAP,
            {"package_id": "p1", "url": ctx.bootstrap_url,
             "expires_at": ctx.bootstrap_expires_at})
        return ctx

    def test_page_flow_defers_to_button(self):
        from seal_installer import orchestration
        from seal_installer.vendor.baristore import ashell

        with tempfile.TemporaryDirectory() as tmp:
            ctx = self._ready_ctx(tmp, [])
            ctx.defer_bootstrap_open = True
            with mock.patch.object(ashell, "open_url") as opened:
                orchestration.VendorCore().open(ctx)
            opened.assert_not_called()
            self.assertEqual(ctx.bootstrap_status, "ready")
            self.assertTrue(ctx.bootstrap_url)

    def test_terminal_auto_open_consumes_once(self):
        from seal_installer import orchestration
        from seal_installer.vendor.baristore import ashell

        with tempfile.TemporaryDirectory() as tmp:
            ctx = self._ready_ctx(tmp, [])
            with mock.patch.object(
                    ashell, "open_url", return_value=True) as opened:
                orchestration.VendorCore().open(ctx)
            opened.assert_called_once_with(
                "seal://bootstrap?package=p1&key=abc")
            self.assertEqual(ctx.bootstrap_status, "opened")
            self.assertEqual(ctx.bootstrap_url, "")
            self.assertIsNone(secret_store.vault_get_json(
                ctx.vault, secret_store.PENDING_BOOTSTRAP))

    def test_auto_open_failure_keeps_ready_for_button(self):
        from seal_installer import orchestration
        from seal_installer.vendor.baristore import ashell

        events = []
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self._ready_ctx(tmp, events)
            with mock.patch.object(ashell, "open_url", return_value=False):
                orchestration.VendorCore().open(ctx)
            self.assertEqual(ctx.bootstrap_status, "ready")
            self.assertTrue(ctx.bootstrap_url)
            self.assertTrue(any("交接还没完成" in e.message for e in events))


class WebBootstrapSnapshotTest(unittest.TestCase):
    def test_result_snapshot_ready_failed_and_invalid(self):
        from seal_installer.web import _result_snapshot

        ready = SimpleNamespace(
            mode="install", version="1.2.0", expires=1893456000,
            profile_only=False, app_name="Seal",
            bootstrap_status="ready",
            bootstrap_url="seal://bootstrap?package=p-1&key="
                          + "A" * 43,
            bootstrap_error="", bootstrap_expires_at=1893456000)
        snap = _result_snapshot(ready)
        self.assertEqual(snap["bootstrap_status"], "ready")
        self.assertEqual(snap["bootstrap_url"], ready.bootstrap_url)

        ready.bootstrap_url = "seal://bootstrap?package=p&key=short"
        snap = _result_snapshot(ready)
        self.assertEqual(snap["bootstrap_status"], "failed")
        self.assertEqual(snap["bootstrap_url"], "")

        failed = SimpleNamespace(
            mode="refresh", version="1.2.0", expires=1893456000,
            profile_only=False, app_name="Seal",
            bootstrap_status="failed", bootstrap_url="",
            bootstrap_error="Seal 已安装，但交接没完成：x",
            bootstrap_expires_at=0)
        snap = _result_snapshot(failed)
        self.assertEqual(snap["bootstrap_status"], "failed")
        self.assertIn("交接没完成", snap["bootstrap_error"])

    def test_queue_finish_keeps_bootstrap_button(self):
        from seal_installer.web import GuideBridge

        bridge = GuideBridge()
        bridge.begin("refresh", queue_total=2)
        seal_result = SimpleNamespace(
            mode="refresh", version="1.2.0", expires=1893456000,
            profile_only=False, app_name="Seal",
            bootstrap_status="ready",
            bootstrap_url="seal://bootstrap?package=p-1&key=" + "B" * 43,
            bootstrap_error="", bootstrap_expires_at=1893456000)
        last = SimpleNamespace(
            mode="refresh", version="2.0", expires=1893456000,
            profile_only=False, app_name="Demo")
        bridge.finish(last, summary="2 个应用已全部续签成功。",
                      bootstrap_from=seal_result)
        snap = bridge.snapshot()
        self.assertEqual(snap["result"]["bootstrap_status"], "ready")
        self.assertTrue(snap["result"]["bootstrap_url"])

    def test_pending_bootstrap_expiry_gate(self):
        import time

        from seal_installer.web import AppService

        with tempfile.TemporaryDirectory() as tmp:
            config = InstallerConfig(state_dir=Path(tmp))
            vault = FakeVault()
            service = AppService(config, vault)
            self.assertIsNone(service.pending_bootstrap())
            url = "seal://bootstrap?package=p-1&key=" + "C" * 43
            secret_store.vault_set_json(
                vault, secret_store.PENDING_BOOTSTRAP,
                {"package_id": "p-1", "url": url,
                 "expires_at": int(time.time()) - 10})
            self.assertIsNone(service.pending_bootstrap())
            secret_store.vault_set_json(
                vault, secret_store.PENDING_BOOTSTRAP,
                {"package_id": "p-1", "url": url,
                 "expires_at": int(time.time()) + 600})
            pending = service.pending_bootstrap()
            self.assertEqual(pending["url"], url)


class PageAndRegistryTest(unittest.TestCase):
    def test_page_has_bootstrap_button(self):
        page = (Path(__file__).parent.parent
                / "seal_installer" / "page.html").read_text(
                    encoding="utf-8")
        self.assertIn("打开 Seal 完成交接", page)
        self.assertIn("seal://bootstrap?package=", page)
        self.assertIn("bootstrap_status", page)
        self.assertIn("交接未完成", page)
        self.assertIn("is_seal_package", page)

    def test_ensure_seal_official_no_duplicate_for_upload(self):
        from seal_installer.apps import AppRegistry, UploadInfo

        with tempfile.TemporaryDirectory() as tmp:
            registry = AppRegistry(Path(tmp))
            ipa = Path(tmp) / "Seal.ipa"
            ipa.write_bytes(b"ipa")
            record = registry.add_upload(ipa, UploadInfo(
                name="Seal", version="1.2.0", build="120",
                bundle_id="com.mjorb.seal"))
            self.assertTrue(record.is_seal_package)
            registry.mark_installed(
                record.id, version="1.2.0", expires=1893456000,
                signed_id="com.mjorb.seal.ABC1234567")
            synced = registry.ensure_seal_official(
                version="1.2.0", installed_at=record.installed_at,
                expires=1893456000,
                signed_id="com.mjorb.seal.ABC1234567")
            self.assertEqual(synced.id, record.id)
            seals = [r for r in registry.records()
                     if r.signed_id == "com.mjorb.seal.ABC1234567"]
            self.assertEqual(len(seals), 1)


if __name__ == "__main__":
    unittest.main()

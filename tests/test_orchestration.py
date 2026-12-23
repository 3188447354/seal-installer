"""编排层测试：步骤顺序、失败短路、取消、秘密不落明文、身份固定。"""

from __future__ import annotations

import base64
import hashlib
import json
import plistlib
import tempfile
import threading
import unittest
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from seal_installer import bootstrap_package, secret_store
from seal_installer.identity import seal_bundle_id
from seal_installer.manifest import SealRelease
from seal_installer.orchestration import (
    STEP_IDS,
    Callbacks,
    CancelledError,
    ConfigError,
    Installer,
    InstallerConfig,
    StepError,
)
from seal_installer.seal_package import (
    PackageError,
    bundle_entitlements,
    inspect_ipa,
    mapped_ids,
    rewrite_info,
    validate_profile,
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


class FakeCore:
    def __init__(self, fail_at=None, profile_only=False, cancel_at=None):
        self.calls: list[str] = []
        self.fail_at = fail_at
        self.profile_only = profile_only
        self.cancel_at = cancel_at
        self.closed = False

    def _run(self, step, ctx):
        self.calls.append(step)
        if step == self.cancel_at:
            ctx.cancelled.set()
        if step == self.fail_at:
            raise RuntimeError("boom user@example.com 00008110-001234567890ABCD")
        if step == "portal" and self.profile_only:
            ctx.fast_refresh = True
            ctx.main_id = "com.mjorb.seal.ABC1234567"
        if step == "sign":
            ctx.main_id = "com.mjorb.seal.ABC1234567"
            ctx.expires = 1893456000

    def doctor(self, ctx):
        self._run("doctor", ctx)

    def pair(self, ctx):
        self._run("pair", ctx)

    def login(self, ctx):
        self._run("login", ctx)

    def download(self, ctx):
        self._run("download", ctx)

    def portal(self, ctx):
        self._run("portal", ctx)

    def sign(self, ctx):
        self._run("sign", ctx)

    def install(self, ctx):
        self._run("install", ctx)

    def handoff(self, ctx):
        self._run("handoff", ctx)

    def open(self, ctx):
        self._run("open", ctx)

    def close(self, ctx):
        self.closed = True


def make_installer(tmp, core, events, configured=True):
    config = InstallerConfig(
        state_dir=Path(tmp),
        manifest_urls=("https://example.invalid/manifest.json",) if configured else (),
        release_public_key=b"\x00" * 32 if configured else None,
        offline_doctor=True,
    )
    callbacks = Callbacks(on_event=events.append)
    return Installer(config, callbacks, FakeVault(), core=core)


class OrchestrationTest(unittest.TestCase):
    def test_step_order_and_events(self):
        with tempfile.TemporaryDirectory() as tmp:
            core, events = FakeCore(), []
            result = make_installer(tmp, core, events).run("install")
            self.assertEqual(core.calls, list(STEP_IDS))
            starts = [e.step for e in events if e.status == "start"]
            self.assertEqual(starts, list(STEP_IDS))
            self.assertEqual(result.main_id, "com.mjorb.seal.ABC1234567")
            self.assertTrue(core.closed)

    def test_failure_short_circuits_and_redacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            core, events = FakeCore(fail_at="login"), []
            with self.assertRaises(StepError) as caught:
                make_installer(tmp, core, events).run("install")
            self.assertEqual(core.calls, ["pair", "login"])
            self.assertEqual(caught.exception.step, "login")
            self.assertNotIn("user@example.com", caught.exception.message)
            self.assertNotIn("00008110", caught.exception.message)
            self.assertTrue(any(e.status == "failed" for e in events))

    def test_cancellation(self):
        with tempfile.TemporaryDirectory() as tmp:
            core, events = FakeCore(cancel_at="pair"), []
            with self.assertRaises(CancelledError):
                make_installer(tmp, core, events).run("install")
            self.assertEqual(core.calls, ["pair"])

    def test_fast_refresh_still_signs_installs_handoffs(self):
        # misagent 单装描述文件不改内嵌描述文件、桌面有效期不变：
        # 快路也必须 sign+install 嵌回重装才算续签成功。
        with tempfile.TemporaryDirectory() as tmp:
            core, events = FakeCore(profile_only=True), []
            result = make_installer(tmp, core, events).run("refresh")
            self.assertEqual(
                core.calls,
                ["pair", "login", "portal", "sign", "install",
                 "handoff"])
            self.assertFalse(result.profile_only)
            skipped = [e.step for e in events if e.status == "skipped"]
            self.assertEqual(skipped, [])

    def test_install_without_manifest_config_stops_before_core(self):
        with tempfile.TemporaryDirectory() as tmp:
            core, events = FakeCore(), []
            with self.assertRaises(ConfigError):
                make_installer(tmp, core, events, configured=False).run("install")
            self.assertEqual(core.calls, [])

    def test_refresh_without_manifest_config_can_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            core, events = FakeCore(profile_only=True), []
            result = make_installer(tmp, core, events, configured=False).run("refresh")
            self.assertFalse(result.profile_only)


class SecretStoreTest(unittest.TestCase):
    def test_vendor_write_intercepted_into_vault(self):
        from seal_installer.vendor.baristore import state as vendor_state

        with tempfile.TemporaryDirectory() as tmp:
            vault = FakeVault()
            state_dir = Path(tmp)
            with secret_store.vendor_state_guard(state_dir, vault):
                vendor_state.write_private(
                    vendor_state.path("pairing.plist"), b"pairing-secret"
                )
                vendor_state.write_private(
                    vendor_state.path("signing-key.der"), b"key-secret"
                )
                vendor_state.write_private(
                    vendor_state.path("anisette-ani.example-1234abcd.plist"),
                    b"anisette-secret",
                )
                vendor_state.write_private(
                    vendor_state.path("settings.json"), b"{}"
                )
            self.assertEqual(vault.get("pairing-record"), b"pairing-secret")
            self.assertEqual(vault.get("signing-key"), b"key-secret")
            self.assertEqual(
                vault.get("anisette-identity:anisette-ani.example-1234abcd.plist"),
                b"anisette-secret",
            )
            self.assertFalse((state_dir / "pairing.plist").exists())
            self.assertFalse((state_dir / "signing-key.der").exists())
            self.assertTrue((state_dir / "settings.json").exists())
            secret_store.assert_no_plaintext_secrets(state_dir)

    def test_preexisting_plaintext_migrated_and_deleted(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = FakeVault()
            state_dir = Path(tmp)
            (state_dir / "account.plist").write_bytes(b"legacy-session")
            (state_dir / "pairing.plist").write_bytes(b"legacy-pairing")
            migrated = secret_store.migrate_plaintext_secrets(state_dir, vault)
            self.assertIn("apple-session-legacy-plist", migrated)
            self.assertIn("pairing-record", migrated)
            self.assertFalse((state_dir / "account.plist").exists())
            self.assertFalse((state_dir / "pairing.plist").exists())

    def test_assert_no_plaintext_secrets_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "signing-key.der").write_bytes(b"x")
            with self.assertRaises(secret_store.SecretStoreError):
                secret_store.assert_no_plaintext_secrets(Path(tmp))


def fake_ipa(path: Path, main_id="com.mjorb.seal", version="1.2.0"):
    main_info = {
        "CFBundleIdentifier": main_id,
        "CFBundleExecutable": "Seal",
        "CFBundleShortVersionString": version,
        "CFBundleVersion": "120",
        "CFBundleName": "Seal",
    }
    ext_info = {
        "CFBundleIdentifier": "com.mjorb.seal.LiveActivity",
        "CFBundleExecutable": "LiveActivity",
        "CFBundleShortVersionString": version,
        "CFBundleVersion": "120",
        "CFBundleName": "LiveActivity",
        "NSExtension": {"NSExtensionPointIdentifier": "com.apple.widgetkit-extension"},
    }
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("Payload/Seal.app/Info.plist", plistlib.dumps(main_info))
        z.writestr("Payload/Seal.app/Seal", b"\xcf\xfa\xed\xfe" + b"\x00" * 64)
        z.writestr(
            "Payload/Seal.app/PlugIns/LiveActivity.appex/Info.plist",
            plistlib.dumps(ext_info),
        )
        z.writestr(
            "Payload/Seal.app/PlugIns/LiveActivity.appex/LiveActivity",
            b"\xcf\xfa\xed\xfe" + b"\x00" * 64,
        )
    return path


class SealPackageTest(unittest.TestCase):
    def test_identity_mapping_and_rewrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = fake_ipa(Path(tmp) / "Seal.ipa")
            package = inspect_ipa(path)
            ids = mapped_ids(package, "ABC1234567")
            self.assertEqual(ids[package.main.dir], "com.mjorb.seal.ABC1234567")
            self.assertEqual(
                ids[package.extensions[0].dir],
                "com.mjorb.seal.ABC1234567.LiveActivity",
            )
            info = {
                "CFBundleIdentifier": "com.mjorb.seal",
                "CFBundleShortVersionString": "1.2.0",
                "DTXcode": "16",
                "DTXcodeBuild": "x",
                "CFBundleURLTypes": [
                    {"CFBundleURLName": "seal", "CFBundleURLSchemes": ["seal"]}
                ],
            }
            rewritten = rewrite_info(
                info,
                original_id="com.mjorb.seal",
                mapped_id="com.mjorb.seal.ABC1234567",
                is_main=True,
            )
            self.assertEqual(rewritten["ALTBundleID"], "com.mjorb.seal")
            self.assertEqual(
                rewritten["ALTDevicePairingString"], "<insert pairing file here>"
            )
            self.assertNotIn("DTXcode", rewritten)
            self.assertEqual(rewritten["CFBundleShortVersionString"], "1.2.0")
            schemes = [
                s
                for entry in rewritten["CFBundleURLTypes"]
                for s in entry["CFBundleURLSchemes"]
            ]
            self.assertIn("seal", schemes)
            self.assertIn("sidestore", schemes)
            self.assertIn("com-mjorb-seal-ABC1234567", schemes)
            utis = [e["UTTypeIdentifier"] for e in rewritten["UTExportedTypeDeclarations"]]
            self.assertIn("com.mjorb.seal.installed-app", utis)
            self.assertIn("com.mjorb.seal.installed.com.mjorb.seal.abc1234567", utis)

    def test_inspect_rejects_wrong_identity_and_version(self):
        with tempfile.TemporaryDirectory() as tmp:
            wrong = fake_ipa(Path(tmp) / "Wrong.ipa", main_id="com.example.other")
            with self.assertRaises(PackageError):
                inspect_ipa(wrong)
            path = fake_ipa(Path(tmp) / "Seal.ipa")
            release = SealRelease(
                version="9.9.9",
                build=999,
                min_ios="27.0",
                size=path.stat().st_size,
                sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
                urls=("https://example.invalid/Seal.ipa",),
                extensions=("com.mjorb.seal.LiveActivity",),
            )
            with self.assertRaises(PackageError):
                inspect_ipa(path, release)

    def test_entitlements_fail_closed_on_missing_capability(self):
        profile = {
            "application-identifier": "ABC1234567.com.mjorb.seal.ABC1234567",
            "com.apple.developer.team-identifier": "ABC1234567",
            "get-task-allow": True,
        }
        from seal_installer.seal_package import BundleInfo

        plain = BundleInfo("Seal.app", "app", "com.mjorb.seal", "Seal", "1.2.0", "120", "Seal", {})
        entitlements = bundle_entitlements(
            plain,
            team_id="ABC1234567",
            app_id_identifier="com.mjorb.seal.ABC1234567",
            profile_entitlements=profile,
        )
        self.assertEqual(
            entitlements["application-identifier"],
            "ABC1234567.com.mjorb.seal.ABC1234567",
        )
        with self.assertRaises(PackageError):
            needy = BundleInfo(
                "Seal.app", "app", "com.mjorb.seal", "Seal", "1.2.0", "120", "Seal", {},
                {"com.apple.developer.healthkit": True},
            )
            bundle_entitlements(
                needy,
                team_id="ABC1234567",
                app_id_identifier="com.mjorb.seal.ABC1234567",
                profile_entitlements=profile,
            )

    def test_validate_profile(self):
        cert_der = b"\x30\x03\x02\x01\x05"
        profile_plist = {
            "UUID": "PROFILE-UUID",
            "TeamIdentifier": ["ABC1234567"],
            "ExpirationDate": datetime(2030, 1, 1, tzinfo=timezone.utc).replace(
                tzinfo=None
            ),
            "DeveloperCertificates": [cert_der],
            "ProvisionedDevices": ["00008110-001234567890ABCD"],
            "Entitlements": {
                "application-identifier": "ABC1234567.com.mjorb.seal.ABC1234567",
                "com.apple.developer.team-identifier": "ABC1234567",
                "get-task-allow": True,
            },
        }
        blob = b"cms-prefix" + plistlib.dumps(profile_plist) + b"cms-suffix"
        info = validate_profile(
            blob,
            team_id="ABC1234567",
            app_id_identifier="com.mjorb.seal.ABC1234567",
            cert_der=cert_der,
            cert_serial="00AB12",
            udid="00008110001234567890ABCD",
        )
        self.assertEqual(info.uuid, "PROFILE-UUID")
        with self.assertRaises(PackageError):
            validate_profile(
                blob,
                team_id="ZZZ9999999",
                app_id_identifier="com.mjorb.seal.ZZZ9999999",
                cert_der=cert_der,
                cert_serial="00AB12",
                udid="00008110001234567890ABCD",
            )


class BootstrapPackageTest(unittest.TestCase):
    def _payload(self):
        from seal_installer.vendor.baristore import crypto

        key = crypto.rsa_generate(2048)
        now = datetime.now(timezone.utc)
        return bootstrap_package.build_payload(
            package_id="pkg-1",
            created_at=now,
            expires_at=now + timedelta(minutes=30),
            account_record_id="record-1",
            email="user@example.com",
            password="secret-password",
            adsid="12345",
            auth_token="token",
            team_id="ABC1234567",
            team_name="Wan",
            is_free_team=True,
            cert_der=b"\x30\x03\x02\x01\x05",
            cert_key=key,
            cert_serial="00AB12",
            cert_machine_id="machine-1",
            profile_uuid="profile-1",
            extension_profile_uuid="",
            app_ids=["com.mjorb.seal.ABC1234567"],
            bundle_id="com.mjorb.seal.ABC1234567",
            extension_bundle_id="com.mjorb.seal.ABC1234567.LiveActivity",
            device_udid="00008110-001234567890ABCD",
            seal_version="1.2.0",
            seal_build="120",
            pairing_plist=b"pairing-bytes",
            host_alt_irk_hex="00" * 16,
            pairing_validated_at="2026-12-16T00:00:00Z",
            anisette=None,
        ), key

    def test_payload_and_encrypt_roundtrip(self):
        payload, _key = self._payload()
        self.assertEqual(payload["target"]["bundleIdentifier"], seal_bundle_id("ABC1234567"))
        self.assertEqual(payload["account"]["record"]["maskedEmail"], "u***@example.com")
        secret = payload["account"]["secret"]
        self.assertEqual(
            secret["certificateP12"], secret["certificateP12BySerial"]["AB12"]
        )
        self.assertEqual(
            base64.b64decode(payload["pairing"]["plistBase64"]), b"pairing-bytes"
        )
        envelope, package_id, key = bootstrap_package.encrypt_package(payload)
        self.assertEqual(package_id, "pkg-1")
        self.assertNotIn(b"secret-password", envelope)
        decrypted = bootstrap_package.decrypt_package(envelope, key)
        self.assertEqual(decrypted["account"]["secret"]["password"], "secret-password")
        wrong_key = base64.urlsafe_b64encode(b"\x00" * 32).decode().rstrip("=")
        with self.assertRaises(Exception):
            bootstrap_package.decrypt_package(envelope, wrong_key)
        url = bootstrap_package.bootstrap_url(package_id, key)
        self.assertTrue(url.startswith("seal://bootstrap?package=pkg-1&key="))

    def test_no_password_p12_opens(self):
        from seal_installer.vendor.baristore import crypto
        from seal_installer.vendor.baristore.sign import p12 as p12_mod

        key = crypto.rsa_generate(2048)
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.x509.oid import NameOID

        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Seal Test")])
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(0xAB12)
            .not_valid_before(datetime(2026, 1, 1, tzinfo=timezone.utc))
            .not_valid_after(datetime(2027, 1, 1, tzinfo=timezone.utc))
            .sign(key, hashes.SHA256())
        )
        cert_der = cert.public_bytes(serialization.Encoding.DER)
        data = bootstrap_package.no_password_p12(cert_der, key)
        opened_cert, opened_key = p12_mod.open_p12(data, "")
        self.assertEqual(opened_cert, cert_der)
        self.assertEqual(crypto.rsa_to_der(opened_key), crypto.rsa_to_der(key))


if __name__ == "__main__":
    unittest.main()


class SignCancelTest(unittest.TestCase):
    def test_sign_progress_cancel_cleans_output(self):
        import inspect
        from seal_installer import orchestration
        src = inspect.getsource(orchestration.VendorCore.sign)
        self.assertIn('ctx.check_cancelled("sign")', src)
        self.assertIn("out_path.unlink(missing_ok=True)", src)
        src2 = inspect.getsource(orchestration.VendorCore.install)
        self.assertIn('ctx.check_cancelled("install")', src2)


class RefreshCancelPairNetworkTest(unittest.TestCase):
    def test_cancel_checks_inside_steps(self):
        import inspect
        from seal_installer import orchestration
        for name in ("pair", "_open_session", "portal", "_prepare_package"):
            src = inspect.getsource(getattr(orchestration.VendorCore, name))
            self.assertIn("check_cancelled", src, name)
        src = inspect.getsource(orchestration.VendorCore.install)
        self.assertIn("except CancelledError", src)

    def test_pair_success_clears_stale_cancel(self):
        import inspect
        from seal_installer import orchestration
        src = inspect.getsource(orchestration.VendorCore.pair)
        self.assertIn("ctx.cancelled.clear()", src)

    def test_resume_network_not_session_ended(self):
        import inspect
        from seal_installer import orchestration
        src = inspect.getsource(orchestration.VendorCore._resume_session)
        self.assertIn("gsa.SessionEnded", src)
        self.assertIn("登录没有失效", src)

    def test_tls_eof_retry_and_portal_read_retries(self):
        import inspect
        from seal_installer.vendor.baristore import http
        from seal_installer.vendor.baristore.apple import portal
        self.assertIn("SSLEOFError", inspect.getsource(http.Client._send))
        self.assertEqual(portal.RETRY_WAITS, (1, 3, 6))
        self.assertIn("headers", inspect.getsource(portal.Portal.call))


class HandoffReconcileTest(unittest.TestCase):
    """桌面已装却卡交接：交接不许拖住已成功的安装/续签。"""

    def _ctx(self, tmp, events):
        from types import SimpleNamespace

        from seal_installer.orchestration import Context, InstallerConfig

        def ask_text(prompt, secret):
            raise AssertionError("交接不许再问密码卡住流程")

        ctx = Context(
            config=InstallerConfig(state_dir=Path(tmp)),
            callbacks=Callbacks(on_event=events.append, ask_text=ask_text),
            vault=FakeVault(),
            mode="refresh",
        )
        ctx.main_id = "com.mjorb.seal.CT8QZ7352B"
        ctx.email = "mjorb@example.com"
        ctx.udid = "00008110-001234567890ABCD"
        ctx.package = SimpleNamespace(
            extensions=[],
            main=SimpleNamespace(dir="Payload/Seal.app", version="1.1.17",
                                 build="1"),
        )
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
            .not_valid_after(
                datetime.now(timezone.utc) + timedelta(days=7))
            .sign(key, hashes.SHA256())
        )
        ctx.cert = SimpleNamespace(
            der=cert.public_bytes(serialization.Encoding.DER), key=key,
            serial="ABC123", machine_id="",
        )
        ctx.pairing_record = SimpleNamespace(
            remote_only_xml=lambda: b"<plist/>",
            host=SimpleNamespace(alt_irk=b"\x01" * 16),
        )
        ctx.account = SimpleNamespace(
            email=ctx.email, adsid="123", xcode_token="token",
        )
        ctx.team = SimpleNamespace(id="CT8QZ7352B", name="Wan", free=True)
        ctx.gs = SimpleNamespace(
            anisette=SimpleNamespace(adi_pb=b"", keychain_id=b"",
                                     info={}),
        )
        ctx.session = object()
        return ctx

    def _patch_services(self, **attrs):
        from unittest import mock

        from seal_installer.vendor.baristore.device import services

        patchers = [
            mock.patch.object(services, name, value)
            for name, value in attrs.items()
        ]
        for patcher in patchers:
            patcher.start()
            self.addCleanup(patcher.stop)
        return services

    def test_handoff_afc_hang_times_out_and_reconciles_installed(self):
        import time as time_mod
        from unittest import mock

        from seal_installer import orchestration

        events = []
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self._ctx(tmp, events)

            def hang_container(session, bundle_id, documents_only):
                time_mod.sleep(5)
                raise AssertionError("不应等到 AFC 自己醒")

            self._patch_services(
                app_container=hang_container,
                installed_apps=lambda session: [
                    {"CFBundleIdentifier": ctx.main_id},
                ],
            )
            started = time_mod.monotonic()
            with mock.patch.object(orchestration, "HANDOFF_TIMEOUT", 0.2):
                orchestration.VendorCore().handoff(ctx)  # 不抛、不卡
            self.assertLess(time_mod.monotonic() - started, 3)
        self.assertTrue(any(
            e.step == "handoff" and "已安装" in e.message for e in events
        ))

    def test_handoff_afc_failure_still_succeeds_when_installed(self):
        from seal_installer import orchestration

        events = []
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self._ctx(tmp, events)

            def refuse(session, bundle_id, documents_only):
                raise RuntimeError("house arrest refused")

            self._patch_services(
                app_container=refuse,
                installed_apps=lambda session: [
                    {"CFBundleIdentifier": ctx.main_id},
                ],
            )
            orchestration.VendorCore().handoff(ctx)
        self.assertTrue(any(
            e.step == "handoff" and "已安装" in e.message for e in events
        ))

    def test_refresh_lost_complete_cannot_use_old_desktop_app(self):
        from seal_installer import orchestration

        events = []
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self._ctx(tmp, events)
            ctx.signed_path = Path(tmp) / "signed.ipa"
            ctx.signed_path.write_bytes(b"ipa")
            ctx.expires = 1893456000

            def lost(session, path, progress):
                raise TimeoutError("no Complete reply")

            self._patch_services(
                install=lost,
                installed_apps=lambda session: [
                    {"CFBundleIdentifier": ctx.main_id},
                ],
            )
            ctx.record["expires"] = 123
            with self.assertRaisesRegex(StepError, "未收到设备"):
                orchestration.VendorCore().install(ctx)
            self.assertEqual(ctx.record["expires"], 123)

    def test_refresh_explicit_rejection_leaves_expiry_unchanged(self):
        from seal_installer import orchestration
        from unittest.mock import Mock
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self._ctx(tmp, [])
            ctx.signed_path = Path(tmp) / "signed.ipa"
            ctx.signed_path.write_bytes(b"ipa")
            ctx.record["expires"] = 123
            ctx.expires = 1893456000
            browse = Mock(return_value=[{"CFBundleIdentifier": ctx.main_id}])
            self._patch_services(install=Mock(side_effect=RuntimeError("install failed: profile")),
                                 installed_apps=browse)
            with self.assertRaisesRegex(StepError, "设备拒绝"):
                orchestration.VendorCore().install(ctx)
            browse.assert_not_called()
            self.assertEqual(ctx.record["expires"], 123)

    def test_refresh_complete_but_device_disagrees(self):
        from seal_installer import orchestration
        from unittest.mock import Mock, patch
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self._ctx(tmp, [])
            ctx.signed_path = Path(tmp) / "signed.ipa"
            ctx.signed_path.write_bytes(b"ipa")
            ctx.record["expires"] = 123
            ctx.expires = 1893456000
            browse = Mock()
            self._patch_services(install=Mock(), installed_apps=browse)
            for attrs in ({"ProfileValidated": False}, {"CFBundleVersion": "2"},
                          {"CFBundleShortVersionString": "0.9"}, {"CFBundleIdentifier": "other"}):
                browse.return_value = [{"CFBundleIdentifier": ctx.main_id, **attrs}]
                with self.subTest(attrs=attrs), patch.object(
                        orchestration, "INSTALL_RECONCILE_WAITS", (0,)), self.assertRaises(StepError):
                    orchestration.VendorCore().install(ctx)
                self.assertEqual(ctx.record["expires"], 123)
            browse.side_effect = TimeoutError()
            with patch.object(orchestration, "INSTALL_RECONCILE_WAITS", (0,)), self.assertRaises(StepError):
                orchestration.VendorCore().install(ctx)
            self.assertEqual(ctx.record["expires"], 123)

    def test_install_failure_not_installed_still_fails(self):
        from seal_installer import orchestration

        events = []
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self._ctx(tmp, events)
            ctx.signed_path = Path(tmp) / "signed.ipa"
            ctx.signed_path.write_bytes(b"ipa")

            def lost(session, path, progress):
                raise TimeoutError("no Complete reply")

            self._patch_services(
                install=lost,
                installed_apps=lambda session: [],
            )
            from unittest import mock

            with mock.patch.object(
                orchestration, "INSTALL_RECONCILE_WAITS", (0,)
            ), self.assertRaises(StepError):
                orchestration.VendorCore().install(ctx)

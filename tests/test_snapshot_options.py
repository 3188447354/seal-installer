"""快照新字段（account/device/apps）与安装选项（改名/图标/内存/2FA）测试。"""

from __future__ import annotations

import base64
import datetime
import plistlib
import struct
import tempfile
import threading
import time
import unittest
import zipfile
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from seal_installer import seal_package
from seal_installer.accounts import AccountRegistry, cert_entry, key_entry
from seal_installer.apps import (
    AppRegistry,
    inspect_package_details,
    inspect_upload,
)
from seal_installer.orchestration import (
    Callbacks,
    ConfigError,
    Context,
    Installer,
    InstallerConfig,
    StepError,
    VendorCore,
)
from seal_installer.seal_package import (
    MEMORY_LIMIT_ENTITLEMENT,
    PackageError,
    ProfileInfo,
    inspect_any_ipa,
    sign_ipa,
)
from seal_installer.web import AppService, GuideBridge, GuideServer
from tests.test_apps import PNG_1PX, FakeVault, make_ipa
from tests.test_orchestration import FakeCore, make_installer

TEAM = "TEAM123456"


def macho() -> bytes:
    """vendor 签名器能签的最小 thin arm64 Mach-O。"""
    def seg(name, vmaddr, vmsize, fileoff, filesize, nsects=0, sections=b""):
        return struct.pack(
            "<II16sQQQQiiII", 0x19, 72 + len(sections),
            name.ljust(16, b"\0"), vmaddr, vmsize, fileoff, filesize,
            7, 5, nsects, 0,
        ) + sections

    section = struct.pack(
        "<16s16sQQIIIIIIII", b"__text".ljust(16, b"\0"),
        b"__TEXT".ljust(16, b"\0"), 0x1000, 0x100, 0x1000, 4, 0, 0,
        0x80000400, 0, 0, 0,
    )
    text = seg(b"__TEXT", 0, 0x4000, 0, 0x3F00, 1, section)
    linkedit = seg(b"__LINKEDIT", 0x4000, 0x4000, 0x3F00, 0x100)
    header = struct.pack(
        "<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 2,
        len(text) + len(linkedit), 0, 0,
    )
    data = header + text + linkedit
    return data + b"\0" * (0x4000 - len(data))


def make_cert():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509.oid import NameOID

    from seal_installer.vendor.baristore import crypto

    key = crypto.rsa_generate(2048)
    name = x509.Name([x509.NameAttribute(
        NameOID.COMMON_NAME, f"Apple Development: t ({TEAM})")])
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(0x1234)
        .not_valid_before(datetime.datetime(
            2026, 1, 1, tzinfo=datetime.timezone.utc))
        .not_valid_after(datetime.datetime(
            2027, 1, 1, tzinfo=datetime.timezone.utc))
        .sign(key, hashes.SHA256())
    )
    return key, cert.public_bytes(serialization.Encoding.DER)


def signed_macho(entitlements: dict) -> bytes:
    from seal_installer.vendor.baristore.sign import codesign

    key, cert_der = make_cert()
    identity = codesign.Identity(
        cert_der, [], key, TEAM, f"Apple Development: t ({TEAM})")
    return codesign.sign_macho(
        macho(), codesign.Target("com.example.demo", entitlements), identity)


def make_detailed_ipa(path: Path, *, executable: bytes | None = None,
                      with_icon_declaration: bool = True) -> Path:
    info = {
        "CFBundleIdentifier": "com.example.demo",
        "CFBundleDisplayName": "Demo",
        "CFBundleName": "Demo",
        "CFBundleShortVersionString": "2.3.4",
        "CFBundleVersion": "42",
        "CFBundleExecutable": "Demo",
    }
    if with_icon_declaration:
        info["CFBundleIcons"] = {
            "CFBundlePrimaryIcon": {"CFBundleIconFiles": ["AppIcon60x60"]}
        }
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("Payload/Demo.app/Info.plist", plistlib.dumps(info))
        z.writestr("Payload/Demo.app/Demo", executable or macho())
        if with_icon_declaration:
            z.writestr("Payload/Demo.app/AppIcon60x60@2x.png", PNG_1PX)
        for container, ext_name in (("PlugIns", "Widget"),
                                    ("Extensions", "Share")):
            ext_info = {
                "CFBundleIdentifier": f"com.example.demo.{ext_name}",
                "CFBundleName": ext_name,
                "CFBundleShortVersionString": "2.3.4",
                "CFBundleVersion": "42",
                "CFBundleExecutable": ext_name,
            }
            z.writestr(
                f"Payload/Demo.app/{container}/{ext_name}.appex/Info.plist",
                plistlib.dumps(ext_info))
            z.writestr(
                f"Payload/Demo.app/{container}/{ext_name}.appex/{ext_name}",
                macho())
        z.writestr("Payload/Demo.app/PlugIns/libfoo.dylib", macho())
        z.writestr("Payload/Demo.app/Frameworks/libbar.dylib", macho())
        z.writestr("Payload/Demo.app/Frameworks/Foo.framework/Foo", macho())
    return path


def service_with_probe(tmp: str, vault=None) -> AppService:
    config = InstallerConfig(state_dir=Path(tmp), offline_doctor=True)
    service = AppService(config, vault or FakeVault())
    service.network_probe = lambda: {
        "wifi": True, "loopback": False, "cellular": True}
    service._device_cache = {
        "wifi": True, "loopback": False, "cellular": True}
    service._device_cache_at = time.monotonic()
    return service


class AccountSnapshotTest(unittest.TestCase):
    def test_public_cert_and_can_sign(self):
        vault = FakeVault()
        registry = AccountRegistry(vault)
        registry.upsert(
            "a@example.com", team_id=TEAM,
            cert_name=f"Apple Development: a ({TEAM})",
            cert_expires=1893456000, appid_used=3,
            appid_available=5, appid_max=10)
        vault.set(key_entry("a@example.com"), b"key")
        registry.upsert("b@example.com")  # 旧数据形态：什么都没有
        public = {a["email"]: a for a in registry.public()}
        a = public["a@example.com"]
        self.assertEqual(a["cert_name"], f"Apple Development: a ({TEAM})")
        self.assertEqual(a["cert_expires"], 1893456000)
        self.assertEqual(a["appid_used"], 3)
        # 可签=Apple availableQuantity 原值，不是 10-3=7
        self.assertEqual(a["can_sign"], 5)
        self.assertEqual(a["appid_max"], 10)
        self.assertTrue(a["key_ready"])
        b = public["b@example.com"]
        self.assertEqual(b["cert_name"], "")
        self.assertIsNone(b["cert_expires"])
        self.assertIsNone(b["appid_used"])
        self.assertIsNone(b["can_sign"])
        self.assertFalse(b["key_ready"])

    def test_can_sign_bounds_and_stale(self):
        registry = AccountRegistry(FakeVault())
        # 旧版记录只有已用数：不许用 10-已用 推算可签
        registry.upsert("a@example.com", appid_used=0)
        self.assertIsNone(registry.public()[0]["can_sign"])
        self.assertEqual(registry.public()[0]["appid_used"], 0)
        registry.upsert("a@example.com", appid_used=12,
                        appid_available=0, appid_max=10)
        self.assertEqual(registry.public()[0]["can_sign"], 0)
        # 存活数可超过 10（窗口滚动），Apple 说能新建就照显示
        registry.upsert("a@example.com", appid_used=14,
                        appid_available=3, appid_max=10)
        self.assertEqual(registry.public()[0]["can_sign"], 3)
        # 记录超过 7 天：名额可能已释放，不拿旧数据推算
        registry._load()["accounts"][0]["appid_used_at"] = (
            int(time.time()) - 8 * 86400)
        registry._save()
        self.assertIsNone(registry.public()[0]["can_sign"])
        self.assertIsNone(registry.public()[0]["appid_used"])
        # Apple 没给名额：清掉，不显示推算值
        registry.upsert("a@example.com", appid_used=2,
                        appid_available=None, appid_max=None)
        self.assertIsNone(registry.public()[0]["can_sign"])
        self.assertEqual(registry.public()[0]["appid_used"], 2)

    def test_snapshot_account_mirrors_current(self):
        with tempfile.TemporaryDirectory() as tmp:
            service = service_with_probe(tmp)
            service.accounts.upsert(
                "a@example.com", team_id=TEAM, cert_name="Cert A",
                cert_expires=1893456000, appid_used=4,
                appid_available=2, appid_max=10)
            extra = service.snapshot_extra()
            account = extra["account"]
            self.assertEqual(account["cert_name"], "Cert A")
            self.assertEqual(account["cert_expires"], 1893456000)
            self.assertEqual(account["appid_used"], 4)
            self.assertEqual(account["can_sign"], 2)
            self.assertIn("key_ready", account)
            item = account["accounts"][0]
            self.assertEqual(item["can_sign"], 2)
            # 已签名数同 wd：门户未过期 App ID 数，不是本地登记数
            self.assertEqual(item["signed_count"], 4)
            self.assertEqual(item["cert_name"], "Cert A")

    def test_capture_account_meta_from_portal(self):
        key, cert_der = make_cert()
        vault = FakeVault()
        registry = AccountRegistry(vault)
        registry.upsert("a@example.com", cert_serial="1234")
        from seal_installer.vendor.baristore import crypto

        vault.set(key_entry("a@example.com"), crypto.rsa_to_der(key))
        config = InstallerConfig(state_dir=Path("/tmp"), offline_doctor=True)
        ctx = Context(config=config, callbacks=Callbacks(), vault=vault)
        ctx.email = "a@example.com"
        ctx.accounts = registry

        class FakePortal:
            def app_id_inventory(self, team):
                entry = lambda i, exp: SimpleNamespace(
                    id=str(i), identifier=f"com.example.app{i}",
                    name="App", expires=exp)
                return SimpleNamespace(
                    app_ids=[entry(1, 0), entry(2, 0),
                             entry(3, 1)],  # 第 3 个已过期不计数
                    max_quantity=10, available_quantity=6)

            def certificates(self, team):
                return [{
                    "serialNumber": "1234",
                    "machineName": "Seal",
                    "certContent": cert_der,
                }]

        team = SimpleNamespace(id=TEAM, name="Team", free=True)
        VendorCore()._capture_account_meta(ctx, FakePortal(), team)
        account = registry.get("a@example.com")
        self.assertEqual(
            account["cert_name"], f"Apple Development: t ({TEAM})")
        self.assertEqual(
            account["cert_expires"],
            int(datetime.datetime(
                2027, 1, 1, tzinfo=datetime.timezone.utc).timestamp()))
        self.assertEqual(account["appid_used"], 2)
        self.assertEqual(account["appid_available"], 6)
        self.assertEqual(registry.public()[0]["can_sign"], 6)
        # 证书本体存保险库，之后本地解析
        self.assertEqual(vault.get(cert_entry("a@example.com")), cert_der)

    def test_cert_expires_from_local_cert_old_data(self):
        # 旧数据：登记没记到期，本机证书本体在保险库 → 直接显示
        key, cert_der = make_cert()
        vault = FakeVault()
        registry = AccountRegistry(vault)
        registry.upsert("a@example.com", team_id=TEAM)
        vault.set(key_entry("a@example.com"), b"key")
        vault.set(cert_entry("a@example.com"), cert_der)
        public = registry.public()[0]
        self.assertEqual(
            public["cert_expires"],
            int(datetime.datetime(
                2027, 1, 1, tzinfo=datetime.timezone.utc).timestamp()))
        self.assertEqual(
            public["cert_name"], f"Apple Development: t ({TEAM})")
        # 回写登记
        self.assertEqual(
            registry.get("a@example.com")["cert_expires"],
            public["cert_expires"])

    def test_cert_meta_background_backfill_and_tab_persist(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = FakeVault()
            service = service_with_probe(tmp, vault)
            service.accounts.upsert("a@example.com", team_id=TEAM)
            vault.set(key_entry("a@example.com"), b"key")
            from seal_installer.accounts import session_entry

            vault.set(session_entry("a@example.com"), b"session")
            calls = []

            def probe(email):
                calls.append(email)
                service.accounts.update_meta(
                    email, cert_name="Cert A", cert_expires=1893456000)

            service.cert_meta_probe = probe
            extra = service.snapshot_extra()
            deadline = time.time() + 5
            while not calls and time.time() < deadline:
                time.sleep(0.02)
            self.assertEqual(calls, ["a@example.com"])
            deadline = time.time() + 5
            while time.time() < deadline:
                if service.snapshot_extra()["account"]["cert_expires"]:
                    break
                time.sleep(0.02)
            self.assertEqual(
                service.snapshot_extra()["account"]["cert_expires"],
                1893456000)
            # 页签持久化：首次默认已安装，改后重建服务仍停在待安装
            self.assertEqual(extra["ui_tab"], "installed")
            service.set_ui_tab("pending")
            service2 = service_with_probe(tmp, vault)
            self.assertEqual(service2.ui_tab(), "pending")
            self.assertEqual(
                service2.snapshot_extra()["ui_tab"], "pending")
            # 快照合并必须透传 ui_tab 到页面（曾被白名单丢掉，
            # 真机重开永远回已安装）
            from seal_installer.web import GuideBridge
            bridge = GuideBridge("install")
            bridge.extra_provider = service2.snapshot_extra
            self.assertEqual(bridge.snapshot()["ui_tab"], "pending")
            # 页面保持同理：view 持久化 + 快照透传 ui_view，
            # 切后台回来停在原页面，不默认回应用页已安装
            service.set_ui(tab="pending", view="me")
            service3 = service_with_probe(tmp, vault)
            self.assertEqual(service3.ui_tab(), "pending")
            self.assertEqual(service3.ui_view(), "me")
            self.assertEqual(
                service3.snapshot_extra()["ui_view"], "me")
            bridge.extra_provider = service3.snapshot_extra
            self.assertEqual(bridge.snapshot()["ui_view"], "me")
            self.assertEqual(bridge.snapshot()["ui_tab"], "pending")
            # App 签名页真查 Apple 服务器 App ID 列表：成功进快照、
            # 失败带原因，桥透传 portal_apps 不被白名单丢掉
            service3.portal_app_ids_probe = lambda email: {
                "ok": True, "team_id": TEAM,
                "app_ids": [{
                    "id": "APPID1",
                    "identifier": "com.example.other",
                    "name": "OtherApp", "expires": 1893456000}]}
            service3.refresh_portal_app_ids_async(
                "a@example.com", force=True)
            deadline = time.time() + 5
            portal_state = {}
            while time.time() < deadline:
                portal_state = service3.snapshot_extra()[
                    "portal_apps"].get("a@example.com") or {}
                if portal_state.get("status") == "ok":
                    break
                time.sleep(0.02)
            self.assertEqual(portal_state["status"], "ok")
            self.assertEqual(
                portal_state["app_ids"][0]["identifier"],
                "com.example.other")
            bridge.extra_provider = service3.snapshot_extra
            self.assertEqual(
                bridge.snapshot()["portal_apps"]["a@example.com"]
                ["status"], "ok")
            service3.portal_app_ids_probe = lambda email: {
                "ok": False, "error": "登录已失效，请重新验证 Apple ID。"}
            service3.refresh_portal_app_ids_async(
                "a@example.com", force=True)
            deadline = time.time() + 5
            while time.time() < deadline:
                portal_state = service3.snapshot_extra()[
                    "portal_apps"].get("a@example.com") or {}
                if portal_state.get("status") == "error":
                    break
                time.sleep(0.02)
            self.assertEqual(portal_state["status"], "error")
            self.assertIn("登录已失效", portal_state["error"])


class DeviceSnapshotTest(unittest.TestCase):
    def test_unpaired_device(self):
        with tempfile.TemporaryDirectory() as tmp:
            service = service_with_probe(tmp)
            device = service.snapshot_extra()["device"]
            self.assertFalse(device["paired"])
            self.assertEqual(device["udid"], "")
            self.assertIsNone(device["developer_mode"])
            self.assertTrue(device["wifi"])
            self.assertFalse(device["loopback"])
            self.assertTrue(device["cellular"])

    def test_paired_device_udid_and_developer_mode(self):
        from seal_installer import secret_store
        from seal_installer.vendor.baristore.pairing import identity

        with tempfile.TemporaryDirectory() as tmp:
            vault = FakeVault()
            record = identity.PairingRecord(
                identity.HostIdentity.generate(),
                identity.Peer(udid="00008110-001234567890ABCD",
                              name="MJ 的 iPhone"))
            vault.set(secret_store.PAIRING_RECORD, record.to_xml())
            service = service_with_probe(tmp, vault)
            extra = service.snapshot_extra()
            device = extra["device"]
            self.assertTrue(device["paired"])
            self.assertEqual(device["udid"], "00008110-001234567890ABCD")
            self.assertEqual(device["name"], "MJ 的 iPhone")
            self.assertTrue(device["developer_mode"])
            self.assertTrue(extra["account"]["paired"])

    def test_snapshot_does_not_block_on_probe(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = InstallerConfig(
                state_dir=Path(tmp), offline_doctor=True)
            service = AppService(config, FakeVault())
            release = threading.Event()

            def slow_probe():
                release.wait(timeout=5)
                return {"wifi": True, "loopback": True, "cellular": False}

            service.network_probe = slow_probe
            started = time.monotonic()
            device = service.snapshot_extra()["device"]
            self.assertLess(time.monotonic() - started, 1.0)
            self.assertIsNone(device["wifi"])  # 还没探到，如实 null
            release.set()
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                if service.snapshot_extra()["device"]["wifi"] is True:
                    break
                time.sleep(0.02)
            device = service.snapshot_extra()["device"]
            self.assertTrue(device["wifi"])
            self.assertTrue(device["loopback"])
            self.assertFalse(device["cellular"])

    def test_doctor_network_state_parsing(self):
        from seal_installer import doctor
        from seal_installer.vendor.baristore.pairing import netinfo

        discover = {
            "interfaces": [
                {"name": "en0", "inet": [{"addr": "192.168.1.5"}],
                 "inet6": []},
                {"name": "pdp_ip0", "inet": [{"addr": "10.20.30.40"}],
                 "inet6": []},
            ],
            "wifi": {"iface": "en0", "addr": "192.168.1.5"},
        }
        with mock.patch.object(netinfo, "discover", return_value=discover), \
                mock.patch.object(
                    doctor, "probe_loopback_udp", return_value=False), \
                mock.patch.object(
                    doctor, "probe_loopback_tcp", return_value=True):
            state = doctor.network_state(loopback_timeout=0.01)
        self.assertEqual(
            state, {"wifi": True, "cellular": True, "loopback": True})
        # ifconfig 读不到：wifi/cellular 为 None，不猜
        with mock.patch.object(
                netinfo, "discover",
                return_value={"interfaces": [], "wifi": None}), \
                mock.patch.object(
                    doctor, "probe_loopback_udp", return_value=False), \
                mock.patch.object(
                    doctor, "probe_loopback_tcp", return_value=False):
            state = doctor.network_state(loopback_timeout=0.01)
        self.assertEqual(
            state, {"wifi": None, "cellular": None, "loopback": False})


class AppDetailsTest(unittest.TestCase):
    def test_inspect_upload_extensions_plugins(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = make_detailed_ipa(Path(tmp) / "demo.ipa")
            info = inspect_upload(path)
            self.assertEqual(info.extensions, [
                {"name": "Share", "bundle_id": "com.example.demo.Share"},
                {"name": "Widget", "bundle_id": "com.example.demo.Widget"},
            ])
            self.assertEqual(info.plugins, [
                {"name": "libbar.dylib"}, {"name": "libfoo.dylib"}])
            # 未签名包解析不到 entitlements
            self.assertIsNone(info.memory_limit)

    def test_memory_limit_from_signed_entitlements(self):
        with tempfile.TemporaryDirectory() as tmp:
            with_memory = make_detailed_ipa(
                Path(tmp) / "a.ipa",
                executable=signed_macho({
                    "application-identifier": f"{TEAM}.com.example.demo",
                    MEMORY_LIMIT_ENTITLEMENT: True,
                }))
            self.assertTrue(
                inspect_package_details(with_memory)["memory_limit"])
            without = make_detailed_ipa(
                Path(tmp) / "b.ipa",
                executable=signed_macho({
                    "application-identifier": f"{TEAM}.com.example.demo",
                }))
            self.assertFalse(
                inspect_package_details(without)["memory_limit"])

    def test_snapshot_apps_fields_and_seal_unknown(self):
        with tempfile.TemporaryDirectory() as tmp:
            service = service_with_probe(tmp)
            ipa = make_detailed_ipa(Path(tmp) / "demo.ipa")
            status, _data = service.accept_upload(ipa)
            self.assertEqual(status, 200)
            pending = service.snapshot_extra()["apps"]["pending"]
            demo = next(a for a in pending if a["source"] == "upload")
            self.assertTrue(demo["extensions_known"])
            self.assertEqual(len(demo["extensions"]), 2)
            self.assertTrue(demo["plugins_known"])
            self.assertEqual(len(demo["plugins"]), 2)
            self.assertIsNone(demo["memory_limit"])
            # 内置 Seal 已去掉，待安装只有上传包
            self.assertEqual([a["source"] for a in pending], ["upload"])


class SignOptionsTest(unittest.TestCase):
    def _sign(self, tmp, *, profile_entitlements=None, **kwargs):
        path = make_detailed_ipa(
            Path(tmp) / "demo.ipa",
            with_icon_declaration=kwargs.pop("with_icon_declaration", True))
        package = inspect_any_ipa(path)
        if "package_entitlements" in kwargs:
            package.main.entitlements = kwargs.pop("package_entitlements")
        key, cert_der = make_cert()
        entitlements = {
            "application-identifier":
                f"{TEAM}.com.example.demo.{TEAM}",
            "com.apple.developer.team-identifier": TEAM,
            "get-task-allow": True,
        }
        entitlements.update(profile_entitlements or {})
        profiles = {
            package.main.dir: (
                b"profile",
                ProfileInfo(
                    uuid="u", expires=1893456000,
                    entitlements=entitlements,
                    app_id_identifier=f"com.example.demo.{TEAM}"),
            )
        }
        out = Path(tmp) / "signed.ipa"
        with mock.patch.object(
                seal_package, "certificate_chain", return_value=[]):
            result = sign_ipa(
                package, team_id=TEAM, cert_der=cert_der, cert_key=key,
                profiles=profiles, out_path=out, seal=False, **kwargs)
        return out, result

    def test_rename_icon_memory_on(self):
        with tempfile.TemporaryDirectory() as tmp:
            icon = PNG_1PX[:-1] + b"\x00"  # 与原图标不同的 PNG 字节
            out, _result = self._sign(
                tmp,
                profile_entitlements={MEMORY_LIMIT_ENTITLEMENT: True},
                app_name="我的应用", memory_limit="on", icon_png=icon)
            with zipfile.ZipFile(out) as z:
                info = plistlib.loads(
                    z.read("Payload/Demo.app/Info.plist"))
                self.assertEqual(info["CFBundleDisplayName"], "我的应用")
                self.assertEqual(info["CFBundleName"], "我的应用")
                self.assertEqual(
                    z.read("Payload/Demo.app/AppIcon60x60@2x.png"), icon)
            details = inspect_package_details(out)
            self.assertTrue(details["memory_limit"])

    def test_memory_off_removes_and_on_ungranted_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            out, _ = self._sign(
                tmp,
                profile_entitlements={MEMORY_LIMIT_ENTITLEMENT: True},
                package_entitlements={MEMORY_LIMIT_ENTITLEMENT: True},
                memory_limit="off")
            self.assertFalse(inspect_package_details(out)["memory_limit"])
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(PackageError):
                self._sign(tmp, memory_limit="on")

    def test_icon_without_declaration_adds_plist_entry(self):
        with tempfile.TemporaryDirectory() as tmp:
            out, _ = self._sign(
                tmp, with_icon_declaration=False, icon_png=PNG_1PX)
            with zipfile.ZipFile(out) as z:
                self.assertEqual(
                    z.read("Payload/Demo.app/AppIcon60x60@2x.png"), PNG_1PX)
                info = plistlib.loads(
                    z.read("Payload/Demo.app/Info.plist"))
            primary = info["CFBundleIcons"]["CFBundlePrimaryIcon"]
            self.assertEqual(primary["CFBundleIconFiles"], ["AppIcon60x60"])

    def test_invalid_options_and_seal_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(PackageError):
                self._sign(tmp, app_name="x" * 61)
            with self.assertRaises(PackageError):
                self._sign(tmp, icon_png=b"not a png")
            with self.assertRaises(PackageError):
                self._sign(tmp, memory_limit="sometimes")
        # 官方包拒绝三者（sign_ipa 兜底）
        with tempfile.TemporaryDirectory() as tmp:
            path = make_detailed_ipa(Path(tmp) / "demo.ipa")
            package = inspect_any_ipa(path)
            key, cert_der = make_cert()
            profiles = {package.main.dir: (
                b"p", ProfileInfo("u", 1893456000, {}, "com.mjorb.seal"))}
            for kwargs in ({"app_name": "X"}, {"icon_png": PNG_1PX},
                           {"memory_limit": "on"},
                           {"memory_limit": "off"}):
                with self.assertRaises(PackageError, msg=str(kwargs)):
                    sign_ipa(
                        package, team_id=TEAM, cert_der=cert_der,
                        cert_key=key, profiles=profiles,
                        out_path=Path(tmp) / "s.ipa", seal=True, **kwargs)


class PortalMemoryTest(unittest.TestCase):
    """VendorCore.portal 的 increased-memory capability 请求与名额记录。"""

    def _run_portal(self, ctx, *, profile_memory=True,
                    add_memory_error=None, existing=2,
                    available=None, add_id_9401_once=False):
        from seal_installer.vendor.baristore.apple import portal as portal_mod

        calls = {"add_memory": 0, "profile": 0, "add_id": []}
        key, cert_der = make_cert()

        class FakePortal:
            def __init__(self, gs, account):
                pass

            def ensure_device(self, *args):
                pass

            def app_id_inventory(self, team):
                return SimpleNamespace(
                    app_ids=[
                        SimpleNamespace(
                            id=str(i),
                            identifier=f"com.other.app{i}",
                            name="Other", features={}, expires=0)
                        for i in range(existing)
                    ],
                    max_quantity=10, available_quantity=available)

            def add_app_id(self, team, identifier, name):
                calls["add_id"].append(identifier)
                if add_id_9401_once and len(calls["add_id"]) == 1:
                    raise portal_mod.PortalError(
                        "addAppId -> 9401 An App ID with Identifier "
                        f"'{identifier}' is not available.")
                return SimpleNamespace(
                    id="new", identifier=identifier, name=name,
                    features={}, expires=0)

            def add_increased_memory(self, team, app):
                calls["add_memory"] += 1
                if add_memory_error:
                    raise portal_mod.PortalError(add_memory_error)

            def profile(self, team, app):
                calls["profile"] += 1
                entitlements = {
                    "application-identifier": f"{TEAM}.{app.identifier}",
                    "com.apple.developer.team-identifier": TEAM,
                    "get-task-allow": True,
                }
                if profile_memory:
                    entitlements[MEMORY_LIMIT_ENTITLEMENT] = True
                return plistlib.dumps({
                    "TeamIdentifier": [TEAM],
                    "Entitlements": entitlements,
                    "ExpirationDate": datetime.datetime(
                        2027, 1, 1, tzinfo=datetime.timezone.utc),
                    "DeveloperCertificates": [cert_der],
                    "ProvisionedDevices": ["udid"],
                    "UUID": "profile-uuid",
                })

        core = VendorCore()
        core._guard = lambda c: contextmanager(lambda: (yield))()
        core._select_team = lambda c, p: SimpleNamespace(
            id=TEAM, name="Team", free=True)
        core._certificate = lambda c, p, t: SimpleNamespace(
            serial="1234", der=cert_der, key=key, machine_id="")
        core._capture_anisette_identity = lambda c, gs: None
        core._save_session = lambda c: None
        original = portal_mod.Portal
        portal_mod.Portal = FakePortal
        try:
            core.portal(ctx)
        finally:
            portal_mod.Portal = original
        return calls

    def _ctx(self, tmp, **kw):
        vault = FakeVault()
        registry = AccountRegistry(vault)
        registry.upsert("a@example.com")
        config = InstallerConfig(
            state_dir=Path(tmp), offline_doctor=True)
        ctx = Context(config=config, callbacks=Callbacks(), vault=vault,
                      mode="install", app_source="upload", **kw)
        ctx.gs = object()
        ctx.account = object()
        ctx.udid = "udid"
        ctx.email = "a@example.com"
        ctx.accounts = registry
        path = make_detailed_ipa(Path(tmp) / "demo.ipa")
        ctx.package = inspect_any_ipa(path)
        return ctx, registry

    def test_memory_on_requests_capability_and_records(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx, registry = self._ctx(tmp, memory_limit="on")
            calls = self._run_portal(ctx)
            # 描述文件已带内存能力：不重复向门户请求
            self.assertEqual(calls["add_memory"], 0)
            account = registry.get("a@example.com")
            # 已有 2 个 + 新注册主 App 1 个
            self.assertEqual(account["appid_used"], 3)
            self.assertEqual(
                account["cert_name"], f"Apple Development: t ({TEAM})")
            self.assertTrue(account["cert_expires"])

    def test_quota_precheck_uses_apple_available(self):
        # wd 策略：Apple 给了 available 且不够新注册数才拦；
        # 存活数（existing）再多也不拿 10-存活 推算拦截
        with tempfile.TemporaryDirectory() as tmp:
            ctx, registry = self._ctx(tmp)
            with self.assertRaises(StepError) as caught:
                self._run_portal(ctx, existing=14, available=0)
            self.assertIn("仅允许新建 0 个", caught.exception.message)
            self.assertEqual(
                registry.get("a@example.com")["appid_available"], 0)
        with tempfile.TemporaryDirectory() as tmp:
            ctx, registry = self._ctx(tmp)
            # 存活 14 个但 Apple 说还能新建 3 个：放行，签后扣 1
            self._run_portal(ctx, existing=14, available=3)
            account = registry.get("a@example.com")
            self.assertEqual(account["appid_used"], 15)
            self.assertEqual(account["appid_available"], 2)

    def test_add_app_id_9401_remaps_to_team_and_retries(self):
        # 9401 已被别的 Team 占用：换当前 Team 后缀重试，不直接失败
        with tempfile.TemporaryDirectory() as tmp:
            ctx, _registry = self._ctx(tmp)
            calls = self._run_portal(ctx, add_id_9401_once=True)
            self.assertEqual(len(calls["add_id"]), 2)
            self.assertTrue(calls["add_id"][1].endswith("." + TEAM))
            self.assertEqual(ctx.main_id, calls["add_id"][1])

    def test_renewal_never_registers_an_alternate_app(self):
        for team, error in [(TEAM, "原 Bundle ID"), ("OTHERTEAM1", "签名团队")]:
            with self.subTest(team=team), tempfile.TemporaryDirectory() as tmp:
                ctx, _ = self._ctx(tmp)
                ctx.mode = "refresh"
                original = "com.example.demo." + team
                ctx.app_record = {"signed_id": original, "team_id": team}
                with self.assertRaisesRegex(StepError, error):
                    self._run_portal(ctx, add_id_9401_once=True)
                self.assertEqual(ctx.main_id, original)

    def test_other_team_suffix_remapped_before_register(self):
        # 登记身份带别的 Team 后缀（换账号续签）：注册前就换
        from seal_installer.orchestration import (
            _is_other_team_suffix, _remap_to_team)
        self.assertTrue(_is_other_team_suffix(
            "com.mjorb.seal.CT8QZ7352B", TEAM))
        self.assertEqual(
            _remap_to_team("com.mjorb.seal.CT8QZ7352B", TEAM),
            "com.mjorb.seal." + TEAM)
        self.assertFalse(_is_other_team_suffix(
            "com.mjorb.seal." + TEAM, TEAM))

    def test_memory_on_capability_refused_stops(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx, _registry = self._ctx(tmp, memory_limit="on")
            with self.assertRaises(StepError) as caught:
                self._run_portal(
                    ctx, profile_memory=False,
                    add_memory_error="Apple refused (HTTP 403)")
            self.assertIn("increased-memory-limit", caught.exception.message)

    def test_memory_on_profile_ungranted_stops(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx, _registry = self._ctx(tmp, memory_limit="on")
            with self.assertRaises(StepError):
                self._run_portal(ctx, profile_memory=False)

    def test_auto_preserves_package_memory_but_degrades(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx, _registry = self._ctx(tmp, memory_limit="auto")
            ctx.package.main.entitlements = {MEMORY_LIMIT_ENTITLEMENT: True}
            calls = self._run_portal(
                ctx, profile_memory=False,
                add_memory_error="refused")
            self.assertEqual(calls["add_memory"], 1)  # 请求过，失败降级
            self.assertTrue(ctx.profiles)

    def test_off_does_not_request(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx, _registry = self._ctx(tmp, memory_limit="off")
            ctx.package.main.entitlements = {MEMORY_LIMIT_ENTITLEMENT: True}
            calls = self._run_portal(ctx, profile_memory=True)
            self.assertEqual(calls["add_memory"], 0)


class OrchestrationOptionsTest(unittest.TestCase):
    def _app(self, source="upload", **kw):
        return SimpleNamespace(
            id="abc", source=source, name="Demo", signed_id="",
            team_id="", cert_serial="", signing_email="", expires=0,
            version="1", ipa_path="demo.ipa", **kw)

    def test_options_reach_context(self):
        with tempfile.TemporaryDirectory() as tmp:
            seen = {}

            class Core(FakeCore):
                def sign(self, ctx):
                    seen["name"] = ctx.custom_app_name
                    seen["memory"] = ctx.memory_limit
                    seen["icon"] = ctx.icon_png
                    super().sign(ctx)

            core, events = Core(), []
            make_installer(tmp, core, events).run(
                "install", app=self._app(),
                options={"app_name": "新名字", "memory_limit": "on",
                         "icon_png": PNG_1PX})
            self.assertEqual(seen, {
                "name": "新名字", "memory": "on", "icon": PNG_1PX})

    def test_seal_and_invalid_options_stop_before_core(self):
        with tempfile.TemporaryDirectory() as tmp:
            for app, options in (
                (self._app(source="seal"), {"app_name": "X"}),
                (self._app(source="seal"), {"icon_png": PNG_1PX}),
                (self._app(source="seal"), {"memory_limit": "off"}),
                (self._app(), {"app_name": "x" * 61}),
                (self._app(), {"memory_limit": "bad"}),
                (self._app(), {"icon_png": b"junk"}),
            ):
                core, events = FakeCore(), []
                with self.assertRaises(ConfigError, msg=str(options)):
                    make_installer(tmp, core, events).run(
                        "install", app=app, options=options)
                self.assertEqual(core.calls, [])

    def test_refresh_uses_stored_custom_not_options(self):
        with tempfile.TemporaryDirectory() as tmp:
            icon_path = Path(tmp) / "icon.png"
            icon_path.write_bytes(PNG_1PX)
            seen = {}

            class Core(FakeCore):
                def sign(self, ctx):
                    seen["name"] = ctx.custom_app_name
                    seen["memory"] = ctx.memory_limit
                    seen["icon"] = ctx.icon_png
                    super().sign(ctx)

            core, events = Core(), []
            app = self._app(
                custom_name="已装名字", memory_limit_mode="on",
                icon_path=str(icon_path))
            make_installer(tmp, core, events).run(
                "refresh", app=app,
                options={"app_name": "不该生效", "memory_limit": "off"})
            self.assertEqual(seen, {
                "name": "已装名字", "memory": "on", "icon": PNG_1PX})


class WebInstallOptionsTest(unittest.TestCase):
    def _setup(self, tmp):
        service = service_with_probe(tmp)
        ipa = make_ipa(Path(tmp) / "demo.ipa")
        status, data = service.accept_upload(ipa)
        self.assertEqual(status, 200)
        runs = []

        def runner(mode, callbacks, cancelled, app=None, options=None):
            runs.append((mode, getattr(app, "id", ""), dict(options or {})))
            return SimpleNamespace(
                mode=mode, version="2.3.4", expires=1893456000,
                profile_only=False, app_name="Demo",
                main_id="com.example.demo.TEAM123456", team_id=TEAM,
                cert_serial="01", account_email="a@example.com")

        server = GuideServer(
            runner, "install", log_provider=lambda: [],
            app_service=service)
        return service, server, data["app"]["id"], runs

    def test_install_options_roundtrip_and_persist(self):
        with tempfile.TemporaryDirectory() as tmp:
            service, server, app_id, runs = self._setup(tmp)
            try:
                status, data = server.handle_action({
                    "action": "install_app", "app_id": app_id,
                    "app_name": "我的应用", "memory_limit": "on",
                    "icon_png_base64": base64.b64encode(PNG_1PX).decode(),
                })
                self.assertEqual(status, 200, data)
                server._runner_thread.join(timeout=5)
                self.assertEqual(runs[0][2], {
                    "app_name": "我的应用", "memory_limit": "on",
                    "icon_png": PNG_1PX})
                record = service.registry.get(app_id)
                self.assertEqual(record.custom_name, "我的应用")
                self.assertEqual(record.memory_limit_mode, "on")
                self.assertTrue(service.registry.icon_path(record).exists())
                pending = service.snapshot_extra()["apps"]["pending"]
                demo = next(a for a in pending if a["id"] == app_id)
                self.assertEqual(demo["custom_name"], "我的应用")
                self.assertEqual(demo["memory_limit_mode"], "on")
                self.assertTrue(demo["custom_icon"])
                # 不带选项重装 = 恢复原样，清掉已存自定义
                status, _ = server.handle_action({
                    "action": "install_app", "app_id": app_id})
                self.assertEqual(status, 200)
                server._runner_thread.join(timeout=5)
                record = service.registry.get(app_id)
                self.assertEqual(record.custom_name, "")
                self.assertEqual(record.memory_limit_mode, "auto")
                self.assertEqual(record.icon_file, "")
            finally:
                server.stop()

    def test_install_empty_icon_means_unchanged_not_bad_image(self):
        # 页面旧版没换图标也发 icon_png_base64:""，正常 IPA
        # 不该被报「图标无效：请选择 PNG 图片」。
        with tempfile.TemporaryDirectory() as tmp:
            _service, server, app_id, runs = self._setup(tmp)
            try:
                status, data = server.handle_action({
                    "action": "install_app", "app_id": app_id,
                    "app_name": "", "memory_limit": "auto",
                    "icon_png_base64": ""})
                self.assertEqual(status, 200, data)
                server._runner_thread.join(timeout=5)
                self.assertEqual(runs[0][2], {})
            finally:
                server.stop()

    def test_install_options_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            _service, server, app_id, runs = self._setup(tmp)
            try:
                for payload in (
                    {"app_name": "x" * 61},
                    {"app_name": 123},
                    {"memory_limit": "sometimes"},
                    {"icon_png_base64": "!!!not-base64!!!"},
                    {"icon_png_base64":
                        base64.b64encode(b"junk").decode()},
                    {"icon_png_base64": base64.b64encode(
                        PNG_1PX + b"\0" * (2 * 1024 * 1024)).decode()},
                ):
                    status, _ = server.handle_action(dict(
                        payload, action="install_app", app_id=app_id))
                    self.assertEqual(status, 400, payload)
                self.assertEqual(runs, [])
                # 内置 Seal 已去掉：seal-official 不存在，安装被拒
                for payload in (
                    {"app_name": "X"},
                    {"memory_limit": "on"},
                    {"icon_png_base64":
                        base64.b64encode(PNG_1PX).decode()},
                ):
                    status, data = server.handle_action(dict(
                        payload, action="install_app",
                        app_id="seal-official"))
                    self.assertIn(status, (400, 404, 409), payload)
                self.assertEqual(runs, [])
            finally:
                server.stop()


class TwoFactorQuestionTest(unittest.TestCase):
    def _ask(self, bridge, message, options):
        result = {}
        thread = threading.Thread(
            target=lambda: result.update(
                answer=bridge._ask_code(message, options)),
            daemon=True)
        thread.start()
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            question = bridge.snapshot()["question"]
            if question:
                return thread, result, question
            time.sleep(0.01)
        self.fail("question never appeared")

    def test_code_question_structured(self):
        bridge = GuideBridge()
        thread, result, question = self._ask(
            bridge,
            "Enter the code Apple texted to +86 ••• ••• 1234.",
            [("text:1", "Text +86 ••• ••• 1234"),
             ("call:1", "Call +86 ••• ••• 1234"),
             ("devices", "Send it to my Apple devices"),
             ("again", "Send the code again")])
        self.assertEqual(question["kind"], "code")
        self.assertEqual(question["tail"], "1234")
        self.assertEqual(
            [(o["action"], o["tail"]) for o in question["options"]],
            [("sms", "1234"), ("call", "1234"),
             ("devices", ""), ("resend", "")])
        self.assertIn("短信发到", question["options"][0]["label"])
        self.assertTrue(bridge.answer(question["id"], {"index": 0}))
        thread.join(timeout=5)
        self.assertEqual(result["answer"], "text:1")

    def test_wrong_code_hint_translated(self):
        bridge = GuideBridge()
        thread, result, question = self._ask(
            bridge,
            "That code was wrong. Try again. "
            "Enter the code Apple texted to +86 ••• ••• 1234.",
            [("again", "Send the code again")])
        self.assertIn("验证码不对，请重新输入。", question["message"])
        self.assertNotIn("That code was wrong", question["message"])
        self.assertEqual(question["tail"], "1234")
        self.assertTrue(bridge.answer(question["id"], {"value": "123456"}))
        thread.join(timeout=5)
        self.assertEqual(result["answer"], "123456")

    def test_devices_code_has_no_tail_and_choice_stays_strings(self):
        bridge = GuideBridge()
        thread, result, question = self._ask(
            bridge,
            "Enter the code Apple sent to your Apple devices.",
            [("again", "Send the code again")])
        self.assertEqual(question["tail"], "")
        self.assertTrue(bridge.answer(question["id"], {"value": "654321"}))
        thread.join(timeout=5)
        self.assertEqual(result["answer"], "654321")

        result = {}
        thread = threading.Thread(
            target=lambda: result.update(answer=bridge._ask_choice(
                "选择 Team", "用哪个？", ["甲", "乙"])), daemon=True)
        thread.start()
        deadline = time.monotonic() + 5
        question = None
        while time.monotonic() < deadline:
            question = bridge.snapshot()["question"]
            if question:
                break
            time.sleep(0.01)
        self.assertEqual(question["options"], ["甲", "乙"])
        self.assertEqual(question["tail"], "")
        self.assertTrue(bridge.answer(question["id"], {"index": 1}))
        thread.join(timeout=5)
        self.assertEqual(result["answer"], "乙")


if __name__ == "__main__":
    unittest.main()

"""应用登记表、上传 IPA 解析/接口、任意应用编排测试。"""

from __future__ import annotations

import http.client
import json
import plistlib
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit

from seal_installer.apps import AppError, AppRegistry, inspect_upload
from seal_installer.identity import mapped_bundle_id, mapped_extension_id
from seal_installer.orchestration import (
    Callbacks,
    Installer,
    InstallerConfig,
)
from seal_installer.seal_package import (
    BundleInfo,
    bundle_entitlements,
    inspect_any_ipa,
    mapped_ids,
)
from seal_installer.web import AppService, GuideServer

PNG_1PX = bytes.fromhex(
    "89504e470d0a1a0a0000000d4948445200000001000000010806000000"
    "1f15c4890000000a49444154789c6360000000020001e221bc33000000"
    "0049454e44ae426082"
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
        return True

    def names(self):
        return list(self.entries)

    def lock(self):
        pass


def make_ipa(path: Path, bundle_id="com.example.demo", name="Demo",
             version="2.3.4", with_icon=True, with_extension=True):
    info = {
        "CFBundleIdentifier": bundle_id,
        "CFBundleDisplayName": name,
        "CFBundleName": name,
        "CFBundleShortVersionString": version,
        "CFBundleVersion": "42",
        "CFBundleExecutable": "Demo",
        "CFBundleIcons": {
            "CFBundlePrimaryIcon": {"CFBundleIconFiles": ["AppIcon60x60"]}
        },
    }
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("Payload/Demo.app/Info.plist", plistlib.dumps(info))
        z.writestr("Payload/Demo.app/Demo", b"\xcf\xfa\xed\xfe" + b"\0" * 64)
        if with_icon:
            z.writestr("Payload/Demo.app/AppIcon60x60@2x.png", PNG_1PX)
        if with_extension:
            ext_info = {
                "CFBundleIdentifier": bundle_id + ".Widget",
                "CFBundleName": "Widget",
                "CFBundleShortVersionString": version,
                "CFBundleVersion": "42",
                "CFBundleExecutable": "Widget",
            }
            z.writestr(
                "Payload/Demo.app/PlugIns/Widget.appex/Info.plist",
                plistlib.dumps(ext_info),
            )
            z.writestr(
                "Payload/Demo.app/PlugIns/Widget.appex/Widget",
                b"\xcf\xfa\xed\xfe" + b"\0" * 64,
            )
    return path


class RegistryTest(unittest.TestCase):
    def test_seal_official_default_and_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            registry = AppRegistry(Path(tmp))
            # 内置 Seal 入口：清单同步创建待安装官方包
            self.assertIsNotNone(
                registry.ensure_seal_official(version="1.1.6", size=100))
            snap = registry.snapshot()
            self.assertEqual(len(snap["pending"]), 1)
            self.assertEqual(snap["installed"], [])
            # 已装 Seal 记录保留在已安装可续签，不回待安装
            record = registry.ensure_seal_official(
                version="1.1.6", size=100, installed_at=int(time.time()),
                expires=int(time.time()) + 6 * 86400,
                signed_id="com.mjorb.seal.ABC1234567", team_id="ABC1234567")
            snap = registry.snapshot()
            self.assertEqual(len(snap["pending"]), 0)
            self.assertEqual(len(snap["installed"]), 1)
            # 持久化
            again = AppRegistry(Path(tmp))
            self.assertEqual(again.snapshot()["installed"][0]["name"], "Seal")

    def test_upload_register_replace_and_delete(self):
        with tempfile.TemporaryDirectory() as tmp:
            registry = AppRegistry(Path(tmp))
            registry.ensure_seal_official()
            src = make_ipa(Path(tmp) / "demo.ipa")
            info = inspect_upload(src)
            self.assertEqual(info.name, "Demo")
            self.assertEqual(info.version, "2.3.4")
            self.assertEqual(info.bundle_id, "com.example.demo")
            self.assertTrue(info.icon.startswith("data:image/png;base64,"))
            temp = Path(tmp) / "up.tmp"
            temp.write_bytes(src.read_bytes())
            record = registry.add_upload(temp, info)
            self.assertTrue(registry.ipa_path(record).exists())
            self.assertEqual(len(registry.snapshot()["pending"]), 2)
            # 同包名再上传覆盖同一条
            temp2 = Path(tmp) / "up2.tmp"
            make_ipa(temp2, version="2.4.0")
            record2 = registry.add_upload(temp2, inspect_upload(temp2))
            self.assertEqual(record2.id, record.id)
            self.assertEqual(record2.version, "2.4.0")
            # 装完 -> 已安装；删已安装只删登记
            registry.mark_installed(record.id, expires=int(time.time()) + 86400,
                                   signed_id="com.example.demo.ABC1234567",
                                   team_id="ABC1234567")
            self.assertEqual(len(registry.snapshot()["installed"]), 1)
            self.assertTrue(registry.delete(record.id, "installed"))
            self.assertEqual(len(registry.snapshot()["installed"]), 0)
            # 删待安装删包
            path = registry.ipa_path(registry.get(record.id))
            self.assertTrue(registry.delete(record.id, "pending"))
            self.assertFalse(path.exists())
            self.assertIsNone(registry.get(record.id))

    def test_inspect_upload_rejects_bad_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.ipa"
            bad.write_bytes(b"not a zip")
            with self.assertRaises(AppError):
                inspect_upload(bad)
            empty = Path(tmp) / "empty.ipa"
            with zipfile.ZipFile(empty, "w") as z:
                z.writestr("readme.txt", "hi")
            with self.assertRaises(AppError):
                inspect_upload(empty)
            traversal = Path(tmp) / "evil.ipa"
            with zipfile.ZipFile(traversal, "w") as z:
                z.writestr("../evil", "x")
            with self.assertRaises(AppError):
                inspect_upload(traversal)


class GenericPackageTest(unittest.TestCase):
    def test_identity_mapping_generic(self):
        self.assertEqual(
            mapped_bundle_id("com.example.demo", "ABC1234567"),
            "com.example.demo.ABC1234567",
        )
        self.assertEqual(
            mapped_extension_id(
                "com.example.demo.Widget",
                "com.example.demo",
                "com.example.demo.ABC1234567",
            ),
            "com.example.demo.ABC1234567.Widget",
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = make_ipa(Path(tmp) / "demo.ipa")
            package = inspect_any_ipa(path)
            ids = mapped_ids(package, "ABC1234567", seal=False)
            self.assertEqual(
                ids[package.main.dir], "com.example.demo.ABC1234567"
            )
            self.assertEqual(
                ids[package.extensions[0].dir],
                "com.example.demo.ABC1234567.Widget",
            )

    def test_generic_entitlements_drop_ungranted(self):
        bundle = BundleInfo(
            dir="Payload/Demo.app", kind="app",
            original_id="com.example.demo", name="Demo", version="1",
            build="1", executable="Demo", info={},
            entitlements={"com.apple.developer.icloud-services": ["CloudKit"]},
        )
        profile = {
            "application-identifier": "ABC1234567.com.example.demo.ABC1234567",
            "com.apple.developer.team-identifier": "ABC1234567",
            "get-task-allow": True,
            "com.apple.security.application-groups": ["group.com.example.demo.ABC1234567"],
        }
        out = bundle_entitlements(
            bundle, team_id="ABC1234567",
            app_id_identifier="com.example.demo.ABC1234567",
            profile_entitlements=profile, seal=False,
        )
        self.assertNotIn("com.apple.developer.icloud-services", out)
        self.assertEqual(
            out["com.apple.security.application-groups"],
            ["group.com.example.demo.ABC1234567"],
        )


class FakeCore:
    def __init__(self):
        self.calls = []

    def _run(self, step, ctx):
        self.calls.append(step)
        if step == "sign":
            ctx.main_id = "com.example.demo.ABC1234567"
            ctx.expires = 1893456000
            ctx.team = SimpleNamespace(id="ABC1234567")
            ctx.cert = SimpleNamespace(serial="01")

    def __getattr__(self, name):
        if name in ("doctor", "pair", "login", "download", "portal",
                    "sign", "install", "handoff", "open"):
            return lambda ctx, step=name: self._run(step, ctx)
        if name == "close":
            return lambda ctx: None
        raise AttributeError(name)


class UploadOrchestrationTest(unittest.TestCase):
    def test_upload_install_skips_handoff_and_manifest_gate(self):
        with tempfile.TemporaryDirectory() as tmp:
            core = FakeCore()
            config = InstallerConfig(state_dir=Path(tmp), offline_doctor=True)
            installer = Installer(
                config, Callbacks(), FakeVault(), core=core
            )
            app = SimpleNamespace(
                id="abc", source="upload", name="Demo",
                signed_id="", team_id="", cert_serial="", expires=0,
                version="2.3.4", ipa_path=str(Path(tmp) / "demo.ipa"),
            )
            result = installer.run("install", app=app)
            self.assertNotIn("handoff", core.calls)
            self.assertNotIn("open", core.calls)
            self.assertEqual(result.app_id, "abc")
            self.assertEqual(result.main_id, "com.example.demo.ABC1234567")


class UploadEndpointTest(unittest.TestCase):
    def test_upload_and_actions_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = InstallerConfig(state_dir=Path(tmp), offline_doctor=True)
            vault = FakeVault()
            service = AppService(config, vault)
            runs = []

            def runner(mode, callbacks, cancelled, app=None):
                runs.append((mode, getattr(app, "id", "")))
                return SimpleNamespace(
                    mode=mode, version="2.3.4", expires=1893456000,
                    profile_only=False, app_name=getattr(app, "name", ""),
                    main_id="com.example.demo.ABC1234567",
                    team_id="ABC1234567", cert_serial="01",
                )

            server = GuideServer(
                runner, "install", log_provider=lambda: [],
                app_service=service,
            ).start()
            try:
                code = urlsplit(server.url).query.split("=", 1)[1]

                def request(method, path, body=None, headers=None):
                    conn = http.client.HTTPConnection(
                        "127.0.0.1", server.port, timeout=10
                    )
                    conn.request(method, path, body=body, headers=headers or {})
                    response = conn.getresponse()
                    data = response.read()
                    conn.close()
                    return response.status, data

                status, data = request(
                    "POST", "/api/bootstrap",
                    body=json.dumps({"code": code}).encode(),
                    headers={
                        "Content-Type": "application/json",
                        "X-Seal-Request": "1",
                    },
                )
                self.assertEqual(status, 200)
                session = json.loads(data)
                auth = {
                    "X-Seal-Request": "1",
                    "X-Seal-Session": session["session"],
                    "X-Seal-CSRF": session["csrf"],
                }
                # 无 CSRF 上传被拒
                ipa = make_ipa(Path(tmp) / "demo.ipa")
                payload = ipa.read_bytes()
                status, _ = request(
                    "POST", "/api/upload", body=payload,
                    headers={"X-Seal-Request": "1",
                             "X-Seal-Session": session["session"]},
                )
                self.assertEqual(status, 403)
                # 正常上传
                status, data = request(
                    "POST", "/api/upload", body=payload,
                    headers={**auth, "Content-Type": "application/octet-stream"},
                )
                self.assertEqual(status, 200, data)
                app = json.loads(data)["app"]
                self.assertEqual(app["name"], "Demo")
                # 状态里有待安装 Seal + Demo，我的页状态真实
                status, data = request(
                    "GET", "/api/state",
                    headers={"X-Seal-Session": session["session"]},
                )
                state = json.loads(data)["state"]
                names = [a["name"] for a in state["apps"]["pending"]]
                self.assertEqual(names, ["Seal", "Demo"])
                self.assertFalse(state["account"]["paired"])
                # 点行安装 -> runner 收到 app，登记变已安装
                status, _ = request(
                    "POST", "/api/action",
                    body=json.dumps(
                        {"action": "install_app", "app_id": app["id"]}
                    ).encode(),
                    headers={**auth, "Content-Type": "application/json"},
                )
                self.assertEqual(status, 200)
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    status, data = request(
                        "GET", "/api/state",
                        headers={"X-Seal-Session": session["session"]},
                    )
                    state = json.loads(data)["state"]
                    if state["phase"] == "done":
                        break
                    time.sleep(0.05)
                self.assertEqual(state["phase"], "done")
                self.assertEqual(runs, [("install", app["id"])])
                installed = state["apps"]["installed"]
                self.assertEqual([a["name"] for a in installed], ["Demo"])
                self.assertEqual(installed[0]["expires"], 1893456000)
                # 删除已安装只删登记
                status, _ = request(
                    "POST", "/api/action",
                    body=json.dumps({
                        "action": "delete_app", "app_id": app["id"],
                        "which": "installed",
                    }).encode(),
                    headers={**auth, "Content-Type": "application/json"},
                )
                self.assertEqual(status, 200)
                self.assertEqual(
                    service.registry.snapshot()["installed"], []
                )
            finally:
                server.stop()


class DrawerSnapshotTest(unittest.TestCase):
    """抽屉字段：已安装带签名身份/序列号，账号带邮箱/私钥真实状态。"""

    def test_installed_snapshot_carries_drawer_fields(self):
        with tempfile.TemporaryDirectory() as tmp:
            registry = AppRegistry(Path(tmp))
            record = registry.ensure_seal_official(
                version="1.1.6", size=100, installed_at=int(time.time()),
                signed_id="com.mjorb.seal.ABC1234567")
            registry.mark_installed(
                record.id, version="1.1.6",
                expires=int(time.time()) + 6 * 86400,
                signed_id="com.mjorb.seal.ABC1234567",
                team_id="ABC1234567", cert_serial="00AB12CD",
            )
            snap = registry.snapshot()
            installed = snap["installed"][0]
            self.assertEqual(installed["signed_id"], "com.mjorb.seal.ABC1234567")
            self.assertEqual(installed["cert_serial"], "00AB12CD")
            self.assertNotIn("team_id", installed)
            # 已装 Seal 不回待安装
            self.assertEqual(snap["pending"], [])

    def test_account_snapshot_email_and_key(self):
        from seal_installer import secret_store

        with tempfile.TemporaryDirectory() as tmp:
            config = SimpleNamespace(state_dir=Path(tmp))
            vault = FakeVault()
            service = AppService(config, vault)
            account = service.snapshot_extra()["account"]
            self.assertEqual(account["email"], "")
            self.assertFalse(account["key_ready"])
            self.assertNotIn("cert_serial", account)
            self.assertEqual(account["accounts"], [])
            secret_store.vault_set_json(
                vault, secret_store.APPLE_SESSION,
                {"email": "user@example.com"},
            )
            vault.set(secret_store.SIGNING_KEY, b"key-bytes")
            account = service.snapshot_extra()["account"]
            self.assertEqual(account["email"], "user@example.com")
            self.assertTrue(account["logged_in"])
            self.assertTrue(account["key_ready"])

    def test_page_drawer_and_animation_markers(self):
        page = (
            Path(__file__).resolve().parent.parent
            / "seal_installer" / "page.html"
        ).read_text(encoding="utf-8")
        for marker in (
            "应用操作", "立即续签", "正在续签", "正在签名",
            "签名账户", "本机私钥", "描述文件", "有效期至",
            "签名并安装成功", "续签完成", "续签成功",
            "暂无待安装应用", "暂无已安装应用",
            "设备配对", "诊断日志", "复制日志", "退出安装器",
            "rgb(246,248,251)", "rgb(9,12,19)",
            "tab-ink", "segments", "spinner", "scrim", "drawer",
            "prefers-reduced-motion",
            # 进度推进只局部更新：骨架建一次，阶段文案淡入淡出
            "buildDrawerSkeleton", "updateSegments", "setStageTitle",
            "drawerBuiltKey", "stage-title.fading",
            'let tab = "installed"',
            # wd 全交互对齐：抽屉拖拽/运行中禁关/560 档
            "attachDrawerDrag", "drawerDismissDisabled",
            "min(560px,92vh)", "interactiveDismissDisabled",
            # 长按菜单 + 系统弹窗仿制删除（无 × 两段确认）
            "attachLongPress", "showContextMenu", "showAlert",
            "移除 IPA？", "删除记录？", "confirmDeleteApp",
            "删除后将从待安装列表中移除",
            "删除后将从已安装列表中移除，不会卸载手机上的应用。",
            # 长按触摸兜底：a-Shell WebView pointercancel 不杀菜单
            'node.addEventListener("touchstart"',
            'event.pointerType === "touch") return;  /* 触摸走 touch 路 */',
            # 导出/错误系统弹窗、失败重试、子页导航方向
            "导出设备配对凭据？", "errorAlert", "无法导出配对文件",
            "无法上传 IPA", "retryButton", "sub-back-enter", "sub-exit",
            "prefers-reduced-motion",
        ):
            self.assertIn(marker, page)
        # 两段确认已全部去掉
        for gone in ("再点一次", "再点删除", "deleteArmed",
                     "drawerDeleteArmed", "exportArmed", "quitArmed"):
            self.assertNotIn(gone, page)
        # 底部栏只有应用/我的，无源页
        self.assertNotIn("nav-sources", page)
        self.assertNotIn(">源<", page)


class InstalledProofTest(unittest.TestCase):
    """还没有安装的不要出现在已安装：无签名身份不算装成功。"""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_seal_pending_only_until_signed(self):
        registry = AppRegistry(self.dir)
        registry.ensure_seal_official(version="1.1.6", size=100)
        snap = registry.snapshot()
        self.assertEqual([a["id"] for a in snap["pending"]],
                         ["seal-official"])
        self.assertEqual(snap["installed"], [])
        # 保险库记录残缺：只有 installed_at 没签名身份，不误登记
        registry.ensure_seal_official(
            version="1.1.6", installed_at=1700000000, expires=1700604800)
        snap = registry.snapshot()
        self.assertEqual(snap["installed"], [])
        self.assertEqual([a["id"] for a in snap["pending"]],
                         ["seal-official"])
        # 真正签名安装成功（带签名身份）才进已安装
        registry.ensure_seal_official(
            version="1.1.6", installed_at=1700000000, expires=1700604800,
            signed_id="com.mjorb.seal.ABC1234567", team_id="ABC1234567")
        snap = registry.snapshot()
        self.assertEqual([a["id"] for a in snap["installed"]], ["seal-official"])

    def test_old_misregistered_record_heals_on_load(self):
        # 旧数据：内置 Seal 记录 installed_at 有、signed_id 空，
        # 加载时清掉假安装痕迹，回到待安装入口。
        (self.dir / "apps.json").write_text(json.dumps({"apps": [{
            "id": "seal-official", "source": "seal", "name": "Seal",
            "version": "1.1.6", "bundle_id": "com.mjorb.seal",
            "installed_at": 1700000000, "expires": 1700604800,
            "installed_version": "1.1.6",
        }]}))
        healed = AppRegistry(self.dir)
        snap = healed.snapshot()
        self.assertEqual(snap["installed"], [])
        self.assertEqual(len(snap["pending"]), 1)

    def test_upload_pending_not_installed_and_refresh_guard(self):
        registry = AppRegistry(self.dir)
        src = make_ipa(self.dir / "demo.ipa")
        temp = self.dir / "up.tmp"
        temp.write_bytes(src.read_bytes())
        record = registry.add_upload(temp, inspect_upload(src))
        snap = registry.snapshot()
        self.assertEqual(snap["installed"], [])
        self.assertEqual(len(snap["pending"]), 1)
        service = object.__new__(AppService)
        service.registry = registry
        self.assertIsNone(service.prepare(record.id, "refresh"))
        registry.mark_installed(
            record.id, signed_id="com.example.demo.ABC1234567",
            team_id="ABC1234567", expires=int(time.time()) + 86400)
        snap = registry.snapshot()
        self.assertEqual([a["id"] for a in snap["installed"]], [record.id])
        self.assertIsNotNone(service.prepare(record.id, "refresh"))

    def test_reconcile_removes_desktop_uninstalled(self):
        registry = AppRegistry(self.dir)
        src = make_ipa(self.dir / "demo.ipa")
        temp = self.dir / "up.tmp"
        temp.write_bytes(src.read_bytes())
        record = registry.add_upload(temp, inspect_upload(src))
        registry.mark_installed(
            record.id, signed_id="com.example.demo.ABC1234567",
            team_id="ABC1234567", expires=int(time.time()) + 86400)
        seal = registry.ensure_seal_official(
            version="1.1.6", installed_at=int(time.time()),
            signed_id="com.mjorb.seal.ABC1234567")
        # 设备完整列表里只有 Seal：Demo 已桌面卸载
        removed = registry.reconcile_installed({"com.mjorb.seal.ABC1234567"})
        self.assertEqual(removed, [record.id])
        snap = registry.snapshot()
        self.assertEqual([a["id"] for a in snap["installed"]], [seal.id])
        # 待安装包保留可重装
        self.assertEqual([a["id"] for a in snap["pending"]], [record.id])
        # Seal 也卸载：记录整条移除
        removed = registry.reconcile_installed(set())
        self.assertEqual(removed, [seal.id])
        self.assertEqual(registry.snapshot()["installed"], [])
        # Seal 卸载后回到待安装入口
        self.assertEqual(
            [a["id"] for a in registry.snapshot()["pending"]],
            [seal.id, record.id])

    def test_reconcile_heals_version_from_device(self):
        # 桌面 Seal 已更新到 1.1.8，旧登记还是安装器装的 1.1.6：
        # 对账以设备实际版本为准修正，且重复同步旧安装记录
        # 不许把版本盖回 1.1.6。
        registry = AppRegistry(self.dir)
        installed_at = int(time.time())
        seal = registry.ensure_seal_official(
            version="1.1.6", installed_at=installed_at,
            signed_id="com.mjorb.seal.ABC1234567")
        self.assertEqual(seal.installed_version, "1.1.6")
        removed = registry.reconcile_installed({
            "com.mjorb.seal.ABC1234567":
                {"version": "1.1.8", "build": "8"}})
        self.assertEqual(removed, [])
        snap = registry.snapshot()
        self.assertEqual(snap["installed"][0]["installed_version"], "1.1.8")
        self.assertEqual(snap["installed"][0]["version"], "1.1.8")
        # 同一次安装的旧记录重复同步：不回退
        registry.ensure_seal_official(
            version="1.1.6", installed_at=installed_at,
            signed_id="com.mjorb.seal.ABC1234567")
        self.assertEqual(
            registry.get(seal.id).installed_version, "1.1.8")
        # 落盘自愈：重开登记仍是设备版本
        self.assertEqual(
            AppRegistry(self.dir).get(seal.id).installed_version, "1.1.8")

    def test_reconcile_async_no_device_no_delete(self):
        import threading as _t
        service = AppService(
            SimpleNamespace(state_dir=self.dir), FakeVault())
        seal = service.registry.ensure_seal_official(
            version="1.1.6", installed_at=int(time.time()),
            signed_id="com.mjorb.seal.ABC1234567")
        # 查不到设备（None / 抛错）不误删
        for probe in (lambda: None,
                      lambda: (_ for _ in ()).throw(OSError("no route"))):
            service.installed_probe = probe
            service._reconcile_at = 0.0
            service.reconcile_installed_async()
            for _ in range(50):
                if not service._reconciling:
                    break
                _t.Event().wait(0.02)
            self.assertIsNotNone(service.registry.get(seal.id))
        # 查到完整列表且 Seal 不在：移除
        service.installed_probe = lambda: {"com.other.app"}
        service._reconcile_at = 0.0
        service.reconcile_installed_async()
        for _ in range(50):
            if not service._reconciling:
                break
            _t.Event().wait(0.02)
        # Seal 卸载后回到待安装入口，不再是已安装
        self.assertEqual(service.registry.snapshot()["installed"], [])
        self.assertEqual(
            [a["id"] for a in service.registry.snapshot()["pending"]],
            [seal.id])

    def test_reconcile_case_insensitive_and_force(self):
        # 设备回的 Bundle ID 大小写与登记不一致：仍修正版本，
        # 不误判桌面卸载；页面首开 force 绕过 20 秒节流。
        import threading as _t
        service = AppService(
            SimpleNamespace(state_dir=self.dir), FakeVault())
        seal = service.registry.ensure_seal_official(
            version="1.1.6", installed_at=int(time.time()),
            signed_id="com.mjorb.seal.ABC1234567")
        service.installed_probe = lambda: {
            "COM.MJORB.SEAL.abc1234567":
                {"version": "1.1.9", "build": "9"}}
        service._reconcile_at = time.monotonic()  # 节流窗口内
        service.reconcile_installed_async()  # 非 force：被节流
        _t.Event().wait(0.05)
        self.assertEqual(
            service.registry.get(seal.id).installed_version, "1.1.6")
        service.reconcile_installed_async(force=True)
        for _ in range(50):
            if not service._reconciling:
                break
            _t.Event().wait(0.02)
        record = service.registry.get(seal.id)
        self.assertIsNotNone(record)
        self.assertEqual(record.installed_version, "1.1.9")
        # 后台对账等端口搜索完成，不许 wait=False 抛 Searching 被吞
        import inspect

        from seal_installer import web as web_mod
        source = inspect.getsource(web_mod.AppService._device_bundle_ids)
        self.assertIn("session_mod.open_session(record)", source)
        self.assertNotIn("endpoint(wait=False)", source)

    def test_portal_app_id_recorded_and_backfilled(self):
        registry = AppRegistry(self.dir)
        src = make_ipa(self.dir / "demo.ipa")
        temp = self.dir / "up.tmp"
        temp.write_bytes(src.read_bytes())
        record = registry.add_upload(temp, inspect_upload(src))
        registry.mark_installed(
            record.id, signed_id="com.example.demo.ABC1234567",
            portal_app_id="APPID12345", team_id="ABC1234567",
            signing_email="a@example.com",
            expires=int(time.time()) + 86400)
        snap = registry.snapshot()
        self.assertEqual(
            snap["installed"][0]["portal_app_id"], "APPID12345")
        # 旧记录无 App ID：门户列表补记真实值（大小写不敏感）
        registry.mark_installed(
            record.id, signed_id="com.example.demo.ABC1234567",
            expires=int(time.time()) + 86400)
        record.portal_app_id = ""
        registry.update_portal_app_ids(
            "a@example.com",
            {"COM.EXAMPLE.DEMO.abc1234567": "APPID99999"})
        self.assertEqual(
            registry.get(record.id).portal_app_id, "APPID99999")
        # 别的账号不补
        registry.update_portal_app_ids(
            "b@example.com",
            {"com.example.demo.ABC1234567": "WRONG00000"})
        self.assertEqual(
            registry.get(record.id).portal_app_id, "APPID99999")
        # 门户 App ID 的时间不能作为桌面续签成功的依据。
        before = record.expires
        real_expires = int(time.time()) + 6 * 86400
        registry.update_portal_app_ids(
            "a@example.com", {"com.example.demo.ABC1234567": "NEWID"},
            {"com.example.demo.ABC1234567": real_expires})
        self.assertEqual(registry.get(record.id).portal_app_id, "NEWID")
        self.assertEqual(AppRegistry(self.dir).get(record.id).expires, before)

    def test_seal_sync_ignores_portal_expiry(self):
        # 后台同步只能沿用已安装包的到期时间。
        registry = AppRegistry(self.dir)
        installed_at = int(time.time())
        seal = registry.ensure_seal_official(
            version="1.1.6", installed_at=installed_at,
            signed_id="com.mjorb.seal.OLDTEAM123",
            expires=installed_at + 86400)
        registry.update_portal_app_ids(
            "", {}, {"com.mjorb.seal.OLDTEAM123": installed_at + 6 * 86400})
        registry.ensure_seal_official(
            version="1.1.6", installed_at=installed_at,
            signed_id="com.mjorb.seal.OLDTEAM123",
            expires=installed_at + 86400)
        self.assertEqual(
            registry.get(seal.id).expires, installed_at + 86400)


class DeleteAppTest(unittest.TestCase):
    """移除 IPA：运行中只拦正在跑的那个；Seal 删除不复活。"""

    def test_delete_other_app_while_running(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = SimpleNamespace(state_dir=Path(tmp))
            service = AppService(config, FakeVault())
            src = make_ipa(Path(tmp) / "demo.ipa")
            status, data = service.accept_upload(src)
            self.assertEqual(status, 200)
            app_id = data["app"]["id"]
            server = GuideServer(
                lambda *a, **k: None, "install",
                log_provider=lambda: [], app_service=service)
            # 别的任务在跑：待安装照常移除
            self.assertTrue(server.bridge.begin("install", "other-app"))
            status, _ = server.handle_action({
                "action": "delete_app", "app_id": app_id,
                "which": "pending"})
            self.assertEqual(status, 200)
            self.assertEqual(
                [a["id"] for a in service.registry.snapshot()["pending"]],
                ["seal-official"])
            # 正在跑的那个不许删
            src2 = make_ipa(Path(tmp) / "demo2.ipa")
            status, data = service.accept_upload(src2)
            self.assertEqual(status, 200)
            app_id2 = data["app"]["id"]
            server.bridge.running_app_id = app_id2
            status, data = server.handle_action({
                "action": "delete_app", "app_id": app_id2,
                "which": "pending"})
            self.assertEqual(status, 409)
            self.assertEqual(
                len(service.registry.snapshot()["pending"]), 2)

    def test_deleted_installed_seal_not_resurrected(self):
        with tempfile.TemporaryDirectory() as tmp:
            registry = AppRegistry(Path(tmp))
            installed_at = int(time.time()) - 3600
            record = registry.ensure_seal_official(
                version="1.1.9", installed_at=installed_at,
                signed_id="com.mjorb.seal.ABC1234567")
            self.assertIsNotNone(record)
            self.assertTrue(registry.delete(record.id, "installed"))
            self.assertEqual(registry.snapshot()["installed"], [])
            # 下次启动保险库旧记录同步：不复活
            reopened = AppRegistry(Path(tmp))
            reopened.ensure_seal_official(
                version="1.1.9", installed_at=installed_at,
                signed_id="com.mjorb.seal.ABC1234567")
            self.assertEqual(reopened.snapshot()["installed"], [])
            # 更新的真安装重新登记
            newer = reopened.ensure_seal_official(
                version="1.2.0", installed_at=installed_at + 7200,
                signed_id="com.mjorb.seal.ABC1234567")
            self.assertIsNotNone(newer)
            self.assertEqual(
                len(reopened.snapshot()["installed"]), 1)


class ImportIpaRegressionTest(unittest.TestCase):
    """导入不了 IPA 回归：脚本中断/会话失效/校验过严/落盘异常。"""

    def test_pip_element_before_script_so_upload_binding_runs(self):
        # 0.1.60 把 pip-fixed 移到 </script> 之后：脚本执行到
        # $("pip-video").addEventListener 时元素还没解析、返回
        # null 抛错，整段脚本中断，upload change 监听从未挂上，
        # 选完文件毫无反应。元素必须在脚本之前，且绑定要防空。
        page = (Path(__file__).resolve().parent.parent
                / "seal_installer" / "page.html").read_text()
        self.assertLess(page.index('class="pip-fixed"'),
                        page.index("<script"))
        self.assertIn('const pipVideoEl = $("pip-video");', page)
        self.assertIn("if (pipVideoEl) {", page)
        # 上传走 api() 会话自动恢复，401 不成死路；成功强制刷新列表
        self.assertIn('api("/api/upload"', page)
        self.assertIn("await poll(true);", page)

    def test_inspect_upload_accepts_real_world_packages(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Bundle ID 带下划线（重打包包常见）也要放行
            src = make_ipa(Path(tmp) / "u.ipa",
                           bundle_id="com.example.my_app")
            self.assertEqual(inspect_upload(src).bundle_id,
                             "com.example.my_app")
            # Windows 重打包的反斜杠路径 + ./ 前缀
            info = {
                "CFBundleIdentifier": "com.example.win",
                "CFBundleDisplayName": "Win",
                "CFBundleExecutable": "Win",
                "CFBundleShortVersionString": "1.0",
            }
            win = Path(tmp) / "win.ipa"
            with zipfile.ZipFile(win, "w") as z:
                z.writestr(".\\Payload\\Win.app\\Info.plist",
                           plistlib.dumps(info))
                z.writestr(".\\Payload\\Win.app\\Win", b"\xcf\xfa\xed\xfe")
            self.assertEqual(inspect_upload(win).name, "Win")
            # 同一主 Info.plist 重复条目不误判多个主应用
            dup = Path(tmp) / "dup.ipa"
            base = make_ipa(Path(tmp) / "base.ipa")
            with zipfile.ZipFile(base) as zin, \
                    zipfile.ZipFile(dup, "w") as zout:
                for item in zin.infolist():
                    zout.writestr(item.filename, zin.read(item.filename))
                zout.writestr("Payload/Demo.app/Info.plist",
                              zin.read("Payload/Demo.app/Info.plist"))
            self.assertEqual(inspect_upload(dup).name, "Demo")

    def test_icon_failure_never_blocks_import(self):
        import seal_installer.apps as apps_mod
        with tempfile.TemporaryDirectory() as tmp:
            src = make_ipa(Path(tmp) / "demo.ipa")
            original = apps_mod._extract_icon
            apps_mod._extract_icon = (
                lambda *a: (_ for _ in ()).throw(RuntimeError("boom")))
            try:
                info = inspect_upload(src)
            finally:
                apps_mod._extract_icon = original
            self.assertEqual(info.name, "Demo")
            self.assertEqual(info.icon, "")

    def test_accept_upload_disk_failure_is_clear_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = SimpleNamespace(state_dir=Path(tmp))
            service = AppService(config, FakeVault())
            src = make_ipa(Path(tmp) / "demo.ipa")
            temp = Path(tmp) / "up.tmp"
            temp.write_bytes(src.read_bytes())

            def boom(*a, **k):
                raise OSError(28, "No space left on device")

            service.registry.add_upload = boom
            status, data = service.accept_upload(temp)
            self.assertEqual(status, 500)
            self.assertIn("空间", data["error"])
            self.assertFalse(temp.exists())


if __name__ == "__main__":
    unittest.main()

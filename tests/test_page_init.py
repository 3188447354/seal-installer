"""页面脚本初始化回归：0.1.17 顶层 `app.memory_limit_mode` 未定义，
整页脚本抛错、全部点击失效、计数 0。用 node + DOM stub 真跑
page.html 脚本，模拟 MJ 旧数据形态快照，验证初始化、渲染与点击。
node 不存在时跳过（本地/CI 有 node 时必跑）。"""
import json
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

HARNESS = r"""
const fs = require("fs");
const html = fs.readFileSync(process.argv[2], "utf8");
const js = html.match(/<script[^>]*>([\s\S]*?)<\/script>/)[1];
const snapshot = JSON.parse(fs.readFileSync(process.argv[3], "utf8"));

function makeEl(tag) {
  const el = {
    tagName: (tag || "div").toUpperCase(), children: [],
    style: {setProperty(k, v) { this[k] = v; }},
    dataset: {}, listeners: {}, value: "", textContent: "",
    className: "", disabled: false, offsetWidth: 100, files: [],
    _classes: new Set(),
    appendChild(c) {
      const at = this.children.indexOf(c);
      if (at >= 0) this.children.splice(at, 1);
      this.children.push(c); return c;
    },
    insertBefore(c, ref) {
      const at = this.children.indexOf(c);
      if (at >= 0) this.children.splice(at, 1);
      const refAt = ref ? this.children.indexOf(ref) : -1;
      if (refAt >= 0) this.children.splice(refAt, 0, c);
      else this.children.push(c);
      return c;
    },
    removeChild(c) {
      const at = this.children.indexOf(c);
      if (at < 0) throw new Error("not a child");
      this.children.splice(at, 1); return c;
    },
    replaceChildren(...cs) { this.children = cs; },
    addEventListener(name, fn) {
      (this.listeners[name] = this.listeners[name] || []).push(fn);
    },
    setAttribute() {}, getAttribute() { return null; },
    querySelector(sel) {
      if (!this._qs) this._qs = {};
      return this._qs[sel] || (this._qs[sel] = makeEl());
    },
    getBoundingClientRect() {
      return {width: 100, height: 50, left: 0, bottom: 50, top: 0};
    },
    focus() {}, click() { this.clicked = true; this.fire("click", {}); },
    scrollIntoView() {}, remove() {},
    fire(name, event) {
      (this.listeners[name] || []).forEach((fn) => fn(event || {}));
    },
  };
  el.classList = {
    add: (...cs) => cs.forEach((c) => el._classes.add(c)),
    remove: (...cs) => cs.forEach((c) => el._classes.delete(c)),
    toggle: (c, force) => {
      if (force === undefined) force = !el._classes.has(c);
      force ? el._classes.add(c) : el._classes.delete(c);
      return force;
    },
    contains: (c) => el._classes.has(c),
  };
  return el;
}
const byId = {};
global.document = {
  getElementById: (id) => {
    if (!byId[id]) {
      byId[id] = makeEl();
      // 模拟 HTML 初始 hidden：非应用页默认隐藏
      if (id.startsWith("view-") && id !== "view-apps") {
        byId[id]._classes.add("hidden");
      }
    }
    return byId[id];
  },
  createElement: (tag) => makeEl(tag),
  createTextNode: (t) => ({textContent: t}),
  body: makeEl("body"), documentElement: makeEl("html"),
  hidden: false,
  addEventListener() {},
  querySelector() { return makeEl(); },
};
const storeStub = () => {
  const m = {};
  return {getItem: (k) => (k in m ? m[k] : null),
          setItem: (k, v) => { m[k] = String(v); },
          removeItem: (k) => { delete m[k]; }, _m: m};
};
global.window = {
  addEventListener() {}, scrollTo() {}, scrollBy() {}, scrollY: 0,
  localStorage: storeStub(), sessionStorage: storeStub(),
  innerWidth: 430, innerHeight: 932,
  visualViewport: {width: 430, height: 932, offsetTop: 0,
                   addEventListener() {}},
  getSelection: () => ({removeAllRanges() {}, addRange() {}}),
};
global.location = {search: "?code=test", hash: "",
                   href: "http://127.0.0.1:9/?code=test"};
global.history = {replaceState(a, b, url) {
  global.__replacedUrl = String(url);
}};
global.navigator = {};
global.setInterval = () => 0;
let stateCalls = 0;
global.__stateCalls = () => stateCalls;
if (snapshot.__oldSession) {
  window.sessionStorage.setItem("seal-session",
    JSON.stringify({session: "old-token", csrf: "old-csrf"}));
}
global.fetch = async (path) => {
  if (path.includes("/api/state")) {
    stateCalls += 1;
    if (snapshot.__scenario === "401-recover" && stateCalls === 1) {
      return {status: 401,
              json: async () => ({error: "会话已断开"})};
    }
  }
  return {
    status: 200,
    json: async () => path.includes("bootstrap")
      ? {session: "new-token", csrf: "new-csrf"}
      : path.includes("log") ? {lines: []} : {state: snapshot},
  };
};

eval(js);

(async () => {
  await new Promise((r) => setTimeout(r, 30));
  const out = {
    countPending: String(byId["count-pending"].textContent),
    countInstalled: String(byId["count-installed"].textContent),
    listRows: byId["list-installed"].children.length,
    listTitle: byId["tab-installed"].className,
  };
  out.stateCalls = global.__stateCalls();
  out.sysAlertOpen = document.getElementById("sys-alert")._classes.has("open");
  out.unlockOpen = document.getElementById("unlock-alert")._classes.has("open");
  out.savedSession = window.sessionStorage.getItem("seal-session") || "";
  out.initialMeShown =
    !document.getElementById("view-me")._classes.has("hidden");
  out.initialPendingSel = byId["tab-pending"].className;
  out.initialInstalledSel = byId["tab-installed"].className;
  const installedRow = byId["list-installed"].children[0];
  byId["tab-pending"].fire("click", {});
  out.titleAfterTab = byId["tab-pending"].className;
  out.rowsAfterTab = byId["list-pending"].children.length;
  out.rowReused = byId["list-installed"].children[0] === installedRow;
  out.bodyLocked = document.body._classes.has("overlay-locked");
  out.savedUi = window.localStorage.getItem("seal-ui") || "";
  out.replacedUrl = global.__replacedUrl || "";
  byId["nav-me"].fire("click", {});
  out.savedUiAfterMe = window.localStorage.getItem("seal-ui") || "";
  out.meShown = !byId["view-me"]._classes.has("hidden");
  out.appsHidden = byId["view-apps"]._classes.has("hidden");
  byId["nav-apps"].fire("click", {});
  byId["log-row"].fire("click", {});
  out.logDrawerOpen = byId["log-drawer"]._classes.has("open");
  out.copyLogBound =
    (byId["copy-log-button"].listeners.click || []).length > 0;
  out.clearLogBound =
    (byId["clear-log-button"].listeners.click || []).length > 0;
  byId["log-close-button"].fire("click", {});
  out.logDrawerClosed = !byId["log-drawer"]._classes.has("open");
  out.uploadChangeBound =
    (byId["upload-input"].listeners.change || []).length > 0;
  const texts = [];
  (function walk(node) {
    if (!node) return;
    if (node.textContent) texts.push(String(node.textContent));
    (node.children || []).forEach(walk);
  })(byId["cert-stack"]);
  out.certText = texts.join("|");
  const rowTexts = [];
  (function walkRow(node) {
    if (!node) return;
    if (node.textContent) rowTexts.push(String(node.textContent));
    (node.children || []).forEach(walkRow);
  })(byId["list-installed"]);
  out.installedRowText = rowTexts.join("|");
  console.log(JSON.stringify(out));
})().catch((e) => { console.error("HARNESS FAIL", e); process.exit(1); });
"""

# MJ 旧数据形态：无 accounts/cert/device 新字段，应用无新字段
OLD_SNAPSHOT = {
    "phase": "idle", "mode": "install", "steps": [], "messages": [],
    "pairing": None, "question": None, "error": None, "result": None,
    "can_cancel": False, "running_app_id": "",
    "account": {"paired": True, "logged_in": True, "cert_ready": True,
                "email": "mjorb@foxmail.com", "pairing_route": "broadcast"},
    "apps": {
        "pending": [
            {"id": "seal", "name": "Seal", "version": "1.1.6",
             "bundle_id": "com.mjorb.seal", "size": 28489210,
             "source": "seal", "imported_at": 1765900000},
            {"id": "guoguo", "name": "Guoguo", "version": "1.0.0",
             "bundle_id": "com.example.dongmangongheguo",
             "size": 37200000, "source": "upload",
             "imported_at": 1765900000},
        ],
        "installed": [
            {"id": "seal", "name": "Seal", "version": "1.1.6",
             "installed_version": "1.1.6", "bundle_id": "com.mjorb.seal",
             "signed_id": "com.mjorb.seal.CT8QZ7352B",
             "expires": 1999999999, "source": "seal"},
        ],
    },
}

# 字段形态全坏的快照：分区兜底后点击仍须可用
BROKEN_SNAPSHOT = {
    "phase": "idle", "mode": "install", "steps": "bad", "messages": "bad",
    "pairing": None, "question": None, "error": None, "result": None,
    "account": {"paired": True, "accounts": "bad"},
    "apps": {}, "device": "bad",
}


@unittest.skipUnless(shutil.which("node"), "需要 node")
class PageInitTest(unittest.TestCase):
    def run_page(self, snapshot):
        with tempfile.TemporaryDirectory() as tmp:
            harness = Path(tmp) / "harness.js"
            snap = Path(tmp) / "snapshot.json"
            harness.write_text(HARNESS)
            snap.write_text(json.dumps(snapshot))
            proc = subprocess.run(
                ["node", str(harness),
                 str(ROOT / "seal_installer" / "page.html"), str(snap)],
                capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode, 0,
                         proc.stdout + proc.stderr)
        return json.loads(proc.stdout.strip().splitlines()[-1])

    def test_init_renders_and_clicks_with_old_snapshot(self):
        out = self.run_page(OLD_SNAPSHOT)
        self.assertEqual(out["countPending"], "2")
        self.assertEqual(out["countInstalled"], "1")
        self.assertEqual(out["listTitle"], "sel")
        self.assertEqual(out["listRows"], 1)
        self.assertEqual(out["titleAfterTab"], "sel")
        self.assertEqual(out["rowsAfterTab"], 2)
        self.assertTrue(out["rowReused"])
        self.assertFalse(out["bodyLocked"])
        self.assertTrue(out["meShown"])
        self.assertTrue(out["appsHidden"])
        self.assertTrue(out["uploadChangeBound"])
        self.assertTrue(out["logDrawerOpen"])
        self.assertTrue(out["copyLogBound"])
        self.assertTrue(out["clearLogBound"])
        self.assertTrue(out["logDrawerClosed"])
        # 账号详情按客户端已签名 App 页：名额卡+应用名/App ID/
        # Bundle ID/有效期至
        self.assertIn("App ID 名额", out["certText"])
        self.assertIn("Apple 未提供", out["certText"])
        self.assertIn("免费自签每台设备限装 3 个应用", out["certText"])
        self.assertIn("Seal", out["certText"])
        self.assertIn("App ID", out["certText"])
        self.assertIn("Bundle ID", out["certText"])
        self.assertIn("com.mjorb.seal.CT8QZ7352B", out["certText"])
        self.assertIn("有效期至", out["certText"])
        self.assertNotIn("暂无签名应用", out["certText"])

    def test_subdrawer_fixed_page_and_adaptation_markers(self):
        page = (ROOT / "seal_installer" / "page.html").read_text(
            encoding="utf-8")
        for marker in (
            # 二级抽屉：六类参数全部二级层
            "subdrawer", "sub-scrim", "openSubDrawer", "closeSubDrawer",
            "openNameSubDrawer", "openBundleSubDrawer",
            "openMemorySubDrawer", "openListSubDrawer",
            "openIconSubDrawer", "pickSignAccount",
            # 页面固定
            "overlay-locked", "lockPage", "unlockPage", "overlayLocks",
            # 防跳动：原地更新 + transform/opacity
            "buildAppRow", "dataset.rowKey", "scaleX(",
            "reserve-hidden",
            # 抽屉完整/定档/配对一屏
            'data-tier="pair"', "pair-fit", "--drawer-h",
            "--subdrawer-h",
            # 全面适配
            "visualViewport", "--stable-height", "--keyboard-inset",
            "orientation:landscape", "max-height:560px",
            "prefers-color-scheme:dark", "safe-area-inset",
            # 图标居中 + 页签对齐
            "plus-icon", "chev-icon", "tab-label",
            "font-variant-numeric:tabular-nums", "width:2ch",
            "align-items:baseline",
            # 长按菜单贴行定位 + 液态玻璃 + 松手不关
            "ctx-anchor", "--glass-menu", "menu.offsetWidth",
            # 二级抽屉不变形：标题统一、高度随内容
            ".subdrawer h2.drawer-title", "height:auto;",
            # 键盘态：底栏隐藏、聚焦无蓝框
            "body.keyboard-open .tabbar-wrap", "caret-color:var(--accent)",
            # 键盘根治：overlays-content + stable 高度只增不缩
            "interactive-widget=overlays-content", "stableHeightPx",
            "stableHeightPx - visualHeight",
            # 页面/页签保持：URL+session/local+服务端 ui-state，
            # 切后台 keepalive 补发，回来停在原页面原页签
            "seal-ui", "ui_tab", "ui_view", "set_ui", "uiTouched",
            "persistUi(true)", "pagehide", "pageshow",
            "history.replaceState", "keepalive: !!keepalive",
            # 账号详情页标题 App 签名
            'view === "cert" ? "App 签名"',
            # 下拉刷新是应用列表唯一刷新入口
            "应用列表刷新只走下拉刷新", "refresh_list",
            # App 签名页真查 Apple 服务器记录并合并显示
            "refresh_portal_apps", "portal_apps", "portalOnly",
            "刷新失败，当前为上次结果。轻点重试",
            "同步失败", "重新同步", "暂无签名应用",
            "这个 Apple ID 还没有签名过任何应用。",
            "skel-bar", "cert-fail-card", "refreshCertPortal",
            "nav-refresh-spin", "Apple 未提供",
            # 签名证书页与账号详情分开（wd 两页）：证书页管证书
            # 本身，p12 导入导出在证书页不在 App 签名页
            "view-signcert", "renderSignCert", "签名证书",
            "账号下的其他证书", "本机已安装 App", "本机私钥",
            "当前没有本机可用证书", "首次签名时将自动创建。",
            "请先添加并验证 Apple ID", "未选择 Apple ID",
            "p12 私钥证书", "导入证书", "导出证书",
            "import_certificate", "export_certificate",
            "cert-p12-input", "保存到文件 App",
            # p12 说明：每处一句话
            "p12：证书+私钥打包的文件。",
            "导入：和 Seal 共用同一张证书，不抢证书。",
            "导出：备份，或给 Seal 用。",
            "密码：导出时设的，不是 Apple ID 密码；没设留空。",
            "导错不影响原证书。", "别发给别人。",
            "之后用这张证书签名，不抢证书。", "含私钥，别发给别人。",
            # 我的页不叠加边距缩窄，与应用页同 20 边距全宽
            "--pad-x:20px;",
            "#view-me { padding-left:0; padding-right:0; }",
            # 全部弹窗统一液态玻璃原生 alert
            "--glass-alert", "sys-alert-btns.stacked",
            # wd 全面对齐：主题色/抽屉弹簧/进度环双弧/五格/配对呼吸
            "#1677ff", "--wd-spring", "spin-rev 1.7s",
            "animation:spin 1.1s", "hero-pulse", "segment.flash",
            ".segment.current > div { animation:none; }",
            "font-size:34px; font-weight:600; letter-spacing:2px",
            # 钥匙串自动填充
            'autocomplete="username"', 'autocomplete="current-password"',
            'name="username"', 'name="password"', 'id="login-form"',
            # 登录/双重认证：页内流程不弹抽屉盖验证码、错误内联、
            # 取消真取消、提交失败按钮恢复、验证码格当前格高亮
            'id="login-error"', "renderLoginState", "loginSubmitting",
            "set_login_draft", "get_login_draft", "clear_login_draft",
            "syncLoginDraft(true)", "restoreLoginDraft()",
            '!(state.mode === "login" && view === "addaccount")',
            "验证码不对，请重新输入。", "vh-error", "code-box.active",
            "回答没送达，请再试一次。", 'action({action: "cancel"})',
            # 账号点行进详情、不点选切换；选择只在签名抽屉
            "certAccountEmail", "certReturnView",
            # 账号详情已签名 App 复刻：名额卡、应用名/App ID/
            # Bundle ID/有效期至、扩展单独项、空状态
            "App ID 名额", "个可签",
            "免费自签每台设备限装 3 个应用，每个账号 7 天限签名 10 个 App ID",
            "暂无签名应用", "cert-apps-empty", "signed-apps-card",
            "String(a.signing_email).toLowerCase() === ownerEmail",
            'signedField("有效期至",',
            'displayName + " · 扩展"',
            "pickSignAccount",
            # 应用行高透气 92（上下间距20）、图标无黑边
            ".app-row { min-height:calc(92 * var(--u)); }",
            ".app-row { padding:calc(20 * var(--u)) 8px; }",
            "img.app-icon { background:transparent; }",
            # 卡片贴合行内容：无 min-height 撑高、无上下 padding 空白
            ".list { min-height:0; }",
            "border-radius:20px; padding:0 16px; overflow:hidden; }",
            # 报错系统弹窗/成功 toast，无悬浮卡片压列表，文案去重
            "outcomeShownSig", "errorAlert(title, parts.join",
            "parts.some((part) => part.includes(value)", "errorParts(state.error",
            # 账号详情应用行：应用名/App ID/Bundle ID/有效期，
            # 应用名单行省略不拉长
            'teamId + "." + item.appBundle',
            'signedField("Bundle ID",',
            ".signed-app .ca-name { font-size:12px; font-weight:600;",
            ".app-name-text { overflow:hidden; text-overflow:ellipsis;",
            # 键盘根治二期：文档不滚动、main 独立滚动
            "html, body { height:var(--stable-height); overflow:hidden;",
            "overflow-y:auto; overflow-x:hidden;",
            "pageScroller", "setPageScrollTop",
            # 键盘不挤压：抽屉只平移不缩高、弹窗锚 stable 平移
            "body.keyboard-open .subdrawer.keyboard-aware.open",
            "body.keyboard-open .drawer.has-input.open",
            "body.keyboard-open #unlock-alert.open",
            "top:calc(var(--stable-height) / 2)",
            'field.closest(".sys-alert")',
            'drawer.querySelector(".drawer-scroll")', 
            # 诊断日志抽屉带复制/关闭
            'id="log-drawer"', 'id="log-scrim"',
            'id="copy-log-button"', 'id="clear-log-button"',
            'id="log-close-button"', "清空诊断日志？",
            'action: "clear_log", confirmed: true',
            "setLogDrawerOpen",
        ):
            self.assertIn(marker, page)
        # 动画不改布局：无 width 过渡、无 fill.style.width
        self.assertNotIn("transition:width", page)
        self.assertNotIn("fill.style.width", page)
        # 键盘不居中滚动挤页面
        self.assertNotIn('scrollIntoView({block: "center"', page)
        self.assertNotIn("interactive-widget=resizes-content", page)
        # 键盘不许滚文档：无 window.scrollBy/scrollTo 挤页面
        self.assertNotIn("window.scrollBy", page)
        self.assertNotIn("window.scrollTo", page)
        # 日志不再内联展开、复制行合并进抽屉
        self.assertNotIn('id="copy-log-row"', page)
        # 设备页：Wi-Fi+回环双硬门槛，隧道通 Wi-Fi 未连准确提示
        self.assertIn("回环隧道已连接，连接 Wi-Fi 后才能签名与续签", page)
        self.assertIn("连接 Wi-Fi 并开启回环隧道后才能签名与续签", page)
        self.assertNotIn("可启动 Wi-Fi 签名与续签", page)
        self.assertNotIn("蜂窝数据可用（Wi-Fi 未连接）", page)
        # 键盘不挤压：无 main 键盘内边距、无抽屉缩高
        self.assertNotIn("body.keyboard-open main {", page)
        self.assertNotIn(
            "height:min(var(--drawer-h),calc(var(--visual-height)", page)
        self.assertNotIn(
            "max-height:calc(var(--visual-height) - var(--safe-top)", page)
        # 应用列表无刷新按钮，只下拉刷新
        self.assertNotIn('id="refresh-list"', page)
        self.assertNotIn(".refresh-list", page)
        # 悬浮报错/结果卡片已删，不许再压列表
        # 换图标不用 createObjectURL（a-Shell WebView 读不出），
        # FileReader + createImageBitmap，HEIC 给明确提示
        self.assertIn("readAsDataURL", page)
        self.assertIn("createImageBitmap", page)
        self.assertNotIn("URL.createObjectURL(file)", page)
        self.assertIn("HEIC 照片，读不出来", page)
        self.assertNotIn("error-card", page)
        self.assertNotIn("result-card", page)
        self.assertNotIn(".list { min-height:104px; }", page)
        # --u 必须是长度：clamp 混无单位数与 calc(100vw/390) 长度
        # 会整条失效，连带图标回自然尺寸、卡片圆角归零（0.1.19 真机）
        self.assertIn("--u:clamp(.94px,calc(100vw / 390),1.08px)", page)
        self.assertIn("--u:clamp(.88px,", page)
        self.assertNotIn("clamp(.94,calc", page)
        self.assertNotIn("clamp(.88,min", page)
        self.assertNotIn("px * var(--u)", page)
        self.assertIn("calc(52 * var(--u))", page)
        # 图标填满固定盒、pager 步距用两页 rect 差不用 offsetLeft
        self.assertIn(".app-icon-box .app-icon", page)
        self.assertIn("second.left - first.left", page)
        self.assertNotIn("second.offsetLeft", page)
        # 字形图标已全部换成居中 SVG
        for glyph in ("›", "✓", "···", "⇅", "ⓘ", "◉", "↻"):
            self.assertNotIn(glyph, page)

    def test_old_token_401_recovers_without_dead_end_alert(self):
        # 旧令牌进入：首个 /api/state 401，页面自动重换会话重试，
        # 不弹「会话已失效」死路、不弹口令框，数据照常渲染
        snap = dict(OLD_SNAPSHOT, __scenario="401-recover",
                    __oldSession=True)
        out = self.run_page(snap)
        self.assertGreaterEqual(out["stateCalls"], 2)
        self.assertFalse(out["sysAlertOpen"])
        self.assertFalse(out["unlockOpen"])
        self.assertIn("new-token", out["savedSession"])
        self.assertEqual(out["countInstalled"], "1")

    def test_session_recovery_markers(self):
        page = (ROOT / "seal_installer" / "page.html").read_text(
            encoding="utf-8")
        for marker in (
            "recoverSession", "/api/unlock", "remembered: true",
            'id="unlock-alert"', 'id="unlock-passphrase"',
            "输入保险库口令", "不用重新运行 seal",
            "seal-session", "saveSession",
        ):
            self.assertIn(marker, page)
        # 死路文案不许回来
        self.assertNotIn("会话已失效", page)
        self.assertNotIn("请重新运行 seal install", page)

    def test_restores_view_and_tab_from_server(self):
        # 切后台重载、本地存储全丢时，首个快照 ui_view/ui_tab
        # 把页面恢复到原页面原页签，不默认回已安装
        snap = dict(OLD_SNAPSHOT, ui_tab="pending", ui_view="me")
        out = self.run_page(snap)
        self.assertTrue(out["initialMeShown"])
        self.assertEqual(out["initialPendingSel"], "sel")
        self.assertEqual(out["initialInstalledSel"], "")

    def test_persists_view_and_tab_locally(self):
        out = self.run_page(OLD_SNAPSHOT)
        # 切到待安装后本地 + URL 都同步存了 tab/view
        self.assertIn('"tab":"pending"', out["savedUi"])
        self.assertIn("tab=pending", out["replacedUrl"])
        # 切到我的页后 view 同步保存
        self.assertIn('"view":"me"', out["savedUiAfterMe"])

    def test_cert_page_shows_portal_only_records(self):
        # 本地没登记、Apple 服务器有的 App ID 也要显示
        import copy
        snap = copy.deepcopy(OLD_SNAPSHOT)
        snap["account"]["accounts"] = [{
            "email": "mjorb@foxmail.com", "current": True,
            "logged_in": True, "team_id": "CT8QZ7352B",
            "team_name": "Wan", "can_sign": 8, "signed_count": 1}]
        snap["portal_apps"] = {"mjorb@foxmail.com": {
            "status": "ok", "team_id": "CT8QZ7352B",
            "app_ids": [
                {"id": "A1",
                 "identifier": "com.mjorb.seal.CT8QZ7352B",
                 "name": "Seal", "expires": 1999999999},
                {"id": "A2", "identifier": "com.example.other",
                 "name": "OtherApp", "expires": 1893456000}]}}
        out = self.run_page(snap)
        self.assertIn("8 个可签", out["certText"])
        self.assertNotIn("已同步 Apple 服务器记录", out["certText"])
        self.assertIn("OtherApp", out["certText"])
        self.assertIn("com.example.other", out["certText"])
        self.assertIn("CT8QZ7352B.com.example.other",
                      out["certText"])

    def test_installed_row_shows_real_expiry_date_centered(self):
        # 已安装行右侧：上「x天」下真实到期日期（profile 到期
        # 时间戳），空行不占位保证上下居中
        import copy
        import time
        snap = copy.deepcopy(OLD_SNAPSHOT)
        expires = int(time.time()) + 6 * 86400 + 3600
        snap["apps"]["installed"][0]["expires"] = expires
        out = self.run_page(snap)
        lt = time.localtime(expires)
        self.assertIn("7天", out["installedRowText"])
        self.assertIn(f"{lt.tm_mon}月{lt.tm_mday}日到期",
                      out["installedRowText"])
        html = (ROOT / "seal_installer" / "page.html").read_text()
        self.assertIn(".app-right > div:empty { display:none; }", html)
        self.assertIn("justify-content:center", html)

    def test_ui_audit_no_conflict_jump_or_random_appear(self):
        # 全 UI 审查：单行省略不撑高、分隔线对齐、toast 不压窄、
        # 下拉/横滑/拖拽取消不误触发、弹窗队列不顶掉、预留高度防跳
        html = (ROOT / "seal_installer" / "page.html").read_text()
        for marker in [
            ".meta-val {\n    white-space:nowrap; overflow:hidden;",
            ".account-row + .account-row { margin-left:0; }",
            "width:max-content; max-width:min(88vw,520px);",
            'id="pull-indicator"',
            "document.addEventListener(\"touchcancel\"",
            "pullBlocked()",
            "if (!cancelled && (dy > 110",
            "finish(\"p\" + event.pointerId, event.clientX, true)",
            "if (!sysAlertOpen) presentNextAlert()",
            'class="group-note reserve-hidden" id="reconcile-note"',
            ".portal-note { min-height:20px; }",
            "body.cancel-visible .toast",
            'drawer.style.transform = "";',
            'if (kind === "install" || kind === "refresh") '
            'return "standard";',
            "--sub-h",
            # 点配对手势内自动开画中画 + iOS WebKit 旧接口 + 真实状态
            'fadeInCard($("pair-card"));\n  drawPipCanvas("------", 1);'
            '\n  startPip();',
            'video.webkitSetPresentationMode("picture-in-picture")',
            'pipVideoEl.addEventListener("click", startPip);',
            '"enterpictureinpicture"',
            '"画中画已开启"',
        ]:
            self.assertIn(marker, html)

    def test_paired_never_reprompts_pairing(self):
        # 已配对自动 pair 步只是验证：服务端不发 pairing，
        # 不弹「需要设备配对」、不亮配对卡。真广播时 pairing
        # 有码必显示，不靠页面内存意图（重载后归零会藏卡，
        # 返回前台只剩转圈）；主动重新配对意图以服务端
        # pair_force 为准恢复。
        html = (ROOT / "seal_installer" / "page.html").read_text()
        self.assertIn("const broadcasting = !!(pairing &&", html)
        self.assertIn("state.pair_force === true", html)
        self.assertIn("lastPairForce = state.pair_force", html)
        self.assertNotIn("explicitRepair", html)

    def test_broken_snapshot_does_not_kill_page(self):
        out = self.run_page(BROKEN_SNAPSHOT)
        self.assertEqual(out["countPending"], "0")
        self.assertTrue(out["meShown"])
        self.assertTrue(out["uploadChangeBound"])


if __name__ == "__main__":
    unittest.main()

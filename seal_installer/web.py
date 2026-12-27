"""本地引导页面：只监听 127.0.0.1 的一次性会话服务器。

安全模型见 SECURITY.md「本地页面」：
- 每次运行新生成一次性引导码，URL 里只放这一次；换取短期
  HttpOnly/SameSite 会话后引导码立即失效，秘密不长期留在 URL。
- 会话、CSRF token、引导码在内存里只存 SHA-256 摘要，
  比较用 hmac.compare_digest；进程退出全部失效，不持久化。
- 会话失效（切后台超时、令牌轮换、服务重启后旧页面）不许成死路：
  页面先用引导码自动重换会话；引导码也失效时，记住口令开着就
  静默恢复，关着就在原页面弹保险库口令框，输对发新会话继续。
  口令只在恢复时经本机回环提交校验，不落盘、不进日志。
- 状态变更请求必须带 CSRF token 与自定义头，并校验 Host/Origin；
  动作白名单只有 start / answer / cancel / quit。
- 快照只给页面必需字段，文本统一脱敏；账号邮箱、设备 UDID、
  应用列表是用户自己的数据，只给本机会话快照；会话/私钥/证书
  序列号等秘密不下发。
- iOS 挂起后监听 socket 可能失效：服务循环检测时间跳变与
  accept 错误，自动在同一端口重建监听。

编排回调桥（GuideBridge）把 orchestration.Callbacks 的事件与
提问接到页面状态：提问阻塞编排线程等待页面回答，取消能中断等待。
"""

from __future__ import annotations

import hashlib
import hmac
import inspect
import json
import os
import re
import secrets
import shutil
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qs, urlsplit

from .orchestration import Callbacks, CancelledError, Event, StepError
from .plan import DOCTOR_STEP, INSTALL_STEPS

HOST = "127.0.0.1"
BOOTSTRAP_TTL = 5 * 60  # 引导码有效期（秒）
SESSION_TTL = 30 * 60  # 会话滑动有效期（秒）
SESSION_ABSOLUTE_TTL = 12 * 60 * 60  # 解锁后服务保持，刷新切页不重输口令
QUESTION_TIMEOUT = 10 * 60  # 提问等待上限（秒），配对等待与此对齐
LOGIN_DRAFT_TTL = 30 * 60  # 添加账号草稿只放内存，切后台重载后恢复
MAX_BODY = 16 * 1024
# /api/action 可带 icon_png_base64（PNG ≤2 MB，base64 约 2.8 MB）
MAX_ACTION_BODY = 3 * 1024 * 1024
MAX_LOG_LINES = 200
MAX_MESSAGES = 80
ALLOWED_ACTIONS = frozenset({
    "start", "answer", "cancel", "quit",
    "install_app", "refresh_app", "refresh_all", "delete_app",
    "pair_only", "login_only", "check_connection",
    "set_login_draft", "get_login_draft", "clear_login_draft",
    "select_account", "delete_account", "set_tab", "set_ui",
    "set_remember_passphrase", "refresh_list", "clear_log",
    "refresh_portal_apps", "export_certificate", "import_certificate",
    "reset_login_environment",
    "save_seal_certificate", "retry_update",
})
RUN_MODES = ("install", "refresh", "pair", "login", "check")
UI_VIEWS = ("apps", "me", "device", "account", "cert",
            "signcert", "addaccount")
COOKIE_NAME = "seal_session"
# 固定端口：服务重启（自更新/重跑 seal）后旧页面还能找到新服务，
# 靠自动重换会话/口令恢复接着用，不用换新页面。被占时退随机端口。
DEFAULT_PORT = 18765
SESSION_INVALID = "会话已断开，输入保险库口令即可继续，不用重新运行 seal"

_STEP_TITLES = {step.step_id: step.title
                for step in (*INSTALL_STEPS, DOCTOR_STEP)}
_STEP_FIXES = {
    "doctor": "连接 Wi-Fi 并开启回环隧道后重试。",
    "pair": "确认开发者模式、Wi-Fi 与回环 VPN 后重试；iOS 27 以下导入配对文件。",
    "login": "请重新登录；还不行就重置登录环境后再登。",
    "portal": "按提示处理证书或 App ID 名额。",
    "sign": "重新运行安装。",
    "install": "删掉一个不用的自签 App 后重试。",
    "handoff": "点 Seal 续签一次。",
    "open": "手动打开 Seal。",
    "config": "等待新版安装器。",
}


# 登录失败给「重置登录环境」出路的类别：身份环境被拒
# （-29004 等）、登录服务器没响应、会话失效。密码错误、限流、
# 验证码、账号锁定、纯网络截断重置没用，不误导用户去重置。
_LOGIN_RESET_MARKERS = (
    "环境不匹配", "-29004", "-80045", "-80046", "-22410",
    "不认当前登录身份", "拒绝了当前客户端", "登录服务器",
    "会话失效", "登录已失效", "重置登录环境",
)
_LOGIN_NO_RESET_MARKERS = (
    "密码不对", "邮箱或密码", "限制登录", "429", "验证码",
    "锁定", "停用", "已取消",
)
_LOGIN_NETWORK_MARKERS = (
    "截断", "URL bag", "网络", "无响应", "没有响应", "Wi-Fi",
    "truncated", "broke off", "no element found",
    "connection reset", "timed out", "timeout",
    "TLS EOF", "closed the connection", "EOF occurred",
    "连接被中断", "网络连接被断开",
)


def _can_reset_login_env(step: str, message: str) -> bool:
    """这次登录失败值不值得给「重置登录环境」按钮。"""
    if step != "login":
        return False
    text = str(message or "")
    if any(mark in text for mark in _LOGIN_NO_RESET_MARKERS):
        return False
    if any(mark in text for mark in _LOGIN_RESET_MARKERS):
        return True
    if any(mark in text for mark in _LOGIN_NETWORK_MARKERS):
        return False
    # 说不清的登录失败：先重新登录，还不行重置环境再登
    # （重置不删账号和已签应用，试错成本低）。
    return True


def _fix_for(step: str, message: str) -> str:
    """失败提示按原因分：网络截断/无响应只说查网络，绝不甩锅
    账号密码；只有 Apple 明说密码不对才提示确认密码，且不推
    重置登录环境。环境/服务器/会话类失败明确给重新登录或
    重置登录环境两条路。portal 步同理：描述文件下载被
    connection reset 是网络被断开，不提示处理证书/App ID 名额。"""
    text = str(message or "")
    if step == "login":
        if "密码不对" in text or "邮箱或密码" in text:
            return "确认密码后重新登录，不要反复试密码。"
        if "限制登录" in text or "429" in text:
            return "稍后再重新登录，不要反复试。"
        if "验证码" in text:
            return "确认验证码或受信任手机号后重新登录。"
        if "锁定" in text or "停用" in text:
            return "按 Apple 提示处理后再重新登录。"
        if _can_reset_login_env(step, text):
            return "请重新登录；还不行就重置登录环境后再登。"
        if any(mark in text for mark in _LOGIN_NETWORK_MARKERS):
            return "网络连接被中断，检查 Wi-Fi 和代理/VPN 后重新登录，不用重置环境。"
    if step == "portal" and ("1100" in text or "登录已失效" in text):
        return "重新登录这个 Apple ID 后再签名。"
    if step == "portal" and any(mark in text for mark in (
            "网络连接被断开", "connection reset", "broke off",
            "truncated", "截断", "无响应", "Wi-Fi",
            "closed the connection", "did not answer")):
        return "网络被断开，检查 Wi-Fi 后重试。"
    return _STEP_FIXES.get(step, "按提示处理后重试。")


_EXTRA_REDACTIONS = [
    # 映射 Bundle ID 里带 Team ID
    (re.compile(r"com\.seal\.seal\.[A-Za-z0-9]{6,12}\b"), "com.mjorb.seal.***"),
    # seal:// 交接链接的 query
    (re.compile(r"(seal://[^\s?]+)\?[^\s]*"), r"\1?***"),
]


def redact_text(text: Any) -> str:
    """页面文本统一脱敏：复用 vendor 中央脱敏，再补 Team/交接链接。"""
    out = str(text or "")
    try:
        from .vendor.baristore.log import redact

        out = redact(out)
    except Exception:
        pass
    for pattern, replacement in _EXTRA_REDACTIONS:
        out = pattern.sub(replacement, out)
    return out


def _log_line(text: str) -> None:
    try:
        from .vendor.baristore.log import line

        line(text)
    except Exception:
        pass


def _disk_version() -> str:
    try:
        from .selfupdate import disk_version

        return disk_version()
    except Exception:
        from . import __version__

        return __version__


def _digest(value: str) -> bytes:
    return hashlib.sha256(value.encode("utf-8")).digest()


def _matches(value: str | None, expected_digest: bytes | None) -> bool:
    if not value or expected_digest is None:
        return False
    return hmac.compare_digest(_digest(value), expected_digest)


def _tail_digits(text: str) -> str:
    """从受信任号码文案里取尾号（最后 4 位数字）；没有给 ""。"""
    digits = "".join(c for c in str(text) if c.isdigit())
    return digits[-4:] if len(digits) >= 4 else ""


def _code_option_action(value: str) -> str:
    """vendor 双重认证选项值 → 前端结构化 action。"""
    if value.startswith("text:"):
        return "sms"
    if value.startswith("call:"):
        return "call"
    if value == "devices":
        return "devices"
    if value == "again":
        return "resend"
    return value


class _Question:
    """一个待回答提问；编排线程阻塞在 event 上等页面回答。"""

    def __init__(self, kind: str, title: str, message: str, *,
                 secret: bool = False,
                 options: list[tuple[str, str]] | None = None,
                 tail: str = ""):
        self.id = secrets.token_hex(8)
        self.kind = kind  # text / choice / confirm / code
        self.title = redact_text(title)
        self.message = redact_text(message)
        self.secret = secret
        # options: (返回值, 显示文案)；页面只拿到序号与脱敏文案，
        # 回答按序号映射回原值，原文案不进快照。
        self.options = options or []
        # 双重认证尾号（短信/电话发到的号码尾 4 位），设备码为空
        self.tail = tail
        self.event = threading.Event()
        self.answer: Any = None
        self.answered = False

    def snapshot(self) -> dict:
        if self.kind == "code":
            # 结构化选项供前端复刻双重认证形态；回答仍按 index
            # 映射回 vendor 原值，action 只是给前端分类渲染。
            options: Any = [
                {
                    "label": redact_text(label),
                    "action": _code_option_action(str(value)),
                    "tail": _tail_digits(label),
                }
                for value, label in self.options
            ]
        else:
            options = [redact_text(label) for _value, label in self.options]
        return {
            "id": self.id,
            "kind": self.kind,
            "title": self.title,
            "message": self.message,
            "secret": self.secret,
            "tail": self.tail,
            "options": options,
        }


class GuideBridge:
    """编排回调 ↔ 页面状态桥。线程安全。"""

    def __init__(self, mode: str = "install"):
        self.mode = mode
        self._lock = threading.Lock()
        self.cancelled = threading.Event()
        self._phase = "idle"  # idle / running / done / failed / cancelled
        self._current_step = ""
        self._steps = {
            step.step_id: {"status": "pending", "message": "", "progress": None}
            for step in (*INSTALL_STEPS, DOCTOR_STEP)
        }
        self._messages: list[str] = []
        self._pairing: dict | None = None
        self.pair_force = False  # 主动重新配对意图，页面重载后靠它恢复
        self._question: _Question | None = None
        self._result: dict | None = None
        self._cert_export_offer: dict | None = None
        self._error: dict | None = None
        self._started_at = 0.0
        self._outcome_seq = 0  # 结果序号：页面首开记基线，旧结果不重放
        self._outcome_at = 0.0
        self.running_app_id = ""
        self.running_app_name = ""
        self.queue_position = self.queue_total = 0
        self.queue_done = self.queue_failed = 0
        self.extra_provider = None  # () -> dict，应用列表/账号状态
        self.update_provider = None  # () -> dict，自动更新暂存状态

    # ---------- 状态 ----------

    @property
    def phase(self) -> str:
        with self._lock:
            return self._phase

    def begin(self, mode: str, app_id: str = "", app_name: str = "",
              pair_force: bool = False, queue_total: int = 0) -> bool:
        with self._lock:
            if self._phase == "running":
                return False
            self.mode = mode
            self.pair_force = pair_force is True
            self.queue_total = max(0, int(queue_total or 0))
            self.queue_position = 1 if self.queue_total else 0
            self.queue_done = self.queue_failed = 0
            self.running_app_id = app_id
            self.running_app_name = app_name
            self.cancelled = threading.Event()
            self._phase = "running"
            self._current_step = ""
            self._steps = {
                step.step_id: {"status": "pending", "message": "", "progress": None}
                for step in (*INSTALL_STEPS, DOCTOR_STEP)
            }
            self._messages = []
            self._pairing = None
            self._question = None
            self._result = None
            self._cert_export_offer = None
            self._error = None
            self._started_at = time.monotonic()
            return True

    def finish(self, result: Any, summary: str = "",
               cert_result: Any = None) -> None:
        with self._lock:
            self._phase = "done"
            self._outcome_seq += 1
            self._outcome_at = time.time()
            self.running_app_id = ""
            self.running_app_name = ""
            self._pairing = None
            self._question = None
            self._result = _result_snapshot(result)
            if summary:
                self._result["summary"] = redact_text(summary)
            # 签/续签 Seal 成功才挂导出证书 offer：账号+本次签名
            # 证书序列号只存服务端，页面只拿到 cert_export 标记，
            # 保存时按序列号回读核对，导不出另一张证书。
            source = cert_result if cert_result is not None else result
            email = str(getattr(source, "account_email", "") or "")
            serial = str(getattr(source, "cert_serial", "") or "")
            # 交接包已含证书：写成功（有链接）不再弹导出证书；
            # 交接失败才挂导出 offer 作兜底。
            if getattr(source, "is_seal", False) and email and serial \
                    and not self._result.get("handoff_url"):
                self._cert_export_offer = {
                    "email": email, "serial": serial}
                self._result["cert_export"] = True
            else:
                self._cert_export_offer = None

    def cert_export_offer(self) -> dict | None:
        with self._lock:
            return (dict(self._cert_export_offer)
                    if self._cert_export_offer else None)

    def clear_cert_export_offer(self) -> None:
        with self._lock:
            self._cert_export_offer = None

    def fail(self, step: str, message: str, *, cancelled: bool = False) -> None:
        with self._lock:
            self._phase = "cancelled" if cancelled else "failed"
            self._outcome_seq += 1
            self._outcome_at = time.time()
            self.running_app_id = ""
            self.running_app_name = ""
            self._pairing = None
            self._question = None
            self._cert_export_offer = None
            self._error = {
                "step": step,
                "title": _STEP_TITLES.get(step, "安装"),
                "message": redact_text(message),
                "fix": _fix_for(step, message),
                # 页面据此在失败弹窗/抽屉带「重置登录环境」按钮；
                # 密码错误等重置没用的失败为 False，不误导。
                "can_reset_login_env":
                    _can_reset_login_env(step, message),
            }

    def cancel(self) -> None:
        self.cancelled.set()
        with self._lock:
            question = self._question
        if question is not None:
            question.event.set()

    def snapshot(self) -> dict:
        with self._lock:
            return {
                "phase": self._phase,
                "mode": self.mode,
                "current_step": self._current_step,
                "steps": [
                    {
                        "id": step.step_id,
                        "title": step.title,
                        "detail": step.detail,
                        "status": self._steps[step.step_id]["status"],
                        "message": self._steps[step.step_id]["message"],
                        "progress": self._steps[step.step_id]["progress"],
                    }
                    for step in (
                        (DOCTOR_STEP,) if self.mode == "check"
                        else INSTALL_STEPS)
                ],
                "messages": list(self._messages),
                "pairing": dict(self._pairing) if self._pairing else None,
                "pair_force": self.pair_force,
                "question": self._question.snapshot() if self._question else None,
                "result": dict(self._result) if self._result else None,
                "error": dict(self._error) if self._error else None,
                "can_start": self._phase != "running",
                "can_cancel": self._phase == "running",
                "running_app_id": self.running_app_id,
                "running_app_name": self.running_app_name,
                "queue_position": self.queue_position,
                "queue_total": self.queue_total,
                "queue_done": self.queue_done,
                "queue_failed": self.queue_failed,
                "outcome_seq": self._outcome_seq,
                "outcome_at": self._outcome_at,
                **self._extra(),
            }

    def _update_snapshot(self) -> dict:
        """自动更新真实状态 + 新版本号 + 失败原因一句话。"""
        state = {}
        if self.update_provider is not None:
            try:
                state = self.update_provider() or {}
            except Exception:
                state = {}
        status = state.get("status")
        if status not in ("available", "downloading", "waiting",
                          "applying", "failed",
                          "checking", "restart_needed"):
            return {"status": "idle", "version": "", "reason": ""}
        version = str(state.get("version") or "")
        if not re.fullmatch(r"\d+(?:\.\d+){1,3}", version):
            version = ""
        reason = " ".join(str(state.get("reason") or "").split())[:60]
        return {"status": status, "version": version, "reason": reason}

    def _extra(self) -> dict:
        default_device = {
            "paired": False, "udid": "", "name": "", "ios_version": "",
            "wifi": None, "loopback": None, "cellular": None,
            "developer_mode": None,
        }
        if self.extra_provider is None:
            return {
                "apps": {"pending": [], "installed": []},
                "account": {},
                "device": default_device,
                "ui_tab": "installed",
                "ui_view": "apps",
                "installer_version": _disk_version(),
                "installer_update": self._update_snapshot(),
                "remember_passphrase": False,
                "reconcile": {"status": "idle", "at": 0, "message": ""},
                "portal_apps": {},
            }
        try:
            extra = self.extra_provider() or {}
        except Exception:
            extra = {}
        return {
            "apps": extra.get("apps") or {"pending": [], "installed": []},
            "account": extra.get("account") or {},
            "device": extra.get("device") or default_device,
            # 页签保持：ui_tab 必须透传到页面，漏掉它恢复永远不生效
            "ui_tab": extra.get("ui_tab")
            if extra.get("ui_tab") in ("pending", "installed")
            else "installed",
            # 页面保持同理：ui_view 透传，切后台回来停在原页面
            "ui_view": extra.get("ui_view")
            if extra.get("ui_view") in UI_VIEWS else "apps",
            # 实时刷新：页面盯版本号，更新完成自动刷到新版
            "installer_version": str(extra.get("installer_version") or "")
            or _disk_version(),
            # 我的页版本行：有新版显示暂存/等待/更新中真实状态
            "installer_update": self._update_snapshot(),
            "remember_passphrase": extra.get("remember_passphrase") is True,
            "reconcile": extra.get("reconcile") or
            {"status": "idle", "at": 0, "message": ""},
            # App 签名页服务器记录：必须透传，漏掉页面永远只有本地登记
            "portal_apps": extra.get("portal_apps")
            if isinstance(extra.get("portal_apps"), dict) else {},
        }

    # ---------- 编排回调 ----------

    def callbacks(self) -> Callbacks:
        return Callbacks(
            on_event=self._on_event,
            ask_text=self._ask_text,
            ask_choice=self._ask_choice,
            ask_confirm=self._ask_confirm,
            show_pairing_code=self._show_pairing_code,
            ask_code=self._ask_code,
        )

    def _on_event(self, event: Event) -> None:
        with self._lock:
            if event.step in self._steps:
                self._current_step = event.step
                entry = self._steps[event.step]
                if event.status == "start":
                    entry["status"] = "running"
                    entry["progress"] = None
                elif event.status in ("done", "skipped", "failed"):
                    entry["status"] = event.status
                    if event.status != "failed":
                        entry["progress"] = 100 if event.status == "done" else None
                    if event.step == "pair":
                        self._pairing = None
                elif event.status in ("info", "progress"):
                    if entry["status"] == "pending":
                        entry["status"] = "running"
                    if event.step == "pair" and (
                            "已配对" in event.message
                            or "配对成功" in event.message):
                        self._pairing = None  # 系统已配对，码立刻撤下
                if event.message:
                    entry["message"] = redact_text(event.message)
                if event.progress is not None:
                    entry["progress"] = max(0, min(100, int(event.progress)))
            if event.message and event.status in ("info", "progress", "skipped"):
                self._messages.append(redact_text(event.message))
                self._messages = self._messages[-MAX_MESSAGES:]

    def _show_pairing_code(self, code: str, attempt: int) -> None:
        with self._lock:
            self._pairing = {"code": str(code), "attempt": int(attempt)}
            self._current_step = "pair"
            if "pair" in self._steps:
                self._steps["pair"]["status"] = "running"
                self._steps["pair"]["message"] = (
                    "在设置 → 隐私与安全性 → 开发者模式里输入配对码"
                )

    def _ask(self, question: _Question) -> Any:
        with self._lock:
            if self._question is not None:
                # 编排是串行的；出现并发提问说明上层有 bug，拒绝新的。
                return None
            self._question = question
        deadline = time.monotonic() + QUESTION_TIMEOUT
        try:
            while not question.event.wait(0.2):
                if self.cancelled.is_set() or time.monotonic() > deadline:
                    return None
            if self.cancelled.is_set() or not question.answered:
                return None
            return question.answer
        finally:
            with self._lock:
                if self._question is question:
                    self._question = None

    def _ask_text(self, prompt: str, secret: bool) -> str | None:
        answer = self._ask(_Question("text", prompt, "", secret=secret))
        if not isinstance(answer, str):
            return None
        return answer if secret else answer.strip()

    def _ask_choice(self, title: str, message: str,
                    options: list[str]) -> str | None:
        pairs = [(option, option) for option in options]
        answer = self._ask(_Question("choice", title, message, options=pairs))
        return answer if isinstance(answer, str) else None

    def _ask_confirm(self, title: str, message: str) -> bool:
        answer = self._ask(_Question("confirm", title, message))
        return answer is True

    def _ask_code(self, message: str,
                  options: list[tuple[str, str]]) -> str | None:
        # vendor 双重认证文案是英文，页面上翻成人话（尾号保留）。
        text = str(message)
        text = text.replace(
            "Enter the code Apple sent to your Apple devices.",
            "输入 Apple 发到你其他 Apple 设备上的验证码。")
        text = re.sub(
            r"Enter the code Apple texted to (.+?)\.",
            r"输入 Apple 短信发到 \1 的验证码。", text)
        text = re.sub(
            r"Apple is calling (.+?): enter the code it reads out\.",
            r"Apple 正在拨打 \1，输入电话里读出的验证码。", text)
        text = re.sub(
            r"Apple did not send it that way \((.+?)\): choose another\.",
            r"刚才那种方式没发出去（\1），换一种。", text)
        text = text.replace(
            "That code was wrong. Try again.",
            "验证码不对，请重新输入。")
        text = text.replace(
            "The code has 6 digits.", "验证码是 6 位数字。")
        pairs = []
        for value, label in options:
            shown = str(label)
            shown = re.sub(r"^Text (.+)$", r"短信发到 \1", shown)
            shown = re.sub(r"^Call (.+)$", r"电话拨打 \1", shown)
            shown = shown.replace(
                "Send it to my Apple devices", "发到我的 Apple 设备")
            shown = shown.replace("Send the code again", "重新发送验证码")
            pairs.append((str(value), shown))
        message = text
        # 尾号只在短信/电话文案里有；设备码文案无号码给 ""。
        tail = ""
        match = re.search(
            r"(?:短信发到|正在拨打) (.+?)(?: 的验证码|，|。)", text
        )
        if match:
            tail = _tail_digits(match.group(1))
        answer = self._ask(
            _Question("code", "双重认证", message, options=pairs, tail=tail)
        )
        return answer if isinstance(answer, str) and answer else None

    # ---------- 页面回答 ----------

    def answer(self, question_id: str, payload: dict) -> bool:
        """校验并交付页面回答；id 不符或载荷非法返回 False。"""
        with self._lock:
            question = self._question
        if question is None or not hmac.compare_digest(
            str(question_id or ""), question.id
        ):
            return False
        value: Any = None
        if question.kind == "text":
            raw = payload.get("value")
            if not isinstance(raw, str) or len(raw) > 512:
                return False
            value = raw
        elif question.kind == "confirm":
            if not isinstance(payload.get("confirmed"), bool):
                return False
            value = payload["confirmed"]
        elif question.kind in ("choice", "code"):
            index = payload.get("index")
            raw = payload.get("value")
            if isinstance(index, int) and not isinstance(index, bool):
                if not 0 <= index < len(question.options):
                    return False
                value = question.options[index][0]
            elif question.kind == "code" and isinstance(raw, str):
                digits = "".join(c for c in raw if c.isdigit())
                if len(digits) != 6:
                    return False
                value = digits
            else:
                return False
        else:  # pragma: no cover - 未知提问类型
            return False
        question.answer = value
        question.answered = True
        question.event.set()
        return True


def _result_snapshot(result: Any) -> dict:
    """结果只暴露版本/到期/模式，不带 main_id（内含 Team ID）。"""
    if isinstance(result, dict):
        data = result
    else:
        data = {
            "mode": getattr(result, "mode", ""),
            "version": getattr(result, "version", ""),
            "expires": getattr(result, "expires", 0),
            "profile_only": getattr(result, "profile_only", False),
        }
    expires = data.get("expires") or 0
    # 交接链接含一次性密钥，只给成功页按钮用：严格校验形状后
    # 原样下发（不能走 redact_text，那会把 query 脱敏掉）；
    # 形状不对一律不下发。日志/消息走 redact_text 仍会脱敏。
    handoff_url = str(
        data.get("handoff_url")
        or getattr(result, "handoff_url", "") or "")
    if not re.fullmatch(
            r"seal://installer-handoff\?id=[0-9a-fA-F-]{36}"
            r"&key=[A-Za-z0-9_-]+", handoff_url):
        handoff_url = ""
    return {
        "mode": str(data.get("mode") or ""),
        "app_name": redact_text(
            data.get("app_name") or getattr(result, "app_name", "") or ""
        ),
        "version": redact_text(data.get("version") or ""),
        "expires": int(expires) if isinstance(expires, (int, float)) else 0,
        "profile_only": bool(data.get("profile_only")),
        "cert_export": False,
        "handoff_url": handoff_url,
        "handoff_opened": bool(
            data.get("handoff_opened")
            or getattr(result, "handoff_opened", False)),
        "handoff_error": redact_text(
            data.get("handoff_error")
            or getattr(result, "handoff_error", "") or ""),
    }


Runner = Callable[[str, Callbacks, threading.Event], Any]
LogProvider = Callable[[], list[str]]


def default_log_lines(state_dir: Path | None = None) -> list[str]:
    lines: list[str] = []
    try:
        from .vendor.baristore.log import recent

        lines = list(recent())
    except Exception:
        lines = []
    if not lines and state_dir is not None:
        for name in ("installer.log", "logs/installer.log"):
            path = state_dir / name
            if path.exists():
                try:
                    lines = path.read_text(
                        encoding="utf-8", errors="replace"
                    ).splitlines()
                except OSError:
                    lines = []
                break
    return [redact_text(line)[:500] for line in lines[-MAX_LOG_LINES:]]


def clear_log_files(state_dir: Path | None = None, vendor_clear=None) -> bool:
    """真删诊断日志：内存尾巴 + installer.log + 旧 logs/installer.log。

    vendor_clear 清内存与 vendor 状态目录的日志文件（句柄先关再删，
    见 vendor log.clear）；state_dir 下两个已知位置再逐个删，删不掉
    返回 False，页面刷新后仍显示磁盘上真实剩下的内容。"""
    if vendor_clear is None:
        from .vendor.baristore.log import clear as vendor_clear
    ok = bool(vendor_clear())
    base = state_dir
    if base is None:
        from .vendor.baristore import state as vendor_state

        base = Path(vendor_state.home())
    for name in ("installer.log", "logs/installer.log"):
        try:
            (base / name).unlink()
        except FileNotFoundError:
            pass
        except OSError:
            ok = False
    return ok


def default_opener(url: str) -> bool:
    """在 a-Shell 内置浏览器打开页面；开发机退回系统浏览器。"""
    if os.environ.get("TERM_PROGRAM") == "a-Shell":
        try:
            return subprocess.run(
                ["internalbrowser", url], capture_output=True, timeout=10
            ).returncode == 0
        except (OSError, subprocess.SubprocessError):
            return False
    try:
        import webbrowser

        return bool(webbrowser.open(url))
    except Exception:
        return False


class _Listener(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class GuideServer:
    """一次性引导 + 短期会话的本地页面服务器。"""

    def __init__(
        self,
        runner: Runner,
        mode: str = "install",
        *,
        log_provider: LogProvider | None = None,
        log_clearer: Callable[[], bool] | None = None,
        port: int = 0,
        app_service: Any = None,
        update_checker: Callable[[], Any] | None = None,
        unlock_verifier: Callable[[str | None], bool] | None = None,
        update_stager: Callable[[], Any] | None = None,
        update_applier: Callable[[Any], Any] | None = None,
        restart_handler: Callable[["GuideServer"], bool] | None = None,
        update_initial_delay: float = 10.0,
        update_interval: float = 60.0,
        update_busy_wait: float = 5.0,
    ):
        if mode not in ("install", "refresh"):
            raise ValueError(f"未知模式：{mode}")
        self.runner = runner
        self.app_service = app_service
        self.bridge = GuideBridge(mode)
        if app_service is not None:
            self.bridge.extra_provider = app_service.snapshot_extra
            # 证书后台补记避开正在跑的签名/登录流程。
            # 直读 _phase：snapshot 持 bridge 锁调 extra_provider，
            # 再走 phase 属性抢同一把锁会死锁。
            app_service.busy_provider = (
                lambda: self.bridge._phase == "running")
        self.log_provider = log_provider or (lambda: default_log_lines())
        self.log_clearer = log_clearer or (lambda: clear_log_files())
        self._requested_port = port
        self.port = port
        self.port_fallback_from: int | None = None
        # 自动更新重启交接：沿用旧引导码，页面刷新后凭 URL 里的
        # 旧码直接换新会话，不弹口令。环境变量读完即清，不进子进程。
        self._bootstrap_code = (
            os.environ.pop("SEAL_HANDOFF_BOOTSTRAP", "")
            or secrets.token_urlsafe(32))
        self._bootstrap_digest = _digest(self._bootstrap_code)
        self._bootstrap_expires = time.monotonic() + SESSION_ABSOLUTE_TTL
        self._bootstrap_failures = 0
        # 多会话并存：重换/轮换不踢掉其他页面（旧页面、切后台重载页），
        # 每会话自带 CSRF 摘要与过期时间，过期才清。
        self._sessions: dict[bytes, dict[str, Any]] = {}
        self._csrf_token = ""  # 最近发放的 CSRF，仅供页面 meta 占位
        # 口令恢复：verifier(passphrase) 校验手输口令，
        # verifier(None) 用记住的口令静默恢复（没记住返回 False）。
        self.unlock_verifier = unlock_verifier
        self._unlock_failures = 0
        self._unlock_locked_until = 0.0
        self._lock = threading.Lock()
        self._shutdown = threading.Event()
        self._httpd: _Listener | None = None
        self._thread: threading.Thread | None = None
        self._runner_thread: threading.Thread | None = None
        self._page_template = (
            Path(__file__).with_name("page.html").read_text(encoding="utf-8")
        )
        self._template_version = _disk_version()
        self.update_checker = update_checker
        self.update_stager = update_stager
        self.update_applier = update_applier
        self.restart_handler = restart_handler
        self._update_initial_delay = update_initial_delay
        self._update_interval = update_interval
        self._update_busy_wait = update_busy_wait
        self._update_thread: threading.Thread | None = None
        # 更新门控：换入+重启与新任务启动互斥；重启决定后不再接新任务。
        self._update_gate = threading.Lock()
        self._restarting = False
        # 我的页版本行状态：暂存好等空闲/正在换入/失败带原因/
        # 已换入但 exec 重启没成（等用户删后台后输入 seal）
        self._update_state = {"status": "idle", "version": "",
                              "reason": ""}
        self._update_state_lock = threading.Lock()
        # 页面打开/回前台/轮询主动唤醒检查，不等 60 秒周期；
        # a-Shell 后台冻结恢复后第一次轮询即触发。
        self._update_wake = threading.Event()
        self._update_last_check = 0.0
        self._applied_update_version = ""
        self.bridge.update_provider = self._update_state_snapshot
        self._active_posts = 0
        self._active_posts_lock = threading.Lock()
        # 添加账号表单草稿：只存进程内存，不进快照/日志/磁盘。
        # a-Shell 切后台常重载页面，回来靠它恢复账号密码；
        # 登录失败也保留，成功后由页面清掉，超时自动失效。
        self._login_draft = {"email": "", "password": "",
                             "expires": 0.0}
        self._login_draft_lock = threading.Lock()

    # ---------- 生命周期 ----------

    @property
    def url(self) -> str:
        """一次性引导地址；只应交给内置浏览器，不写日志。"""
        return f"http://{HOST}:{self.port}/?code={self._bootstrap_code}"

    @property
    def origin(self) -> str:
        return f"http://{HOST}:{self.port}"

    def start(self) -> "GuideServer":
        if self._thread is not None:
            return self
        try:
            self._bind()
        except OSError:
            if not self._requested_port:
                raise
            # 固定端口被占：先等旧服务退出（重启竞态），
            # 还占着才退随机端口，新页面照常开。
            for _ in range(20):
                time.sleep(0.1)
                try:
                    self._bind()
                    break
                except OSError:
                    continue
            else:
                # 旧进程还占着固定端口：换随机端口打开新页面，
                # 落点记下来由 serve 在终端明示。
                self.port_fallback_from = self._requested_port
                self._requested_port = 0
                self._bind()
        self._thread = threading.Thread(
            target=self._serve_loop, name="seal-guide-server", daemon=True
        )
        self._thread.start()
        if self.update_checker is not None or self.update_stager is not None:
            self._update_thread = threading.Thread(
                target=self._update_loop, name="seal-self-update",
                daemon=True)
            self._update_thread.start()
        return self

    def _set_update_state(self, status: str, version: str = "",
                          reason: str = "") -> None:
        with self._update_state_lock:
            self._update_state = {"status": status, "version": version,
                                  "reason": reason}

    def _restart_pending(self) -> bool:
        """新版已换入磁盘但进程还是旧版（exec 没成）。"""
        if not self._applied_update_version:
            return False
        from . import __version__

        return _disk_version() == self._applied_update_version \
            and __version__ != self._applied_update_version

    def _update_state_snapshot(self) -> dict:
        with self._update_state_lock:
            return dict(self._update_state)

    def _update_progress(self, status: str, version: str) -> None:
        """暂存器进度回调：查到新版/开始下载立刻上页面提示，
        不等下载校验完。正在安装/已装好等重启时不被覆盖。"""
        if status not in ("available", "downloading"):
            return
        if self._update_state_snapshot().get("status") in (
                "applying", "restart_needed"):
            return
        self._set_update_state(status, str(version or ""))

    def _idle_for_update(self) -> bool:
        """空闲才换入重启：签名/续签/配对/登录进行中、上传等
        POST 处理中都不打断，等空闲再更新。"""
        if self.bridge._phase == "running":
            return False
        with self._active_posts_lock:
            return self._active_posts == 0

    def request_update_check(self, force: bool = False,
                             manual: bool = False) -> bool:
        """页面打开/回前台/轮询时主动触发检查（节流防刷清单）。

        普通轮询两次检查至少隔 20 秒；回前台 force 至少隔
        5 秒；用户点按版本行 manual 不节流，立即重试。
        返回是否已唤醒更新循环。
        """
        if self.update_stager is None and self.update_checker is None:
            return False
        if self._shutdown.is_set() or self._restarting:
            return False
        if not manual:
            gap = 5.0 if force else 20.0
            if self._update_last_check and \
                    time.monotonic() - self._update_last_check < gap:
                return False
        self._update_wake.set()
        return True

    def _wait_for_update(self, delay: float) -> bool:
        """等周期或页面唤醒；返回 True 表示服务要停了。"""
        deadline = time.monotonic() + max(0.0, delay)
        while not self._shutdown.is_set():
            if self._update_wake.is_set():
                self._update_wake.clear()
                return False
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            self._update_wake.wait(min(remaining, 0.5))
        return True

    def _update_loop(self) -> None:
        # 后台自动更新：定期查签名清单 → 下载校验暂存（不换文件，
        # 不打断进行中的签名）→ 空闲时原子换入并重启进程加载新
        # 代码；页面盯版本号自动刷新，停留在当前页。失败保留旧版，
        # 下个周期重试，绝不砖。页面打开/回前台/轮询可提前唤醒，
        # 不必等满 60 秒；每次检查结果写日志，不再静默失败。
        if self._wait_for_update(self._update_initial_delay):
            return
        staged = None
        while not self._shutdown.is_set():
            if staged is None:
                self._update_wake.clear()
                self._update_last_check = time.monotonic()
                try:
                    if self.update_stager is not None:
                        # 查到新版立刻提示：暂存器支持进度回调就
                        # 传，available/downloading 实时上页面；
                        # 已知新版/失败状态不被 checking 冲掉。
                        if self._update_state_snapshot().get(
                                "status") in ("idle", "checking"):
                            self._set_update_state("checking")
                        try:
                            takes_progress = bool(
                                inspect.signature(
                                    self.update_stager).parameters)
                        except (TypeError, ValueError):
                            takes_progress = False
                        result = self.update_stager(
                            self._update_progress) \
                            if takes_progress else self.update_stager()
                        status = getattr(result, "status", "")
                        _log_line(
                            "auto-update: check -> "
                            f"{status or 'unknown'} "
                            f"{getattr(result, 'version', '')} "
                            f"{getattr(result, 'message', '')}".strip())
                        if status == "staged":
                            staged = result.staged
                            self._set_update_state(
                                "waiting", staged.version)
                        elif status == "failed":
                            # 有新版但下载/校验失败：版本号+原因
                            # 一起上版本行，并给删后台输入 seal
                            # 的出路，不许只报无头「更新失败」。
                            self._set_update_state(
                                "failed",
                                str(getattr(result, "version", "") or ""),
                                str(getattr(result, "reason", "")
                                    or getattr(result, "message", "")
                                    or ""))
                        elif self._restart_pending():
                            # 已换入但没重启成：查不到更新版时
                            # 别把删后台输入 seal 的提示冲掉。
                            self._set_update_state(
                                "restart_needed",
                                self._applied_update_version,
                                "新版已装好，请删后台重新进，输入 seal 打开")
                        else:  # current / unavailable：无新版或查不到
                            self._set_update_state("idle")
                    elif self.bridge._phase != "running":
                        self.update_checker()
                except Exception as exc:
                    staged = None
                    try:
                        from .selfupdate import failure_reason

                        reason = failure_reason(exc)
                    except Exception:
                        reason = f"未知错误（{type(exc).__name__}）"
                    self._set_update_state("failed", "", reason)
                    _log_line(
                        f"auto-update: check error {reason} ({exc})")
                if staged is None:
                    if self._wait_for_update(self._update_interval):
                        return
                    continue
                if staged.version == self._applied_update_version:
                    # 已换入但 exec 没成：同版不重复换，等更高版。
                    try:
                        from .selfupdate import discard_staged

                        discard_staged(staged)
                    except Exception:
                        pass
                    staged = None
                    if self._restart_pending():
                        self._set_update_state(
                            "restart_needed",
                            self._applied_update_version,
                            "新版已装好，请删后台重新进，输入 seal 打开")
                    else:
                        self._set_update_state("idle")
                    if self._wait_for_update(self._update_interval):
                        return
                    continue
            if not self._idle_for_update():
                # reason=busy 只记真实状态；页面统一提示删后台
                # 后输入 seal 更新，不承诺自动完成。后台
                # 逻辑仍可复查换入，签名/上传绝不打断。
                self._set_update_state("waiting", staged.version, "busy")
                if self._wait_for_update(self._update_busy_wait):
                    return
                continue
            with self._update_gate:
                if not self._idle_for_update():
                    self._set_update_state(
                        "waiting", staged.version, "busy")
                    continue
                self._restarting = True
                self._set_update_state("applying", staged.version)
                apply_exc = None
                try:
                    result = self.update_applier(staged)
                except Exception as exc:
                    result = None
                    apply_exc = exc
                if getattr(result, "status", "") != "updated":
                    # 换入失败已回滚旧版：清暂存，下个周期重新下载。
                    # 原因上版本行+日志，不许静默循环失败。
                    reason = str(
                        getattr(result, "reason", "")
                        or getattr(result, "message", "") or "")
                    if not reason and apply_exc is not None:
                        try:
                            from .selfupdate import failure_reason

                            reason = failure_reason(apply_exc)
                        except Exception:
                            reason = type(apply_exc).__name__
                    self._restarting = False
                    self._set_update_state(
                        "failed", staged.version, reason)
                    _log_line(
                        f"auto-update: apply failed {staged.version} "
                        f"{reason}".strip())
                    try:
                        from .selfupdate import discard_staged

                        discard_staged(staged)
                    except Exception:
                        pass
                    staged = None
                    if self._wait_for_update(self._update_interval):
                        return
                    continue
                _log_line(
                    f"auto-update: applied {staged.version}, restarting")
                self._applied_update_version = staged.version
                staged = None
                restarted = False
                restart_reason = ""
                if self.restart_handler is not None:
                    try:
                        # 成功时 exec 换进程不返回；返回 False/抛错
                        # 说明重启没成，旧进程继续服务（文件已是新版，
                        # 页面刷新拿新页面）。循环不能就此退出，
                        # 否则之后的新版再也不会自动更新。
                        restarted = bool(self.restart_handler(self))
                    except Exception as exc:
                        restart_reason = str(exc)
                        _log_line(
                            f"auto-update: restart error {exc}")
                self._restarting = False
                if restarted:
                    self._set_update_state("idle")
                    return
                # a-Shell 里 exec 可能根本不可用：明确告诉用户
                # 新版已装好，请删后台重新进并输入 seal 打开，
                # 不许假装已更新完静默跑旧代码。
                self._set_update_state(
                    "restart_needed", self._applied_update_version,
                    "新版已装好，请删后台重新进，输入 seal 打开")
                _log_line(
                    "auto-update: restart did not exec"
                    + (f" ({restart_reason})" if restart_reason else "")
                    + ", waiting for manual restart")
                if self._wait_for_update(self._update_interval):
                    return

    def stop(self) -> None:
        self._shutdown.set()
        self.bridge.cancel()
        httpd, self._httpd = self._httpd, None
        if httpd is not None:
            try:
                httpd.server_close()
            except OSError:
                pass
        # 会话与引导码随进程/服务器结束失效。
        with self._lock:
            self._sessions.clear()
            self._csrf_token = ""
            self._bootstrap_digest = None

    def wait(self, timeout: float | None = None) -> bool:
        """等 quit 动作或 stop；返回是否已结束。"""
        return self._shutdown.wait(timeout)

    def _bind(self) -> None:
        handler = _make_handler(self)
        httpd = _Listener((HOST, self._requested_port), handler)
        httpd.timeout = 0.5
        self.port = int(httpd.server_address[1])
        self._requested_port = self.port
        self._httpd = httpd

    def _serve_loop(self) -> None:
        last = time.monotonic()
        while not self._shutdown.is_set():
            httpd = self._httpd
            if httpd is None:
                break
            try:
                httpd.handle_request()
            except OSError:
                if self._shutdown.is_set():
                    break
                self._rebuild()
                last = time.monotonic()
                continue
            now = time.monotonic()
            if now - last > 5.0 and not self._shutdown.is_set():
                # iOS 挂起过：旧监听 socket 可能已失效，同端口重建。
                self._rebuild()
            last = time.monotonic()

    def _rebuild(self) -> None:
        old, self._httpd = self._httpd, None
        if old is not None:
            try:
                old.server_close()
            except OSError:
                pass
        for _ in range(20):
            if self._shutdown.is_set():
                return
            try:
                self._bind()
                return
            except OSError:
                time.sleep(0.25)

    # ---------- 会话 ----------

    def _issue_session(self) -> tuple[str, str]:
        """发一对新会话/CSRF（调用方持锁）。旧会话不失效，多页并存。"""
        session = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(32)
        now = time.monotonic()
        # 顺手清过期会话，防 dict 无界长。
        for digest in [
            d for d, rec in self._sessions.items()
            if now > rec["expires"] or now > rec["deadline"]
        ]:
            del self._sessions[digest]
        self._sessions[_digest(session)] = {
            "expires": now + SESSION_TTL,
            "deadline": now + SESSION_ABSOLUTE_TTL,
            "csrf_digest": _digest(csrf),
        }
        self._csrf_token = csrf
        return session, csrf

    def _exchange_bootstrap(
        self, code: str
    ) -> tuple[str, str] | None:
        """引导码换会话；失败/过期返回 None。

        引导码在本次运行内可重复换：切后台重载、会话超时、令牌
        被轮换后，页面靠它自动重建会话，不许报「会话已失效」死路。
        """
        with self._lock:
            if (
                self._bootstrap_digest is None
                or time.monotonic() > self._bootstrap_expires
            ):
                self._bootstrap_digest = None
                return None
            if not _matches(code, self._bootstrap_digest):
                self._bootstrap_failures += 1
                if self._bootstrap_failures >= 10:
                    self._bootstrap_digest = None
                return None
            return self._issue_session()

    def _unlock_session(
        self, passphrase: str | None
    ) -> tuple[str, str] | None:
        """口令恢复会话：引导码失效（服务重启后旧页面）时用。

        passphrase 为 None 表示用记住的口令静默恢复；没记住或
        口令不对返回 None，页面再弹口令框。手输错口令限速，
        防本机其他脚本拿这个接口猜口令。
        """
        if self.unlock_verifier is None:
            return None
        with self._lock:
            if time.monotonic() < self._unlock_locked_until:
                return None
        try:
            ok = bool(self.unlock_verifier(passphrase))
        except Exception:
            ok = False
        with self._lock:
            if not ok:
                if passphrase is not None:
                    self._unlock_failures += 1
                    if self._unlock_failures >= 5:
                        self._unlock_failures = 0
                        self._unlock_locked_until = (
                            time.monotonic() + 60)
                return None
            self._unlock_failures = 0
            return self._issue_session()

    def _session_record(
        self, cookie_header: str | None, header_value: str | None
    ) -> dict[str, Any] | None:
        """按令牌找会话记录（调用方持锁）；过期清掉并返回 None。"""
        # a-Shell 内置浏览器不存 cookie，会话改走自定义头；cookie 仅作兼容。
        value = header_value or _cookie_value(cookie_header, COOKIE_NAME)
        if not value:
            return None
        digest = _digest(value)
        record = self._sessions.get(digest)
        if record is None:
            return None
        now = time.monotonic()
        if now > record["expires"] or now > record["deadline"]:
            del self._sessions[digest]
            return None
        record["expires"] = min(now + SESSION_TTL, record["deadline"])
        return record

    def _check_session(
        self, cookie_header: str | None, header_value: str | None = None
    ) -> bool:
        with self._lock:
            return self._session_record(cookie_header, header_value) is not None

    def _check_csrf(
        self, token: str | None,
        cookie_header: str | None = None,
        header_value: str | None = None,
    ) -> bool:
        with self._lock:
            record = self._session_record(cookie_header, header_value)
            return record is not None and _matches(
                token, record["csrf_digest"])

    def _page_html(self) -> tuple[str, str]:
        # 自更新换了磁盘文件：重读模板，刷新即新版页面。
        version = _disk_version()
        if version != self._template_version:
            try:
                self._page_template = Path(__file__).with_name(
                    "page.html").read_text(encoding="utf-8")
                self._template_version = version
            except OSError:
                pass
        nonce = secrets.token_urlsafe(16)
        html = (
            self._page_template.replace("__CSP_NONCE__", nonce)
            .replace("__CSRF_TOKEN__", self._csrf_token)
            .replace("__MODE__", self.bridge.mode)
        )
        return html, nonce

    # ---------- 动作 ----------

    def _call_runner(self, mode, callbacks, cancelled, app, options=None):
        import inspect

        try:
            params = inspect.signature(self.runner).parameters
            variadic = any(
                p.kind == inspect.Parameter.VAR_POSITIONAL
                for p in params.values()
            )
            accepts_app = len(params) >= 4 or variadic
            accepts_options = len(params) >= 5 or variadic
        except (TypeError, ValueError):
            accepts_app = app is not None
            accepts_options = options is not None
        if accepts_options:
            return self.runner(mode, callbacks, cancelled, app, options)
        if accepts_app:
            return self.runner(mode, callbacks, cancelled, app)
        return self.runner(mode, callbacks, cancelled)

    def _start_run(self, mode: str, app: Any = None,
                   options: dict | None = None) -> bool:
        return self._start_queue([(mode, app, options)])

    def _start_queue(self, jobs: list) -> bool:
        jobs = [
            (job[0], job[1] if len(job) > 1 else None,
             job[2] if len(job) > 2 else None)
            for job in jobs
        ]
        if not jobs or any(m not in RUN_MODES for m, _a, _o in jobs):
            return False
        first_mode, first_app, first_options = jobs[0]
        with self._update_gate:
            if self._restarting:
                return False
            begun = self.bridge.begin(
                first_mode,
                str(getattr(first_app, "id", "") or ""),
                str(getattr(first_app, "name", "") or ""),
                pair_force=bool((first_options or {}).get("force_pair")),
                queue_total=len(jobs) if len(jobs) > 1 else 0,
            )
        if not begun:
            return False
        cancelled = self.bridge.cancelled
        callbacks = self.bridge.callbacks()

        def run() -> None:
            failures: list[str] = []
            successes = 0
            last_result = None
            seal_result = None
            for position, (job_mode, job_app, job_options) in enumerate(jobs, 1):
                if cancelled.is_set():
                    break
                if len(jobs) > 1:
                    # 续签全部：逐个跑，单个失败不挡后面的。
                    self.bridge.mode = job_mode
                    self.bridge.pair_force = bool(
                        (job_options or {}).get("force_pair"))
                    self.bridge.queue_position = position
                    self.bridge.queue_total = len(jobs)
                    self.bridge.running_app_id = str(
                        getattr(job_app, "id", "") or ""
                    )
                    self.bridge.running_app_name = str(
                        getattr(job_app, "name", "") or ""
                    )
                    with self.bridge._lock:
                        self.bridge._steps = {
                            step.step_id: {
                                "status": "pending",
                                "message": "",
                                "progress": None,
                            }
                            for step in (*INSTALL_STEPS, DOCTOR_STEP)
                        }
                try:
                    result = self._call_runner(
                        job_mode, callbacks, cancelled, job_app, job_options
                    )
                except CancelledError as exc:
                    message = exc.message
                    if len(jobs) > 1:
                        message = (f"已取消，已续签 {successes}/{len(jobs)}。"
                                   + (f"失败 {len(failures)} 个："
                                      + "；".join(failures)
                                      if failures else ""))
                    self.bridge.fail(
                        exc.step or job_mode, message, cancelled=True
                    )
                    return
                except StepError as exc:
                    if len(jobs) == 1:
                        self.bridge.fail(exc.step or job_mode, exc.message)
                        return
                    failures.append(
                        f"{getattr(job_app, 'name', '应用')}：{exc.message}"
                    )
                    self.bridge.queue_failed = len(failures)
                    continue
                except Exception as exc:  # 不把异常原文（含秘密）给页面
                    if len(jobs) == 1:
                        self.bridge.fail(
                            job_mode, f"安装失败：{redact_text(exc)}"
                        )
                        return
                    failures.append(
                        f"{getattr(job_app, 'name', '应用')}：{redact_text(exc)}"
                    )
                    self.bridge.queue_failed = len(failures)
                    continue
                last_result = result
                if getattr(result, "is_seal", False):
                    seal_result = result
                successes += 1
                self.bridge.queue_done = successes
                if self.app_service is not None and job_app is not None:
                    try:
                        self.app_service.on_installed(
                            job_app, result,
                            options=job_options, mode=job_mode,
                        )
                    except TypeError:
                        # 旧签名兼容（测试替身）
                        try:
                            self.app_service.on_installed(job_app, result)
                        except Exception as exc:
                            _log_line(
                                "registry: expiry sync failed: "
                                + redact_text(exc))
                    except Exception as exc:
                        # 有效期回写失败不许静默：列表会停在旧到期，
                        # 日志里要能查到。
                        _log_line(
                            "registry: expiry sync failed: "
                            + redact_text(exc))
            if cancelled.is_set():
                message = "已取消。"
                if len(jobs) > 1:
                    message = f"已取消，已续签 {successes}/{len(jobs)}。"
                self.bridge.fail(first_mode, message, cancelled=True)
            elif failures:
                self.bridge.fail(
                    first_mode,
                    f"成功 {successes}/{len(jobs)}，失败 {len(failures)} 个："
                    + "；".join(failures),
                )
            else:
                summary = ""
                if len(jobs) > 1:
                    summary = f"{len(jobs)} 个应用已全部续签成功。"
                self.bridge.finish(last_result, summary=summary,
                                   cert_result=seal_result)

        self._runner_thread = threading.Thread(
            target=run, name="seal-guide-runner", daemon=True
        )
        self._runner_thread.start()
        return True

    def handle_action(self, payload: dict) -> tuple[int, dict]:
        action = payload.get("action")
        if action not in ALLOWED_ACTIONS:
            return 400, {"ok": False, "error": "未知动作"}
        if action in ("set_tab", "set_ui"):
            tab = payload.get("tab")
            view = payload.get("view")
            if self.app_service is None or (
                    tab not in ("pending", "installed")
                    and view not in UI_VIEWS):
                return 400, {"ok": False, "error": "页签无效"}
            self.app_service.set_ui(
                tab if tab in ("pending", "installed") else None,
                view if view in UI_VIEWS else None,
                cert_email=payload.get("cert_email"),
                cert_return=payload.get("cert_return"))
            return 200, {"ok": True}
        if action in ("set_login_draft", "get_login_draft",
                      "clear_login_draft"):
            if action == "clear_login_draft":
                with self._login_draft_lock:
                    self._login_draft = {"email": "", "password": "",
                                         "expires": 0.0}
                return 200, {"ok": True}
            if action == "get_login_draft":
                with self._login_draft_lock:
                    draft = dict(self._login_draft)
                    if draft["expires"] <= time.monotonic():
                        self._login_draft = {
                            "email": "", "password": "", "expires": 0.0}
                        draft = dict(self._login_draft)
                return 200, {"ok": True, "email": draft["email"],
                             "password": draft["password"]}
            email = payload.get("email")
            password = payload.get("password")
            if not isinstance(email, str) or len(email) > 254 \
                    or not isinstance(password, str) \
                    or len(password) > 512:
                return 400, {"ok": False, "error": "账号草稿无效"}
            with self._login_draft_lock:
                self._login_draft = {
                    "email": email,
                    "password": password,
                    "expires": time.monotonic() + LOGIN_DRAFT_TTL,
                }
            return 200, {"ok": True}
        if action == "refresh_portal_apps":
            email = str(payload.get("email") or "").strip()
            if not email or self.app_service is None:
                return 400, {"ok": False, "error": "账号无效"}
            self.app_service.refresh_portal_app_ids_async(
                email, force=True)
            return 200, {"ok": True}
        if action == "set_remember_passphrase":
            enabled = payload.get("enabled")
            if not isinstance(enabled, bool) or self.app_service is None:
                return 400, {"ok": False, "error": "开关无效"}
            if not self.app_service.set_remember_passphrase(enabled):
                return 409, {"ok": False,
                             "error": "当前口令不可用，重新运行 seal 后再开"}
            return 200, {"ok": True}
        if action == "clear_log":
            if payload.get("confirmed") is not True:
                return 400, {"ok": False, "error": "清空前需要确认"}
            try:
                cleared = self.log_clearer()
            except Exception:
                cleared = False
            if not cleared:
                return 500, {"ok": False,
                             "error": "清空日志失败，请重试。"}
            return 200, {"ok": True}
        if action == "reset_login_environment":
            if payload.get("confirmed") is not True:
                return 400, {"ok": False, "error": "重置前需要确认"}
            if self.app_service is None:
                return 400, {"ok": False, "error": "账号列表未就绪"}
            if self.bridge.phase == "running":
                return 409, {"ok": False,
                             "error": "正在运行，完成后再重置"}
            try:
                cleared = self.app_service.reset_login_environment()
            except Exception:
                return 500, {"ok": False,
                             "error": "重置登录环境失败，请重试。"}
            _log_line("login: environment reset, cleared %d entries"
                      % len(cleared))
            return 200, {"ok": True,
                         "message": "登录环境已重置，下次登录重新生成。"}
        if action == "retry_update":
            # 兼容旧页面/手动检查动作；新版页面点按只弹手动
            # 更新说明，不再靠这里承诺安装器内更新。
            if self._restart_pending() or \
                    self._update_state_snapshot().get("status") \
                    == "restart_needed":
                if self.bridge.phase == "running":
                    return 409, {"ok": False,
                                 "error": "正在签名或续签，完成后再重启"}
                restarted = False
                if self.restart_handler is not None \
                        and not self._restarting:
                    with self._update_gate:
                        self._restarting = True
                        try:
                            restarted = bool(
                                self.restart_handler(self))
                        except Exception as exc:
                            _log_line(
                                "auto-update: manual restart error "
                                f"{exc}")
                        finally:
                            self._restarting = False
                if restarted:
                    return 200, {"ok": True}
                _log_line(
                    "auto-update: manual restart did not exec, "
                    "tell user to quit and run seal")
                return 500, {
                    "ok": False,
                    "error": "删掉 a-Shell 后台，重新打开 a-Shell，"
                             "输入 seal 回车即更新打开。"}
            if self._restarting:
                return 200, {"ok": True,
                             "message": "正在安装新版…"}  # 别打断
            state = self._update_state_snapshot()
            status = state.get("status")
            if status in ("checking", "downloading", "applying"):
                # 已在查/下载/安装：不重复触发，横幅给手动出路
                return 200, {"ok": True, "message": "正在更新…"}
            busy = not self._idle_for_update()
            if status == "waiting" and not busy:
                # 新版已下载校验好且空闲：后台逻辑可唤醒换入；
                # 页面文案仍只给删后台输入 seal 的出路。
                self._update_wake.set()
                _log_line("auto-update: manual apply requested")
                return 200, {"ok": True, "message": "正在安装新版…"}
            if status not in ("available", "waiting", "failed"):
                self._set_update_state("checking")
            if not self.request_update_check(manual=True):
                if status not in ("available", "waiting", "failed"):
                    self._set_update_state("idle")
                return 409, {"ok": False,
                             "error": "请删后台重新进，输入 seal 更新"}
            _log_line("auto-update: manual retry requested")
            if busy and (status in ("available", "waiting", "failed")
                         or state.get("version")):
                # 已知有新版：下载暂存不打断签名/上传；回复
                # 只给手动出路，不承诺自动完成。
                return 200, {
                    "ok": True,
                    "message": "请删后台重新进，输入 seal 更新"}
            return 200, {"ok": True, "message": "正在更新…"}
        if action == "save_seal_certificate":
            if self.app_service is None:
                return 400, {"ok": False, "error": "账号列表未就绪"}
            if self.bridge.phase == "running":
                return 409, {"ok": False,
                             "error": "正在签名或续签，完成后再导出证书"}
            offer = self.bridge.cert_export_offer()
            if not offer:
                return 409, {"ok": False,
                             "error": "没有可导出的证书，先签一次 Seal。"}
            status, data = self.app_service.save_seal_certificate(
                offer["email"], offer["serial"])
            if status == 200:
                self.bridge.clear_cert_export_offer()
            return status, data
        if action in ("export_certificate", "import_certificate"):
            if self.app_service is None:
                return 400, {"ok": False, "error": "账号列表未就绪"}
            if self.bridge.phase == "running":
                return 409, {"ok": False,
                             "error": "正在签名或续签，完成后再导入导出证书"}
            email = payload.get("email")
            password = payload.get("password")
            if not isinstance(email, str) or not email.strip() \
                    or len(email) > 254:
                return 400, {"ok": False, "error": "缺少账号"}
            if not isinstance(password, str) or len(password) > 512:
                return 400, {"ok": False, "error": "p12 口令无效"}
            if action == "export_certificate":
                return self.app_service.export_certificate(
                    email.strip(), password)
            raw = payload.get("p12_base64")
            if not isinstance(raw, str) or not raw \
                    or len(raw) > 400 * 1024:
                return 400, {"ok": False, "error": "p12 文件无效"}
            import base64

            try:
                data = base64.b64decode(raw.encode("ascii"), validate=True)
            except (ValueError, UnicodeEncodeError):
                return 400, {"ok": False, "error": "p12 文件无效"}
            return self.app_service.import_certificate(
                email.strip(), data, password)
        if action == "refresh_list":
            if self.app_service is None:
                return 400, {"ok": False, "error": "应用列表未就绪"}
            self.app_service.reconcile_installed_async(force=True)
            return 200, {"ok": True,
                         "reconcile": dict(
                             self.app_service._reconcile_state)}
        if action == "start":
            mode = payload.get("mode") or self.bridge.mode
            if not isinstance(mode, str) or not self._start_run(mode):
                return 409, {"ok": False, "error": "安装正在进行或模式无效"}
            return 200, {"ok": True}
        if action in ("install_app", "refresh_app", "refresh_all", "delete_app"):
            if self.app_service is None:
                return 400, {"ok": False, "error": "应用列表未就绪"}
            if action == "refresh_all":
                jobs = self.app_service.refresh_jobs()
                if not jobs:
                    return 409, {"ok": False, "error": "没有已安装应用可续签"}
                if not self._start_queue(jobs):
                    return 409, {"ok": False, "error": "正在运行中"}
                return 200, {"ok": True}
            app_id = payload.get("app_id")
            if not isinstance(app_id, str) or not app_id:
                return 400, {"ok": False, "error": "缺少应用"}
            if action == "delete_app":
                which = payload.get("which")
                if which not in ("pending", "installed"):
                    return 400, {"ok": False, "error": "删除类型无效"}
                if self.bridge.phase == "running" and \
                        self.bridge.running_app_id == app_id:
                    # 只拦正在签名/续签的那个应用；其他应用运行中
                    # 也可移除，不许一个任务卡住全部删除。
                    return 409, {"ok": False,
                                 "error": "这个应用正在签名或续签，完成后再删除"}
                if not self.app_service.delete(app_id, which):
                    return 409, {"ok": False, "error": "这个记录删不掉"}
                return 200, {"ok": True}
            mode = "install" if action == "install_app" else "refresh"
            app = self.app_service.prepare(app_id, mode)
            if app is None:
                return 409, {"ok": False, "error": "应用不存在或安装包不在了"}
            options = None
            if action == "install_app":
                raw_bundle_id = payload.get("bundle_id")
                if raw_bundle_id is not None and (
                    not isinstance(raw_bundle_id, str)
                    or len(raw_bundle_id) > 255
                ):
                    return 400, {"ok": False, "error": "Bundle ID 格式不对：要用反向域名，如 com.example.app。"}
                if isinstance(raw_bundle_id, str) and raw_bundle_id.strip():
                    from .identity import validate_bundle_id

                    try:
                        custom = validate_bundle_id(raw_bundle_id)
                    except ValueError as exc:
                        return 400, {"ok": False, "error": redact_text(exc)}
                    options = {"bundle_id": custom}
                raw_account = payload.get("account_email")
                if raw_account is not None:
                    if not isinstance(raw_account, str) or len(raw_account) > 254:
                        return 400, {"ok": False, "error": "签名账户无效"}
                    if raw_account.strip():
                        email = raw_account.strip().lower()
                        if not self.app_service.select_account(email):
                            return 400, {"ok": False, "error": "这个账号不在列表里"}
                        options = dict(options or {}, account_email=email)
                # 自定义名/图标/内存限制（空名/缺省=不改，auto=不动）
                from .seal_package import (
                    clean_app_name,
                    clean_memory_limit,
                    validate_icon_png,
                )

                try:
                    raw_name = payload.get("app_name")
                    if raw_name is not None and not isinstance(raw_name, str):
                        return 400, {"ok": False, "error": "应用名称无效：请输入 1–60 个字的名称。"}
                    if isinstance(raw_name, str) and raw_name.strip():
                        options = dict(
                            options or {}, app_name=clean_app_name(raw_name)
                        )
                    raw_memory = payload.get("memory_limit")
                    if raw_memory is not None:
                        memory_mode = clean_memory_limit(raw_memory)
                        if memory_mode != "auto":
                            options = dict(
                                options or {}, memory_limit=memory_mode
                            )
                    raw_icon = payload.get("icon_png_base64")
                    # 空串 = 没换图标（页面旧版无条件发空字段）：
                    # 正常 IPA 不该被报「图片有问题」。
                    if isinstance(raw_icon, str) and not raw_icon.strip():
                        raw_icon = None
                    if raw_icon is not None:
                        if not isinstance(raw_icon, str):
                            return 400, {"ok": False, "error": "图标无效：请选择 PNG 图片。"}
                        import base64

                        try:
                            icon_bytes = base64.b64decode(
                                raw_icon.encode("ascii"), validate=True
                            )
                        except (ValueError, UnicodeEncodeError):
                            return 400, {"ok": False, "error": "图标无效：请选择 PNG 图片。"}
                        options = dict(
                            options or {},
                            icon_png=validate_icon_png(icon_bytes),
                        )
                except ValueError as exc:
                    return 400, {"ok": False, "error": redact_text(exc)}
                from .identity import is_seal_bundle_id

                if (getattr(app, "source", "") == "seal"
                        or is_seal_bundle_id(
                            getattr(app, "bundle_id", ""))) \
                        and options and (
                    options.get("app_name") or options.get("icon_png")
                    or options.get("memory_limit")
                ):
                    return 400, {
                        "ok": False,
                        "error": "Seal 不能改名、换图标或改内存限制："
                                 "会影响 Seal 自身续签。",
                    }
            if not self._start_run(mode, app, options):
                return 409, {"ok": False, "error": "正在运行中"}
            return 200, {"ok": True}
        if action == "pair_only":
            force = payload.get("force") is True
            if not self._start_run("pair", options={"force_pair": force}):
                return 409, {"ok": False, "error": "正在运行中，等当前任务结束"}
            return 200, {"ok": True}
        if action == "check_connection":
            if not self._start_run("check"):
                return 409, {"ok": False, "error": "正在运行中，等当前任务结束"}
            return 200, {"ok": True}
        if action in ("select_account", "delete_account"):
            if self.app_service is None:
                return 400, {"ok": False, "error": "账号列表未就绪"}
            email = payload.get("email")
            if not isinstance(email, str) or not email.strip() or len(email) > 254:
                return 400, {"ok": False, "error": "缺少账号"}
            if self.bridge.phase == "running":
                return 409, {"ok": False, "error": "运行中不能切换或删除账号"}
            if action == "select_account":
                if not self.app_service.select_account(email):
                    return 409, {"ok": False, "error": "这个账号不在列表里"}
            elif not self.app_service.delete_account(email):
                return 409, {"ok": False, "error": "这个账号不在列表里"}
            return 200, {"ok": True}
        if action == "login_only":
            email = payload.get("email")
            password = payload.get("password")
            if not isinstance(email, str) or not email.strip() or len(email) > 254:
                return 400, {"ok": False, "error": "请输入 Apple ID 邮箱或手机号"}
            if not isinstance(password, str) or not password or len(password) > 512:
                return 400, {"ok": False, "error": "请输入密码"}
            # 添加/重新验证账号：跳过已存会话，成功后新增或更新该账号；密码只进内存。
            with self._login_draft_lock:
                self._login_draft = {
                    "email": email.strip(),
                    "password": password,
                    "expires": time.monotonic() + LOGIN_DRAFT_TTL,
                }
            if not self._start_run("login", options={
                "force_login": True,
                "email": email.strip(),
                "password": password,
            }):
                return 409, {"ok": False, "error": "正在运行中，等当前任务结束"}
            return 200, {"ok": True}
        if action == "answer":
            question_id = payload.get("question_id")
            if not isinstance(question_id, str) or not self.bridge.answer(
                question_id, payload
            ):
                return 409, {"ok": False, "error": "提问已失效或回答无效"}
            return 200, {"ok": True}
        if action == "cancel":
            self.bridge.cancel()
            return 200, {"ok": True}
        # quit
        self.bridge.cancel()
        threading.Timer(0.2, self.stop).start()
        return 200, {"ok": True}


def _cookie_value(header: str | None, name: str) -> str | None:
    if not header:
        return None
    for part in header.split(";"):
        key, sep, value = part.strip().partition("=")
        if sep and key == name:
            return value
    return None


def _make_handler(guide: GuideServer) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "SealInstaller"
        sys_version = ""

        def log_message(self, format: str, *args: Any) -> None:
            pass  # URL 含一次性引导码，永不写日志

        # ---------- 响应 ----------

        def _send(self, status: int, body: bytes, content_type: str,
                  extra: dict[str, str] | None = None,
                  nonce: str | None = None) -> None:
            if nonce:
                csp = (
                    "default-src 'none'; "
                    f"script-src 'nonce-{nonce}'; "
                    f"style-src 'nonce-{nonce}'; "
                    "connect-src 'self'; img-src 'self' data:; "
                    "media-src 'self' blob:; base-uri 'none'; "
                    "form-action 'none'; frame-ancestors 'none'"
                )
            else:
                csp = "default-src 'none'; frame-ancestors 'none'"
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Security-Policy", csp)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            for key, value in (extra or {}).items():
                self.send_header(key, value)
            self.end_headers()
            if body:
                self.wfile.write(body)

        def _json(self, status: int, data: dict,
                  extra: dict[str, str] | None = None) -> None:
            body = json.dumps(data, ensure_ascii=False).encode("utf-8")
            self._send(status, body, "application/json; charset=utf-8", extra)

        def _error(self, status: int, message: str) -> None:
            self._json(status, {"ok": False, "error": message})

        # ---------- 校验 ----------

        def _host_ok(self) -> bool:
            host = self.headers.get("Host") or ""
            return hmac.compare_digest(host, f"{HOST}:{guide.port}")

        def _origin_ok(self) -> bool:
            origin = self.headers.get("Origin")
            if origin is None:
                return True
            return hmac.compare_digest(origin, guide.origin)

        def _session_ok(self) -> bool:
            return guide._check_session(
                self.headers.get("Cookie"), self.headers.get("X-Seal-Session")
            )

        # ---------- 路由 ----------

        def do_GET(self) -> None:
            if not self._host_ok():
                self._error(403, "Host 不允许")
                return
            path = urlsplit(self.path).path
            if path.startswith("/bootstrap/"):
                code = path[len("/bootstrap/"):]
                if not code or "/" in code:
                    self._error(403, "引导码无效")
                    return
                issued = guide._exchange_bootstrap(code)
                if issued is None:
                    self._error(403, "引导码无效或已过期")
                    return
                session, _csrf = issued
                cookie = (
                    f"{COOKIE_NAME}={session}; HttpOnly; SameSite=Strict; "
                    f"Path=/; Max-Age={SESSION_ABSOLUTE_TTL}"
                )
                self._send(303, b"", "text/plain; charset=utf-8",
                           {"Location": "/", "Set-Cookie": cookie})
                return
            if path == "/":
                guide.request_update_check(force=True)
                # 页面外壳不含秘密；引导码在 URL fragment 里，由页面 JS
                # POST /api/bootstrap 换会话（内置浏览器不存 cookie）。
                html, nonce = guide._page_html()
                self._send(200, html.encode("utf-8"),
                           "text/html; charset=utf-8", nonce=nonce)
                return
            if not self._session_ok():
                self._error(401, SESSION_INVALID)
                return
            if path == "/api/state":
                # 轮询主动触发更新检查（服务端节流）；回前台的
                # force 轮询带 wake=1，立即查不等 60 秒周期。
                wake = parse_qs(urlsplit(self.path).query).get("wake")
                guide.request_update_check(force=bool(wake))
                self._json(200, {"ok": True, "state": guide.bridge.snapshot()})
            elif path == "/api/log":
                try:
                    lines = guide.log_provider()
                except Exception:
                    lines = []
                safe = [redact_text(line)[:500]
                        for line in list(lines)[-MAX_LOG_LINES:]]
                self._json(200, {"ok": True, "lines": safe})
            else:
                self._error(404, "不存在")

        def do_POST(self) -> None:
            with guide._active_posts_lock:
                guide._active_posts += 1
            try:
                self._do_post()
            finally:
                with guide._active_posts_lock:
                    guide._active_posts -= 1

        def _do_post(self) -> None:
            if not self._host_ok():
                self._error(403, "Host 不允许")
                return
            path = urlsplit(self.path).path
            if path in ("/api/bootstrap", "/api/unlock"):
                # 会话建立/恢复：引导码自动重换，或口令恢复
                # （remembered=true 用记住的口令静默恢复）。
                if not self._origin_ok():
                    self._error(403, "Origin 不允许")
                    return
                if self.headers.get("X-Seal-Request") != "1":
                    self._error(403, "缺少自定义请求头")
                    return
                payload = self._read_json_body()
                if payload is None:
                    return
                if path == "/api/bootstrap":
                    code = payload.get("code")
                    issued = (
                        guide._exchange_bootstrap(code)
                        if isinstance(code, str) and code else None)
                    if issued is None:
                        self._error(403, "引导码无效或已过期")
                        return
                else:
                    if payload.get("remembered") is True:
                        issued = guide._unlock_session(None)
                        if issued is None:
                            self._error(
                                403, "没有记住的口令，请输入保险库口令")
                            return
                    else:
                        passphrase = payload.get("passphrase")
                        issued = (
                            guide._unlock_session(passphrase)
                            if isinstance(passphrase, str) and passphrase
                            else None)
                        if issued is None:
                            self._error(
                                403, "口令不对，检查后再输一次")
                            return
                session, csrf = issued
                self._json(200, {
                    "ok": True, "session": session, "csrf": csrf,
                })
                return
            if path == "/api/upload":
                self._handle_upload()
                return
            if path == "/api/export-pairing":
                self._handle_export_pairing()
                return
            if path == "/api/import-pairing":
                self._handle_import_pairing()
                return
            if path != "/api/action":
                self._error(404, "不存在")
                return
            if not self._session_ok():
                self._error(401, SESSION_INVALID)
                return
            if not self._origin_ok():
                self._error(403, "Origin 不允许")
                return
            if self.headers.get("X-Seal-Request") != "1":
                self._error(403, "缺少自定义请求头")
                return
            if not guide._check_csrf(self.headers.get("X-Seal-CSRF"),
                              self.headers.get("Cookie"),
                              self.headers.get("X-Seal-Session")):
                self._error(403, "CSRF 校验失败")
                return
            content_type = (self.headers.get("Content-Type") or "").split(";")[0]
            if content_type.strip() != "application/json":
                self._error(415, "只接受 JSON")
                return
            try:
                length = int(self.headers.get("Content-Length") or "")
            except ValueError:
                self._error(400, "Content-Length 无效")
                return
            if length < 0 or length > MAX_ACTION_BODY:
                self._error(413, "请求过大")
                return
            raw = self.rfile.read(length) if length else b""
            try:
                payload = json.loads(raw.decode("utf-8") or "{}")
            except (ValueError, UnicodeDecodeError):
                self._error(400, "JSON 无效")
                return
            if not isinstance(payload, dict):
                self._error(400, "JSON 必须是对象")
                return
            status, data = guide.handle_action(payload)
            self._json(status, data)

        def _post_auth_ok(self) -> bool:
            """状态变更 POST 的统一校验：会话/Origin/自定义头/CSRF。"""
            if not self._session_ok():
                self._error(401, SESSION_INVALID)
                return False
            if not self._origin_ok():
                self._error(403, "Origin 不允许")
                return False
            if self.headers.get("X-Seal-Request") != "1":
                self._error(403, "缺少自定义请求头")
                return False
            if not guide._check_csrf(self.headers.get("X-Seal-CSRF"),
                              self.headers.get("Cookie"),
                              self.headers.get("X-Seal-Session")):
                self._error(403, "CSRF 校验失败")
                return False
            return True

        def _read_json_body(self) -> dict | None:
            try:
                length = int(self.headers.get("Content-Length") or "")
            except ValueError:
                self._error(400, "Content-Length 无效")
                return None
            if length < 0 or length > MAX_BODY:
                self._error(413, "请求过大")
                return None
            raw = self.rfile.read(length) if length else b""
            try:
                payload = json.loads(raw.decode("utf-8") or "{}")
            except (ValueError, UnicodeDecodeError):
                self._error(400, "JSON 无效")
                return None
            if not isinstance(payload, dict):
                self._error(400, "JSON 必须是对象")
                return None
            return payload

        def _handle_export_pairing(self) -> None:
            """导出配对文件（含私钥）：必须二次确认，警告在页面先讲清。"""
            if not self._post_auth_ok():
                return
            payload = self._read_json_body()
            if payload is None:
                return
            if payload.get("confirmed") is not True:
                self._error(400, "导出前需要确认风险")
                return
            if guide.app_service is None:
                self._error(400, "应用列表未就绪")
                return
            raw = guide.app_service.export_pairing()
            if not raw:
                self._error(409, "还没有配对记录，先配对再导出")
                return
            mode = str(payload.get("mode") or "download")
            if mode == "save":
                # a-Shell 内置浏览器下载常被拦：直接存进文件 App 看得见的
                # ~/Documents/Seal，页面把路径明示给用户。
                try:
                    display = guide.app_service.save_pairing_export(raw)
                except OSError:
                    self._error(500, "保存失败，请改用复制内容")
                    return
                self._json(200, {"ok": True, "saved": display})
                return
            if mode == "copy":
                self._json(200, {"ok": True,
                                 "content": raw.decode("utf-8")})
                return
            self._send(
                200, raw, "application/octet-stream",
                {"Content-Disposition":
                 'attachment; filename="SealPairing.mobiledevicepairing"'},
            )


        def _iter_request_body(self, limit: int):
            """流式读请求体：Content-Length 与 chunked 都认。

            a-Shell WKWebView 大文件 fetch 可能用 chunked 传输，
            BaseHTTPRequestHandler 不解码，旧代码直接报
            Content-Length 无效/把分块帧当文件内容，上传必失败。
            超过 limit 抛 ValueError，中断抛 OSError。
            """
            total = 0
            encoding = (self.headers.get("Transfer-Encoding") or "").lower()
            if "chunked" in encoding:
                while True:
                    line = self.rfile.readline(128)
                    if not line:
                        raise OSError("上传中断")
                    try:
                        size = int(line.split(b";")[0].strip(), 16)
                    except ValueError:
                        raise OSError("上传中断")
                    if size == 0:
                        # 尾部 trailer 读到空行止
                        while True:
                            trailer = self.rfile.readline(8192)
                            if trailer in (b"\r\n", b"\n", b""):
                                break
                        return
                    remaining = size
                    while remaining > 0:
                        chunk = self.rfile.read(min(1 << 20, remaining))
                        if not chunk:
                            raise OSError("上传中断")
                        remaining -= len(chunk)
                        total += len(chunk)
                        if total > limit:
                            raise ValueError("too large")
                        yield chunk
                    if self.rfile.read(2) not in (b"\r\n", b"\n\r"):
                        # 分块尾 CRLF 缺失也容忍：已读字节无法回退，
                        # 后续解析失败会以中断报错，不静默吞。
                        pass
                return
            try:
                length = int(self.headers.get("Content-Length") or "")
            except ValueError:
                raise ValueError("bad length")
            if length < 0 or length > limit:
                raise ValueError("too large" if length > limit else "bad length")
            remaining = length
            while remaining > 0:
                chunk = self.rfile.read(min(1 << 20, remaining))
                if not chunk:
                    raise OSError("上传中断")
                remaining -= len(chunk)
                yield chunk

        def _handle_import_pairing(self) -> None:
            """导入配对文件：原始字节，上限见 MAX_PAIRING_FILE_BYTES。

            解析通过后启动 pair 模式真实验证连接；验证成功才存保险库，
            失败原有配对不动（见 orchestration candidate_pairing）。
            """
            from .orchestration import MAX_PAIRING_FILE_BYTES, parse_pairing_file

            def reject(status: int, message: str) -> None:
                self.close_connection = True
                self._json(status, {"ok": False, "error": message},
                           {"Connection": "close"})

            if not self._session_ok():
                reject(401, SESSION_INVALID)
                return
            if not self._origin_ok():
                reject(403, "Origin 不允许")
                return
            if self.headers.get("X-Seal-Request") != "1":
                reject(403, "缺少自定义请求头")
                return
            if not guide._check_csrf(self.headers.get("X-Seal-CSRF"),
                              self.headers.get("Cookie"),
                              self.headers.get("X-Seal-Session")):
                reject(403, "CSRF 校验失败")
                return
            if guide.bridge.phase == "running":
                reject(409, "运行中不能导入，等当前任务结束")
                return
            try:
                raw = b"".join(
                    self._iter_request_body(MAX_PAIRING_FILE_BYTES))
            except ValueError as exc:
                if str(exc) == "too large":
                    reject(413, "配对文件太大了（上限 "
                               f"{MAX_PAIRING_FILE_BYTES // (1024 * 1024)} MB），"
                               "这不像配对文件")
                else:
                    reject(400, "Content-Length 无效")
                return
            except OSError:
                reject(400, "上传中断，请重试")
                return
            if not raw:
                reject(400, "文件是空的")
                return
            try:
                candidate = parse_pairing_file(raw)
            except ValueError as exc:
                self._json(400, {"ok": False, "error": redact_text(exc)})
                return
            if not guide._start_run(
                "pair", options={"candidate_pairing": candidate}
            ):
                self._json(409, {"ok": False, "error": "正在运行中"})
                return
            self._json(200, {"ok": True, "verifying": True})

        def _handle_upload(self) -> None:
            """上传 IPA：原始字节流式写盘，不进内存；同 session/CSRF 校验。"""
            from .apps import MAX_UPLOAD_BYTES

            def reject(status: int, message: str) -> None:
                # 没读完请求体就拒绝时关连接，避免污染 keep-alive。
                self.close_connection = True
                self._json(
                    status,
                    {"ok": False, "error": message},
                    {"Connection": "close"},
                )

            if guide.app_service is None:
                reject(400, "应用列表未就绪")
                return
            if not self._session_ok():
                reject(401, SESSION_INVALID)
                return
            if not self._origin_ok():
                reject(403, "Origin 不允许")
                return
            if self.headers.get("X-Seal-Request") != "1":
                reject(403, "缺少自定义请求头")
                return
            if not guide._check_csrf(self.headers.get("X-Seal-CSRF"),
                              self.headers.get("Cookie"),
                              self.headers.get("X-Seal-Session")):
                reject(403, "CSRF 校验失败")
                return
            if guide.bridge.phase == "running":
                reject(409, "运行中不能上传，等当前任务结束")
                return
            # chunked 时没有 Content-Length：长度未知，流式边读边限。
            try:
                length = int(self.headers.get("Content-Length") or "")
            except ValueError:
                length = 0
            if length < 0:
                reject(400, "Content-Length 无效")
                return
            if length > MAX_UPLOAD_BYTES:
                reject(413, "文件太大了（上限 2 GB）")
                return
            try:
                temp_path = guide.app_service.new_upload_temp()
            except Exception:
                reject(500, "存不下这个文件，检查剩余空间")
                return
            try:
                free = shutil.disk_usage(temp_path.parent).free
            except OSError:
                free = None
            if free is not None and length and free < length:
                reject(413, "手机剩余空间不够存这个 IPA，"
                            "清出空间后再导入")
                return
            written = 0
            try:
                with open(temp_path, "wb") as handle:
                    for chunk in self._iter_request_body(MAX_UPLOAD_BYTES):
                        handle.write(chunk)
                        written += len(chunk)
                if not written:
                    raise OSError("文件是空的")
            except ValueError:
                try:
                    temp_path.unlink()
                except OSError:
                    pass
                reject(413, "文件太大了（上限 2 GB）")
                return
            except OSError as exc:
                try:
                    temp_path.unlink()
                except OSError:
                    pass
                self.close_connection = True
                message = (
                    "手机剩余空间不够，清出空间后再导入"
                    if exc.errno == 28 else
                    "文件是空的" if str(exc) == "文件是空的"
                    else "上传中断，请重试")
                self._json(
                    400,
                    {"ok": False, "error": message},
                    {"Connection": "close"},
                )
                return
            status, data = guide.app_service.accept_upload(temp_path)
            self._json(status, data)

        def _method_not_allowed(self) -> None:
            self._error(405, "方法不允许")

        do_PUT = _method_not_allowed
        do_DELETE = _method_not_allowed
        do_PATCH = _method_not_allowed
        do_HEAD = _method_not_allowed
        do_OPTIONS = _method_not_allowed

    return Handler


def exec_restart(mode: str, port: int, bootstrap_code: str,
                 passphrase: str | None) -> bool:
    """自动更新后原地 exec 重启加载新代码，保解锁与页面会话。

    口令与引导码只经环境变量交给新进程（读完即清、不落盘、
    不进后续子进程）；同端口监听，旧页面轮询自动找到新服务、
    凭旧引导码换会话、盯版本号刷新到新版，停留在当前页。
    exec 失败返回 False，旧进程继续服务不砖。
    """
    import sys

    os.environ["SEAL_SKIP_UPDATE"] = "1"
    os.environ["SEAL_HANDOFF_BOOTSTRAP"] = bootstrap_code
    os.environ["SEAL_HANDOFF_PORT"] = str(port)
    if passphrase:
        os.environ["SEAL_HANDOFF_PASSPHRASE"] = passphrase
    bin_dir = Path.home() / "Documents" / "bin"
    launcher = next((bin_dir / name for name in ("seal", "mjorb")
                     if (bin_dir / name).is_file()), None)
    command = mode if mode in ("install", "refresh") else "install"
    argv = [sys.executable, str(launcher), command] \
        if launcher is not None else \
        [sys.executable, "-m", "seal_installer.cli", command]
    try:
        sys.stdout.flush()
        sys.stderr.flush()
        os.execv(sys.executable, argv)
    except OSError:
        for name in ("SEAL_HANDOFF_BOOTSTRAP", "SEAL_HANDOFF_PORT",
                     "SEAL_HANDOFF_PASSPHRASE"):
            os.environ.pop(name, None)
        return False
    return True  # pragma: no cover - exec 成功不返回


def serve(
    runner: Runner,
    mode: str = "install",
    *,
    open_browser: bool = True,
    opener: Callable[[str], bool] | None = None,
    log_provider: LogProvider | None = None,
    log_clearer: Callable[[], bool] | None = None,
    port: int = DEFAULT_PORT,
    app_service: Any = None,
    update_checker: Callable[[], Any] | None = None,
    unlock_verifier: Callable[[str | None], bool] | None = None,
    update_stager: Callable[[], Any] | None = None,
    update_applier: Callable[[Any], Any] | None = None,
    restart_handler: Callable[[GuideServer], bool] | None = None,
) -> int:
    """启动页面并阻塞到用户点退出/完成；返回进程退出码语义。

    0 = 安装完成，1 = 失败，130 = 取消。打开页面失败时打印
    一次性地址让用户手动打开（地址只出现在这一次终端输出里）。
    固定端口让服务重启后的旧页面能找到新服务并自动恢复会话。
    """
    guide = GuideServer(
        runner, mode, log_provider=log_provider, log_clearer=log_clearer,
        port=port,
        app_service=app_service, update_checker=update_checker,
        unlock_verifier=unlock_verifier,
        update_stager=update_stager, update_applier=update_applier,
        restart_handler=restart_handler,
    )
    print(f"正在启动页面服务（端口 {port}）…", flush=True)
    try:
        guide.start()
    except Exception as exc:
        print(f"页面服务启动失败：{exc}。删掉 a-Shell 后台重开输入 seal，"
              "或跑安装行修复：curl -fsSL "
              "https://3188447354.github.io/seal-installer/install.sh | sh",
              flush=True)
        return 1
    try:
        if guide.port_fallback_from:
            print(f"端口 {guide.port_fallback_from} 被旧进程占用，"
                  f"已换端口 {guide.port} 打开页面。", flush=True)
        if open_browser:
            print("正在打开浏览器页面…", flush=True)
            open_fn = opener or default_opener
            try:
                opened = bool(open_fn(guide.url))
            except Exception:
                opened = False
            if opened:
                print("页面已打开；没跳过去就切到 a-Shell 内置浏览器。"
                      "终端保持运行，不要关。", flush=True)
            else:
                print("浏览器没自动打开，请在 a-Shell 内置浏览器"
                      "打开这个一次性地址：", flush=True)
                print(guide.url, flush=True)
        else:
            print(f"页面服务已启动（端口 {guide.port}），"
                  "等旧页面自动恢复。", flush=True)
        guide.wait()
    except KeyboardInterrupt:
        print("\n正在退出页面服务…", flush=True)
        guide.bridge.cancel()
    finally:
        phase = guide.bridge.phase
        guide.stop()
    if phase == "done":
        return 0
    if phase == "cancelled":
        return 130
    return 1 if phase == "failed" else 0


class AppService:
    """页面应用列表的后端：登记表 + 保险库真实状态 + 上传接收。"""

    def __init__(self, config: Any, vault: Any):
        from .accounts import AccountRegistry
        from .apps import AppRegistry

        self.config = config
        self.vault = vault
        self.accounts = AccountRegistry(vault)
        self.accounts.accounts()  # 触发旧单账号迁移
        self.registry = AppRegistry(config.state_dir)
        self._sync_seal_record()
        # 设备网络状态（wifi/loopback/cellular）：探测要跑 ifconfig +
        # 回环发包，最长几秒，快照不能同步等。后台单飞刷新 + 缓存，
        # 快照只读缓存；首次还没探到给 null，探到后下一次快照有值。
        self.network_probe = None  # 测试可注入；None 用 doctor.network_state
        self._device_cache: dict = {
            "wifi": None, "loopback": None, "cellular": None,
        }
        self._device_cache_at = 0.0
        self._device_probe_lock = threading.Lock()
        self._device_probing = False
        self._pairing_cache: tuple[bytes, str, str] | None = None
        # 已安装对账：后台单飞 + 节流，查不到设备不误删
        self.installed_probe = None  # 测试可注入；None 用设备服务
        self._reconcile_lock = threading.Lock()
        self._reconciling = False
        self._reconcile_at = 0.0
        self._reconcile_opened = False  # 页面首开主动对账一次
        self._reconcile_state = {"status": "idle", "at": 0, "message": ""}
        # 证书到期补记：旧数据登记没记时后台用已保存会话向门户补，
        # 不等下次登录；单飞+节流，签名运行中不抢会话。
        self.cert_meta_probe = None  # 测试可注入；None 用编排层
        self.busy_provider = None
        # 重置登录环境时清编排核心内存共享登录（install_page 接线）
        self.login_env_resetter = None
        self._cert_meta_lock = threading.Lock()
        self._cert_meta_running = False
        self._cert_meta_at = 0.0
        # App 签名页服务器记录：按账号缓存门户 App ID 列表查询状态
        self.portal_app_ids_probe = None  # 测试可注入；None 用编排层
        self._portal_apps_lock = threading.Lock()
        self._portal_apps_running: set[str] = set()
        self._portal_apps: dict[str, dict] = {}
        # 页面/页签持久化：重载/切后台/重跑都停在原页面原页签
        self._ui_tab, self._ui_view = self._load_ui_state()

    def reset_login_environment(self) -> list:
        """清 ADI/设备身份/路线/URL bag，不删账号/证书/配对/已装。"""
        from . import secret_store

        cleared = secret_store.reset_login_environment(
            self.vault, getattr(self.config, "state_dir", None))
        if self.login_env_resetter is not None:
            try:
                self.login_env_resetter()
            except Exception:
                pass
        return cleared

    def _device_bundle_ids(self):
        """设备完整已装信息 {Bundle ID: {version, build}}；
        版本取设备实际 CFBundleShortVersionString，查不到返回
        None（不误删）。"""
        if self.installed_probe is not None:
            return self.installed_probe()
        from . import secret_store
        from .vendor.baristore.device import services, session as session_mod
        from .vendor.baristore.pairing import identity

        raw = self.vault.get(secret_store.PAIRING_RECORD)
        if not raw:
            return None
        record = identity.PairingRecord.from_bytes(bytes(raw))
        if record is None:
            return None
        # 直连已知端口优先、失败才搜索（open_session 内含搜索
        # 等待）：wait=False 会在动态端口搜索中抛 Searching 被
        # 吞，对账永远等不到结果（真机实证）。
        session = session_mod.open_session(record)
        try:
            apps = services.installed_apps(session)
        finally:
            session.close()
        # installed_apps 只在收到 Complete 后返回，即完整列表
        return {
            str(a["CFBundleIdentifier"]): {
                # Browse 请求的 ReturnAttributes 含
                # CFBundleShortVersionString（services.installed_apps）；
                # 个别系统只回短名时兜底，仍以设备实际版本为准。
                "version": str(
                    a.get("CFBundleShortVersionString")
                    or a.get("ShortVersionString") or ""),
                "build": str(a.get("CFBundleVersion") or ""),
            }
            for a in apps if a.get("CFBundleIdentifier")
        }

    def reconcile_installed_async(self, force: bool = False) -> None:
        """后台对账：不阻塞快照，单飞；轮询触发 20 秒节流，
        页面首开 force 主动对账一次（不等节流窗口）。"""
        import time as _time

        if not any(r.installed for r in self.registry.records()):
            return
        if self.busy_provider is not None and self.busy_provider():
            return  # 签名/安装运行中不抢设备会话
        with self._reconcile_lock:
            if self._reconciling:
                return
            if not force and self._reconcile_at and _time.monotonic() - self._reconcile_at < 20:
                return
            self._reconciling = True
            self._reconcile_at = _time.monotonic()

        self._reconcile_state = {"status": "checking", "at": 0,
                                 "message": ""}

        def work():
            import time as _t

            try:
                ids = self._device_bundle_ids()
                if ids is None:
                    self._reconcile_state = {
                        "status": "no_pairing", "at": int(_t.time()),
                        "message": "未配对，版本未核对"}
                    self._reconcile_log("reconcile: no pairing record")
                else:
                    removed = self.registry.reconcile_installed(ids)
                    versions = {
                        r.signed_id: r.installed_version
                        for r in self.registry.records() if r.installed}
                    self._reconcile_state = {
                        "status": "ok", "at": int(_t.time()),
                        "message": ""}
                    self._reconcile_log(
                        "reconcile: device lists %d apps, "
                        "removed %d records, versions %s"
                        % (len(ids), len(removed), versions))
            except Exception as exc:
                # 未连 Wi-Fi/隧道未通：明确状态给页面，版本
                # 保持登记值并标注未核对；不误删，轮询再试。
                self._reconcile_state = {
                    "status": "unreachable", "at": int(_t.time()),
                    "message": "未连接 Wi-Fi 或回环隧道，已安装版本未核对"}
                self._reconcile_log(
                    "reconcile failed: %s: %s"
                    % (type(exc).__name__, exc))
            finally:
                with self._reconcile_lock:
                    self._reconciling = False

        threading.Thread(
            target=work, name="seal-reconcile", daemon=True).start()

    @staticmethod
    def _reconcile_log(text: str) -> None:
        try:
            from .vendor.baristore.log import line

            line(text)
        except Exception:
            pass

    # -- 页签持久化 -------------------------------------------------------

    def _ui_state_path(self) -> Path:
        return Path(self.config.state_dir) / "ui-state.json"

    def _load_ui_state(self) -> tuple[str, str]:
        try:
            data = json.loads(
                self._ui_state_path().read_text(encoding="utf-8"))
            tab = data.get("tab")
            view = data.get("view")
            return (
                str(tab) if tab in ("pending", "installed")
                else "installed",  # 首次默认已安装
                str(view) if view in UI_VIEWS else "apps")
        except Exception:
            return "installed", "apps"

    def ui_tab(self) -> str:
        return self._ui_tab

    def ui_view(self) -> str:
        return self._ui_view

    def set_ui_tab(self, tab: str) -> None:
        self.set_ui(tab=tab)

    def set_ui(self, tab: str | None = None,
               view: str | None = None,
               cert_email: object = None,
               cert_return: object = None) -> None:
        if tab in ("pending", "installed"):
            self._ui_tab = tab
        if view in UI_VIEWS:
            self._ui_view = view
        try:
            path = self._ui_state_path()
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_suffix(".tmp")
            tmp.write_text(json.dumps({
                "tab": self._ui_tab, "view": self._ui_view}),
                encoding="utf-8")
            tmp.replace(path)
        except Exception:
            pass

    # -- 证书到期补记 -----------------------------------------------------

    def refresh_portal_app_ids_async(self, email: str,
                                     force: bool = False) -> None:
        """App 签名页打开时真查 Apple 服务器 App ID 列表。

        后台单飞（按账号）、30 秒节流（force 绕过）；签名运行中
        不抢会话，明确记 error 让页面提示。结果进快照
        portal_apps，失败带原因，不拿本地登记冒充。"""
        email = str(email or "").strip()
        if not email or self.accounts.is_deleted(email):
            return
        key = email.lower()
        now = time.monotonic()
        with self._portal_apps_lock:
            if key in self._portal_apps_running:
                return
            prev = self._portal_apps.get(key) or {}
            if (not force and prev.get("status") in ("ok", "error")
                    and now - float(prev.get("checked_at") or 0) < 30):
                return
            if self.busy_provider is not None and self.busy_provider():
                self._portal_apps[key] = {
                    "status": "error", "at": int(time.time()),
                    "checked_at": now, "team_id": "", "app_ids": [],
                    "error": "正在签名或续签，完成后重新打开本页查询。",
                }
                return
            self._portal_apps_running.add(key)
            self._portal_apps[key] = {
                "status": "checking", "at": int(time.time()),
                "checked_at": now,
                "team_id": str(prev.get("team_id") or ""),
                "app_ids": list(prev.get("app_ids") or []),
                "certificates": list(prev.get("certificates") or []),
                "error": "",
            }

        def work() -> None:
            try:
                if self.portal_app_ids_probe is not None:
                    result = self.portal_app_ids_probe(email)
                else:
                    from .orchestration import VendorCore

                    result = VendorCore().fetch_portal_app_ids(
                        self.config, self.vault, email)
                if not isinstance(result, dict):
                    result = {"ok": False, "error": "服务器没有返回记录。"}
                with self._portal_apps_lock:
                    if result.get("ok"):
                        self._portal_apps[key] = {
                            "status": "ok", "at": int(time.time()),
                            "checked_at": time.monotonic(),
                            "team_id": str(result.get("team_id") or ""),
                            "app_ids": [
                                a for a in result.get("app_ids") or []
                                if isinstance(a, dict)
                                and a.get("identifier")],
                            "certificates": [
                                c for c in
                                result.get("certificates") or []
                                if isinstance(c, dict)
                                and c.get("serial")],
                            # Apple 名额原值随真查结果进快照，
                            # 页面优先显示这份最新值
                            "appid_used": result.get("appid_used"),
                            "appid_available":
                                result.get("appid_available"),
                            "appid_max": result.get("appid_max"),
                            "error": "",
                        }
                    else:
                        self._portal_apps[key] = {
                            "status": "error", "at": int(time.time()),
                            "checked_at": time.monotonic(),
                            "team_id": "", "app_ids": [],
                            "error": redact_text(result.get("error")
                                         or "查不到 Apple 服务器记录。"),
                        }
            except Exception as exc:
                with self._portal_apps_lock:
                    self._portal_apps[key] = {
                        "status": "error", "at": int(time.time()),
                        "checked_at": time.monotonic(),
                        "team_id": "", "app_ids": [],
                        "error": "查不到 Apple 服务器记录：%s" % redact_text(exc),
                    }
            finally:
                with self._portal_apps_lock:
                    self._portal_apps_running.discard(key)

        threading.Thread(
            target=work, name="seal-portal-apps", daemon=True).start()

    def _refresh_cert_meta_async(self) -> None:
        """有证书（私钥在）但到期没记录的账号，后台补记。
        没证书/没会话不补，页面显示未获取。"""
        if self.busy_provider is not None and self.busy_provider():
            return
        # 证书到期没记录，或名额没查过（can_sign 为 None，含旧版
        # 只记已用数的记录）或名额记录超过 60 秒：后台用已保存
        # 会话真查门户（wd 进账号页即刷新 inventory 同口径），
        # 页面随后显示 Apple 原值；查不到保持 — 不显示假数。
        need_app_id = {
            (r.signing_email or "") for r in self.registry.records()
            if r.installed and not r.portal_app_id
        }
        missing = [
            a["email"] for a in self.accounts.public()
            if a.get("logged_in") and (
                (not a.get("cert_expires") and a.get("key_ready"))
                or a.get("can_sign") is None
                or time.time() - (a.get("appid_quota_at") or 0) > 60
                or a["email"].lower() in need_app_id
                or ("" in need_app_id
                    and len(self.accounts.public()) <= 1)
            )
        ]
        if not missing:
            return
        with self._cert_meta_lock:
            if self._cert_meta_running:
                return
            if self._cert_meta_at and time.monotonic() - self._cert_meta_at < 60:
                return
            self._cert_meta_running = True
            self._cert_meta_at = time.monotonic()

        def work() -> None:
            try:
                for email in missing:
                    if self.cert_meta_probe is not None:
                        self.cert_meta_probe(email)
                    else:
                        from .orchestration import VendorCore

                        VendorCore().refresh_cert_meta(
                            self.config, self.vault, email)
            except Exception:
                pass
            finally:
                with self._cert_meta_lock:
                    self._cert_meta_running = False

        threading.Thread(
            target=work, name="seal-cert-meta", daemon=True).start()

    def _installer_record(self) -> dict:
        from . import secret_store

        try:
            return secret_store.vault_get_json(
                self.vault, secret_store.INSTALLER_RECORD
            ) or {}
        except Exception:
            return {}

    def _sync_seal_record(self) -> None:
        record = self._installer_record()
        self.registry.ensure_seal_official(
            version=str(record.get("version") or ""),
            size=int(record.get("ipa_size") or 0),
            installed_at=int(record.get("installed_at") or 0),
            expires=int(record.get("expires") or 0),
            signed_id=str(record.get("main_id") or ""),
            team_id=str(record.get("team_id") or ""),
            cert_serial=str(record.get("cert_serial") or ""),
            signing_email=str(
                record.get("signing_email")
                or (self.accounts.current_email() if record.get("main_id") else "")
            ),
        )

    def refresh_manifest_version(self) -> None:
        """后台拉签名清单更新官方包版本/大小；失败保持原样并如实标注。"""
        if not getattr(self.config, "manifest_configured", False):
            return
        try:
            from .manifest import parse_manifest
            from .orchestration import _fetch_text_restricted
            from .release import verify_signed_manifest

            record = self._installer_record()
            min_sequence = max(
                int(getattr(self.config, "min_manifest_sequence", 0) or 0),
                int(record.get("manifest_sequence") or 0),
            )
            for url in self.config.manifest_urls:
                try:
                    text = _fetch_text_restricted(
                        url, getattr(self.config, "manifest_timeout", 30.0)
                    )
                    manifest = verify_signed_manifest(
                        text,
                        self.config.release_public_key or b"",
                        min_sequence,
                    )
                    releases = parse_manifest(manifest)
                    latest = max(
                        releases,
                        key=lambda r: (
                            tuple(int(x) for x in r.version.split(".")),
                            r.build,
                        ),
                    )
                    self.registry.ensure_seal_official(
                        version=latest.version, size=latest.size
                    )
                    from .apps import SEAL_APP_ID

                    seal_record = self.registry.get(SEAL_APP_ID)
                    if latest.extensions and not (
                        seal_record and seal_record.extensions_known
                    ):
                        # 官方包未下载时扩展列表以清单为准（真实数据）；
                        # 插件/内存清单里没有，保持 unknown/null。
                        self.registry.update_details(
                            SEAL_APP_ID,
                            extensions=[
                                {
                                    "name": ext.rsplit(".", 1)[-1],
                                    "bundle_id": ext,
                                }
                                for ext in latest.extensions
                            ],
                        )
                    return
                except Exception:
                    continue
        except Exception:
            pass

    def _backfill_team_ids(self, apps_snapshot: dict) -> None:
        record = self._installer_record()
        derived: dict[str, str] = {}
        accounts = self.accounts.accounts()
        # 旧登记（signing_email 字段出现前）只有 signed_id 没有签名
        # 账号：只有一个账号时归属无歧义，可以反推；多账号不猜。
        single = (
            str(accounts[0].get("email") or "") if len(accounts) == 1 else ""
        )
        main_id = str(record.get("main_id") or "")
        prefix = "com.mjorb.seal."
        if main_id.startswith(prefix) and len(main_id) > len(prefix):
            owner = str(record.get("signing_email") or "") or \
                self.accounts.current_email()
            if owner:
                derived[owner.lower()] = main_id[len(prefix):]
        for item in apps_snapshot.get("installed", []):
            signed = str(item.get("signed_id") or "")
            bundle = str(item.get("bundle_id") or "")
            owner = str(item.get("signing_email") or "") or single
            if owner and bundle and signed.startswith(bundle + "."):
                derived.setdefault(owner.lower(), signed[len(bundle) + 1:])
        # 安装记录可能不在保险库（旧版只写了 apps.json 登记）：
        # 直接看登记表记录本身的 signed_id / team_id。
        for app in self.registry.records():
            owner = app.signing_email or single
            if not owner:
                continue
            if app.team_id:
                derived.setdefault(owner.lower(), app.team_id)
            elif app.bundle_id and app.signed_id.startswith(
                app.bundle_id + "."
            ):
                suffix = app.signed_id[len(app.bundle_id) + 1:]
                if suffix and "." not in suffix:
                    derived.setdefault(owner.lower(), suffix)
        for account in accounts:
            email = str(account.get("email") or "")
            if email and not account.get("team_id"):
                team = derived.get(email.lower(), "")
                if team and "." not in team:
                    self.accounts.update_meta(email, team_id=team)
        # 把反推出的归属写回旧登记，下次打开直接命中。
        for app in self.registry.records():
            owner = app.signing_email or single
            team = derived.get(owner.lower(), "") if owner else ""
            if owner and team and "." not in team and (
                not app.signing_email or not app.team_id
            ) and app.signed_id.endswith("." + team):
                self.registry.update_identity(
                    app.id, team_id=team, signing_email=owner
                )

    def _accounts_snapshot(self, apps_snapshot: dict) -> list[dict]:
        result = self.accounts.public()
        counts: dict[str, int] = {}
        for item in apps_snapshot.get("installed", []):
            owner = str(item.get("signing_email") or "").lower()
            if not owner and len(result) == 1:
                # 旧登记没记签名账号：只有一个账号时归属无歧义
                owner = result[0]["email"].lower()
            if owner:
                counts[owner] = counts.get(owner, 0) + 1
        for item in result:
            # wd 已签名数=门户未过期 distinct App ID 数
            # （usedBundleIDCount，含扩展/其他工具注册的）；
            # 没查过门户才退回本地已安装登记数。
            item["signed_count"] = (
                item["appid_used"]
                if isinstance(item.get("appid_used"), int)
                else counts.get(item["email"].lower(), 0))
        return result

    # 设备网络状态缓存有效期：快照轮询频繁，20 秒内不重复探测
    _DEVICE_CACHE_TTL = 20.0

    def _refresh_device_cache(self) -> None:
        """后台单飞刷新 wifi/loopback/cellular 缓存，不阻塞快照。"""
        with self._device_probe_lock:
            if self._device_probing:
                return
            if (
                self._device_cache_at
                and time.monotonic() - self._device_cache_at
                < self._DEVICE_CACHE_TTL
            ):
                return
            self._device_probing = True

        def probe() -> None:
            try:
                if self.network_probe is not None:
                    state = self.network_probe()
                else:
                    from .doctor import network_state

                    state = network_state()
                if isinstance(state, dict):
                    with self._device_probe_lock:
                        self._device_cache = {
                            key: state.get(key)
                            for key in ("wifi", "loopback", "cellular")
                        }
                        self._device_cache_at = time.monotonic()
            except Exception:
                # 失败也记时间节流，避免每次快照都起探测线程
                with self._device_probe_lock:
                    self._device_cache_at = time.monotonic()
            finally:
                with self._device_probe_lock:
                    self._device_probing = False

        threading.Thread(
            target=probe, name="seal-device-probe", daemon=True
        ).start()

    def _device_snapshot(self, ios_version: str) -> dict:
        """设备状态：配对/UDID/名字是真实记录；wifi/loopback/
        cellular 是后台探测缓存（首次 null）；developer_mode
        已配对推断 true（配对本身要求开发者模式且连接时校验），
        未配对 null（测不到，不假装 false）。"""
        from . import secret_store

        self._refresh_device_cache()
        paired = False
        udid = ""
        name = ""
        try:
            raw = self.vault.get(secret_store.PAIRING_RECORD)
        except Exception:
            raw = None
        if raw:
            paired = True
            digest = hashlib.sha256(raw).digest()
            if self._pairing_cache and self._pairing_cache[0] == digest:
                _digest, udid, name = self._pairing_cache
            else:
                try:
                    from .vendor.baristore.pairing import identity

                    record = identity.PairingRecord.from_bytes(raw)
                    if record is not None:
                        udid = str(record.peer.udid or "")
                        name = str(record.peer.name or "")
                except Exception:
                    pass
                self._pairing_cache = (digest, udid, name)
        if not udid or not name:
            installer = self._installer_record()
            udid = udid or str(installer.get("device_udid") or "")
            name = name or str(installer.get("device_name") or "")
        with self._device_probe_lock:
            network = dict(self._device_cache)
        return {
            "paired": paired,
            "udid": udid,
            "name": name,
            "ios_version": ios_version,
            "wifi": network.get("wifi"),
            "loopback": network.get("loopback"),
            "cellular": network.get("cellular"),
            "developer_mode": True if paired else None,
        }

    def _backfill_seal_details(self) -> None:
        """官方包已下载到缓存时解析真实扩展/插件/内存；没下载就
        保持清单已知扩展 + plugins_known=False + memory_limit=null。"""
        from .apps import SEAL_APP_ID, inspect_package_details

        record = self.registry.get(SEAL_APP_ID)
        if record is None or record.plugins_known:
            return
        installer = self._installer_record()
        filename = str(installer.get("ipa_filename") or "")
        if not filename:
            return
        cache_path = (
            Path(self.config.state_dir) / "cache" / Path(filename).name
        )
        if not cache_path.exists():
            return
        details = inspect_package_details(cache_path)
        if details is None:
            return
        self.registry.update_details(
            SEAL_APP_ID,
            extensions=details["extensions"],
            plugins=details["plugins"],
            memory_limit=details["memory_limit"],
            memory_known=True,
        )

    def set_remember_passphrase(self, enabled: bool) -> bool:
        from . import remember

        state_dir = self.config.state_dir
        if not enabled:
            remember.clear(state_dir)
            return True
        passphrase = getattr(self.vault, "passphrase", None)
        if not passphrase:
            return False
        remember.save(state_dir, passphrase)
        return True

    def snapshot_extra(self) -> dict:
        self.accounts.reload()
        current = self.accounts.current() or {}
        email = str(current.get("email") or "")
        ios_version = str(getattr(self.config, "ios_version", "") or "")
        if not ios_version:
            try:
                from .orchestration import _device_ios_version

                ios_version = _device_ios_version() or ""
            except Exception:
                ios_version = ""
        from .orchestration import pairing_route

        self._backfill_seal_details()
        # 页面打开（首次快照）主动对账一次，不等 20 秒节流；
        # 之后轮询按节流重试（隧道后连上也能修正版本）。
        force_reconcile = not self._reconcile_opened
        self._reconcile_opened = True
        self.reconcile_installed_async(force=force_reconcile)
        self._refresh_cert_meta_async()
        apps_snapshot = self.registry.snapshot()
        # 签名抽屉预填：默认原 ID 追加当前选中账号 TeamID（Seal 即
        # com.mjorb.seal.<TeamID>），切换账号默认随之变化；同一账号
        # 已登记的签名身份（含自定义）优先。Team 未知只给原 ID，
        # 页面提示登录后自动追加。
        # Team 回填：单独登录（login-only）旧版不写 Team，账号登记里
        # team_id 为空时默认 Bundle ID 就没追加后缀。从安装记录
        # main_id（com.mjorb.seal.<TeamID>）和已装应用签名身份后缀
        # 反推并回写登记，之后抽屉默认值正常追加。
        self._backfill_team_ids(apps_snapshot)
        current = self.accounts.current() or {}
        email = str(current.get("email") or "")
        team_id = str(current.get("team_id") or "")
        for item in apps_snapshot["pending"]:
            record = self.registry.get(item["id"])
            if record is None:
                continue
            item["signing_email"] = email
            item["team_known"] = bool(team_id)
            if record.signed_id and (
                record.signing_email == email
                or (not record.signing_email
                    and len(self.accounts.accounts()) == 1)
            ):
                item["default_bundle_id"] = record.signed_id
            else:
                item["default_bundle_id"] = (
                    f"{record.bundle_id}.{team_id}"
                    if team_id and record.bundle_id
                    and not record.bundle_id.lower().endswith(
                        "." + team_id.lower()
                    )
                    else record.bundle_id
                )
        accounts_snapshot = self._accounts_snapshot(apps_snapshot)
        current_public = next(
            (a for a in accounts_snapshot if a["email"] == email), {}
        )
        device = self._device_snapshot(ios_version)
        from . import remember as _remember

        return {
            "apps": apps_snapshot,
            "ui_tab": self._ui_tab,
            "ui_view": self._ui_view,
            "installer_version": _disk_version(),
            "remember_passphrase": _remember.is_remembered(
                self.config.state_dir),
            "reconcile": dict(self._reconcile_state),
            "portal_apps": {
                key: {k: v for k, v in value.items()
                      if k != "checked_at"}
                for key, value in list(self._portal_apps.items())
            },
            "device": device,
            "account": {
                "ios_version": ios_version,
                "pairing_route": pairing_route(ios_version),
                "paired": device["paired"],
                "logged_in": bool(email)
                and self.accounts.has_session(email),
                "email": email,
                # 与 accounts[] 当前项同口径，避免账号可用但证书行
                # 显示未获取
                "key_ready": bool(current_public.get("key_ready")),
                "cert_ready": bool(current_public.get("cert_ready")),
                # 当前账号的证书/名额（与 accounts[] 每项同口径）
                "cert_name": current_public.get("cert_name", ""),
                "cert_expires": current_public.get("cert_expires"),
                "appid_used": current_public.get("appid_used"),
                "can_sign": current_public.get("can_sign"),
                "appid_max": current_public.get("appid_max"),
                "accounts": accounts_snapshot,
            },
        }

    def prepare(self, app_id: str, mode: str) -> Any:
        record = self.registry.get(app_id)
        if record is None:
            return None
        if mode == "refresh" and not record.installed:
            return None  # 没真正装成功过的不能续签，更不能续签出已安装
        if record.is_seal:
            # 已装 Seal 只许续签，不再走内置包安装/下载。
            return record if mode == "refresh" else None
        # 续签沿用已装自定义图标：把图标文件路径挂到记录上给编排层
        record.icon_path = self.registry.icon_path(record)  # type: ignore[attr-defined]
        path = self.registry.ipa_path(record)
        if path is None:
            # 已安装但包被删：仍进续签，编排层明确报重新上传。
            if mode == "refresh" and record.installed:
                record.ipa_path = None  # type: ignore[attr-defined]
                return record
            return None
        record.ipa_path = path  # type: ignore[attr-defined]
        return record

    def refresh_jobs(self) -> list:
        # 一键续签全部：全部已安装应用都进队列（包不在也进，
        # 编排层明确报重新上传，不静默跳过）；快到期的先续。
        records = [r for r in self.registry.records() if r.installed]
        records.sort(key=lambda r: (getattr(r, "expires", 0) or 0,
                                    getattr(r, "name", "") or ""))
        jobs = []
        for record in records:
            prepared = self.prepare(record.id, "refresh")
            jobs.append(("refresh", prepared if prepared is not None
                         else record))
        return jobs

    def select_account(self, email: str) -> bool:
        self.accounts.reload()
        return self.accounts.set_current(email)

    def delete_account(self, email: str) -> bool:
        self.accounts.reload()
        deleted = self.accounts.delete(email)
        if deleted:
            # 页面/门户缓存一并清，删掉的账号不许再出现在快照里
            with self._portal_apps_lock:
                self._portal_apps.pop(str(email).strip().lower(), None)
        return deleted

    def delete(self, app_id: str, which: str) -> bool:
        return self.registry.delete(app_id, which)

    def on_installed(self, app: Any, result: Any,
                     options: dict | None = None,
                     mode: str = "install") -> None:
        # 安装成功才存本次自定义（名/图标/内存模式）供续签沿用；
        # 续签不动已存自定义。options 为空的安装=恢复原样，清掉旧自定义。
        from .identity import is_seal_bundle_id

        install_options = None
        if mode == "install" \
                and getattr(app, "source", "") != "seal" \
                and not is_seal_bundle_id(getattr(app, "bundle_id", "")):
            opts = options or {}
            install_options = {
                "app_name": opts.get("app_name") or "",
                "memory_limit": opts.get("memory_limit") or "auto",
                "icon_png": opts.get("icon_png"),
            }
        self.registry.mark_installed(
            str(getattr(app, "id", "") or ""),
            version=str(getattr(result, "version", "") or ""),
            expires=int(getattr(result, "expires", 0) or 0),
            signed_id=str(getattr(result, "main_id", "") or ""),
            portal_app_id=str(
                getattr(result, "portal_app_id", "") or ""),
            team_id=str(getattr(result, "team_id", "") or ""),
            cert_serial=str(getattr(result, "cert_serial", "") or ""),
            signing_email=str(getattr(result, "account_email", "") or ""),
            install_options=install_options,
        )
        if getattr(app, "source", "") == "seal":
            self._sync_seal_record()

    def export_certificate(self, email: str,
                           password: str) -> tuple[int, dict]:
        """导出本机证书 p12 到文件 App 可见目录，给桌面 Seal
        导入共用一张证书。口令用户自设，不落盘不进日志。"""
        from . import certshare
        from .vendor.baristore import state as vendor_state

        try:
            raw = certshare.export_p12(self.vault, email, password)
        except certshare.CertShareError as exc:
            return 400, {"ok": False, "error": redact_text(exc)}
        folder = Path(self.config.state_dir).parent / "Seal"
        try:
            folder.mkdir(parents=True, exist_ok=True)
            vendor_state.write_private(
                str(folder / "SealCertificate.p12"), raw)
        except OSError:
            return 500, {"ok": False, "error": "证书文件没有保存成功，请重试。"}
        return 200, {"ok": True, "saved":
                     "文件 App → 我的 iPhone → a-Shell → Seal → "
                     "SealCertificate.p12"}

    def save_seal_certificate(self, email: str,
                              expected_serial: str) -> tuple[int, dict]:
        """签 Seal 成功后弹窗保存：无口令 p12 写文件 App 可见
        文件夹，文件名带序列号后六位防混。回读核对与本次签名
        证书同源（恰好一张证书一把私钥、本体/序列号/私钥配对
        全对）才写，对不上取消不写文件。"""
        from types import SimpleNamespace

        from . import accounts as accounts_mod
        from .orchestration import _verified_seed_p12
        from .vendor.baristore import crypto
        from .vendor.baristore import state as vendor_state

        email = accounts_mod.normalize_email(email)
        serial = str(expected_serial or "").strip().upper().lstrip("0")
        cert_der = self.vault.get(accounts_mod.cert_entry(email)) \
            if email else None
        raw_key = self.vault.get(accounts_mod.key_entry(email)) \
            if email else None
        if not cert_der or not raw_key or not serial:
            return 400, {"ok": False,
                         "error": "本机还没有可导出的证书，先签一次 Seal。"}
        try:
            key = crypto.rsa_from_der(bytes(raw_key))
        except Exception:
            return 400, {"ok": False,
                         "error": "本机签名私钥不可读，无法导出。"}
        raw = _verified_seed_p12(SimpleNamespace(
            der=bytes(cert_der), key=key, serial=serial))
        if raw is None:
            return 400, {"ok": False,
                         "error": "证书与本次签名不一致，已取消导出："
                                  "重新签一次 Seal 再保存。"}
        filename = f"SealCertificate-{serial[-6:]}.p12"
        folder = Path(self.config.state_dir).parent / "Seal"
        try:
            folder.mkdir(parents=True, exist_ok=True)
            vendor_state.write_private(str(folder / filename), raw)
        except OSError:
            return 500, {"ok": False,
                         "error": "证书文件没有保存成功，请重试。"}
        return 200, {"ok": True, "saved":
                     "已保存到文件 App → 我的 iPhone → a-Shell → "
                     f"Seal → {filename}，在 Seal 账号证书行点"
                     "「导入开发证书」选它，密码留空。"}

    def import_certificate(self, email: str, data: bytes,
                           password: str) -> tuple[int, dict]:
        """导入桌面 Seal 导出的 p12：编排层查门户核对属于该
        账号才落库，之后两边共用一张证书不再互抢。"""
        if getattr(self, "cert_import_probe", None) is not None:
            result = self.cert_import_probe(email, data, password)
        else:
            from .orchestration import VendorCore

            result = VendorCore().import_certificate(
                self.config, self.vault, email, data, password)
        if not isinstance(result, dict) or not result.get("ok"):
            error = (result.get("error") if isinstance(result, dict)
                     else "") or "导入证书失败。"
            return 400, {"ok": False, "error": redact_text(error)}
        self.accounts.reload()
        return 200, {"ok": True}

    def export_pairing(self) -> bytes | None:
        """导出配对文件（含私钥）；调用方必须先二次确认+警告。

        只导 RemotePairing 四键（与导入格式互通，SideStore/StikDebug/
        Seal 都认），不带 peer/lockdown 半边。"""
        from . import secret_store
        from .vendor.baristore.pairing import identity

        try:
            raw = self.vault.get(secret_store.PAIRING_RECORD)
        except Exception:
            return None
        if not raw:
            return None
        record = identity.PairingRecord.from_bytes(bytes(raw))
        return record.remote_only_xml() if record else bytes(raw)

    def save_pairing_export(self, raw: bytes) -> str:
        """存到文件 App 看得见的目录，返回给用户看的路径说明。"""
        from .vendor.baristore import state as vendor_state

        folder = Path(self.config.state_dir).parent / "Seal"
        folder.mkdir(parents=True, exist_ok=True)
        target = folder / "SealPairing.mobiledevicepairing"
        vendor_state.write_private(str(target), raw)
        return ("文件 App → 我的 iPhone → a-Shell → Seal → "
                "SealPairing.mobiledevicepairing")

    def new_upload_temp(self) -> Path:
        self.registry.apps_dir.mkdir(parents=True, exist_ok=True)
        return self.registry.apps_dir / f".upload-{secrets.token_hex(8)}.tmp"

    def accept_upload(self, temp_path: Path) -> tuple[int, dict]:
        from .apps import AppError, inspect_upload

        try:
            info = inspect_upload(temp_path)
            record = self.registry.add_upload(temp_path, info)
        except AppError as exc:
            try:
                temp_path.unlink()
            except OSError:
                pass
            return 400, {"ok": False, "error": redact_text(exc)}
        except OSError as exc:
            try:
                temp_path.unlink()
            except OSError:
                pass
            message = (
                "手机剩余空间不够，清出空间后再导入"
                if exc.errno == 28 else "保存 IPA 失败，请重试")
            return 500, {"ok": False, "error": message}
        except Exception:
            try:
                temp_path.unlink()
            except OSError:
                pass
            return 500, {"ok": False, "error": "导入失败，请重试"}
        return 200, {"ok": True, "app": record.public()}


def install_page(
    config: Any,
    vault: Any,
    mode: str = "install",
    *,
    core: Any = None,
    open_browser: bool = True,
    opener: Callable[[str], bool] | None = None,
    port: int = DEFAULT_PORT,
) -> int:
    """真实入口：应用列表页 + 编排层 Installer 作 runner。

    保险库首次解锁由 cli 负责；会话断开且引导码失效时，
    页面在原页弹口令框恢复（记住口令开着则静默恢复）。
    """
    from .orchestration import Installer, VendorCore

    # 同一页面进程共用一个核心：续签全部复用配对会话与登录。
    if core is None:
        core = VendorCore()
    app_service = AppService(config, vault)
    app_service.login_env_resetter = getattr(
        core, "reset_login_environment", None)
    # 内置 Seal 已去掉：清单拉取停用（refresh_manifest_version 代码
    # 保留，恢复内置包时重新启动此线程即可）。

    def runner(run_mode: str, callbacks: Callbacks,
               cancelled: threading.Event, app: Any = None,
               options: dict | None = None) -> Any:
        return Installer(config, callbacks, vault, core=core).run(
            run_mode, cancelled=cancelled, app=app, options=options
        )

    state_dir = getattr(config, "state_dir", None)

    def update_stager(progress: Any = None) -> Any:
        # 只下载校验暂存；空闲时 GuideServer 才换入并重启，
        # 签名/续签进行中不打断。progress 把「查到新版/
        # 下载中」实时报给页面横幅提示。
        from .selfupdate import stage_update

        return stage_update(
            tuple(getattr(config, "manifest_urls", ()) or ()),
            getattr(config, "release_public_key", None),
            int(getattr(config, "min_manifest_sequence", 0) or 0),
            on_progress=progress,
        )

    def update_applier(staged: Any) -> Any:
        from .selfupdate import apply_staged

        return apply_staged(staged)

    def restart_handler(guide: GuideServer) -> bool:
        return exec_restart(
            mode, guide.port, guide._bootstrap_code,
            getattr(vault, "passphrase", None))

    def unlock_verifier(passphrase: str | None) -> bool:
        """会话恢复校验：None=用记住的口令，其余为页面手输口令。"""
        from . import remember
        from .vault import Vault

        candidate = passphrase
        if candidate is None:
            if state_dir is None:
                return False
            candidate = remember.load(Path(state_dir))
            if not candidate:
                return False
        current = getattr(vault, "passphrase", None)
        if current and hmac.compare_digest(candidate, current):
            return True
        try:
            Vault.unlock(Path(vault.path), candidate)
        except Exception:
            return False
        return True

    return serve(
        runner,
        mode,
        open_browser=open_browser,
        opener=opener,
        log_provider=lambda: default_log_lines(state_dir),
        log_clearer=lambda: clear_log_files(state_dir),
        port=port,
        app_service=app_service,
        update_stager=update_stager,
        update_applier=update_applier,
        restart_handler=restart_handler,
        unlock_verifier=unlock_verifier,
    )

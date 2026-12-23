"""安装编排层：pair → login → portal → sign → install →
handoff → open 的状态机。续签快路门户只取新描述文件，
嵌回包重签重装才生效（misagent 单装不改内嵌描述文件）。

编排层是 Seal 自有代码，只调用 vendor 下层协议核心（配对/设备通道/
Apple 登录门户/IPA 签名）。秘密只进加密保险库或内存：vendor 核心
默认的明文状态文件由 secret_store 守卫拦截，见 SECURITY.md。
"""

from __future__ import annotations

import base64
import binascii
import io
import json
import os
import plistlib
import threading
import time
import urllib.request
import uuid
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Protocol
from urllib.parse import urlparse

from . import accounts as accounts_mod
from . import bootstrap_package, secret_store
from .doctor import has_failure, run_doctor, summary_sentence
from .identity import (
    is_seal_bundle_id,
    mapped_bundle_id,
    seal_bundle_id,
    validate_bundle_id,
)
from .manifest import (
    ManifestError,
    SealRelease,
    download_release,
    parse_manifest,
    select_release,
    verify_file,
)
from .plan import INSTALL_STEPS
from .release import ReleaseError, verify_signed_manifest
from .seal_package import (
    APP_GROUPS_ENTITLEMENT,
    MEMORY_LIMIT_ENTITLEMENT,
    PackageError,
    PackageInfo,
    ProfileInfo,
    clean_app_name,
    clean_memory_limit,
    inspect_any_ipa,
    inspect_ipa,
    mapped_app_groups,
    requested_app_groups,
    validate_icon_png,
)
from .state import default_state_dir

STEP_IDS = tuple(step.step_id for step in INSTALL_STEPS)
# 证书刚签发/pending 时门户列表滞后：重查间隔（秒），首查不等。
CERT_POLL_WAITS = (0, 2, 4)
# 交接写包总时限：桌面已装后交接只是锦上添花，超时对账确认
# 已装就收尾成功，绝不无限转圈（此前问密码等 10 分钟）。
HANDOFF_TIMEOUT = 30.0
# 收到安装完成信号后，等待设备列表同步的轮询间隔。
INSTALL_RECONCILE_WAITS = (0, 2, 4)


def _is_other_team_suffix(identifier: str, team_id: str) -> bool:
    """末段像别的 TeamID（10 位大写字母数字）且不是当前 Team。"""
    tail = str(identifier or "").rsplit(".", 1)[-1]
    return (len(tail) == 10 and tail.isalnum() and tail.upper() == tail
            and tail.lower() != str(team_id or "").lower())


def _remap_to_team(identifier: str, team_id: str) -> str:
    """把带别的 Team 后缀的身份换成当前 Team 后缀；无后缀则追加。"""
    text = str(identifier or "")
    if _is_other_team_suffix(text, team_id):
        text = text.rsplit(".", 1)[0]
    return mapped_bundle_id(text, team_id)


class StepError(Exception):
    """一步失败：带步骤 id 与用户可读中文原因。"""

    def __init__(self, step: str, message: str, *, retryable: bool = True):
        super().__init__(message)
        self.step = step
        self.message = message
        self.retryable = retryable


class CancelledError(StepError):
    def __init__(self, step: str = ""):
        super().__init__(step, "已取消。", retryable=False)


class ConfigError(StepError):
    def __init__(self, message: str):
        super().__init__("config", message, retryable=False)


@dataclass(frozen=True)
class Event:
    step: str
    status: str  # start / progress / done / skipped / failed / info
    message: str = ""
    progress: int | None = None


@dataclass
class Callbacks:
    """命令行友好的回调接口；本地页面后接同一套。"""

    on_event: Callable[[Event], None] = lambda event: None
    ask_text: Callable[[str, bool], str | None] = lambda prompt, secret: None
    ask_choice: Callable[[str, str, list[str]], str | None] = (
        lambda title, message, options: None
    )
    ask_confirm: Callable[[str, str], bool] = lambda title, message: False
    show_pairing_code: Callable[[str, int], None] = lambda code, attempt: None
    ask_code: Callable[[str, list[tuple[str, str]]], str | None] = (
        lambda message, options: None
    )


@dataclass
class InstallerConfig:
    state_dir: Path = field(default_factory=default_state_dir)
    manifest_urls: tuple[str, ...] = ()
    release_public_key: bytes | None = None
    min_manifest_sequence: int = 0
    ios_version: str | None = None
    offline_doctor: bool = False
    manifest_timeout: float = 30.0

    @property
    def manifest_configured(self) -> bool:
        return bool(self.manifest_urls and self.release_public_key)


@dataclass
class Context:
    config: InstallerConfig
    callbacks: Callbacks
    vault: Any
    mode: str = "install"  # install / refresh / pair / login / check
    cancelled: threading.Event = field(default_factory=threading.Event)
    # force_pair 只表示用户主动点了「重新配对」（或它的重试）：
    # 跳过已有配对验证、真广播重新配对，失败保留旧记录。
    # 自动配对步（安装/续签内部、开始设备配对）force_pair=False，
    # 已有记录先验证，通了直接 done 不广播。
    # force_login 跳过已存会话。
    # preset_* 是添加账号页表单预填，密码只在内存里过一手。
    force_pair: bool = False
    force_login: bool = False
    # 多账号：本次运行用哪个 Apple ID（空=当前选中；续签由应用登记决定）
    target_email: str = ""
    accounts: Any = None  # AccountRegistry，run 时注入
    preset_email: str = ""
    preset_password: str | None = None
    # 导入配对文件：候选记录先验证连接，成功才写保险库（失败不覆盖旧配对）
    candidate_pairing: bytes | None = None
    # 目标应用：Seal 本体（官方记录或用户上传的 Seal IPA，
    # 全链含 bootstrap 交接）或普通上传包（不交接）。
    # app_bundle_id 是登记的原始 Bundle ID，认 Seal 本体用。
    app_id: str = ""
    app_source: str = "seal"  # seal / upload
    app_bundle_id: str = ""
    app_name: str = "Seal"
    app_record: dict = field(default_factory=dict)
    preset_ipa_path: Path | None = None
    # 用户在签名抽屉改的 Bundle ID；空=默认原 ID 追加当前账号 TeamID。
    # Seal 官方包同样可改，交接 target 跟随实际签名身份。
    custom_bundle_id: str = ""
    # 签名抽屉的自定义名/图标/内存限制（仅上传应用；官方包拒绝）。
    # 安装时来自页面选项并存登记，续签不带选项、沿用登记里已装的。
    custom_app_name: str = ""
    memory_limit: str = "auto"  # auto / off / on
    icon_png: bytes | None = None
    # pair
    session: Any = None
    pairing_record: Any = None
    udid: str = ""
    device_name: str = ""
    ios_version: str = ""
    # login
    gs: Any = None
    account: Any = None
    email: str = ""
    password: str | None = None
    anisette_server: str = ""
    # download
    release: SealRelease | None = None
    ipa_path: Path | None = None
    package: PackageInfo | None = None
    download_skipped: bool = False
    # portal
    team: Any = None
    cert: Any = None
    profiles: dict[str, tuple[bytes, ProfileInfo]] = field(default_factory=dict)
    app_id_identifiers: list[str] = field(default_factory=list)
    portal_app_id: str = ""  # 主应用门户 App ID 记录 id（appIdId）
    # 续签快路：门户只取新描述文件，sign/install 照常嵌回重装
    fast_refresh: bool = False
    # sign / install
    signed_path: Path | None = None
    main_id: str = ""
    ids: dict[str, str] = field(default_factory=dict)
    expires: int = 0
    # handoff / open
    bootstrap_url: str = field(default="", repr=False)
    # 交接结果如实回传页面：""=不适用 / ready=包已写进 Seal
    # Documents 等点按钮 / opened=已自动打开 Seal /
    # failed=Seal 已装但交接没送达（bootstrap_error 明说原因，
    # 不许把整轮说成全成功，也不许把已装说成失败）。
    bootstrap_status: str = ""
    bootstrap_error: str = ""
    bootstrap_expires_at: int = 0
    # 页面流程交接靠「打开 Seal 完成交接」按钮点开，不自动
    # 打开（自动打开失败无声、密钥还被当已交付）；终端流程
    # 没按钮，保持自动打开。
    defer_bootstrap_open: bool = False
    record: dict = field(default_factory=dict)

    @property
    def is_official_seal(self) -> bool:
        """清单下载的官方 Seal 记录（无上传包）。"""
        return self.app_source == "seal"

    @property
    def is_seal(self) -> bool:
        """Seal 本体：官方记录，或用户上传的 Seal IPA。

        只装上传包后交接必须按 Bundle ID 认本体，否则上传
        Seal 签完不交接、装好还要手动登录配对。包解析后
        以包内原始 ID 为准（登记 ID 可能过期）。"""
        if self.is_official_seal:
            return True
        if is_seal_bundle_id(self.app_bundle_id):
            return True
        package = self.package
        return bool(
            package is not None
            and is_seal_bundle_id(package.main.original_id)
        )

    def event(self, step: str, status: str, message: str = "", progress=None) -> None:
        _log(f"[{step}] {status} {message}".rstrip())
        self.callbacks.on_event(Event(step, status, message, progress))

    def check_cancelled(self, step: str) -> None:
        if self.cancelled.is_set():
            raise CancelledError(step)


class Core(Protocol):
    def doctor(self, ctx: Context) -> None: ...
    def pair(self, ctx: Context) -> None: ...
    def login(self, ctx: Context) -> None: ...
    def portal(self, ctx: Context) -> None: ...
    def sign(self, ctx: Context) -> None: ...
    def install(self, ctx: Context) -> None: ...
    def handoff(self, ctx: Context) -> None: ...
    def open(self, ctx: Context) -> None: ...
    def close(self, ctx: Context) -> None: ...


@dataclass
class InstallResult:
    mode: str
    main_id: str
    version: str
    expires: int
    profile_only: bool = False
    app_id: str = ""
    app_name: str = ""
    team_id: str = ""
    cert_serial: str = ""
    account_email: str = ""
    portal_app_id: str = ""
    # bootstrap 交接结果（Seal 本体才有）：status ready 时
    # bootstrap_url 带一次性密钥，只给本机会话页面按钮用，
    # 不进日志/快照脱敏文本；failed 时 error 明说没送达。
    bootstrap_status: str = ""
    bootstrap_url: str = field(default="", repr=False)
    bootstrap_error: str = ""
    bootstrap_expires_at: int = 0


#: 各模式实际执行的步骤。pair/login/check 是「我的」页独立入口，
#: 只跑对应步，不装应用。
MODE_STEPS: dict[str, tuple[str, ...]] = {
    # 签名/续签不跑 doctor：配对步的 Wi-Fi+回环硬门槛已把关，
    # doctor 的重复探测只拖时间；准备安装包并入 portal 步，
    # 续签不自动打开应用。
    "install": STEP_IDS,
    "refresh": ("pair", "login", "portal", "sign", "install", "handoff"),
    "pair": ("pair",),
    "login": ("login",),
    "check": ("doctor",),
}


class Installer:
    """状态机：按 plan.py 顺序执行，失败短路，取消在每步前后检查。"""

    def __init__(
        self,
        config: InstallerConfig,
        callbacks: Callbacks,
        vault: Any,
        core: Core | None = None,
    ):
        self.config = config
        self.callbacks = callbacks
        self.vault = vault
        self.core: Core = core or VendorCore()

    def _resolve_account(self, ctx: Context, mode: str) -> None:
        """定本次用哪个 Apple ID。

        续签认登记的签名账号：还在登记表就自动用它（不是当前选中
        也行），已删明确报错引导重新添加，不偷偷换账号。
        安装（含更新）用抽屉选中/当前选中账号，默认身份随账号变；
        登录模式用表单邮箱（添加/重新验证）。
        """
        registry = accounts_mod.AccountRegistry(self.vault)
        ctx.accounts = registry
        if mode == "refresh":
            signing = accounts_mod.normalize_email(
                ctx.app_record.get("signing_email")
                or (ctx.record.get("signing_email") if ctx.is_seal else "")
            )
            if signing:
                if registry.get(signing) is None:
                    raise StepError(
                        "login",
                        f"签 {ctx.app_name} 的 Apple ID（{signing}）已删除，"
                        "请在「我的 → Apple ID」重新添加后再续签。",
                        retryable=False,
                    )
                ctx.target_email = signing
                return
        if mode in ("install", "refresh") and not ctx.target_email:
            ctx.target_email = registry.current_email()

    def run(
        self,
        mode: str = "install",
        cancelled: threading.Event | None = None,
        app: Any = None,
        options: dict | None = None,
    ) -> InstallResult:
        if mode not in MODE_STEPS:
            raise ConfigError(f"未知模式：{mode}")
        if self.vault is None:
            raise ConfigError("保险库未解锁：先设置或输入保险库口令。")
        # 清单门槛只拦官方下载包；用户上传的 Seal IPA 有本地
        # 包，不需要清单，照常签名安装并交接。
        is_official = app is None or getattr(app, "source", "seal") == "seal"
        is_seal = is_official or is_seal_bundle_id(
            getattr(app, "bundle_id", ""))
        if mode == "install" and is_official and not self.config.manifest_configured:
            raise ConfigError(
                "发布清单未配置，已停止。"
                ""
            )
        ctx = Context(
            config=self.config,
            callbacks=self.callbacks,
            vault=self.vault,
            mode=mode,
            cancelled=cancelled or threading.Event(),
        )
        if options:
            ctx.defer_bootstrap_open = bool(
                options.get("defer_bootstrap_open"))
            ctx.force_pair = bool(options.get("force_pair"))
            ctx.force_login = bool(options.get("force_login"))
            ctx.target_email = accounts_mod.normalize_email(
                options.get("account_email")
            )
            ctx.preset_email = str(options.get("email") or "")
            ctx.preset_password = options.get("password") or None
            candidate = options.get("candidate_pairing")
            ctx.candidate_pairing = bytes(candidate) if candidate else None
            raw_bundle_id = options.get("bundle_id")
            if raw_bundle_id is not None and str(raw_bundle_id).strip():
                # 开跑前校验：不合法直接停，不进任何步骤。
                try:
                    ctx.custom_bundle_id = validate_bundle_id(raw_bundle_id)
                except ValueError as exc:
                    raise ConfigError(str(exc)) from exc
            if mode == "install":
                # 自定义名/图标/内存限制开跑前校验；续签不带选项，
                # 沿用登记里已装的（见下方 app 记录读取）。
                try:
                    raw_name = options.get("app_name")
                    if raw_name is not None and str(raw_name).strip():
                        ctx.custom_app_name = clean_app_name(raw_name)
                    ctx.memory_limit = clean_memory_limit(
                        options.get("memory_limit")
                    )
                    raw_icon = options.get("icon_png")
                    if raw_icon:
                        ctx.icon_png = validate_icon_png(raw_icon)
                except ValueError as exc:
                    raise ConfigError(str(exc)) from exc
                if is_seal and (
                    ctx.custom_app_name or ctx.icon_png
                    or ctx.memory_limit != "auto"
                ):
                    # 交接包 target 按 bundleIdentifier/team/证书校验，
                    # 本身不看显示名；但 Seal 自身续签与已装识别认
                    # 官方身份与 entitlements 集合，改名/换图标/加减
                    # 内存能力都可能让 Seal 认不出自己或续签时被
                    # profile 授权集合变化卡住，官方包一律拒绝。
                    raise ConfigError(
                        "Seal 不能改名、换图标或改内存限制："
                        "会影响交接识别与 Seal 自身续签。"
                    )
            # 密码/候选配对只在内存里过一手，调用方字典立即清空引用；
            # icon_png 不是秘密，留给调用方安装成功后存登记（续签沿用）。
            options["password"] = None
            options["candidate_pairing"] = None
        if app is not None:
            ctx.app_id = str(getattr(app, "id", "") or "")
            ctx.app_source = str(getattr(app, "source", "seal") or "seal")
            ctx.app_bundle_id = str(
                getattr(app, "bundle_id", "") or "")
            ctx.app_name = str(getattr(app, "name", "Seal") or "Seal")
            ctx.app_record = {
                "signed_id": getattr(app, "signed_id", ""),
                "team_id": getattr(app, "team_id", ""),
                "cert_serial": getattr(app, "cert_serial", ""),
                "signing_email": getattr(app, "signing_email", ""),
                "expires": getattr(app, "expires", 0),
                "version": getattr(app, "version", ""),
                "portal_app_id": getattr(app, "portal_app_id", ""),
            }
            preset = getattr(app, "ipa_path", None)
            ctx.preset_ipa_path = Path(preset) if preset else None
            if mode == "refresh" and not ctx.is_seal:
                # 续签沿用已装的自定义名/图标/内存模式：描述文件
                # 刷新捷径天然保留，完整重装时按登记重新套用。
                ctx.custom_app_name = str(
                    getattr(app, "custom_name", "") or ""
                )
                try:
                    ctx.memory_limit = clean_memory_limit(
                        getattr(app, "memory_limit_mode", "auto")
                    )
                except ValueError:
                    ctx.memory_limit = "auto"
                icon_path = getattr(app, "icon_path", None)
                if icon_path:
                    try:
                        ctx.icon_png = validate_icon_png(
                            Path(icon_path).read_bytes()
                        )
                    except (OSError, ValueError):
                        ctx.icon_png = None
        ctx.record = secret_store.vault_get_json(
            self.vault, secret_store.INSTALLER_RECORD
        ) or {}
        self._resolve_account(ctx, mode)
        try:
            for step_id in MODE_STEPS[mode]:
                ctx.check_cancelled(step_id)
                if not ctx.is_seal and step_id in ("handoff", "open"):
                    ctx.event(step_id, "skipped", "上传的应用不需要交接")
                    continue
                if ctx.download_skipped and step_id == "sign":
                    raise StepError(
                        "sign",
                        "没有可用的安装包，嵌不回新描述文件，"
                        "请重新上传安装包后再续签。",
                        retryable=False,
                    )
                ctx.event(step_id, "start")
                try:
                    getattr(self.core, step_id)(ctx)
                except StepError:
                    raise
                except Exception as exc:  # 核心异常统一翻译，不带秘密
                    raise StepError(step_id, _friendly(step_id, exc)) from exc
                ctx.check_cancelled(step_id)
                ctx.event(step_id, "done")
            version = (
                ctx.release.version
                if ctx.release
                else (
                    ctx.package.main.version
                    if ctx.package
                    else str(ctx.app_record.get("version")
                             or ctx.record.get("version") or "")
                )
            )
            if mode == "pair":
                ctx.app_name = ctx.device_name or "本机"
            elif mode == "login":
                ctx.app_name = bootstrap_package.mask_email(ctx.email) if ctx.email else "Apple ID"
            return InstallResult(
                mode=mode,
                main_id=ctx.main_id or str(ctx.record.get("main_id") or ""),
                version=version,
                expires=ctx.expires,
                profile_only=False,
                app_id=ctx.app_id,
                app_name=ctx.app_name,
                team_id=str(getattr(ctx.team, "id", "") or ctx.record.get("team_id") or ""),
                cert_serial=str(
                    getattr(ctx.cert, "serial", "") or ctx.record.get("cert_serial") or ""
                ),
                account_email=accounts_mod.normalize_email(ctx.email),
                portal_app_id=ctx.portal_app_id,
                bootstrap_status=ctx.bootstrap_status,
                bootstrap_url=ctx.bootstrap_url,
                bootstrap_error=ctx.bootstrap_error,
                bootstrap_expires_at=ctx.bootstrap_expires_at,
            )
        except StepError as exc:
            ctx.event(exc.step or mode, "failed", exc.message)
            raise
        finally:
            ctx.password = None
            ctx.preset_password = None
            ctx.candidate_pairing = None
            ctx.icon_png = None
            try:
                self.core.close(ctx)
            except Exception:
                pass
            if ctx.signed_path is not None:
                try:
                    ctx.signed_path.unlink()
                except OSError:
                    pass


def _friendly(step: str, exc: Exception) -> str:
    titles = {s.step_id: s.title for s in INSTALL_STEPS}
    title = titles.get(step, step)
    detail = _redact_text(str(exc))
    return f"{title}失败：{detail}" if detail else f"{title}失败。"


def _redact_text(text: str) -> str:
    try:
        from .vendor.baristore.log import redact

        return redact(text)
    except Exception:
        return text


def _log(text: str) -> None:
    try:
        from .vendor.baristore.log import line

        line(text)
    except Exception:
        pass


#: 新配对（设置里点 Pair with Seal Installer）需要 iOS 27+；
#: 已有配对记录（已配对/导入）时 17.4 起走同一设备会话路径，不拦。
NEW_PAIRING_MIN_IOS = (27,)


def count_used_app_ids(entries, now: float | None = None) -> int:
    """已签名数（wd usedBundleIDCount 口径）：门户列表里未过期
    App ID 的 distinct Bundle ID 数，大小写不敏感、含扩展。

    只用于「已签名 N」显示；可签名额绝不能用 10-N 推算——免费
    账号上限是 7 天内注册数的滑动窗口（wd ApplePortalSigning
    Service 注释），存活数与可新建数本就不互补，必须用 Apple
    listAppIds 回复的 availableQuantity 原值。
    """
    moment = time.time() if now is None else now
    seen = set()
    for entry in entries or []:
        if isinstance(entry, dict):
            identifier = str(entry.get("identifier") or "")
            expires = entry.get("expires") or 0
        else:
            identifier = str(getattr(entry, "identifier", "") or "")
            expires = getattr(entry, "expires", 0) or 0
        if not identifier:
            continue
        # wd ApplePortalAppIDPolicy.includes：无到期保留，已过期剔除
        if expires and expires <= moment:
            continue
        seen.add(identifier.lower())
    return len(seen)


def appid_quota_meta(inventory: Any) -> dict:
    """门户 inventory → 账号登记名额字段（Apple 原值，不推算）。"""
    entries = getattr(inventory, "app_ids", None)
    if entries is None:
        entries = inventory or []
    return {
        "appid_used": count_used_app_ids(entries),
        "appid_available": getattr(
            inventory, "available_quantity", None),
        "appid_max": getattr(inventory, "max_quantity", None),
    }


def fetch_app_id_inventory(portal: Any, team_id: str) -> Any:
    """真查门户 App ID inventory；旧 fake/旧门户只有 app_ids()
    时包一层，名额给 None（未提供），不拿列表长度冒充。"""
    fetch = getattr(portal, "app_id_inventory", None)
    if callable(fetch):
        return fetch(team_id)

    class _Inventory:
        pass

    inventory = _Inventory()
    inventory.app_ids = portal.app_ids(team_id)
    inventory.max_quantity = None
    inventory.available_quantity = None
    return inventory


def _ios_version_key(version: str) -> tuple[int, ...] | None:
    parts = str(version or "").strip().split(".")
    if not parts or not all(part.isdigit() for part in parts):
        return None
    return tuple(int(part) for part in parts)


def new_pairing_supported(ios_version: str) -> bool:
    """能否在这台设备上新配对。版本读不到时放行尝试，不误挡。"""
    key = _ios_version_key(ios_version)
    if key is None:
        return True
    return key >= NEW_PAIRING_MIN_IOS


def darwin_to_ios_major(darwin_major: int) -> int:
    """Darwin 内核大版本 → iOS 大版本（vendor ashell.ios_version 同映射）。

    依据：Darwin 23=iOS 17、24=iOS 18；苹果跳过 19–25 编号后
    Darwin 25=iOS 26、26=iOS 27，故 25 起 +1、之前 -6。
    主探测走 SystemVersion.plist 的 ProductVersion，Darwin 只是兜底。
    """
    return darwin_major + 1 if darwin_major >= 25 else darwin_major - 6


def pairing_route(ios_version: str) -> str:
    """按系统版本选配对路线：broadcast / import / both。

    iOS 27+ 广播配对；27 以下注定广播不了，直接走导入配对文件；
    版本探测不到时两个入口都呈现，不误判堵死用户。
    """
    key = _ios_version_key(ios_version)
    if key is None:
        return "both"
    return "broadcast" if key >= NEW_PAIRING_MIN_IOS else "import"

# 合并配对文件（lockdown+RemotePairing，含证书/EscrowBag 等大块）
# 可超过 1 MB；16 MB 容得下真实大文件，又挡住拿任意大文件灌内存。
MAX_PAIRING_FILE_BYTES = 16 * 1024 * 1024


_PAIRING_KEY_ALIASES = {
    "private_key": ("private_key", "privateKey", "e_private_key"),
    "public_key": ("public_key", "publicKey", "e_public_key"),
    "identifier": ("identifier", "Identifier", "host_identifier"),
    "alt_irk": ("alt_irk", "altIRK", "altIrk"),
}
_LOCKDOWN_KEYS = ("HostPrivateKey", "HostID", "SystemBUID", "EscrowBag")


def _pairing_value(record: dict, field: str) -> Any:
    for key in _PAIRING_KEY_ALIASES[field]:
        if record.get(key) is not None:
            return record[key]
    return None


def _pairing_bytes(value: Any) -> bytes | None:
    """配对密钥的各种写法：plist Data、base64/hex 字符串、整数数组。"""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, list) and value and all(
        isinstance(item, int) and 0 <= item <= 255 for item in value
    ):
        return bytes(value)
    if isinstance(value, str):
        text = "".join(value.split())
        if not text:
            return None
        if len(text) % 2 == 0 and all(
            char in "0123456789abcdefABCDEF" for char in text
        ) and len(text) in (32, 64, 128):
            try:
                return bytes.fromhex(text)
            except ValueError:
                return None
        padded = text + "=" * (-len(text) % 4)
        try:
            return base64.b64decode(padded, validate=False)
        except (binascii.Error, ValueError):
            pass
        try:
            return base64.urlsafe_b64decode(padded)
        except (binascii.Error, ValueError):
            return None
    return None


def _pairing_dict(data: bytes, _depth: int = 0) -> dict | None:
    """plist（XML/二进制）、JSON、或整份 base64 文本，统一成 dict。"""
    text = data.strip().lstrip(b"\xef\xbb\xbf").strip()
    if not text:
        return None
    try:
        parsed = plistlib.loads(text)
        if isinstance(parsed, dict):
            return parsed
    except Exception:
        pass
    try:
        parsed = json.loads(text.decode("utf-8"))
        if isinstance(parsed, dict):
            return parsed
    except (ValueError, UnicodeDecodeError, RecursionError):
        pass
    if _depth >= 3:
        return None
    decoded = _pairing_bytes(text.decode("ascii", "ignore"))
    if decoded and decoded.strip() != text:
        return _pairing_dict(decoded, _depth + 1)
    return None


def _pairing_key_bytes(value: Any) -> bytes | None:
    """密钥字段专用：真实密钥至多 64 字节，超长直接判无效不解码。"""
    if isinstance(value, (bytes, bytearray, list)) and len(value) > 512:
        return None
    if isinstance(value, str) and len(value) > 1024:
        return None
    return _pairing_bytes(value)


def _find_pairing_record(parsed: dict) -> dict | None:
    """顶层或一层嵌套里找含 RemotePairing 私钥的记录。"""
    if _pairing_value(parsed, "private_key") is not None:
        return parsed
    for value in parsed.values():
        if isinstance(value, dict) and (
            _pairing_value(value, "private_key") is not None
        ):
            return value
    return None


def parse_pairing_file(data: bytes) -> bytes:
    """校验导入的配对文件，返回规范化 XML；不对抛 ValueError（人话）。

    全覆盖：RemotePairing plist（XML/二进制）、SideStore/StikDebug 的
    rp_pairing_file/pairingFile、iLoader 导出的 lockdown+RemotePairing
    合并 plist（忽略 lockdown 半边，只取 RemotePairing 四键）、Seal
    客户端导出、peer_* 变体、JSON 形态、整份 base64 文本；密钥可为
    Data/base64/hex，私钥 64 字节（种子+公钥）与缺公钥（由私钥推出）
    都接受。alt_irk 缺失或长度不对直接丢弃（连接验证不用它），不拒
    整份文件。错误分清：格式不对 / 只有旧式 lockdown / 公私钥不匹配。
    """
    if not data or not data.strip():
        raise ValueError("格式不对：配对文件是空的。")
    if len(data) > MAX_PAIRING_FILE_BYTES:
        raise ValueError(
            f"格式不对：配对文件超过 {MAX_PAIRING_FILE_BYTES // (1024 * 1024)} MB。"
        )
    parsed = _pairing_dict(data)
    if parsed is None:
        raise ValueError("格式不对：不是配对文件（读不出配对记录）。")
    record_dict = _find_pairing_record(parsed)
    if record_dict is None:
        if any(key in parsed for key in _LOCKDOWN_KEYS):
            raise ValueError(
                "旧式配对文件不可用：只有 lockdown 记录、没有 "
                "RemotePairing 密钥。请在 iLoader 里导出含 Remote "
                "Pairing 的配对文件，或导入 Seal 的配对文件。"
            )
        raise ValueError("格式不对：文件里没有配对密钥（private_key）。")
    private = _pairing_key_bytes(_pairing_value(record_dict, "private_key"))
    if private is None or len(private) not in (32, 64):
        raise ValueError("格式不对：private_key 不是 32 字节私钥。")
    seed, embedded_public = private[:32], private[32:]
    identifier = _pairing_value(record_dict, "identifier")
    if isinstance(identifier, (bytes, bytearray)):
        identifier = bytes(identifier).decode("utf-8", "ignore")
    if (not isinstance(identifier, str) or not identifier.strip()
            or len(identifier) > 1024):
        raise ValueError("格式不对：缺 identifier。")
    from .vendor.baristore.pairing import identity

    alt_irk = _pairing_key_bytes(_pairing_value(record_dict, "alt_irk"))
    host = identity.HostIdentity(
        seed, identifier.strip(),
        alt_irk if alt_irk and len(alt_irk) == 16 else os.urandom(16),
    )
    derived_public = host.public_key()
    public = _pairing_key_bytes(_pairing_value(record_dict, "public_key"))
    if public is not None and public != derived_public:
        raise ValueError("密钥不匹配：public_key 与 private_key 对不上。")
    if embedded_public and embedded_public != derived_public:
        raise ValueError("密钥不匹配：private_key 后半与私钥对不上。")
    text = lambda key: (  # noqa: E731
        record_dict[key][:1024]
        if isinstance(record_dict.get(key), str) else ""
    )
    raw = lambda key: _pairing_key_bytes(record_dict.get(key)) or b""  # noqa: E731
    peer = identity.Peer(
        text("peer_udid") or text("UDID") or text("udid"),
        text("peer_identifier"), text("peer_name"), text("peer_model"),
        raw("peer_alt_irk"), raw("peer_public_key"),
    )
    return identity.PairingRecord(host, peer).to_xml()

class VendorCore:
    """用 vendor 下层核心实现每一步；秘密经 secret_store 守卫进保险库。

    同一页面进程内复用刚建立的配对会话与登录（续签全部逐个跑时
    不重复找端口/握手/恢复登录）；复用前做健康检查，失效即重连。
    """

    _SHARED_TTL = 180.0

    def __init__(self):
        self._shared: dict[str, Any] = {}

    # -- 通用 -----------------------------------------------------------

    def _guard(self, ctx: Context):
        email = ctx.email or ctx.target_email or ctx.preset_email
        return secret_store.vendor_state_guard(
            ctx.config.state_dir,
            ctx.vault,
            signing_key_entry=(
                accounts_mod.key_entry(email) if email else None
            ),
        )

    def _registry(self, ctx: Context) -> Any:
        if ctx.accounts is None:
            ctx.accounts = accounts_mod.AccountRegistry(ctx.vault)
        return ctx.accounts

    def close(self, ctx: Context) -> None:
        if ctx.session is not None:
            if ctx.session is not self._shared.get("session"):
                try:
                    ctx.session.close()
                except Exception:
                    pass
            ctx.session = None

    def _save_record(self, ctx: Context) -> None:
        secret_store.vault_set_json(
            ctx.vault, secret_store.INSTALLER_RECORD, ctx.record
        )

    # -- doctor ----------------------------------------------------------

    def doctor(self, ctx: Context) -> None:
        results = run_doctor(offline=ctx.config.offline_doctor)
        # 技术明细（宿主/Python/接口/IP/端口）只进诊断日志，不上页面。
        for result in results:
            _log(
                f"[doctor] {result.status} {result.name}：{result.detail}"
                + (f"（{result.fix}）"
                   if result.fix and result.status != "ok" else "")
            )
        summary = summary_sentence(results)
        if ctx.mode == "check":
            # 检查设备连接：页面只收到一句结果，不算流程失败。
            ctx.event("doctor", "info", summary or "设备连接正常。")
            return
        if has_failure(results):
            raise StepError(
                "doctor",
                summary or "设备连接未通过，请检查后重试。",
            )

    # -- pair ------------------------------------------------------------

    @staticmethod
    def _call_cancellable(ctx: Context, fn, timeout=None):
        """在工作线程跑可能长时间阻塞的设备调用（找端口扫几分钟、
        握手、死会话健康检查），主线程每 0.1 秒查取消：取消立刻
        抛 CancelledError，不等调用返回——取消按钮点了没反应
        就是卡在这些阻塞调用里。超时抛 TimeoutError；迟到的
        会话对象由工作线程自行关闭，不泄漏。"""
        box: dict[str, Any] = {}
        done = threading.Event()

        def work():
            try:
                box["value"] = fn()
            except BaseException as exc:  # 原样带回主线程判定
                box["error"] = exc
            finally:
                done.set()
                if ctx.cancelled.is_set():
                    late = box.get("value")
                    close = getattr(late, "close", None)
                    if callable(close):
                        try:
                            close()
                        except Exception:
                            pass

        threading.Thread(
            target=work, daemon=True, name="pair-call").start()
        deadline = (
            time.monotonic() + timeout if timeout is not None else None)
        while not done.wait(0.1):
            if ctx.cancelled.is_set():
                raise CancelledError("pair")
            if deadline is not None and time.monotonic() > deadline:
                raise TimeoutError("设备调用超时")
        if ctx.cancelled.is_set() and "error" not in box:
            raise CancelledError("pair")
        if "error" in box:
            raise box["error"]
        return box.get("value")

    def pair(self, ctx: Context) -> None:
        from .vendor.baristore.device import session as session_mod
        from .vendor.baristore.device import services
        from .vendor.baristore.pairing import flow, identity

        with self._guard(ctx):
            ctx.check_cancelled("pair")
            route_error = self._call_cancellable(
                ctx, session_mod.route)
            ctx.check_cancelled("pair")
            if route_error:
                raise StepError("pair", _route_message(route_error))
            if not ctx.force_pair and not ctx.candidate_pairing:
                shared = self._shared
                session = shared.get("session")
                if session is not None and time.monotonic() - float(
                        shared.get("at") or 0) < self._SHARED_TTL:
                    try:
                        # 死会话的健康检查可能无限挂：限时 5 秒，
                        # 超时弃用共享会话走已存记录重连；取消
                        # 立刻生效，不等检查返回。
                        alive = self._call_cancellable(
                            ctx,
                            lambda: services.developer_mode(session),
                            timeout=5)
                    except CancelledError:
                        raise
                    except Exception:
                        alive = None
                    if alive:
                        ctx.session = session
                        ctx.pairing_record = shared.get("pairing_record")
                        ctx.udid = str(shared.get("udid") or "")
                        ctx.device_name = str(
                            shared.get("device_name") or "")
                        ctx.ios_version = str(
                            shared.get("ios_version") or "")
                        ctx.event("pair", "info", "已配对，连接正常。")
                        return
                    self._shared = {}
                    try:
                        session.close()
                    except Exception:
                        pass
            if ctx.candidate_pairing:
                # 导入配对文件：先真实连一次，成功才存；失败旧配对原样保留。
                candidate = identity.PairingRecord.from_bytes(ctx.candidate_pairing)
                if candidate is None:
                    raise StepError("pair", "配对文件格式不对，导入已取消。")
                ctx.event("pair", "progress", "正在验证配对文件…")
                self._open_session(ctx, candidate)
                ctx.vault.set(secret_store.PAIRING_RECORD, candidate.to_xml())
                ctx.pairing_record = candidate
                ctx.cancelled.clear()  # 已配对成功，不报已取消
                ctx.event("pair", "info", "导入成功，已配对。")
                return
            raw = ctx.vault.get(secret_store.PAIRING_RECORD)
            record = identity.PairingRecord.from_bytes(raw) if raw else None
            if raw and record is None:
                if ctx.mode == "refresh" and not ctx.force_pair:
                    # 配对过就永远不再要求配对：续签里记录不可读
                    # 只提示，不广播、不删记录，等用户去设备页处理。
                    raise StepError(
                        "pair",
                        "已存的配对记录不可读。请到「我的 → 设备」"
                        "重新配对或导入配对文件后，再续签。",
                        retryable=False,
                    )
                ctx.event("pair", "info", "配对记录不可读，重新配对")
                ctx.vault.delete(secret_store.PAIRING_RECORD)
                raw = None
            if record is None and not ctx.force_pair \
                    and ctx.mode == "refresh":
                raise StepError(
                    "pair",
                    "还没有配对记录。请先到「我的 → 设备」完成"
                    "一次配对，之后续签不会再要求配对。",
                    retryable=False,
                )
            if record is not None and not ctx.force_pair:
                # 配对成功一次后永远直接用已存记录：连接验证通
                # 直接 done，绝不广播、绝不弹窗问重新配对。
                # 主动重新配对（force_pair）不进这里，直接广播。
                try:
                    self._open_session(ctx, record)
                    ctx.pairing_record = record
                    ctx.event("pair", "info", "已配对，连接正常。")
                    return
                except StepError as exc:
                    if "设备不认" not in exc.message and "not paired" not in exc.message:
                        raise
                    if ctx.mode == "refresh":
                        # 记录真失效且设备明确拒绝：续签只提示，
                        # 不提问（提问卡曾堵死取消钮）、不广播、
                        # 不删记录。去设备页主动重新配对才广播。
                        raise StepError(
                            "pair",
                            "设备已不认已存的配对记录。请到"
                            "「我的 → 设备」点重新配对，配对成功"
                            "后回来续签。",
                            retryable=False,
                        ) from exc
                    if not ctx.callbacks.ask_confirm(
                        "重新配对",
                        "需要重新配对。继续吗？",
                    ):
                        raise CancelledError("pair")
                    ctx.vault.delete(secret_store.PAIRING_RECORD)
                    record = None
                    raw = None  # 旧记录已被设备拒绝，不恢复
            ios_version = (
                ctx.config.ios_version or ctx.ios_version
                or _device_ios_version() or ""
            )
            if not new_pairing_supported(ios_version):
                raise StepError(
                    "pair",
                    f"iOS {ios_version} 不能直接配对，请导入配对文件。",
                    retryable=False,
                )
            ctx.event(
                "pair",
                "info",
                "配对码马上显示在下方和画中画小窗。去设置 → 隐私与安全性 → "
                "开发者模式，点「Pair with Seal Installer」开头的选项，"
                "输入锁屏密码和配对码。",
            )

            def on_event(kind, value):
                if kind == "waiting":
                    ctx.check_cancelled("pair")
                    code, attempt, name = value
                    if code:
                        ctx.callbacks.show_pairing_code(str(code), int(attempt))
                    ctx.event("pair", "progress", f"等待配对…去设置点 Pair with {name}")
                elif kind == "connected":
                    code, attempt = value
                    if code:
                        ctx.callbacks.show_pairing_code(str(code), int(attempt))
                    ctx.event("pair", "progress", "系统已连接，在系统窗口输入配对码")
                elif kind == "code":
                    code, attempt = value
                    ctx.callbacks.show_pairing_code(str(code), int(attempt))
                elif kind == "wrong":
                    ctx.event(
                        "pair", "progress", f"配对码不对，还剩 {value} 次机会，新配对码已显示，重新点 Pair with Seal Installer 开头的选项"
                    )
                elif kind == "paired":
                    ctx.event("pair", "progress", "配对成功，正在验证…")

            # 走到广播：没记录、记录不可读、设备不认旧记录，
            # 或用户主动重新配对。主动重新配对时旧记录还有效，
            # 广播失败/取消必须恢复旧记录，不让用户两头落空；
            # 其余情况旧记录已失效，不恢复，免得页面假已配对。
            old_raw = raw if ctx.force_pair and record is not None else None
            try:
                record = flow.run(on_event, ctx.cancelled)
            except flow.Failed as exc:
                if old_raw:
                    ctx.vault.set(secret_store.PAIRING_RECORD, old_raw)
                if ctx.cancelled.is_set():
                    raise CancelledError("pair")
                raise StepError("pair", _pair_message(str(exc))) from exc
            # flow.run 的明文写已被守卫拦截进保险库；再显式存一份确保一致。
            ctx.vault.set(secret_store.PAIRING_RECORD, record.to_xml())
            ctx.pairing_record = record
            ctx.cancelled.clear()  # 系统已配对成功，旧取消不算数
            ctx.event("pair", "info", "已配对，正在验证连接…")
            self._open_session(ctx, record)

    def _open_session(self, ctx: Context, record: Any) -> None:
        from .vendor.baristore.device import session as session_mod
        from .vendor.baristore.device import services

        def searching(pct):
            ctx.check_cancelled("pair")
            ctx.event("pair", "progress", f"正在找设备的配对服务… {pct}%", pct)

        def open_it():
            where = session_mod.endpoint(searching, True)
            return session_mod.Session(record, where)

        try:
            # 找端口+握手全程可取消：取消立刻停，不等扫完。
            session = self._call_cancellable(ctx, open_it)
        except CancelledError:
            raise
        except session_mod.NotPaired as exc:
            raise StepError(
                "pair",
                "配对文件格式没问题，但设备不认这个配对：可能不是这台设备"
                "配的，或配对已被重置。请确认文件来源，或重新配对。",
            ) from exc
        except session_mod.NoRoute as exc:
            raise StepError("pair", _route_message(str(exc))) from exc
        except Exception as exc:
            raise StepError("pair", f"连接设备失败：{_redact_text(str(exc))}") from exc
        ctx.session = session
        ctx.udid = session.udid or record.peer.udid or ""
        props = getattr(session, "properties", {}) or {}
        name = props.get("DeviceName")
        ctx.device_name = name if isinstance(name, str) and name else (record.peer.name or "iPhone")
        version = props.get("OSVersion")
        if isinstance(version, str) and version:
            ctx.ios_version = version
        try:
            dev_mode = self._call_cancellable(
                ctx, lambda: services.developer_mode(session),
                timeout=5)
        except CancelledError:
            try:
                session.close()
            except Exception:
                pass
            raise
        except Exception:
            dev_mode = None
        if dev_mode is False:
            raise StepError(
                "pair",
                "请打开开发者模式后重启再试。",
            )
        if not ctx.udid:
            raise StepError("pair", "拿不到这台设备的 UDID，请重新配对。")
        # 设备 UDID/名字写安装记录：页面设备状态快照的兜底来源
        # （配对记录 peer 里也有，导入的配对文件可能没有 peer 信息）。
        try:
            if ctx.record.get("device_udid") != ctx.udid or (
                ctx.device_name
                and ctx.record.get("device_name") != ctx.device_name
            ):
                ctx.record["device_udid"] = ctx.udid
                if ctx.device_name:
                    ctx.record["device_name"] = ctx.device_name
                self._save_record(ctx)
        except Exception:
            pass
        _log("pair: session open, developer mode %s" % dev_mode)
        self._shared.update({
            "session": ctx.session,
            "pairing_record": record,
            "udid": ctx.udid,
            "device_name": ctx.device_name,
            "ios_version": ctx.ios_version,
            "at": time.monotonic(),
        })

    # -- login -----------------------------------------------------------

    def login(self, ctx: Context) -> None:
        with self._guard(ctx):
            # 多账号：先认目标账号（应用登记/当前选中），恢复它的会话；
            # 添加/重新验证（force_login+表单邮箱）跳过会话走密码登录，
            # 成功后新增或更新该账号并设为当前，不覆盖其他账号。
            target = accounts_mod.normalize_email(
                ctx.preset_email or ctx.target_email
            )
            if target:
                ctx.target_email = target
            shared = self._shared
            account = shared.get("account")
            if (
                not ctx.force_login and account is not None
                and accounts_mod.normalize_email(
                    getattr(account, "email", "")) == target
                and time.monotonic() - float(shared.get("login_at") or 0)
                < self._SHARED_TTL
                and account.token_fresh()
            ):
                ctx.gs = shared.get("gs")
                ctx.account = account
                ctx.email = account.email
                ctx.anisette_server = str(
                    shared.get("anisette_server") or "")
                ctx.event(
                    "login", "info",
                    f"已恢复登录：{bootstrap_package.mask_email(account.email)}")
                if ctx.mode == "login":
                    self._capture_team(ctx)
                return
            if not ctx.force_login and self._resume_session(ctx):
                if ctx.mode == "login":
                    self._capture_team(ctx)
                return
            email = (
                ctx.preset_email
                or ctx.target_email
                or ctx.callbacks.ask_text("Apple ID 邮箱", False)
            )
            if not email or not email.strip():
                raise CancelledError("login")
            password = ctx.preset_password or ctx.callbacks.ask_text(
                "Apple ID 密码", True
            )
            ctx.preset_password = None
            if not password:
                raise CancelledError("login")
            ctx.email = email.strip()
            ctx.password = password
            try:
                self._fresh_login(ctx, ctx.email, password)
            finally:
                # 安装/续签保留到交接步用（内存里，run 结束必清）；
                # 交接步不再单独问密码卡住已装成功的流程。
                if ctx.mode not in ("install", "refresh"):
                    ctx.password = None
            if ctx.mode == "login":
                self._capture_team(ctx)
                password = ""

    def _capture_team(self, ctx: Context) -> None:
        """单独登录后顺带取 Team 写登记：不取的话签名抽屉默认
        Bundle ID 没 TeamID 可追加。取不到不让登录失败。"""
        try:
            from .vendor.baristore.apple import portal as portal_mod

            portal = portal_mod.Portal(ctx.gs, ctx.account)
            team = self._select_team(ctx, portal)
            ctx.team = team
            self._registry(ctx).update_meta(
                ctx.email,
                team_id=str(getattr(team, "id", "") or ""),
                team_name=str(getattr(team, "name", "") or ""),
            )
            self._capture_account_meta(ctx, portal, team)
        except Exception as exc:
            _log("login: capture team failed: %s" % _redact_text(str(exc)))

    def refresh_cert_meta(self, config: Any, vault: Any,
                          email: str) -> bool:
        """旧数据证书到期没记录时，用已保存会话向门户补记证书
        名/到期并存证书本体；不走密码登录、不打扰用户。
        会话失效/无证书返回 False，页面如实显示未获取。"""
        email = accounts_mod.normalize_email(email)
        if not email:
            return False
        ctx = Context(config=config, callbacks=Callbacks(), vault=vault,
                      mode="login", target_email=email)
        ctx.accounts = accounts_mod.AccountRegistry(vault)
        try:
            with self._guard(ctx):
                if not self._resume_session(ctx):
                    return False
                self._capture_team(ctx)
        except Exception as exc:
            _log("cert meta refresh failed: %s" % _redact_text(str(exc)))
            return False
        account = ctx.accounts.get(email) or {}
        return bool(account.get("cert_expires"))

    def fetch_portal_app_ids(self, config: Any, vault: Any,
                             email: str) -> dict:
        """App 签名页打开时真查 Apple 服务器 App ID 列表。

        用已保存会话（不走密码登录）查门户 listAppIds，返回
        服务器记录（id/identifier/name/expires），页面与本地登记
        合并显示；查不到明确报错，不拿本地登记冒充服务器记录。
        顺带回写 Apple 名额原值（availableQuantity/maxQuantity）
        与本地登记的门户 App ID；已过期记录按 wd 口径不显示。"""
        email = accounts_mod.normalize_email(email)
        if not email:
            return {"ok": False, "error": "没有选中的 Apple ID。"}
        ctx = Context(config=config, callbacks=Callbacks(), vault=vault,
                      mode="login", target_email=email)
        ctx.email = email
        ctx.accounts = accounts_mod.AccountRegistry(vault)
        try:
            with self._guard(ctx):
                if not self._resume_session(ctx):
                    return {"ok": False,
                            "error": "登录已失效，请重新验证 Apple ID。"}
                from .vendor.baristore.apple import portal as portal_mod

                portal = portal_mod.Portal(ctx.gs, ctx.account)
                team = self._select_team(ctx, portal)
                ctx.team = team
                try:
                    inventory = fetch_app_id_inventory(portal, team.id)
                    entries = inventory.app_ids
                except Exception as exc:
                    return {"ok": False, "error":
                            "读取 App ID 列表失败："
                            + _redact_text(str(exc))}
                app_ids = [{
                    "id": str(getattr(a, "id", "") or ""),
                    "identifier": str(
                        getattr(a, "identifier", "") or ""),
                    "name": str(getattr(a, "name", "") or ""),
                    "expires": int(getattr(a, "expires", 0) or 0),
                } for a in entries
                    if getattr(a, "identifier", "")
                    and not (getattr(a, "expires", 0)
                             and a.expires <= time.time())]
                # 签名证书页「账号下的其他证书」：同会话真查门户证书
                # 列表（名/序列号/到期），查不到给空、不冒充。
                certificates = []
                try:
                    for entry in portal.certificates(team.id):
                        content = entry.get("certContent")
                        name, expires = ("", 0)
                        if isinstance(content, bytes):
                            name, expires = self._cert_name_expires(content)
                        serial = str(entry.get("serialNumber")
                                     or entry.get("serialNum") or "")
                        if not serial:
                            continue
                        certificates.append({
                            "name": name or str(
                                entry.get("machineName")
                                or entry.get("name") or ""),
                            "serial": serial,
                            "expires": int(expires or 0),
                        })
                except Exception:
                    certificates = []
                # 名额与本地登记门户 ID 顺带对齐服务器真实值
                try:
                    self._registry(ctx).update_meta(
                        email,
                        team_id=str(getattr(team, "id", "") or ""),
                        team_name=str(getattr(team, "name", "") or ""),
                        **appid_quota_meta(inventory))
                    from .apps import AppRegistry

                    AppRegistry(ctx.config.state_dir)\
                        .update_portal_app_ids(
                            email,
                            {a["identifier"]: a["id"] for a in app_ids
                             if a["id"]})
                except Exception:
                    pass
                quota = appid_quota_meta(inventory)
                _log("portal app ids: %s lists %d records, "
                     "available %s" % (email, len(app_ids),
                                        quota["appid_available"]))
                return {"ok": True,
                        "team_id": str(getattr(team, "id", "") or ""),
                        "app_ids": app_ids,
                        "appid_used": quota["appid_used"],
                        "appid_available": quota["appid_available"],
                        "appid_max": quota["appid_max"],
                        "certificates": certificates}
        except StepError as exc:
            return {"ok": False, "error": _redact_text(str(exc))}
        except Exception as exc:
            _log("portal app ids failed: %s" % _redact_text(str(exc)))
            return {"ok": False,
                    "error": "查不到 Apple 服务器记录："
                             + _redact_text(str(exc))}

    def import_certificate(self, config: Any, vault: Any, email: str,
                           data: bytes, password: str) -> dict:
        """导入 p12 私钥证书，与桌面 Seal 共用一张证书。

        先校验文件本身（口令/配对/未过期），再用已保存会话查
        门户：证书必须在该账号 Team 列表里（同序列号且本体
        一致）才落保险库。查不到说明是别的账号的或已被撤销，
        如实报错、旧私钥原样保留，不冒充共用成功。
        """
        from . import certshare

        email = accounts_mod.normalize_email(email)
        if not email:
            return {"ok": False, "error": "没有选中的 Apple ID。"}
        try:
            cert_der, key, serial, name, expires = \
                certshare.open_import_p12(data, password)
        except certshare.CertShareError as exc:
            return {"ok": False, "error": str(exc)}
        ctx = Context(config=config, callbacks=Callbacks(), vault=vault,
                      mode="login", target_email=email)
        ctx.email = email
        ctx.accounts = accounts_mod.AccountRegistry(vault)
        if ctx.accounts.get(email) is None:
            return {"ok": False, "error": "这个账号不在列表里，先添加 Apple ID。"}
        try:
            with self._guard(ctx):
                if not self._resume_session(ctx):
                    return {"ok": False,
                            "error": "登录已失效，请先重新验证 Apple ID 再导入证书。"}
                from .vendor.baristore.apple import portal as portal_mod

                portal = portal_mod.Portal(ctx.gs, ctx.account)
                team = self._select_team(ctx, portal)
                # 只认本体完全一致：序列号相同不算同一张证书
                listed = next(
                    (entry for entry in portal.certificates(team.id)
                     if entry.get("certContent") == cert_der), None)
                if listed is None:
                    return {"ok": False, "error":
                            "Apple 服务器上查不到这张证书：它属于别的 "
                            "Apple ID，或已被撤销。请在桌面 Seal 里"
                            "重新导出当前证书再导入。"}
                certshare.adopt_imported(
                    vault, email, cert_der, key, serial, name, expires)
                ctx.accounts.reload()  # adopt 已写登记，旧缓存不能盖回去
                self._registry(ctx).update_meta(
                    email, team_id=str(getattr(team, "id", "") or ""),
                    team_name=str(getattr(team, "name", "") or ""))
                _log("cert import: %s adopted shared certificate …%s"
                     % (email, serial[-6:]))
                return {"ok": True, "cert_name": name,
                        "cert_expires": expires}
        except StepError as exc:
            return {"ok": False, "error": _redact_text(str(exc))}
        except Exception as exc:
            _log("cert import failed: %s" % _redact_text(str(exc)))
            return {"ok": False,
                    "error": "导入证书失败：" + _redact_text(str(exc))}

    @staticmethod
    def _cert_name_expires(cert_der: bytes) -> tuple[str, int]:
        """证书本体 → (CN 名字, 到期 epoch)；解析不到 ("", 0)。"""
        try:
            from .vendor.baristore import der

            info = der.cert_info(cert_der)
            name = der.name_value(info.subject, "2.5.4.3") or ""
            return name, int(info.not_after or 0)
        except Exception:
            return "", 0

    def _capture_account_meta(self, ctx: Context, portal: Any,
                              team: Any) -> None:
        """登录时顺带记录证书名/到期与 App ID 已用数（页面账号状态）。

        本地只有私钥没有证书本体，证书名/到期只能在门户看到证书时
        记录：按登记的 cert_serial 或本机私钥公钥匹配门户证书列表。
        全部 best-effort，失败不影响登录。
        """
        registry = self._registry(ctx)
        email = accounts_mod.normalize_email(ctx.email or ctx.target_email)
        if not email:
            return
        meta: dict[str, Any] = {}
        try:
            inventory = fetch_app_id_inventory(portal, team.id)
            portal_app_ids = inventory.app_ids
            # 名额只认 Apple availableQuantity 原值（wd 口径）；
            # Apple 没给就是 None，页面显示未提供，不推算。
            meta.update(appid_quota_meta(inventory))
            # 旧登记缺门户 App ID 时顺带补真实值（账号详情显示）
            try:
                from .apps import AppRegistry

                AppRegistry(ctx.config.state_dir).update_portal_app_ids(
                    email,
                    {a.identifier: a.id for a in portal_app_ids
                     if getattr(a, "identifier", "")
                     and getattr(a, "id", "")},
                )
            except Exception:
                pass
        except Exception:
            pass
        try:
            account = registry.get(email) or {}
            serial = str(account.get("cert_serial") or "")
            modulus = None
            raw_key = ctx.vault.get(accounts_mod.key_entry(email))
            if raw_key:
                from .vendor.baristore import crypto

                modulus = crypto.rsa_public_pkcs1(
                    crypto.rsa_from_der(raw_key)
                )
            from .vendor.baristore import der
            from .vendor.baristore.apple import portal as portal_mod

            for entry in portal.certificates(team.id):
                content = entry.get("certContent")
                if not isinstance(content, bytes):
                    continue
                entry_serial = str(
                    entry.get("serialNumber") or entry.get("serialNum") or ""
                )
                matched = bool(serial) and entry_serial == serial
                if not matched and modulus is not None:
                    try:
                        matched = portal_mod.spki_matches(
                            der.cert_info(content).spki, modulus
                        )
                    except Exception:
                        matched = False
                if not matched:
                    continue
                # 证书本体存保险库：之后页面本地解析到期，不靠登记
                try:
                    ctx.vault.set(accounts_mod.cert_entry(email), content)
                except Exception:
                    pass
                name, expires = self._cert_name_expires(content)
                meta["cert_name"] = name or str(
                    entry.get("machineName") or entry.get("name") or ""
                )
                if expires:
                    meta["cert_expires"] = expires
                if entry_serial:
                    meta["cert_serial"] = entry_serial
                break
        except Exception as exc:
            _log("login: capture cert meta failed: %s" % _redact_text(str(exc)))
        if meta:
            try:
                registry.update_meta(email, **meta)
            except Exception:
                pass

    def _record_appid_quota(self, ctx: Context, inventory: Any,
                            newly_registered: int = 0) -> None:
        """记录门户名额真值：已用=未过期 distinct 数，可签=Apple
        availableQuantity（本次新注册的从中扣掉）。失败不阻断。"""
        try:
            meta = appid_quota_meta(inventory)
            if newly_registered:
                meta["appid_used"] += newly_registered
                if meta["appid_available"] is not None:
                    meta["appid_available"] = max(
                        meta["appid_available"] - newly_registered, 0)
            self._registry(ctx).update_meta(ctx.email, **meta)
        except Exception:
            pass

    def _resume_session(self, ctx: Context) -> bool:
        """用保险库里的会话续登；会话被 Apple 拒绝时返回 False 走密码登录。"""
        from .vendor.baristore.apple import gsa

        registry = self._registry(ctx)
        target = accounts_mod.normalize_email(
            ctx.target_email or registry.current_email()
        )
        if not target:
            return False
        ctx.target_email = target
        session_data = secret_store.vault_get_json(
            ctx.vault, accounts_mod.session_entry(target)
        )
        route = secret_store.vault_get_json(
            ctx.vault, accounts_mod.route_entry(target)
        )
        if not session_data or not route:
            return False
        server = str(route.get("server") or "")
        claim = str(route.get("claim") or "")
        adv = route.get("adv") if isinstance(route.get("adv"), dict) else None
        if server not in gsa.allowed_servers() or not adv:
            return False
        account = _account_from_json(session_data)
        if account is None:
            return False
        gs = None
        for attempt in range(3):
            ctx.check_cancelled("login")
            try:
                gs = gsa.GrandSlam(server, adv, claim)
                self._inject_anisette_identity(ctx, gs)
                if not account.token_fresh():
                    gsa.app_token(gs, account)
                break
            except gsa.IdentityRefused as exc:
                # -29004 环境不匹配等：身份与当前客户端信息对不上，
                # 不是账号失效。忘掉旧身份，落到密码登录轮换新身份。
                # 身份不乱换：保留原身份，密码登录先用同一身份同一路线；
                # 频繁换新身份正是触发 Apple 限流的元凶。
                _log("login: identity refused, keep identity: %s" % _redact_text(str(exc)))
                ctx.event("login", "info", "保存的登录需要重新验证")
                return False
            except (gsa.SessionEnded, gsa.Refused) as exc:
                _log("login: saved session ended: %s" % _redact_text(str(exc)))
                ctx.event("login", "info", "保存的登录已失效，重新登录")
                return False
            except Exception as exc:
                # TLS EOF/超时等网络失败不是登录失效：重试，仍失败
                # 明确报网络，不清会话、不逼重新输密码。
                _log("login: resume network: %s" % _redact_text(str(exc)))
                if attempt == 2:
                    raise StepError(
                        "login",
                        "网络连接 Apple 失败（登录没有失效），"
                        "检查 Wi-Fi 后重试。",
                    ) from exc
                ctx.event("login", "progress", "网络不稳，正在重试连接 Apple…")
                time.sleep(1 + attempt * 2)
        ctx.gs, ctx.account = gs, account
        ctx.email = account.email
        ctx.anisette_server = server
        self._shared.update({
            "gs": gs, "account": account,
            "anisette_server": server, "login_at": time.monotonic(),
        })
        self._capture_anisette_identity(ctx, gs)
        self._save_session(ctx)
        ctx.event("login", "info", f"已恢复登录：{bootstrap_package.mask_email(account.email)}")
        return True

    def _fresh_login(self, ctx: Context, email: str, password: str) -> None:
        """固定 anisette 列表内轮换登录；错密码/锁定/限流立即停。"""
        from .vendor.baristore.apple import anisette, gsa

        def ask(prompt):
            ctx.check_cancelled("login")
            return ctx.callbacks.ask_code(prompt.message, list(prompt.options))

        # 无冷却拦截（MJ 确认不要）：被 Apple 限制后也能马上再试；
        # 当次 429 仍立即停、不自动连打。
        last: Exception | None = None
        refused: list[str] = []
        no_code: list[str] = []
        attempts = 0
        no_bag = 0
        identity_refused = 0
        # 最少请求：一次密码登录最多 3 次尝试（原 7 服务器×2 身份
        # 最多 14 次，连打触发限流）。保存的路线优先。
        route = secret_store.vault_get_json(
            ctx.vault, accounts_mod.route_entry(
                accounts_mod.normalize_email(email))) or {}
        servers = gsa.candidate_servers(None)
        saved = str(route.get("server") or "")
        if saved in servers:
            servers.remove(saved)
            servers.insert(0, saved)
        for server in servers:
            if attempts >= 3:
                break
            ctx.check_cancelled("login")
            try:
                adv = anisette.advertised(gsa.http_client(), server)
            except RuntimeError as exc:
                _log("login: %s" % _redact_text(str(exc)))
                if not attempts:
                    last = exc
                continue
            claims = list(anisette.CLAIMS)
            saved_claim = str(route.get("claim") or "")
            if server == saved and saved_claim in claims:
                claims.remove(saved_claim)
                claims.insert(0, saved_claim)
            for claim in claims:
                if attempts >= 3:
                    break
                if refused.count(claim) >= 2 or claim in no_code:
                    continue
                if not anisette.fits(adv, claim):
                    continue
                try:
                    gs = gsa.GrandSlam(server, adv, claim)
                except gsa.UrlBagFailed as exc:
                    _log("login: %s" % _redact_text(str(exc)))
                    if not attempts:
                        last = exc
                    no_bag += 1
                    if no_bag >= 2:
                        raise StepError(
                            "login", "Apple 登录服务没有响应，稍后再试。"
                        ) from exc
                    continue
                self._inject_anisette_identity(ctx, gs)
                if attempts:
                    time.sleep(3 * attempts)
                attempts += 1
                ctx.event(
                    "login",
                    "progress",
                    "正在向 Apple 登录…"
                    + (f"（第 {attempts} 次尝试）" if attempts > 1 else ""),
                )
                try:
                    account = gsa.login_on(gs, email, password, ask)
                except gsa.WrongPassword as exc:
                    raise StepError(
                        "login",
                        "Apple ID 或密码不对，已停止。确认后重试。",
                        retryable=False,
                    ) from exc
                except gsa.Stop as exc:
                    raise StepError(
                        "login",
                        "Apple 正在限制登录，已停止。可以马上再试，"
                        "但反复试可能让限制更久。",
                        retryable=False,
                    ) from exc
                except gsa.Cancelled as exc:
                    raise CancelledError("login") from exc
                except gsa.ServiceRefused as exc:
                    refused.append(claim)
                    last = exc
                    continue
                except gsa.NoCode as exc:
                    no_code.append(claim)
                    last = exc
                    continue
                except gsa.IdentityRefused as exc:
                    identity_refused += 1
                    last = exc
                    if identity_refused >= 2:
                        break
                    # 只换一次身份；再被拒就停，不连环换身份连打。
                    try:
                        with gs.anisette_lock:
                            gs.anisette.forget()
                    except Exception:
                        pass
                    self._forget_anisette_identity(ctx, gs)
                    continue
                except gsa.LoginError as exc:
                    last = exc
                    continue
                ctx.gs, ctx.account = gs, account
                ctx.anisette_server = server
                self._shared.update({
                    "gs": gs, "account": account,
                    "anisette_server": server,
                    "login_at": time.monotonic(),
                })
                secret_store.vault_set_json(
                    ctx.vault,
                    accounts_mod.route_entry(account.email),
                    {"server": server, "claim": claim, "adv": adv},
                )
                self._capture_anisette_identity(ctx, gs)
                self._save_session(ctx)
                ctx.event(
                    "login", "info", f"登录成功：{bootstrap_package.mask_email(account.email)}"
                )
                return
            if identity_refused >= 2:
                break
        if isinstance(last, gsa.IdentityRefused):
            message = ("Apple 不认当前登录身份（环境不匹配），已自动换身份重试仍失败。"
                       "稍后再试，或换个网络重试。")
        elif isinstance(last, gsa.ServiceRefused):
            message = "Apple 登录服务拒绝了当前客户端，稍后再试。"
        elif isinstance(last, gsa.NoCode):
            message = ("Apple 发不出验证码。确认账号有受信任手机号，"
                       "或稍后再试。")
        elif last is None:
            message = "Apple 登录服务无响应，检查网络后重试。"
        else:
            message = "Apple 登录失败：" + _redact_text(str(last))
        raise StepError("login", message)

    def _save_session(self, ctx: Context) -> None:
        email = accounts_mod.normalize_email(
            getattr(ctx.account, "email", "") or ctx.email
        )
        if not email:
            return
        ctx.email = email
        ctx.target_email = email
        registry = self._registry(ctx)
        registry.upsert(email)
        session_json = _account_to_json(ctx.account)
        if secret_store.vault_get_json(
                ctx.vault, accounts_mod.session_entry(email)) != session_json:
            secret_store.vault_set_json(
                ctx.vault, accounts_mod.session_entry(email), session_json)
        # 添加/重新验证后该账号成为当前；续签非当前账号不抢当前选中。
        if ctx.mode == "login" or not registry.current_email():
            registry.set_current(email)

    def _inject_anisette_identity(self, ctx: Context, gs: Any) -> None:
        """把保险库里的 anisette 身份注入内存对象，不写明文文件。"""
        try:
            filename = os.path.basename(gs.anisette.state_path())
        except Exception:
            return
        raw = ctx.vault.get(secret_store.ANISETTE_IDENTITY_PREFIX + filename)
        if not raw:
            return
        try:
            data = plistlib.loads(raw)
            keychain_id = bytes(data["keychain_identifier"])
            adi_pb = bytes(data["adi_pb"])
        except Exception:
            return
        if len(keychain_id) == 16 and adi_pb:
            gs.anisette.keychain_id = keychain_id
            gs.anisette.adi_pb = adi_pb

    def _capture_anisette_identity(self, ctx: Context, gs: Any) -> None:
        try:
            filename = os.path.basename(gs.anisette.state_path())
            if gs.anisette.adi_pb:
                raw = plistlib.dumps(
                    {
                        "keychain_identifier": gs.anisette.keychain_id,
                        "adi_pb": gs.anisette.adi_pb,
                    },
                    fmt=plistlib.FMT_XML,
                )
                entry = secret_store.ANISETTE_IDENTITY_PREFIX + filename
                if ctx.vault.get(entry) != raw:
                    ctx.vault.set(entry, raw)
        except Exception:
            pass

    def _forget_anisette_identity(self, ctx: Context, gs: Any) -> None:
        try:
            filename = os.path.basename(gs.anisette.state_path())
            ctx.vault.delete(secret_store.ANISETTE_IDENTITY_PREFIX + filename)
        except Exception:
            pass

    # -- 准备安装包 ------------------------------------------------------

    def _prepare_package(self, ctx: Context) -> None:
        """准备安装包（原 download 步并入门户步）：上传包直接校验，
        Seal 包拉清单下载。"""
        if ctx.package is not None or ctx.download_skipped:
            return
        if not ctx.is_official_seal:
            # 用户上传包（含上传的 Seal IPA）用本地包校验，
            # 不走清单下载；Seal 本体身份由包内 ID 判定。
            if ctx.preset_ipa_path is None or not ctx.preset_ipa_path.exists():
                if ctx.mode == "refresh":
                    ctx.download_skipped = True
                    ctx.event(
                        "portal", "info",
                        "安装包不在了，嵌不回新描述文件",
                    )
                    return
                raise StepError(
                    "portal",
                    "上传的安装包不在了，请重新上传。",
                    retryable=False,
                )
            ctx.ipa_path = ctx.preset_ipa_path
            try:
                ctx.package = inspect_any_ipa(ctx.ipa_path)
            except PackageError as exc:
                raise StepError("portal", str(exc), retryable=False) from exc
            ctx.event(
                "portal",
                "info",
                f"{ctx.app_name} {ctx.package.main.version}，安装包已就绪",
            )
            return
        cache_dir = ctx.config.state_dir / "cache"
        if not ctx.config.manifest_configured:
            cached = self._cached_release(ctx, cache_dir)
            if cached is None:
                ctx.download_skipped = True
                ctx.event(
                    "portal",
                    "info",
                    "发布清单未配置且无缓存安装包，嵌不回新描述文件",
                )
                return
            ctx.release, ctx.ipa_path = cached
            ctx.package = inspect_ipa(ctx.ipa_path, ctx.release)
            ctx.event("portal", "info", f"使用缓存的 Seal {ctx.release.version}（已校验哈希）")
            return

        ctx.check_cancelled("portal")
        manifest = self._fetch_manifest(ctx)
        ctx.check_cancelled("portal")
        ios_version = (
            ctx.config.ios_version or ctx.ios_version or _device_ios_version() or ""
        )
        if not ios_version:
            ctx.event("portal", "info", "读不到 iOS 版本")
        try:
            release = select_release(parse_manifest(manifest), ios_version)
        except ManifestError as exc:
            raise StepError("portal", str(exc), retryable=False) from exc
        ctx.event(
            "portal", "progress", f"下载 Seal {release.version}（{release.size // 1000000} MB）…"
        )
        try:
            path = download_release(release, cache_dir, timeout=60.0)
        except ManifestError as exc:
            raise StepError("portal", str(exc)) from exc
        ctx.release, ctx.ipa_path = release, path
        try:
            ctx.package = inspect_ipa(path, release)
        except PackageError as exc:
            raise StepError("portal", str(exc), retryable=False) from exc
        ctx.record.update(
            {
                "version": release.version,
                "build": release.build,
                "ipa_sha256": release.sha256,
                "ipa_size": release.size,
                "ipa_filename": release.filename,
                "min_ios": release.min_ios,
            }
        )
        self._save_record(ctx)

    def _cached_release(
        self, ctx: Context, cache_dir: Path
    ) -> tuple[SealRelease, Path] | None:
        record = ctx.record
        filename = str(record.get("ipa_filename") or "")
        sha256 = str(record.get("ipa_sha256") or "")
        size = int(record.get("ipa_size") or 0)
        if not filename or not sha256 or not size:
            return None
        release = SealRelease(
            version=str(record.get("version") or ""),
            build=int(record.get("build") or 0),
            min_ios=str(record.get("min_ios") or "17.4"),
            size=size,
            sha256=sha256,
            urls=("https://cache.invalid/" + filename,),
        )
        path = cache_dir / filename
        if not path.exists():
            return None
        try:
            verify_file(path, release)
        except ManifestError:
            return None
        return release, path

    def _fetch_manifest(self, ctx: Context) -> dict:
        min_sequence = max(
            ctx.config.min_manifest_sequence,
            int(ctx.record.get("manifest_sequence") or 0),
        )
        errors: list[str] = []
        for url in ctx.config.manifest_urls:
            try:
                text = _fetch_text_restricted(url, ctx.config.manifest_timeout)
                manifest = verify_signed_manifest(
                    text, ctx.config.release_public_key or b"", min_sequence
                )
            except (ManifestError, ReleaseError, OSError) as exc:
                errors.append(_redact_text(str(exc)))
                continue
            sequence = int(manifest.get("sequence") or 0)
            if sequence > int(ctx.record.get("manifest_sequence") or 0):
                ctx.record["manifest_sequence"] = sequence
                self._save_record(ctx)
            return manifest
        raise StepError(
            "portal",
            "Seal 发布清单获取或验签失败，已停止：" + "；".join(errors),
            retryable=False,
        )

    # -- portal ------------------------------------------------------------

    # -- portal ------------------------------------------------------------

    def _account_meta(self, ctx: Context) -> dict:
        try:
            return self._registry(ctx).get(
                ctx.email or ctx.target_email) or {}
        except Exception:
            return {}

    def _local_certificate(self, ctx: Context) -> Any | None:
        """本机保险库里的证书+私钥：未过期且配对就直接用，
        不查门户证书列表。证书被撤销时描述文件校验会发现，
        调用方再走门户列表兜底。"""
        from .vendor.baristore import crypto, der
        from .vendor.baristore.apple import portal as portal_mod

        email = accounts_mod.normalize_email(ctx.email or ctx.target_email)
        if not email:
            return None
        try:
            cert_der = ctx.vault.get(accounts_mod.cert_entry(email))
            raw_key = ctx.vault.get(accounts_mod.key_entry(email))
        except Exception:
            return None
        if not cert_der or not raw_key:
            return None
        try:
            info = der.cert_info(bytes(cert_der))
            key = crypto.rsa_from_der(bytes(raw_key))
        except Exception:
            return None
        if info.not_after and info.not_after < time.time():
            return None
        if not portal_mod.spki_matches(
                info.spki, crypto.rsa_public_pkcs1(key)):
            return None
        serial = str(self._account_meta(ctx).get("cert_serial") or "")
        if ctx.mode == "refresh":
            saved = str(
                (ctx.record.get("cert_serial") if ctx.is_seal else "")
                or ctx.app_record.get("cert_serial") or "")
            if saved and serial and saved.lower() != serial.lower():
                return None
        cert = portal_mod.DevCert(bytes(cert_der), key, serial, "")
        return cert

    def _saved_team(self, ctx: Context) -> Any | None:
        """续签快路用登记的 Team，不查 listTeams。登记 Team 与
        应用登记不一致时不用（换账号续签走完整路径）。"""
        from .vendor.baristore.apple import portal as portal_mod

        meta = self._account_meta(ctx)
        team_id = str(meta.get("team_id") or "")
        saved_team = str(
            (ctx.record.get("team_id") if ctx.is_seal else "")
            or ctx.app_record.get("team_id") or "")
        if not team_id or (saved_team and saved_team != team_id):
            return None
        free = meta.get("team_free")
        if free is None:
            free = ctx.record.get("is_free_team", True)
        return portal_mod.Team(
            team_id, str(meta.get("team_name") or ""), "", bool(free))

    def _main_id(self, ctx: Context, team_id: str) -> str:
        if ctx.custom_bundle_id:
            return ctx.custom_bundle_id
        if ctx.mode == "refresh" and (
            ctx.app_record.get("signed_id")
            or (ctx.is_seal and ctx.record.get("main_id"))
        ):
            # 续签沿用登记的实际签名身份（含自定义），不重置为默认。
            return str(
                ctx.app_record.get("signed_id") or ctx.record["main_id"])
        if ctx.is_seal:
            return seal_bundle_id(team_id)
        if ctx.package is not None:
            return mapped_bundle_id(ctx.package.main.original_id, team_id)
        return str(ctx.app_record.get("signed_id") or "")

    def portal(self, ctx: Context) -> None:
        from .vendor.baristore.apple import portal as portal_mod
        from .vendor.baristore.device import services
        from .seal_package import mapped_ids, validate_profile

        with self._guard(ctx):
            portal = portal_mod.Portal(ctx.gs, ctx.account)
            # 续签快路：登记齐全时不查 Team/设备/证书/App ID
            # 列表，门户只取新描述文件；sign/install 照常把新
            # 描述文件嵌回包重装，桌面有效期才真更新。
            if ctx.mode == "refresh":
                team = self._saved_team(ctx)
                cert = self._local_certificate(ctx)
                if team is not None and cert is not None:
                    ctx.team, ctx.cert = team, cert
                    ctx.main_id = self._main_id(ctx, team.id)
                    if self._try_fast_refresh(ctx, portal):
                        return
                    ctx.event(
                        "portal", "info",
                        "续签快路不成功，改为完整重装")
            ctx.team = self._select_team(ctx, portal)
            team_id = ctx.team.id
            ctx.main_id = self._main_id(ctx, team_id)
            if ctx.mode == "refresh":
                original_team = ctx.app_record.get("team_id") or (
                    ctx.record.get("team_id") if ctx.is_seal else "")
                if original_team and original_team != team_id:
                    raise StepError("portal", "签名团队已变化，请切回原签名账号后再续签。", retryable=False)
            ctx.check_cancelled("portal")
            self._prepare_package(ctx)
            if ctx.package is None:
                raise StepError(
                    "portal",
                    "续签必须把新描述文件嵌回安装包重装才生效，"
                    "但没有安装包。"
                    + ("配置发布清单后运行 seal install。" if ctx.is_official_seal else "请重新上传安装包后再续签。"),
                    retryable=False,
                )
            saved_id = str(
                ctx.app_record.get("signed_id")
                or (ctx.record.get("main_id") if ctx.is_seal else "")
                or "")
            if ctx.mode == "install" or ctx.main_id != saved_id:
                # 名额满在签名之前就拦，不白签一遍；续签同身份
                # 已占名额，不重复查桌面。
                self._check_app_slots(ctx, services)
            # 设备已在该账号登记过就不重复查/注册。
            if self._account_meta(ctx).get("device_udid") != ctx.udid:
                try:
                    portal.ensure_device(team_id, ctx.udid, ctx.device_name)
                except Exception as exc:
                    raise StepError(
                        "portal",
                        f"向 Apple 注册这台设备失败：{_redact_text(str(exc))}",
                    ) from exc
            ctx.check_cancelled("portal")
            cert_local = self._local_certificate(ctx)
            ctx.cert = cert_local or self._certificate(ctx, portal, team_id)
            ctx.check_cancelled("portal")
            try:
                if ctx.vault.get(
                        accounts_mod.cert_entry(ctx.email)) != ctx.cert.der:
                    ctx.vault.set(
                        accounts_mod.cert_entry(ctx.email), ctx.cert.der)
            except Exception:
                pass
            cert_name, cert_expires = self._cert_name_expires(ctx.cert.der)
            self._registry(ctx).update_meta(
                ctx.email,
                team_id=team_id,
                team_name=str(getattr(ctx.team, "name", "") or ""),
                team_free=bool(getattr(ctx.team, "free", True)),
                device_udid=ctx.udid,
                cert_serial=str(getattr(ctx.cert, "serial", "") or ""),
                cert_name=cert_name,
                cert_expires=cert_expires,
            )

            # 换账号签名：登记身份带别的 Team 后缀，当前账号注册
            # 必撞 9401。非自定义身份直接换当前 Team 后缀，
            # 明确告知会装成新应用。
            if ctx.mode != "refresh" and not ctx.custom_bundle_id and _is_other_team_suffix(
                    ctx.main_id, team_id):
                old_main = ctx.main_id
                ctx.main_id = _remap_to_team(ctx.main_id, team_id)
                ctx.event(
                    "portal", "info",
                    f"签名账号已换，身份 {old_main} 属别的 Team，"
                    f"改用 {ctx.main_id}（会装成新应用，旧应用数据不迁移）")
            ids = mapped_ids(
                ctx.package, team_id, seal=ctx.is_seal,
                main_id_override=ctx.main_id,
            )
            ctx.ids = ids
            # 扩展全部共享主描述文件：只注册主 App 一个 App ID。
            main_dir = ctx.package.main.dir
            identifier = ids[main_dir]
            try:
                inventory = fetch_app_id_inventory(portal, team_id)
                existing = inventory.app_ids
            except Exception as exc:
                raise StepError(
                    "portal", f"读取 App ID 列表失败：{_redact_text(str(exc))}"
                ) from exc
            by_identifier = {
                a.identifier.lower(): a for a in existing
                if getattr(a, "identifier", "")}
            self._record_appid_quota(ctx, inventory)
            app_id = by_identifier.get(identifier.lower())
            newly_registered = 0
            if app_id is None:
                # wd 口径：只有 Apple 明确给出 availableQuantity
                # 才预检拦截；没给就交给 addAppId 裁决。
                available = getattr(inventory, "available_quantity", None)
                if available is not None and available < 1:
                    raise StepError(
                        "portal",
                        f"Apple 当前仅允许新建 {available} 个 App ID，"
                        "但本次签名还需要 1 个。"
                        "等待 Apple 恢复可用名额后再试，或签名已注册的应用。",
                        retryable=False,
                    )
                ctx.event("portal", "progress", f"注册 App ID：{identifier}")
                try:
                    app_id = portal.add_app_id(
                        team_id, identifier, ctx.app_name)
                    newly_registered = 1
                except Exception as exc:
                    text = str(exc)
                    if "9401" not in text and "not available" not in text:
                        raise StepError(
                            "portal",
                            f"注册 App ID {identifier} 失败："
                            f"{_redact_text(text)}",
                        ) from exc
                    # 9401：先重查列表，已在本账号名下就复用；
                    # 不在则属别的 Team，非自定义换后缀重试一次。
                    try:
                        fresh = fetch_app_id_inventory(portal, team_id)
                        for entry in fresh.app_ids:
                            if getattr(entry, "identifier", ""):
                                by_identifier[
                                    entry.identifier.lower()] = entry
                    except Exception:
                        pass
                    app_id = by_identifier.get(identifier.lower())
                    if app_id is None:
                        if ctx.mode == "refresh":
                            raise StepError("portal", "原 Bundle ID 无法在当前团队使用，请核对原签名账号。", retryable=False) from exc
                        if ctx.custom_bundle_id:
                            raise StepError(
                                "portal",
                                f"Bundle ID {identifier} 已被别的"
                                " Team 占用（Apple 9401），换一个"
                                " Bundle ID 再签。",
                                retryable=False,
                            ) from exc
                        new_identifier = _remap_to_team(identifier, team_id)
                        if new_identifier.lower() == identifier.lower():
                            new_identifier = mapped_bundle_id(
                                identifier + ".seal", team_id)
                        ctx.event(
                            "portal", "info",
                            f"{identifier} 已被别的 Team 占用，"
                            f"改用 {new_identifier}")
                        identifier = new_identifier
                        ctx.main_id = identifier
                        ids = mapped_ids(
                            ctx.package, team_id, seal=ctx.is_seal,
                            main_id_override=identifier)
                        ctx.ids = ids
                        app_id = by_identifier.get(identifier.lower())
                        if app_id is None:
                            try:
                                app_id = portal.add_app_id(
                                    team_id, identifier, ctx.app_name)
                                newly_registered = 1
                            except Exception as exc2:
                                raise StepError(
                                    "portal",
                                    f"注册 App ID {identifier} "
                                    f"失败：{_redact_text(str(exc2))}",
                                ) from exc2
                by_identifier[identifier.lower()] = app_id
            self._register_app_groups(
                ctx, portal, team_id, by_identifier, ids)
            ctx.event("portal", "progress", f"获取描述文件：{identifier}")

            def fetch_profile() -> tuple[bytes, ProfileInfo]:
                try:
                    profile = portal.profile(team_id, app_id)
                except Exception as exc:
                    raise StepError(
                        "portal",
                        f"获取描述文件失败：{_redact_text(str(exc))}",
                    ) from exc
                try:
                    info = validate_profile(
                        profile,
                        team_id=team_id,
                        app_id_identifier=identifier,
                        cert_der=ctx.cert.der,
                        cert_serial=ctx.cert.serial,
                        udid=ctx.udid,
                    )
                except PackageError as exc:
                    raise StepError(
                        "portal", str(exc), retryable=False) from exc
                return profile, info

            try:
                profile, info = fetch_profile()
            except StepError as exc:
                # 本机证书已被撤销、或设备不在描述文件里：补齐
                # 状态后重取一次，不直接失败。
                if cert_local is not None and "证书" in exc.message:
                    ctx.cert = self._certificate(ctx, portal, team_id)
                    profile, info = fetch_profile()
                elif "这台设备" in exc.message:
                    portal.ensure_device(
                        team_id, ctx.udid, ctx.device_name)
                    self._registry(ctx).update_meta(
                        ctx.email, device_udid=ctx.udid)
                    profile, info = fetch_profile()
                else:
                    raise
            if MEMORY_LIMIT_ENTITLEMENT not in info.entitlements:
                # 描述文件没带内存能力才向门户请求，再取一次；
                # 已带就不重复请求。
                if self._ensure_memory_capability(
                        ctx, portal, team_id, app_id):
                    profile, info = fetch_profile()
            if (
                ctx.memory_limit == "on"
                and MEMORY_LIMIT_ENTITLEMENT not in info.entitlements
            ):
                raise StepError(
                    "portal",
                    "Apple 给的描述文件没有授权 increased-memory-limit"
                    "（内存限制解除），已停止：这个账号开不了该能力，"
                    "或门户请求还没生效，稍后重试。",
                    retryable=False,
                )
            wanted_groups = mapped_app_groups(
                requested_app_groups(ctx.package), team_id)
            profile_groups = info.entitlements.get(
                APP_GROUPS_ENTITLEMENT)
            if wanted_groups and not set(wanted_groups).issubset(
                    profile_groups if isinstance(profile_groups, list)
                    else []):
                raise StepError(
                    "portal",
                    "描述文件没有授权共享组 "
                    + "、".join(wanted_groups)
                    + "，已停止签名：签下去主应用与扩展共享不了"
                    "容器。稍后重试，或换一个 Apple ID。",
                    retryable=False,
                )
            self._record_appid_quota(
                ctx, inventory, newly_registered=newly_registered)
            ctx.portal_app_id = str(getattr(app_id, "id", "") or "")
            ctx.profiles = {main_dir: (profile, info)}
            ctx.app_id_identifiers = [identifier]
            ctx.expires = info.expires
            if ctx.is_seal:
                ctx.record.update(
                    {
                        "team_id": team_id,
                        "team_name": ctx.team.name,
                        "is_free_team": bool(
                            getattr(ctx.team, "free", True)),
                        "main_id": ctx.main_id,
                        "cert_serial": ctx.cert.serial,
                        "portal_app_id": ctx.portal_app_id,
                        "signing_email": accounts_mod.normalize_email(
                            ctx.email),
                    }
                )
                self._save_record(ctx)


    def _register_app_groups(self, ctx, portal, team_id, by_identifier, ids) -> None:
        """包声明 App Group 时按 Seal 政策注册映射组并绑定主 App ID。

        Seal 本体同样要（group.com.mjorb.seal.widgets.<TeamID>，
        主应用与 SealLiveProcess 同组）；扩展共享主描述文件，
        不单独注册。capability 已开也照样 assign——只开开关
        没绑组时 profile 里没有组，签下去就降经典模式。
        失败不在这里吞成成功：取 profile 后核对缺组明确停。"""
        wanted = mapped_app_groups(
            requested_app_groups(ctx.package), team_id)
        if not wanted:
            return
        main_app_id = by_identifier.get(ids[ctx.package.main.dir].lower())
        if main_app_id is None:
            return
        try:
            group_ids = []
            for group in wanted:
                group_id = portal.group_id(team_id, group)
                if group_id:
                    group_ids.append(group_id)
            if len(group_ids) == len(wanted) and portal.assign_group(
                    team_id, main_app_id, group_ids):
                ctx.event("portal", "info", "已为这个应用准备共享容器")
            else:
                ctx.event(
                    "portal", "info",
                    "这个账号开不了共享容器，应用内共享功能可能不可用",
                )
        except Exception as exc:
            _log("portal: app group failed: %s" % _redact_text(str(exc)))

    def _ensure_memory_capability(self, ctx, portal, team_id, app_id) -> None:
        """描述文件没带 increased-memory-limit 时才向门户请求
        capability（已带不重复请求）。返回 True 表示请求成功、
        调用方应重取描述文件。

        memory_limit=on：请求失败明确报错停下，不假装成功。
        auto 且包本身带该 entitlement：同样请求以保留原能力，失败
        只降级。off/auto 且包不带：不请求。
        """
        wants = ctx.memory_limit == "on" or (
            ctx.memory_limit == "auto"
            and ctx.package is not None
            and MEMORY_LIMIT_ENTITLEMENT in ctx.package.main.entitlements
        )
        if not wants:
            return False
        try:
            portal.add_increased_memory(team_id, app_id)
            ctx.event("portal", "info", "已为这个应用开启内存限制解除")
            return True
        except Exception as exc:
            if ctx.memory_limit == "on":
                raise StepError(
                    "portal",
                    "向 Apple 请求 increased-memory-limit（内存限制解除）"
                    f"失败，已停止：{_redact_text(str(exc))}",
                    retryable=False,
                ) from exc
            ctx.event(
                "portal", "info",
                "这个账号开不了内存限制解除，应用将按普通内存上限运行",
            )
            return False

    def _select_team(self, ctx: Context, portal: Any) -> Any:
        try:
            teams = portal.teams()
        except Exception as exc:
            raise StepError(
                "portal", f"读取开发者 Team 失败：{_redact_text(str(exc))}"
            ) from exc
        if not teams:
            raise StepError("portal", "这个 Apple ID 没有开发者 Team。", retryable=False)
        account = self._registry(ctx).get(ctx.email or ctx.target_email) or {}
        saved = str(account.get("team_id") or ctx.record.get("team_id") or "")
        if ctx.mode == "refresh":
            saved = str(ctx.app_record.get("team_id") or (
                ctx.record.get("team_id") if ctx.is_seal else "") or saved)
        for team in teams:
            if saved and team.id == saved:
                return team
        if len(teams) == 1:
            return teams[0]
        labels = [
            f"{t.name}（{'免费' if t.free else t.kind or '付费'}）" for t in teams
        ]
        pick = ctx.callbacks.ask_choice(
            "选择 Team", "换 Team 会变成另一个 App。", labels
        )
        if pick not in labels:
            raise CancelledError("portal")
        return teams[labels.index(pick)]

    def _candidate_signing_keys(self, ctx: Context) -> list[tuple[str, bytes, Any]]:
        """本机保险库里全部可读签名私钥：当前账号、旧版单账号条目、
        其他账号条目。7460 的常见根因是证书还在门户、私钥却存在
        另一个条目里（旧版迁移漏认领/换账号登录），只查当前条目
        就会误判没证书、再发 CSR 撞满额。返回 (来源条目, 原始
        DER, key)，同内容去重，当前账号排第一。"""
        from .vendor.baristore import crypto

        email = accounts_mod.normalize_email(ctx.email or ctx.target_email)
        entries = [accounts_mod.key_entry(email), secret_store.SIGNING_KEY]
        try:
            for account in self._registry(ctx).accounts():
                other = accounts_mod.normalize_email(account.get("email"))
                if other and other != email:
                    entries.append(accounts_mod.key_entry(other))
        except Exception:
            pass
        out: list[tuple[str, bytes, Any]] = []
        seen: set[bytes] = set()
        for entry in entries:
            try:
                raw = ctx.vault.get(entry)
            except Exception:
                raw = None
            if not raw or bytes(raw) in seen:
                continue
            seen.add(bytes(raw))
            try:
                out.append((entry, bytes(raw), crypto.rsa_from_der(raw)))
            except Exception:
                pass
        return out

    def _adopt_signing_key(self, ctx: Context, source: str, raw: bytes,
                           cert_der: bytes) -> None:
        """门户证书与本机某条私钥配对成立：把私钥/证书本体认领到
        当前账号条目，之后直接复用，不再发 CSR。旧版单账号条目
        认领后删除（内容已复制到当前条目，不丢）。"""
        email = accounts_mod.normalize_email(ctx.email or ctx.target_email)
        try:
            ctx.vault.set(accounts_mod.key_entry(email), raw)
            ctx.vault.set(accounts_mod.cert_entry(email), cert_der)
            if source == secret_store.SIGNING_KEY:
                ctx.vault.delete(secret_store.SIGNING_KEY)
        except Exception:
            pass

    def _signing_key(self, ctx: Context) -> Any:
        """签名私钥只在保险库/内存，不写明文文件。当前条目没有时
        先认领旧版单账号私钥（不另生成新钥匙去撞证书名额）。"""
        from .vendor.baristore import crypto

        email = accounts_mod.normalize_email(ctx.email or ctx.target_email)
        raw_current = ctx.vault.get(accounts_mod.key_entry(email))
        candidates = self._candidate_signing_keys(ctx)
        if raw_current and all(
                source != accounts_mod.key_entry(email)
                for source, _raw, _key in candidates):
            ctx.event("portal", "info",
                      "这个账号的签名私钥不可读，重新生成")
        for source, raw, key in candidates:
            if source == accounts_mod.key_entry(email):
                return key
            if source == secret_store.SIGNING_KEY:
                try:
                    ctx.vault.set(accounts_mod.key_entry(email), raw)
                    ctx.vault.delete(secret_store.SIGNING_KEY)
                except Exception:
                    pass
                return key
        key = crypto.rsa_generate(2048)
        ctx.vault.set(accounts_mod.key_entry(email), crypto.rsa_to_der(key))
        return key

    def _certificate(self, ctx: Context, portal: Any, team_id: str,
                     _retried: bool = False) -> Any:
        """复用本机私钥对应的现有证书；没有才新建。

        顺序：门户列表 × 本机全部私钥（当前/旧版/其他账号条目）
        配对复用 → 发 CSR → 7460 时先重查列表（上次 CSR 可能已
        签发只是列表没刷新/pending）再配对 → 清掉已过期证书后
        重试一次 → 仍满额才问用户撤销哪张或去导入 p12。绝不
        一撞 7460 就取消，也不无限递归问撤销。"""
        from .vendor.baristore import crypto, der
        from .vendor.baristore.apple import portal as portal_mod

        candidates = self._candidate_signing_keys(ctx)

        def find_existing(entries: list) -> Any | None:
            for entry in entries:
                content = entry.get("certContent")
                if not isinstance(content, bytes):
                    continue
                try:
                    info = der.cert_info(content)
                except ValueError:
                    continue
                if info.not_after and info.not_after < time.time():
                    continue
                for source, raw, key in candidates:
                    if portal_mod.spki_matches(
                            info.spki, crypto.rsa_public_pkcs1(key)):
                        email = accounts_mod.normalize_email(
                            ctx.email or ctx.target_email)
                        try:
                            ctx.vault.set(
                                accounts_mod.cert_entry(email), content)
                        except Exception:
                            pass
                        if source != accounts_mod.key_entry(email):
                            self._adopt_signing_key(
                                ctx, source, raw, content)
                            ctx.event(
                                "portal", "info",
                                "已复用本机已有的签名证书，不用新建")
                        return portal_mod.DevCert.listed(
                            entry, content, key)
            return None

        try:
            entries = portal.certificates(team_id)
        except portal_mod.PortalError as exc:
            raise StepError(
                "portal", f"获取签名证书失败：{_redact_text(str(exc))}"
            ) from exc
        cert = find_existing(entries)
        if cert is not None:
            return cert

        key = self._signing_key(ctx)
        # _signing_key 可能刚认领/生成，候选表同步刷新供 7460 重查
        candidates = self._candidate_signing_keys(ctx)
        modulus = crypto.rsa_public_pkcs1(key)
        machine_id = str(uuid.uuid4()).upper()
        try:
            submitted = portal.call(
                "submitDevelopmentCSR",
                team_id,
                {
                    "csrContent": portal_mod.build_csr(key),
                    "machineName": portal_mod.MACHINE_NAME,
                    "machineId": machine_id,
                },
            )
        except portal_mod.PortalError as exc:
            if exc.code != portal_mod.CERTS_FULL:
                raise StepError(
                    "portal", f"获取签名证书失败：{_redact_text(str(exc))}"
                ) from exc
            # 7460：已有当前证书或 pending 请求。先重查列表配对
            # 复用（pending 刚签发时列表要等几秒才出现）。
            for wait in CERT_POLL_WAITS:
                if wait:
                    time.sleep(wait)
                try:
                    entries = portal.certificates(team_id)
                except portal_mod.PortalError:
                    entries = []
                cert = find_existing(entries)
                if cert is not None:
                    return cert
            if not _retried:
                # 已过期证书占着名额：撤销它们不影响任何还能打开
                # 的 App，清掉后重试一次 CSR。
                expired = []
                for entry in entries:
                    content = entry.get("certContent")
                    serial = str(entry.get("serialNumber")
                                 or entry.get("serialNum") or "")
                    if not serial or not isinstance(content, bytes):
                        continue
                    try:
                        not_after = der.cert_info(content).not_after
                    except ValueError:
                        continue
                    if not_after and not_after < time.time():
                        expired.append(serial)
                revoked = False
                for serial in expired:
                    try:
                        portal.revoke(team_id, serial)
                        revoked = True
                    except Exception:
                        pass
                if revoked:
                    ctx.event("portal", "info",
                              "已清掉过期的签名证书，重新准备")
                    return self._certificate(
                        ctx, portal, team_id, _retried=True)
                self._ask_revoke_certificate(ctx, portal, team_id, entries)
                return self._certificate(
                    ctx, portal, team_id, _retried=True)
            raise StepError(
                "portal",
                "Apple 说这个账号已有签名证书、名额已满，本机没有"
                "对应私钥。请在「我的 → 签名证书」导入桌面 Seal "
                "导出的 p12，或撤销一张旧证书后重试。",
                retryable=False,
            ) from exc
        request = submitted.get("certRequest") if isinstance(submitted, dict) else {}
        request_id = ""
        if isinstance(request, dict) and isinstance(request.get("certRequestId"), str):
            request_id = request["certRequestId"]
        for wait in CERT_POLL_WAITS:
            if wait:
                time.sleep(wait)
            for entry in portal.certificates(team_id):
                content = entry.get("certContent")
                if not isinstance(content, bytes):
                    continue
                try:
                    matches = portal_mod.spki_matches(
                        der.cert_info(content).spki, modulus
                    )
                except ValueError:
                    matches = False
                if (request_id
                        and entry.get("certificateId") == request_id) \
                        or matches:
                    cert = portal_mod.DevCert.listed(entry, content, key)
                    cert.machine_id = cert.machine_id or machine_id
                    return cert
        raise StepError(
            "portal", "Apple 已签发证书但列表里还没出现，过一分钟重试。"
        )

    def _ask_revoke_certificate(self, ctx: Context, portal: Any,
                                team_id: str,
                                entries: list | None = None) -> None:
        from .vendor.baristore import der

        if entries is None:
            entries = portal.certificates(team_id)
        labels: list[str] = []
        serials: list[str] = []
        for entry in entries:
            serial = str(entry.get("serialNumber") or entry.get("serialNum") or "")
            if not serial:
                continue
            name = str(entry.get("machineName") or entry.get("name") or "未命名")
            expires = ""
            content = entry.get("certContent")
            if isinstance(content, bytes):
                try:
                    not_after = der.cert_info(content).not_after
                    if not_after:
                        # 到期日按上海本地日显示，不用 UTC 日期
                        expires = "，到期 " + time.strftime(
                            "%Y-%m-%d",
                            time.gmtime(not_after + 8 * 3600),
                        )
                except ValueError:
                    pass
            labels.append(f"撤销 {name}{expires}（…{serial[-6:]}）")
            serials.append(serial)
        if not labels:
            # 7460 却列不出一张证书：多半是 pending 请求还没落表，
            # 不是让用户选「取消」，如实说明稍后重试。
            raise StepError(
                "portal",
                "Apple 说已有证书请求在处理中，但列表里还没出现。"
                "过一分钟再签名即可，不用撤销任何证书。",
            )
        pick = ctx.callbacks.ask_choice(
            "证书名额已满",
            "这个账号已有签名证书，本机没有对应私钥。撤销一张"
            "才能新建；被撤销证书签的 App 会停止打开。也可以"
            "取消后到「我的 → 签名证书」导入桌面 Seal 导出的 p12，"
            "与桌面共用一张证书。",
            labels + ["取消"],
        )
        if pick == "取消":
            raise CancelledError("portal")
        if pick not in labels:
            # 提问没送达/超时：别冒充用户取消，给可操作的原因。
            raise StepError(
                "portal",
                "证书名额已满，需要你选一张撤销，或到「我的 → "
                "签名证书」导入桌面 Seal 导出的 p12 后再签名。",
                retryable=False,
            )
        portal.revoke(team_id, serials[labels.index(pick)])

    def _try_fast_refresh(self, ctx: Context, portal: Any) -> bool:
        """续签快路：同证书同身份时门户只取新描述文件，sign 步
        把它嵌回主应用与全部扩展重签、install 步重装，桌面
        有效期才真更新。

        不能只用 misagent 把新描述文件装进系统库：那不改变已装
        应用内嵌的 embedded.mobileprovision，桌面应用有效期
        纹丝不动（0.1.65 MJ 实测：回读系统库已是新到期，桌面
        仍没更新）。嵌回也不能免重签：embedded.mobileprovision
        被 CodeResources 哈希封进签名，换文件必须重签。

        省的是门户往返：不查 Team/设备/证书/App ID 列表（登记
        缺 portal_app_id 时查一次并记下），扩展共享主描述文件
        不占名额。任何一步不成立返回 False，调用方走完整重装
        兜底。"""
        from types import SimpleNamespace

        from .vendor.baristore.device import services
        from .seal_package import validate_profile

        # 登记表（app_record）优先，Seal 本体再回退保险库
        # 安装记录：上传 Seal 的登记在 app_record，官方 Seal
        # 两边都有，取先有值的。
        saved_main = ctx.app_record.get("signed_id") or (
            ctx.record.get("main_id") if ctx.is_seal else "")
        saved_serial = ctx.app_record.get("cert_serial") or (
            ctx.record.get("cert_serial") if ctx.is_seal else "")
        saved_team = ctx.app_record.get("team_id") or (
            ctx.record.get("team_id") if ctx.is_seal else "")
        portal_app_id = str(
            ctx.app_record.get("portal_app_id")
            or (ctx.record.get("portal_app_id") if ctx.is_seal else "")
            or "")
        if (
            saved_main != ctx.main_id
            or saved_team != ctx.team.id
            or (saved_serial and ctx.cert is not None
                and str(ctx.cert.serial).lower()
                != str(saved_serial).lower())
        ):
            return False
        try:
            installed = services.installed_apps(ctx.session)
        except Exception:
            return False
        if not any(a.get("CFBundleIdentifier") == ctx.main_id
                   for a in installed):
            return False
        # 没包就嵌不回新描述文件，快路不成立（完整路径会给出
        # 重新上传的明确报错，绝不 misagent 单装冒充成功）。
        self._prepare_package(ctx)
        if ctx.package is None:
            return False
        if not portal_app_id:
            try:
                inventory = fetch_app_id_inventory(portal, ctx.team.id)
            except Exception:
                return False
            self._record_appid_quota(ctx, inventory)
            app_id = next(
                (a for a in inventory.app_ids
                 if a.identifier.lower() == ctx.main_id.lower()), None)
            if app_id is None:
                return False
            portal_app_id = str(getattr(app_id, "id", "") or "")
            if not portal_app_id:
                return False
        ctx.check_cancelled("portal")
        app_ref = SimpleNamespace(
            id=portal_app_id, identifier=ctx.main_id)
        try:
            profile = portal.profile(ctx.team.id, app_ref)
            info = validate_profile(
                profile,
                team_id=ctx.team.id,
                app_id_identifier=ctx.main_id,
                cert_der=ctx.cert.der,
                cert_serial=ctx.cert.serial,
                udid=ctx.udid,
            )
        except CancelledError:
            raise
        except Exception as exc:
            _log("portal: fast refresh profile failed: %s"
                 % _redact_text(str(exc)))
            return False
        wanted_groups = mapped_app_groups(
            requested_app_groups(ctx.package), ctx.team.id)
        profile_groups = info.entitlements.get(APP_GROUPS_ENTITLEMENT)
        if wanted_groups and not set(wanted_groups).issubset(
                profile_groups if isinstance(profile_groups, list)
                else []):
            # 快路 profile 没授权共享组：退完整路径去门户
            # 注册/绑定组再取 profile，不剥权限续签。
            return False
        if (
            ctx.memory_limit == "on"
            and MEMORY_LIMIT_ENTITLEMENT not in info.entitlements
        ):
            # 已装应用带内存 entitlement、新 profile 没授权会
            # 打不开；退回完整重装去门户重新请求 capability。
            return False
        ctx.portal_app_id = portal_app_id
        ctx.profiles = {ctx.package.main.dir: (profile, info)}
        ctx.app_id_identifiers = [ctx.main_id]
        ctx.expires = info.expires
        ctx.fast_refresh = True
        if ctx.is_seal:
            ctx.record["portal_app_id"] = portal_app_id
            self._save_record(ctx)
        else:
            ctx.app_record["portal_app_id"] = portal_app_id
        ctx.event(
            "portal",
            "info",
            f"新描述文件已取到，嵌回 {ctx.app_name} 重装后"
            "可继续使用到 "
            + time.strftime("%Y-%m-%d", time.localtime(info.expires)),
        )
        return True

    # -- sign --------------------------------------------------------------

    def sign(self, ctx: Context) -> None:
        from .seal_package import sign_ipa

        if ctx.package is None or (
                ctx.is_official_seal and ctx.release is None):
            raise StepError("sign", "没有已校验的安装包。", retryable=False)
        if ctx.mode == "refresh":
            previous = ctx.app_record.get("expires") or (
                ctx.record.get("expires") if ctx.is_seal else 0)
            if ctx.expires <= time.time():
                raise StepError("portal", "Apple 返回的描述文件已过期，请重新获取。")
            if previous and ctx.expires <= int(previous):
                raise StepError(
                    "portal", "Apple 返回的描述文件到期时间未超过上次记录，未覆盖安装。"
                    "请稍后重试。如果旧记录有误，请用原 IPA、原账号和原 Bundle ID 覆盖安装。")
        # 安装包在准备时已校验哈希/身份，签名不再整包重算哈希。
        out_name = "Seal-signed.ipa" if ctx.is_seal else "app-signed.ipa"
        out_path = ctx.config.state_dir / "work" / out_name
        ctx.signed_path = out_path

        def progress(done, total):
            ctx.check_cancelled("sign")
            pct = done * 100 // max(total, 1)
            ctx.event("sign", "progress", f"签名中 {done}/{total}", pct)

        try:
            result = sign_ipa(
                ctx.package,
                team_id=ctx.team.id,
                cert_der=ctx.cert.der,
                cert_key=ctx.cert.key,
                profiles=ctx.profiles,
                out_path=out_path,
                progress=progress,
                seal=ctx.is_seal,
                main_id_override=ctx.main_id,
                app_name=ctx.custom_app_name,
                memory_limit=ctx.memory_limit,
                icon_png=ctx.icon_png,
            )
        except StepError:
            out_path.unlink(missing_ok=True)
            raise
        except PackageError as exc:
            out_path.unlink(missing_ok=True)
            raise StepError("sign", str(exc)) from exc
        if ctx.mode == "refresh":
            try:
                if result.main_id != ctx.main_id or result.expires != ctx.expires:
                    raise ValueError("签名身份或到期时间不符")
                with zipfile.ZipFile(out_path) as archive:
                    main = ctx.profiles[ctx.package.main.dir]
                    for bundle in ctx.package.bundles:
                        expected = ctx.profiles.get(bundle.dir, main)[0]
                        path = bundle.dir + "/embedded.mobileprovision"
                        if archive.getinfo(path).file_size != len(expected) or archive.read(path) != expected:
                            raise ValueError("描述文件不符")
            except (OSError, KeyError, ValueError, zipfile.BadZipFile) as exc:
                out_path.unlink(missing_ok=True)
                raise StepError("sign", "续签包的签名身份或内嵌描述文件核对失败，未安装。") from exc
        ctx.main_id = result.main_id
        ctx.ids = result.ids
        ctx.expires = result.expires

    # -- install -------------------------------------------------------------

    def _device_has_app(self, ctx: Context, services: Any) -> bool | None:
        """对账桌面已装列表：True 已装 / False 确认没装 / None 查不到。"""
        try:
            installed = services.installed_apps(ctx.session)
        except Exception:
            return None
        if not installed:
            return False
        return any(
            a.get("CFBundleIdentifier") == ctx.main_id for a in installed
        )

    def _reconcile_installed(self, ctx: Context, services: Any,
                             step: str) -> bool:
        """轮询对账：桌面出现目标应用立即判定已装成功。"""
        for wait in INSTALL_RECONCILE_WAITS:
            if wait:
                time.sleep(wait)
            ctx.check_cancelled(step)
            if self._device_has_app(ctx, services):
                return True
        return False

    def install(self, ctx: Context) -> None:
        from .vendor.baristore.device import services

        if ctx.signed_path is None or not ctx.signed_path.exists():
            raise StepError("install", "签名包不存在。", retryable=False)
        with self._guard(ctx):
            def progress(stage, pct):
                ctx.check_cancelled("install")
                label = "发送到手机" if stage == "Sending" else "安装中"
                ctx.event("install", "progress", f"{label} {pct}%", int(pct))

            try:
                services.install(ctx.session, str(ctx.signed_path), progress)
            except CancelledError:
                raise
            except Exception as exc:
                # The previous build remains visible even when iOS rejects an upgrade.
                # Only installation_proxy Complete acknowledges this request.
                if isinstance(exc, (TimeoutError, ConnectionError, EOFError)):
                    raise StepError("install", "未收到设备的安装完成确认，未更新有效期。请检查连接后重试。") from exc
                raise StepError("install", _install_message(str(exc))) from exc
            if ctx.mode == "refresh":
                self._verify_renewal(ctx, services)
            elif self._device_has_app(ctx, services) is False and not self._reconcile_installed(
                ctx, services, "install"
            ):
                raise StepError("install", f"安装完成但设备上找不到 {ctx.app_name}，请重试或看日志。")
        if ctx.is_seal:
            ctx.record.update(
                {
                    "main_id": ctx.main_id,
                    "ids": ctx.ids,
                    "expires": ctx.expires,
                    "installed_at": int(time.time()),
                }
            )
            self._save_record(ctx)

    def _verify_renewal(self, ctx: Context, services: Any) -> None:
        """After Complete, verify the device listing before persisting the signed expiry."""
        reason = "无法读取设备应用列表"
        for wait in INSTALL_RECONCILE_WAITS:
            if wait:
                ctx.cancelled.wait(wait)
            ctx.check_cancelled("install")
            try:
                apps = services.installed_apps(ctx.session)
            except Exception:
                reason = "无法读取设备应用列表"
                continue
            app = next((item for item in apps or []
                        if item.get("CFBundleIdentifier") == ctx.main_id), None)
            if not app:
                reason = "设备上找不到原应用"
                continue
            if str(app.get("ProfileValidated")).lower() in ("false", "0", "no"):
                reason = "设备未通过描述文件验证"
                continue
            main = ctx.package.main
            if any(app.get(key) and expected and str(app[key]) != str(expected)
                   for key, expected in (("CFBundleShortVersionString", main.version),
                                         ("CFBundleVersion", main.build))):
                reason = "设备上的版本与续签包不一致"
                continue
            ctx.event("install", "info", "设备已确认覆盖安装，已核对应用标识和可用的版本信息。")
            return
        raise StepError("install", reason + "，无法确认续签，未更新有效期。请检查设备后重试。")

    def _check_app_slots(self, ctx: Context, services: Any) -> None:
        if not getattr(ctx.team, "free", True):
            return
        try:
            installed = services.installed_apps(ctx.session)
        except Exception:
            return
        if any(a.get("CFBundleIdentifier") == ctx.main_id for a in installed):
            return
        developer_apps = [
            a
            for a in installed
            if isinstance(a.get("SignerIdentity"), str)
            and (
                a["SignerIdentity"].startswith("Apple Development")
                or ctx.team.id in a["SignerIdentity"]
            )
        ]
        if len(developer_apps) >= 3:
            names = "、".join(
                str(a.get("CFBundleDisplayName") or a.get("CFBundleIdentifier"))
                for a in developer_apps[:3]
            )
            raise StepError(
                "install",
                f"自签 App 名额已满（{names}），删掉一个后重试。",
                retryable=False,
            )

    # -- handoff -------------------------------------------------------------

    def _handoff_failed(self, ctx: Context, reason: str) -> None:
        """Seal 已装好、交接没送达：如实标记，不假装全成功，
        也不把已装成功说成失败。页面据此明说并给重试路径。"""
        ctx.bootstrap_status = "failed"
        ctx.bootstrap_url = ""
        ctx.bootstrap_expires_at = 0
        ctx.bootstrap_error = (
            f"Seal 已安装，但交接没完成：{reason}"
            "账号、证书和配对还没有交到 Seal；"
            "重新签名或续签一次会再交接，或手动打开 Seal 登录配对。"
        )
        ctx.password = None
        ctx.event("handoff", "info", ctx.bootstrap_error)
        try:
            self._save_record(ctx)
        except Exception:
            pass

    def handoff(self, ctx: Context) -> None:
        """生成 bootstrap 迁移包并写进 Seal Documents。

        包内：证书无口令 p12 + 账号会话（adsid/authToken，
        本次新鲜登录有密码则一并）+ RemotePairing 配对 +
        anisette（有则带）。AES-GCM 一次性加密，密钥只经
        seal://bootstrap?package=&key= 交给 Seal，不落
        Documents。写后回读核对一致才算 ready；任何一步
        失败都标 failed 明说，绝不假装交接成功。"""
        from .vendor.baristore.device import services

        try:
            self._handoff(ctx, services)
        except CancelledError:
            raise
        except Exception as exc:  # 已装成功，交接失败不翻整轮
            self._handoff_failed(ctx, _redact_text(str(exc)) or "未知错误")

    def _handoff(self, ctx: Context, services: Any) -> None:
        missing = []
        if ctx.package is None:
            missing.append("安装包")
        if ctx.cert is None or not getattr(ctx.cert, "der", None) \
                or getattr(ctx.cert, "key", None) is None \
                or not getattr(ctx.cert, "serial", ""):
            missing.append("签名证书")
        if ctx.pairing_record is None:
            missing.append("配对记录")
        if ctx.account is None \
                or not getattr(ctx.account, "adsid", "") \
                or not getattr(ctx.account, "xcode_token", ""):
            missing.append("账号会话")
        if ctx.team is None or not getattr(ctx.team, "id", ""):
            missing.append("签名团队")
        if not ctx.main_id:
            missing.append("签名身份")
        if not ctx.udid:
            missing.append("设备 UDID")
        if not (ctx.email or getattr(ctx.account, "email", "")):
            missing.append("Apple ID")
        if missing:
            raise ValueError(
                "交接所需状态不完整（缺" + "、".join(missing) + "）")
        pairing_plist = ctx.pairing_record.remote_only_xml()
        if not pairing_plist:
            raise ValueError("配对记录为空")
        # 密码只用本次新鲜登录留在内存里的那份；会话恢复的续签
        # 没有密码就无密码交接（authToken 照常交），绝不再弹
        # 提问等 10 分钟——桌面已装好却卡在交接转圈正是这么来的。
        password = ctx.password
        now = datetime.now(timezone.utc)
        expires_at = now + bootstrap_package.PACKAGE_TTL
        package_id = str(uuid.uuid4())
        record_id = str(ctx.record.get("account_record_id") or uuid.uuid4())
        ctx.record["account_record_id"] = record_id
        main_profile_uuid = ""
        if ctx.package.main.dir in ctx.profiles:
            main_profile_uuid = ctx.profiles[ctx.package.main.dir][1].uuid
        if not main_profile_uuid:
            raise ValueError("交接所需状态不完整（缺描述文件）")
        extension_id = ""
        # 扩展共享主描述文件，扩展 profile UUID 即主 profile。
        extension_profile_uuid = main_profile_uuid
        if ctx.package.extensions:
            ext = ctx.package.extensions[0]
            extension_id = ctx.ids.get(ext.dir, "")
            if ext.dir in ctx.profiles:
                extension_profile_uuid = ctx.profiles[ext.dir][1].uuid
        anisette_payload = None
        try:
            gs_anisette = ctx.gs.anisette
            if gs_anisette.adi_pb:
                anisette_payload = {
                    "identifier": base64.b64encode(gs_anisette.keychain_id).decode(),
                    "remoteProvisioning": {
                        "identifier": base64.b64encode(
                            gs_anisette.keychain_id
                        ).decode(),
                        "adiPB": base64.b64encode(gs_anisette.adi_pb).decode(),
                        "clientInfo": gs_anisette.info.get("client_info", ""),
                    },
                    "selectedServerID": ctx.anisette_server,
                }
        except Exception:
            anisette_payload = None
        payload = bootstrap_package.build_payload(
            package_id=package_id,
            created_at=now,
            expires_at=expires_at,
            account_record_id=record_id,
            email=ctx.email or ctx.account.email,
            password=password,
            adsid=ctx.account.adsid,
            auth_token=ctx.account.xcode_token,
            team_id=ctx.team.id,
            team_name=ctx.team.name,
            is_free_team=bool(getattr(ctx.team, "free", True)),
            cert_der=ctx.cert.der,
            cert_key=ctx.cert.key,
            cert_serial=ctx.cert.serial,
            cert_machine_id=ctx.cert.machine_id or "",
            profile_uuid=main_profile_uuid,
            extension_profile_uuid=extension_profile_uuid,
            app_ids=ctx.app_id_identifiers,
            bundle_id=ctx.main_id,
            extension_bundle_id=extension_id,
            device_udid=ctx.udid,
            seal_version=ctx.package.main.version,
            seal_build=ctx.package.main.build,
            pairing_plist=pairing_plist,
            host_alt_irk_hex=ctx.pairing_record.host.alt_irk.hex(),
            pairing_validated_at=now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            anisette=anisette_payload,
        )
        envelope, package_id, key = bootstrap_package.encrypt_package(payload, now=now)
        url = bootstrap_package.bootstrap_url(package_id, key)

        def write_once(documents_only: bool, path: str) -> None:
            afc = services.app_container(
                ctx.session, ctx.main_id, documents_only)
            try:
                if not documents_only:
                    try:
                        afc.mkdir("/Documents")
                    except Exception:
                        pass
                afc.write_file(path, io.BytesIO(envelope), len(envelope))
                # 回读核对：写进去的必须和生成的逐字节一致，
                # 对不上就不许报 ready（Seal 那边解不开）。
                back = afc.read_file(path, len(envelope) + 1)
                if back != envelope:
                    raise RuntimeError("交接包写入后回读不一致")
            finally:
                afc.close()

        def write_package() -> None:
            with self._guard(ctx):
                try:
                    # house_arrest VendContainer → Documents/
                    write_once(
                        False,
                        "/Documents/" + bootstrap_package.BOOTSTRAP_FILENAME,
                    )
                except Exception as first:
                    # 容器根写不进时退 VendDocuments（Seal 开了
                    # 文件共享，Documents 根同一文件）；两条都
                    # 失败才报失败，错误带两条原因。
                    try:
                        write_once(
                            True,
                            "/" + bootstrap_package.BOOTSTRAP_FILENAME,
                        )
                    except Exception as second:
                        raise RuntimeError(
                            "house_arrest 写 Seal Documents 失败："
                            f"{_redact_text(str(first))}；"
                            f"{_redact_text(str(second))}"
                        ) from second

        # 写包限时：AFC 卡住不许拖住已装成功的续签。
        failure: list[BaseException] = []

        def run_write() -> None:
            try:
                write_package()
            except BaseException as exc:  # noqa: BLE001 - 回主线程判定
                failure.append(exc)

        worker = threading.Thread(
            target=run_write, daemon=True, name="handoff-write",
        )
        worker.start()
        worker.join(HANDOFF_TIMEOUT)
        ctx.password = None
        if worker.is_alive():
            raise TimeoutError("把交接包放进 Seal 超时")
        if failure:
            raise RuntimeError(_redact_text(str(failure[0])))
        ctx.bootstrap_url = url
        ctx.bootstrap_status = "ready"
        ctx.bootstrap_error = ""
        ctx.bootstrap_expires_at = int(expires_at.timestamp())
        # 待交接密钥存保险库（不落明文）：页面没点/进程被杀，
        # 下次打开还能继续交接；过期由 Seal 侧删包拒绝。
        secret_store.vault_set_json(
            ctx.vault,
            secret_store.PENDING_BOOTSTRAP,
            {
                "package_id": package_id,
                "url": url,
                "expires_at": ctx.bootstrap_expires_at,
            },
        )
        self._save_record(ctx)
        ctx.event(
            "handoff", "info",
            "交接包已放进 Seal（30 分钟内有效），"
            "点「打开 Seal 完成交接」把账号、证书和配对交过去。",
        )

    # -- open ----------------------------------------------------------------

    def open(self, ctx: Context) -> None:
        if ctx.bootstrap_status == "failed":
            ctx.event(
                "open", "info",
                "Seal 已安装，交接没完成，原因见上方提示。")
            return
        if ctx.bootstrap_status == "ready" and ctx.defer_bootstrap_open:
            # 页面流程：等用户点「打开 Seal 完成交接」按钮，
            # 密钥随按钮一次性交付，不自动打开冒充已交接。
            ctx.event(
                "open", "info",
                "点「打开 Seal 完成交接」打开 Seal 完成交接。")
            return
        from .vendor.baristore import ashell

        url = ctx.bootstrap_url
        if not url:
            pending = secret_store.vault_get_json(
                ctx.vault, secret_store.PENDING_BOOTSTRAP
            )
            if pending and int(pending.get("expires_at") or 0) \
                    > int(time.time()):
                url = str(pending.get("url") or "")
                if url and not ctx.bootstrap_status:
                    ctx.bootstrap_status = "ready"
                    ctx.bootstrap_url = url
                    ctx.bootstrap_expires_at = int(
                        pending.get("expires_at") or 0)
        if not url:
            url = "seal://"
        ctx.event("open", "info", "正在打开 Seal…")
        opened = False
        try:
            opened = bool(ashell.open_url(url))
        except Exception:
            opened = False
        if not opened:
            # 已装成功，自动打开失败不许把整轮变失败，也不许
            # 说交接已完成：包还在 Seal 里，密钥留待按钮/重试。
            if ctx.bootstrap_status == "ready":
                ctx.event(
                    "open", "info",
                    "自动打开 Seal 没成功，交接还没完成；"
                    "点「打开 Seal 完成交接」再试。")
            else:
                ctx.event("open", "info", "Seal 已安装，请手动打开。")
            return
        if ctx.bootstrap_status == "ready":
            ctx.bootstrap_status = "opened"
            ctx.bootstrap_url = ""
            ctx.bootstrap_expires_at = 0
        ctx.vault.delete(secret_store.PENDING_BOOTSTRAP)
        ctx.record["handoff_opened_at"] = int(time.time())
        self._save_record(ctx)

# --- 辅助 -------------------------------------------------------------------


def _route_message(error: str) -> str:
    """连接失败分清原因：没 Wi-Fi / 回环没开 / 设备服务没响应。"""
    text = str(error)
    lowered = text.lower()
    if "loopback vpn is not connected" in lowered or "connect the loopback" in lowered:
        return "签名续签需要 Wi-Fi 和回环隧道：打开 Clash Mi 回环配置或 LocalDevVPN 后重试。"
    if "no connection to the device" in lowered:
        return "连不上这台设备：确认 Wi-Fi 已连、回环 VPN 已打开，再重试。"
    if "pairing service does not answer" in lowered:
        return "设备配对服务没响应：重启这台设备后再试。"
    if "stopped answering" in lowered:
        return "设备没响应了：把回环 VPN 关掉再打开，然后重试。"
    if "wi-fi" in lowered or "wifi" in lowered:
        return "未连接 Wi-Fi：签名续签需要 Wi-Fi 和回环隧道，连接 Wi-Fi 后重试。"
    if "vpn" in lowered or "loopback" in lowered:
        return "签名续签需要 Wi-Fi 和回环隧道：打开 Clash Mi 回环配置或 LocalDevVPN 后重试。"
    return _redact_text(text)


def _pair_message(error: str) -> str:
    text = str(error)
    if "Local Network" in text:
        return "a-Shell 没有本地网络权限：设置 → 隐私与安全性 → 本地网络，打开 a-Shell mini 后重试。"
    if "Wi-Fi" in text:
        return "配对需要 Wi-Fi：连接 Wi-Fi 后重试。"
    if "10 minutes" in text:
        return "配对超时，已停止。确认开发者模式后重试。"
    if "three tries" in text:
        return "配对码输错三次，已停止。"
    return _redact_text(text)


def _install_message(error: str) -> str:
    text = str(error)
    lowered = text.lower()
    if "maximum" in lowered or "app id" in lowered:
        return "安装失败：免费账号名额或 App ID 已满。删掉不用的自签 App 后重试。"
    if "profile" in lowered or "provision" in lowered:
        return f"安装失败：描述文件被设备拒绝（{_redact_text(text)}）。重新运行 seal install。"
    if "trust" in lowered or "developer" in lowered:
        return (
            "安装失败：需要在设置 → 通用 → VPN 与设备管理里信任你的 Apple ID，"
            "然后重新运行 seal install。"
        )
    return f"安装失败：{_redact_text(text)}"


def _account_to_json(account: Any) -> dict:
    return {
        "email": account.email,
        "adsid": account.adsid,
        "idms_token": account.idms_token,
        "session_key": secret_store.b64encode(account.session_key or b""),
        "c": secret_store.b64encode(account.c or b""),
        "first_name": account.first_name,
        "last_name": account.last_name,
        "xcode_token": account.xcode_token,
        "xcode_expiry_ms": int(account.xcode_expiry_ms or 0),
    }


def _account_from_json(data: dict) -> Any | None:
    from .vendor.baristore.apple import gsa

    email = str(data.get("email") or "")
    if not email:
        return None
    return gsa.Account(
        email,
        str(data.get("adsid") or ""),
        str(data.get("idms_token") or ""),
        secret_store.b64decode(data.get("session_key")),
        secret_store.b64decode(data.get("c")),
        str(data.get("first_name") or ""),
        str(data.get("last_name") or ""),
        str(data.get("xcode_token") or ""),
        int(data.get("xcode_expiry_ms") or 0),
    )


def _device_ios_version() -> str:
    try:
        from .vendor.baristore import ashell

        return ashell.ios_version() or ""
    except Exception:
        return ""


def _fetch_text_restricted(url: str, timeout: float, limit: int = 1 << 20) -> str:
    """拉签名清单：https only（本地测试允许 127.0.0.1），重定向同域名，限大小。"""
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme == "https":
        pass
    elif parsed.scheme == "http" and host in ("127.0.0.1", "localhost"):
        pass
    else:
        raise ManifestError(f"清单地址必须使用 https：{url}")

    class _SameHostRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            nxt = urlparse(newurl)
            if (nxt.hostname or "").lower() != host or nxt.scheme != parsed.scheme:
                raise ManifestError(f"清单重定向到未允许的地址：{newurl}")
            return super().redirect_request(req, fp, code, msg, headers, newurl)

    request = urllib.request.Request(url, headers={"User-Agent": "SealInstaller"})
    opener = urllib.request.build_opener(_SameHostRedirect())
    with opener.open(request, timeout=timeout) as response:
        body = response.read(limit + 1)
    if len(body) > limit:
        raise ManifestError("清单文件过大，已拒绝")
    return body.decode("utf-8")

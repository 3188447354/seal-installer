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
import hashlib
import io
import json
import os
import plistlib
import re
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
from . import bootstrap_package, handoff as handoff_mod, secret_store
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
    requested_capabilities,
    validate_icon_png,
)
from .state import default_state_dir

STEP_IDS = tuple(step.step_id for step in INSTALL_STEPS)
# 证书刚签发/pending 时门户列表滞后：重查间隔（秒），首查不等。
CERT_POLL_WAITS = (0, 2, 4)
# 收到安装完成信号后，等待设备列表同步的轮询间隔。
INSTALL_RECONCILE_WAITS = (0, 2, 4)


def _norm_serial(serial: Any) -> str:
    """序列号归一：大写、剥前导零（门户/登记/本体口径对齐）。"""
    return str(serial or "").strip().upper().lstrip("0") or (
        "0" if str(serial or "").strip() else "")


def _der_serial(cert_der: bytes) -> str:
    """证书本体 → 序列号。序列号只认本体，登记表/门户条目的
    serialNumber 只是参考——两者脱节时以本体为准，否则写进
    Seal/导出的就是另一张证书。解析不到返回空。"""
    try:
        from .certshare import serial_from_der

        return serial_from_der(bytes(cert_der))
    except Exception:
        return ""


def _p12_bag_counts(p12: bytes) -> tuple[int, int]:
    """(证书 bag 数, 私钥 bag 数)。预置给 Seal 的 p12 必须恰好
    一张证书一把私钥：多带一张链证书/旧证书，Seal 认哪张就
    不可控，私钥会落到另一张证书名下。"""
    from .vendor.baristore.sign import p12 as p12_mod

    pfx = p12_mod._parts(p12_mod._first(p12))
    auth_safe = p12_mod._data_content(p12_mod._parts(pfx[1]))
    certs = keys = 0
    for info in p12_mod._parts(p12_mod._first(auth_safe)):
        bags = p12_mod._data_content(p12_mod._parts(info))
        for bag in p12_mod._parts(p12_mod._first(bags)):
            parts = p12_mod._parts(bag)
            if not parts:
                continue
            if p12_mod._is(parts[0], p12_mod.CERT_BAG):
                certs += 1
            elif p12_mod._is(parts[0], p12_mod.KEY_BAG) \
                    or p12_mod._is(parts[0], p12_mod.SHROUDED_KEY_BAG):
                keys += 1
    return certs, keys


def _verified_seed_p12(cert: Any) -> bytes | None:
    """生成预置 p12 并回读核对才放行：恰好一张证书一把私钥，
    回读证书本体 == 签名证书本体、序列号一致、私钥与本体
    公钥配对且就是本机这把。任一对不上返回 None，不把错
    证书写进 Seal。Seal 两条导入都按 p12 内证书序列号认
    （账号导入核对目标序列号，zip 导入认本体序列号），所以
    p12 里只能有正在使用的这一张。"""
    from .vendor.baristore import crypto, der
    from .vendor.baristore.apple import portal as portal_mod
    from .vendor.baristore.sign import p12 as p12_mod

    cert_der = bytes(cert.der)
    try:
        p12 = bootstrap_package.no_password_p12(cert_der, cert.key)
        if _p12_bag_counts(p12) != (1, 1):
            return None
        opened_der, opened_key = p12_mod.open_p12(p12, "")
        if bytes(opened_der) != cert_der:
            return None
        serial = _der_serial(cert_der)
        claimed = _norm_serial(getattr(cert, "serial", ""))
        if not serial or _norm_serial(_der_serial(bytes(opened_der))) \
                != _norm_serial(serial):
            return None
        if claimed and claimed != _norm_serial(serial):
            return None
        if crypto.rsa_to_der(opened_key) != crypto.rsa_to_der(cert.key):
            return None
        info = der.cert_info(cert_der)
        if not portal_mod.spki_matches(
                info.spki, crypto.rsa_public_pkcs1(opened_key)):
            return None
    except Exception:
        return None
    return p12


def _seed_profiles(cert_der: bytes, profiles: list[bytes]) -> list[bytes]:
    """只留含这张证书的描述文件并去重。Seal zip 导入逐份核对
    描述文件 DeveloperCertificates 指纹，不含这张证书的会被
    跳过、团队不一致的整包报错；扩展共享主描述文件时同一份
    会重复多遍，一并去掉。"""
    from .vendor.baristore.sign import bundle as bundle_mod

    kept: list[bytes] = []
    seen: set[bytes] = set()
    for profile in profiles:
        digest = hashlib.sha256(profile).digest()
        if digest in seen:
            continue
        seen.add(digest)
        try:
            plist = bundle_mod.profile_plist(profile)
        except Exception:
            continue
        certs = plist.get("DeveloperCertificates")
        if isinstance(certs, list) and bytes(cert_der) in [
                bytes(c) for c in certs if isinstance(c, (bytes, bytearray))]:
            kept.append(profile)
    return kept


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
    # 目标应用：Seal 本体（官方记录或用户上传的 Seal IPA）
    # 或普通上传包。
    # app_bundle_id 是登记的原始 Bundle ID，认 Seal 本体用。
    app_id: str = ""
    app_source: str = "seal"  # seal / upload
    app_bundle_id: str = ""
    app_name: str = "Seal"
    app_record: dict = field(default_factory=dict)
    preset_ipa_path: Path | None = None
    # 用户在签名抽屉改的 Bundle ID；空=默认原 ID 追加当前账号 TeamID。
    # Seal 官方包同样可改。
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
    # 本次描述文件来自保险库缓存兜底（下载被网络断开）：
    # 有效期是缓存的真实过期，页面照实显示，不冒充新取的。
    profile_from_cache: bool = False
    # sign / install
    signed_path: Path | None = None
    main_id: str = ""
    ids: dict[str, str] = field(default_factory=dict)
    expires: int = 0
    record: dict = field(default_factory=dict)
    # 交接包链接（含一次性密钥）：只进内存与成功页按钮，不落盘不进日志
    handoff_url: str = ""
    handoff_opened: bool = False  # open 步已自动用交接链接打开 Seal
    handoff_error: str = ""  # 交接包写入失败的具体原因（通道/错误）

    @property
    def is_official_seal(self) -> bool:
        """清单下载的官方 Seal 记录（无上传包）。"""
        return self.app_source == "seal"

    @property
    def is_seal(self) -> bool:
        """Seal 本体：官方记录，或用户上传的 Seal IPA。

        只装上传包后必须按 Bundle ID 认本体，签名身份与
        打开 Seal 的收尾才对。包解析后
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
    is_seal: bool = False  # 签的是 Seal 本体：成功后页面弹导出证书
    handoff_url: str = ""  # 打开 Seal 完成导入（含一次性密钥，只给页面按钮）
    handoff_opened: bool = False  # 已自动打开 Seal，页面不再弹任何弹窗
    handoff_error: str = ""  # 交接失败原因，页面兜底弹窗明示
    # 不进日志/快照脱敏文本；failed 时 error 明说没送达。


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
        # 包，不需要清单，照常签名安装。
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
                    # Seal 自身续签与已装识别认
                    # 官方身份与 entitlements 集合，改名/换图标/加减
                    # 内存能力都可能让 Seal 认不出自己或续签时被
                    # profile 授权集合变化卡住，官方包一律拒绝。
                    raise ConfigError(
                        "Seal 不能改名、换图标或改内存限制："
                        "会影响 Seal 自身续签。"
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
                    ctx.event(step_id, "skipped", "上传的应用不需要打开 Seal")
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
                is_seal=bool(ctx.is_seal
                             and mode in ("install", "refresh")),
                handoff_url=ctx.handoff_url if ctx.is_seal else "",
                handoff_opened=bool(ctx.handoff_opened and ctx.is_seal),
                handoff_error=ctx.handoff_error if ctx.is_seal else "",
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


def _find_pairing_record(parsed: dict, _depth: int = 0) -> dict | None:
    """嵌套里找含 RemotePairing 私钥的记录（dict/list 深至 4 层）。

    各工具导出形态不一：顶层四键、lockdown+RemotePairing 合并、
    {"pairingFile": {...}}、SideStore 偏好式多层包裹都见过；
    只找一层会把真文件判成格式不对。"""
    if _pairing_value(parsed, "private_key") is not None:
        return parsed
    if _depth >= 4:
        return None
    for value in parsed.values():
        found = None
        if isinstance(value, dict):
            found = _find_pairing_record(value, _depth + 1)
        elif isinstance(value, list):
            for item in value:
                if isinstance(item, dict):
                    found = _find_pairing_record(item, _depth + 1)
                    if found is not None:
                        break
        if found is not None:
            return found
    return None


def _pairing_private_seed(value: Any) -> bytes | None:
    """私钥种子：32 字节种子、64 字节种子+公钥，或 DER/PEM 的
    Ed25519 私钥（PKCS#8，个别工具这样导出）。"""
    raw = _pairing_key_bytes(value)
    if raw is not None and len(raw) in (32, 64):
        return raw
    blob = raw
    if isinstance(value, str) and "PRIVATE KEY" in value:
        blob = value.encode()
    if not blob or len(blob) > 512:
        return None
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ed25519

        loader = (serialization.load_pem_private_key
                  if b"PRIVATE KEY" in blob
                  else serialization.load_der_private_key)
        key = loader(blob, password=None)
        if not isinstance(key, ed25519.Ed25519PrivateKey):
            return None
        return key.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption())
    except Exception:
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
    private = _pairing_private_seed(_pairing_value(record_dict, "private_key"))
    if private is None or len(private) not in (32, 64):
        raise ValueError("格式不对：private_key 不是 32 字节私钥。")
    seed, embedded_public = private[:32], private[32:]
    identifier = _pairing_value(record_dict, "identifier")
    if isinstance(identifier, (bytes, bytearray)):
        raw_id = bytes(identifier)
        if len(raw_id) == 16:
            # 个别导出把 identifier 存成 16 字节 UUID 本体
            import uuid as _uuid

            identifier = str(_uuid.UUID(bytes=raw_id)).upper()
        else:
            identifier = raw_id.decode("utf-8", "ignore")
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

    def reset_login_environment(self) -> None:
        """重置登录环境后清内存共享登录（配对会话保留）：
        下次登录不复用旧 gs/账号，全新 provision。"""
        for key in ("gs", "account", "anisette_server", "login_at"):
            self._shared.pop(key, None)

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

    def _make_grand_slam(self, ctx: Context, gsa: Any, server: str,
                         adv: Any, claim: str) -> Any:
        """建 GrandSlam（上游 BariStore：URL bag 每次现拉，不缓存）。"""
        return gsa.GrandSlam(server, adv, claim)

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
            if route_error and not ctx.candidate_pairing:
                raise StepError("pair", _route_message(route_error))
            # 导入配对文件不被路线挡：没 Wi-Fi/回环时先存下，
            # 验证留到签名续签连接时（见 candidate 分支）。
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
                # 导入配对文件：先真实连一次验证。设备明确不认
                # （不是这台的/已重置）才拒绝、旧配对原样保留；
                # 环境问题（没 Wi-Fi/回环、服务没响应、开发者
                # 模式没开）不丢文件——上游 SideStore/StikDebug
                # 都是先存文件、用时验证。低版本上验证连接本就
                # 脆弱，一次环境失败就把导入作废正是「导入失效」。
                candidate = identity.PairingRecord.from_bytes(ctx.candidate_pairing)
                if candidate is None:
                    raise StepError("pair", "配对文件格式不对，导入已取消。")
                if route_error:
                    ctx.vault.set(
                        secret_store.PAIRING_RECORD, candidate.to_xml())
                    ctx.pairing_record = candidate
                    ctx.event(
                        "pair", "info",
                        "配对文件已导入。" + _route_message(route_error)
                        + "连上后签名续签时会自动验证。")
                    return
                ctx.event("pair", "progress", "正在验证配对文件…")
                try:
                    self._open_session(ctx, candidate)
                except CancelledError:
                    raise
                except StepError as exc:
                    if "设备不认" in exc.message:
                        raise
                    ctx.vault.set(
                        secret_store.PAIRING_RECORD, candidate.to_xml())
                    ctx.pairing_record = candidate
                    ctx.event(
                        "pair", "info",
                        f"配对文件已导入，但连接验证没通过：{exc.message}"
                        "连上 Wi-Fi 和回环隧道后，签名续签时会自动验证。")
                    return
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
            # 直连已知端口优先（上游 StikDebug/AltLoad 的做法），
            # 敲门探测+重连在低版本上会把守护进程会话挂住；
            # 直连不通才走 mDNS/动态端口搜索。
            return session_mod.open_session(record, searching)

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
        version = props.get("OSVersion") or props.get("ProductVersion")
        if isinstance(version, str) and version:
            ctx.ios_version = version
        # RSD 属性在低版本上不一定带 UDID/名字/版本：lockdown
        # GetValue 兜底，一条连接顺带拿开发者模式。隧道已通
        # 说明配对被设备认了，不能因为属性缺失判导入失败。
        need = [key for key, have in (
            ("UniqueDeviceID", ctx.udid),
            ("DeviceName", ctx.device_name != "iPhone"),
            ("ProductVersion", ctx.ios_version),
        ) if not have]
        values = {}
        try:
            values = self._call_cancellable(
                ctx,
                lambda: services.lockdown_values(
                    session, (*need, "DeveloperModeStatus")),
                timeout=5) or {}
        except CancelledError:
            try:
                session.close()
            except Exception:
                pass
            ctx.session = None
            raise
        except Exception:
            values = {}
        if not ctx.udid and isinstance(values.get("UniqueDeviceID"), str):
            ctx.udid = values["UniqueDeviceID"]
        if ctx.device_name == "iPhone" and isinstance(
                values.get("DeviceName"), str) and values["DeviceName"]:
            ctx.device_name = values["DeviceName"]
        if not ctx.ios_version and isinstance(
                values.get("ProductVersion"), str):
            ctx.ios_version = values["ProductVersion"]
        dev_mode = values.get("DeveloperModeStatus")
        if isinstance(dev_mode, int) and not isinstance(dev_mode, bool):
            dev_mode = bool(dev_mode)
        if not isinstance(dev_mode, bool):
            dev_mode = None
        if dev_mode is False:
            session.close()
            ctx.session = None
            raise StepError(
                "pair",
                "请打开开发者模式后重启再试。",
            )
        if not ctx.udid:
            session.close()
            ctx.session = None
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
            ctx.email = email.strip()
            # 登录过的账号密码存加密保险库：会话失效或重进安装器
            # 续签时自动重新登录，不再输密码（验证码仍可能要输）。
            saved = secret_store.vault_get_json(
                ctx.vault,
                accounts_mod.password_entry(ctx.email)) or {}
            used_saved = not ctx.preset_password and bool(
                saved.get("password"))
            password = ctx.preset_password or str(
                saved.get("password") or "") or None
            ctx.preset_password = None
            for attempt in range(2):
                if not password:
                    password = ctx.callbacks.ask_text(
                        "Apple ID 密码", True)
                    used_saved = False
                if not password:
                    raise CancelledError("login")
                ctx.password = password
                try:
                    self._fresh_login(ctx, ctx.email, password)
                    break
                except StepError as exc:
                    if not used_saved or attempt or \
                            "密码不对" not in str(exc):
                        raise
                    # 保存的密码已失效（改过密码）：清掉，问一次新的。
                    ctx.vault.delete(
                        accounts_mod.password_entry(ctx.email))
                    password = None
                    used_saved = False
                finally:
                    if ctx.mode not in ("install", "refresh"):
                        ctx.password = None
            secret_store.vault_set_json(
                ctx.vault,
                accounts_mod.password_entry(ctx.email),
                {"password": password})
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
        记录：只按本机私钥公钥配对匹配门户证书列表（登记序列号
        可能是另一张的旧值，不单独命中）。全部 best-effort，
        失败不影响登录。
        """
        registry = self._registry(ctx)
        email = accounts_mod.normalize_email(ctx.email or ctx.target_email)
        if not email or registry.is_deleted(email):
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
            # 只认本机私钥配对的那张（当前账号私钥优先）：登记表
            # cert_serial 可能是另一张的旧值，按序列号单独命中会
            # 把没私钥的证书本体写进保险库，之后导出/写入的就
            # 不是正在使用的证书。没配对私钥就不写、不记序列号。
            from .vendor.baristore import crypto, der
            from .vendor.baristore.apple import portal as portal_mod

            entries = portal.certificates(team.id)
            for source, raw, key in self._candidate_signing_keys(ctx):
                modulus = crypto.rsa_public_pkcs1(key)
                hit = None
                for entry in entries:
                    content = entry.get("certContent")
                    if not isinstance(content, bytes):
                        continue
                    try:
                        info = der.cert_info(content)
                    except Exception:
                        continue
                    if info.not_after and info.not_after < time.time():
                        continue
                    if portal_mod.spki_matches(info.spki, modulus):
                        hit = (entry, content)
                        break
                if hit is None:
                    continue
                entry, content = hit
                if source != accounts_mod.key_entry(email):
                    self._adopt_signing_key(ctx, source, raw, content)
                else:
                    try:
                        ctx.vault.set(
                            accounts_mod.cert_entry(email), content)
                    except Exception:
                        pass
                name, expires = self._cert_name_expires(content)
                meta["cert_name"] = name or str(
                    entry.get("machineName") or entry.get("name") or ""
                )
                if expires:
                    meta["cert_expires"] = expires
                serial = _der_serial(content)
                if serial:
                    meta["cert_serial"] = serial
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
        if claim not in ("advertised", "current-mac"):
            claim = "advertised"
        adv = route.get("adv") if isinstance(route.get("adv"), dict) else None
        if not server.startswith("https://") or not adv:
            return False
        account = _account_from_json(session_data)
        if account is None:
            return False
        gs = None
        for attempt in range(3):
            ctx.check_cancelled("login")
            try:
                gs = self._make_grand_slam(ctx, gsa, server, adv, claim)
                self._inject_anisette_identity(ctx, gs)
                # 每次恢复都刷新 app token：本地 expiry 没到、
                # 门户却回 1100 的情况实测反复出现（2026-12-27
                # 三账号全中），只看 token_fresh 会把过期会话
                # 当已登录，签名时才失败逼用户重新验证。
                try:
                    gsa.app_token(gs, account)
                except gsa.UnknownAccount:
                    # 上游 resume：共享序列号被拒时换号重试一次；
                    # 换不了说明会话真失效，走重新登录。
                    renew = getattr(gs.anisette, "renew_serial", None)
                    if renew is None or not renew():
                        raise gsa.SessionEnded("-20970")
                    gsa.app_token(gs, account)
                    self._capture_anisette_identity(ctx, gs)
                break
            except gsa.IdentityRefused as exc:
                # -29004 等：上游 1.6.7 实证约一半新身份被永久拒，
                # 保留设备标识重 provision 还是同一被拒身份。forget
                # 换全新设备标识，密码登录从新环境 provision。
                _log("login: resume identity refused (%s); "
                     "forgetting identity for fresh provision"
                     % _redact_text(str(exc)))
                if gs is not None:
                    try:
                        with gs.anisette_lock:
                            gs.anisette.forget()
                    except Exception:
                        pass
                    self._forget_anisette_identity(ctx, gs)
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

        # 与 vendor login() 一致：Apple 账号按小写查，SRP 证明里
        # H(I) 也用同一个串；页面填的大小写不能带进证明。
        email = email.strip().lower()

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
        mismatched = 0
        # 上游 BariStore 当前修法：-29004 是新身份抽签，Apple
        # 拒绝多数新身份且永久拒绝；forget 换全新身份在同一
        # 服务器同声明重试，每台最多 20 个、最多两台（共 40）。
        # -29004 在验密码前拒绝，不增加锁号风险。
        route = secret_store.vault_get_json(
            ctx.vault, accounts_mod.route_entry(
                accounts_mod.normalize_email(email))) or {}
        # 固定顺序：自定义服务器在前、官方在后。保存路线不再
        # 插队（2026-12-25：保存的官方路线正是 init 被拒的身份），
        # 只在轮到该服务器时给保存声明优先。
        saved = str(route.get("server") or "")
        servers = list(anisette.attempts(saved or None))
        for server in servers:
            if mismatched >= 2 * gsa.IDENTITIES:
                break
            ctx.check_cancelled("login")
            try:
                adv = anisette.advertised(gsa.http_client(), server)
            except RuntimeError as exc:
                _log("login: %s" % _redact_text(str(exc)))
                if not attempts:
                    last = exc
                continue
            # 声明身份优先（官方服务器已声明当前 Mac，原样配对
            # UA）；被拒后轮换上游 current-Mac 声明，其 ADI 按该
            # 声明 provision、戳与声明一致。保存路线优先；兼容
            # 身份只在保存路线证明需要或 -23782 后追加。
            # iLoader 2.4.7 身份先，其次上游 current-Mac，
            # 声明身份最后。
            claims = list(anisette.CLAIMS)  # 上游顺序：current-mac, advertised
            server_mismatched = 0
            saved_claim = str(route.get("claim") or "")
            if server == saved and saved_claim in claims:
                claims.remove(saved_claim)
                claims.insert(0, saved_claim)
            for claim_idx, claim in enumerate(claims):
                if mismatched >= 2 * gsa.IDENTITIES:
                    break
                if refused.count(claim) >= 2 or claim in no_code:
                    continue
                if not anisette.fits(adv, claim):
                    continue
                try:
                    gs = self._make_grand_slam(ctx, gsa, server, adv, claim)
                except gsa.UrlBagFailed as exc:
                    _log("login: %s" % _redact_text(str(exc)))
                    if not attempts:
                        last = exc
                    no_bag += 1
                    if no_bag >= 2:
                        raise StepError(
                            "login", "Apple 登录服务没有响应。"
                        ) from exc
                    continue
                self._inject_anisette_identity(ctx, gs)
                attempts += 1
                info = getattr(gs, "info", None) or {}
                user_agent = str(info.get("user_agent") or "")
                ua_family = ("akd" if user_agent.startswith("akd/")
                             else "authkit" if user_agent.startswith("AuthKit/")
                             else "other")
                _log("login: attempt %d identity_source=%s claim=%s "
                     "client_info=%s user_agent_family=%s adi=%s"
                     % (attempts, claim, claim, info.get("client_info", ""),
                        ua_family,
                        "present" if getattr(gs.anisette, "adi_pb", None)
                        else "absent, will provision fresh"))
                ctx.event(
                    "login",
                    "progress",
                    "正在向 Apple 登录…"
                    + (f"（第 {attempts} 次尝试，可能需要几分钟）"
                       if mismatched else
                       f"（第 {attempts} 次尝试）" if attempts > 1 else ""),
                )
                try:
                    renew = getattr(gs.anisette, "renew_serial", None)
                    if renew is not None:
                        with gs.anisette_lock:
                            renew()
                    account = gsa.login_on(gs, email, password, ask)
                except gsa.WrongPassword as exc:
                    if getattr(exc, "stage", "") == "init":
                        # 对齐上游 BariStore：init -20970 先用不存在
                        # 的账号探 refuses_all——对所有账号都拒说明
                        # 拒的是客户端/身份，forget 换身份轮换声明；
                        # 只拒这个账号则停，不连打。
                        if isinstance(exc, gsa.UnknownAccount) and \
                                not gsa.refuses_all(gs):
                            raise StepError(
                                "login",
                                "Apple 不认识这个 Apple ID，"
                                "确认邮箱后重试。",
                                retryable=False,
                            ) from exc
                        _log("login: attempt %d claim=%s Apple refused "
                             "at init before password proof; "
                             "forgetting identity, rotating claim"
                             % (attempts, claim))
                        try:
                            with gs.anisette_lock:
                                gs.anisette.forget()
                        except Exception:
                            pass
                        self._forget_anisette_identity(ctx, gs)
                        refused.append(claim)
                        last = exc
                        continue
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
                    # 客户端/身份被拒（503/-8004x）：同服务器换声明
                    # 仍是同一来源，直接换下一台服务器。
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
                    # 上游 1.6.7：-29004 约一半新身份被永久拒（验
                    # 密码前），保留设备标识只清 ADI 重 provision
                    # 还是同一被拒身份。forget 换全新设备标识+ADI，
                    # 同声明重做一次；再被拒轮换下一声明。
                    code = str(exc.args[0]) if exc.args else ""
                    _log("login: attempt %d claim=%s Apple refused "
                         "identity (%s); forgetting identity, "
                         "fresh provision next"
                         % (attempts, claim, _redact_text(code)))
                    try:
                        with gs.anisette_lock:
                            gs.anisette.forget()
                    except Exception:
                        pass
                    self._forget_anisette_identity(ctx, gs)
                    if code.startswith("-29004"):
                        mismatched += 1
                        server_mismatched += 1
                        if server_mismatched >= gsa.IDENTITIES:
                            break
                        # 同服务器同声明立刻换全新身份重试。
                        claims.insert(claim_idx + 1, claim)
                    continue
                except gsa.IdentityLost as exc:
                    last = exc
                    if exc.own and claims.count(claim) < 2:
                        try:
                            with gs.anisette_lock:
                                gs.anisette.forget()
                        except Exception:
                            pass
                        self._forget_anisette_identity(ctx, gs)
                        claims.insert(claim_idx + 1, claim)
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
                # 密码新鲜登录=用户显式添加/重新验证，删过的账号
                # 这时才允许回来（清墓碑）
                self._save_session(ctx, revive=True)
                ctx.event(
                    "login", "info", f"登录成功：{bootstrap_package.mask_email(account.email)}"
                )
                return
        if isinstance(last, gsa.WrongPassword):
            message = ("Apple 在验密码前就拒绝了这个账号的登录请求"
                       "（已换服务器重试仍被拒），不是密码填错。"
                       "稍后再重新登录。")
        elif isinstance(last, gsa.IdentityRefused):
            message = ("Apple 拒绝了所有新登录身份（环境不匹配），"
                       "账号本身没问题。稍后再重新登录。")
        elif isinstance(last, gsa.ServiceRefused):
            message = "Apple 登录服务拒绝了当前客户端。"
        elif isinstance(last, gsa.NoCode):
            message = "Apple 发不出验证码。"
        elif last is None:
            message = "Apple 登录服务无响应。"
        elif isinstance(last, gsa.UrlBagFailed) or any(
                mark in str(last) for mark in (
                    "URL bag", "truncated", "broke off",
                    "no element found", "not a complete plist")):
            # 响应被网络截断不是账号密码问题，别让用户去改密码。
            message = "网络连接 Apple 时响应被截断（不是账号密码问题）。"
        else:
            message = "Apple 登录失败：" + _redact_text(str(last))
        raise StepError("login", message)

    def _save_session(self, ctx: Context, revive: bool = False) -> None:
        email = accounts_mod.normalize_email(
            getattr(ctx.account, "email", "") or ctx.email
        )
        if not email:
            return
        ctx.email = email
        ctx.target_email = email
        registry = self._registry(ctx)
        if registry.is_deleted(email) and not revive:
            # 账号已被删，后台恢复登录的迟到写入不许把会话/
            # 登记写回来（否则列表复活显示去验证）
            return
        registry.upsert(email, revive=revive)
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
        if raw:
            try:
                data = plistlib.loads(raw)
                keychain_id = bytes(data["keychain_identifier"])
                adi_pb = bytes(data.get("adi_pb") or b"")
            except Exception:
                keychain_id, adi_pb = b"", b""
            if len(keychain_id) == 16:
                gs.anisette.keychain_id = keychain_id
                if str(data.get("serial") or ""):
                    gs.anisette.serial = str(data["serial"])
                elif data.get("adi_pb"):
                    gs.anisette.serial = ""  # 旧身份无序列号（上游语义）
                stored_pair = (str(data.get("client_info") or ""),
                               str(data.get("user_agent") or ""))
                identity_info = getattr(gs.anisette, "identity_info", {}) or {}
                current_pair = (str(identity_info.get("client_info") or ""),
                                str(identity_info.get("user_agent") or ""))
                # 旧条目无身份对元数据时沿用 ADI；元数据存在且
                # client_info/user_agent 任一变化时，只保留设备标识，
                # ADI 按新声明重新 provision，避免声明与 ADI 不一致。
                if any(stored_pair) and stored_pair != current_pair:
                    gs.anisette.adi_pb = None
                else:
                    # 无 adi_pb = ADI 已作废待按声明身份重建，设备标识不变。
                    gs.anisette.adi_pb = adi_pb or None
                return
        # 该声明身份还没有 ADI：用跨服务器稳定的设备标识去 provision，
        # 官方服务器看到的始终是同一台设备（Seal 同款）。
        stable = ctx.vault.get(secret_store.ANISETTE_IDENTIFIER)
        if stable and len(stable) == 16:
            gs.anisette.keychain_id = bytes(stable)
            gs.anisette.adi_pb = None
            return
        # 旧版条目名带服务器 host（anisette-<host>-<hash>.plist）：
        # hash 与现声明身份一致的 ADI 可直接沿用；冒充身份
        # （current-mac）的 ADI 是 -29004 毒源绝不沿用，只继承其
        # 设备标识保持设备连续性。
        try:
            names = ctx.vault.names()
        except Exception:
            names = []
        adopted_id = b""
        for name in names:
            if not name.startswith(secret_store.ANISETTE_IDENTITY_PREFIX):
                continue
            raw_old = ctx.vault.get(name)
            if not raw_old:
                continue
            try:
                data = plistlib.loads(raw_old)
                keychain_id = bytes(data["keychain_identifier"])
                adi_pb = bytes(data.get("adi_pb") or b"")
            except Exception:
                continue
            if len(keychain_id) != 16:
                continue
            stored_pair = (str(data.get("client_info") or ""),
                           str(data.get("user_agent") or ""))
            identity_info = getattr(gs.anisette, "identity_info", {}) or {}
            current_pair = (str(identity_info.get("client_info") or ""),
                            str(identity_info.get("user_agent") or ""))
            if name.endswith("-" + filename.removeprefix("anisette-")) and adi_pb \
                    and (not any(stored_pair) or stored_pair == current_pair):
                gs.anisette.keychain_id = keychain_id
                gs.anisette.adi_pb = adi_pb
                if str(data.get("serial") or ""):
                    gs.anisette.serial = str(data["serial"])
                elif adi_pb:
                    gs.anisette.serial = ""
                return
            # 只继承旧格式条目（带 host）的设备标识；现格式条目是
            # 其他声明的身份，forget 后绝不把被拒标识捡回来。
            stem = name.removeprefix(
                secret_store.ANISETTE_IDENTITY_PREFIX)
            if not re.fullmatch(r"anisette-[0-9a-f]{8}\.plist", stem):
                adopted_id = adopted_id or keychain_id
        if adopted_id:
            gs.anisette.keychain_id = adopted_id
            gs.anisette.adi_pb = None
            return
        # 保险库里没有身份（首次/刚重置登录环境）：磁盘残留 ADI
        # 不认，无 ADI 全新 provision，设备标识用内存随机新值。
        gs.anisette.adi_pb = None

    def _capture_anisette_identity(self, ctx: Context, gs: Any) -> None:
        try:
            filename = os.path.basename(gs.anisette.state_path())
            if len(gs.anisette.keychain_id) == 16 and \
                    ctx.vault.get(secret_store.ANISETTE_IDENTIFIER) != gs.anisette.keychain_id:
                ctx.vault.set(secret_store.ANISETTE_IDENTIFIER,
                              bytes(gs.anisette.keychain_id))
            if gs.anisette.adi_pb:
                identity_info = getattr(gs.anisette, "identity_info", {}) or {}
                raw = plistlib.dumps(
                    {
                        "keychain_identifier": gs.anisette.keychain_id,
                        "adi_pb": gs.anisette.adi_pb,
                        "serial": str(getattr(gs.anisette, "serial", "") or ""),
                        "client_info": str(identity_info.get("client_info") or ""),
                        "user_agent": str(identity_info.get("user_agent") or ""),
                    },
                    fmt=plistlib.FMT_XML,
                )
                entry = secret_store.ANISETTE_IDENTITY_PREFIX + filename
                if ctx.vault.get(entry) != raw:
                    ctx.vault.set(entry, raw)
        except Exception:
            pass

    def _forget_anisette_identity(self, ctx: Context, gs: Any) -> None:
        """forget() 后的新设备标识落保险库（无 ADI）：下次注入用
        全新标识重新 provision，被拒的旧标识/ADI 不再复活。"""
        try:
            filename = os.path.basename(gs.anisette.state_path())
            keychain_id = bytes(gs.anisette.keychain_id)
            if len(keychain_id) != 16:
                return
            identity_info = getattr(gs.anisette, "identity_info", {}) or {}
            ctx.vault.set(
                secret_store.ANISETTE_IDENTITY_PREFIX + filename,
                plistlib.dumps({
                    "keychain_identifier": keychain_id,
                    "serial": str(getattr(gs.anisette, "serial", "") or ""),
                    "client_info": str(identity_info.get("client_info") or ""),
                    "user_agent": str(identity_info.get("user_agent") or ""),
                }, fmt=plistlib.FMT_XML))
            if ctx.vault.get(secret_store.ANISETTE_IDENTIFIER) != keychain_id:
                ctx.vault.set(secret_store.ANISETTE_IDENTIFIER, keychain_id)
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
            path = download_release(release, cache_dir, timeout=120.0)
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

    def _paired_local_cert(self, ctx: Context) -> Any | None:
        """保险库证书本体+当前账号私钥：未过期且公钥配对才算
        正在使用的证书。序列号从本体解析，不取登记表旧值。"""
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
        serial = _der_serial(bytes(cert_der))
        if not serial:
            return None
        return portal_mod.DevCert(bytes(cert_der), key, serial, "")

    def _persist_certificate(self, ctx: Context, cert: Any) -> None:
        """把正在使用的证书整套落保险库：私钥+本体+登记序列号/
        名/到期全部取自同一张本体，导出 p12 与页面显示才不会
        是另一张。落库前先核对配对与序列号，不一致不写。"""
        self._verify_signing_certificate(ctx, cert)
        from .vendor.baristore import crypto

        email = accounts_mod.normalize_email(ctx.email or ctx.target_email)
        if not email:
            return
        try:
            ctx.vault.set(
                accounts_mod.key_entry(email),
                crypto.rsa_to_der(cert.key))
            ctx.vault.set(accounts_mod.cert_entry(email), bytes(cert.der))
        except Exception:
            pass
        cert_name, cert_expires = self._cert_name_expires(cert.der)
        try:
            self._registry(ctx).update_meta(
                email,
                cert_serial=_der_serial(cert.der),
                cert_name=cert_name,
                cert_expires=cert_expires,
            )
        except Exception:
            pass

    def _verify_signing_certificate(
            self, ctx: Context, cert: Any = None) -> None:
        """签名前核对：证书本体序列号 == 声称序列号，且私钥与
        本体公钥配对。任一不一致停签，不把错证书签进应用。"""
        from .vendor.baristore import crypto, der
        from .vendor.baristore.apple import portal as portal_mod

        cert = cert if cert is not None else getattr(ctx, "cert", None)
        if cert is None or not getattr(cert, "der", None) \
                or getattr(cert, "key", None) is None:
            raise StepError(
                "sign", "没有可用的签名证书，已停止签名。",
                retryable=False)
        serial = _der_serial(bytes(cert.der))
        claimed = _norm_serial(getattr(cert, "serial", ""))
        if not serial or (claimed and claimed != _norm_serial(serial)):
            raise StepError(
                "sign",
                "签名证书序列号与证书本体不一致，已停止签名："
                "请重新登录或导入正在使用的证书 p12 后重试。",
                retryable=False)
        cert.serial = serial
        try:
            info = der.cert_info(bytes(cert.der))
            matched = portal_mod.spki_matches(
                info.spki, crypto.rsa_public_pkcs1(cert.key))
        except Exception:
            matched = False
        if not matched:
            raise StepError(
                "sign",
                "本机私钥与签名证书对不上，已停止签名："
                "请导入正在使用的证书 p12 后重试。",
                retryable=False)
        if info.not_after and info.not_after < time.time():
            raise StepError(
                "sign", "签名证书已过期，已停止签名。", retryable=False)

    def _local_certificate(self, ctx: Context) -> Any | None:
        """本机保险库里的证书+私钥：未过期且配对就直接用，
        不查门户证书列表。证书被撤销时描述文件校验会发现，
        调用方再走门户列表兜底。登记序列号与本体不一致时
        以本体为准并自愈登记，不因此误判没证书去新建一张。"""
        cert = self._paired_local_cert(ctx)
        if cert is None:
            return None
        if ctx.mode == "refresh":
            saved = str(
                (ctx.record.get("cert_serial") if ctx.is_seal else "")
                or ctx.app_record.get("cert_serial") or "")
            if saved and _norm_serial(saved) != _norm_serial(cert.serial):
                return None
        if _norm_serial(self._account_meta(ctx).get("cert_serial")) \
                != _norm_serial(cert.serial):
            self._persist_certificate(ctx, cert)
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

    # -- 描述文件缓存 ---------------------------------------------------
    # 真机网络把大响应掐在半路（URL bag 每次精确截断
    # 16010/30579 字节，downloadTeamProvisioningProfile 反复
    # connection reset，而小响应 listAppIds 正常）。下载成功
    # 就把描述文件按账号+BundleID+证书序列号存保险库；下次
    # 下载被网络断开时，缓存未过期、团队/证书/设备都对得上
    # 就用缓存继续签。续签时缓存不比上次记录新就不能用——
    # 那不叫续期，有效期以缓存真实过期为准、如实显示。

    @staticmethod
    def _profile_cache_key(ctx: Context, identifier: str) -> str:
        email = accounts_mod.normalize_email(ctx.email)
        serial = _norm_serial(getattr(ctx.cert, "serial", ""))
        return "%s|%s|%s" % (email, identifier.lower(), serial)

    def _save_profile_cache(self, ctx: Context, identifier: str,
                            team_id: str, profile: bytes,
                            info: ProfileInfo) -> None:
        try:
            cache = secret_store.vault_get_json(
                ctx.vault, secret_store.PROVISIONING_PROFILES) or {}
            cache[self._profile_cache_key(ctx, identifier)] = {
                "email": accounts_mod.normalize_email(ctx.email),
                "bundle_id": identifier,
                "team_id": team_id,
                "cert_serial": _norm_serial(
                    getattr(ctx.cert, "serial", "")),
                "profile": secret_store.b64encode(bytes(profile)),
                "expires": int(info.expires),
                "saved_at": int(time.time()),
            }
            secret_store.vault_set_json(
                ctx.vault, secret_store.PROVISIONING_PROFILES, cache)
        except Exception as exc:
            # 缓存存不上不阻塞签名，下次下载成功再存。
            _log("portal: profile cache save failed: %s"
                 % _redact_text(str(exc)))

    def _profile_cache_entry(self, ctx: Context,
                             identifier: str) -> dict | None:
        try:
            cache = secret_store.vault_get_json(
                ctx.vault, secret_store.PROVISIONING_PROFILES) or {}
        except Exception:
            return None
        entry = cache.get(self._profile_cache_key(ctx, identifier))
        return entry if isinstance(entry, dict) else None

    def _previous_expires(self, ctx: Context) -> int:
        previous = ctx.app_record.get("expires") or (
            ctx.record.get("expires") if ctx.is_seal else 0)
        try:
            return int(previous or 0)
        except (TypeError, ValueError):
            return 0

    def _cached_profile(self, ctx: Context, identifier: str,
                        team_id: str) -> tuple[bytes, ProfileInfo] | None:
        """可用的缓存描述文件：条目对得上账号/BundleID/团队/
        证书序列号，内容过 validate_profile（团队/应用标识/
        证书本体/设备全核），未过期；续签时还必须比上次记录
        新，否则用了也不叫续期。任一不成立返回 None。"""
        from .seal_package import validate_profile

        entry = self._profile_cache_entry(ctx, identifier)
        if not entry:
            return None
        if (accounts_mod.normalize_email(entry.get("email"))
                != accounts_mod.normalize_email(ctx.email)
                or str(entry.get("bundle_id") or "").lower()
                != identifier.lower()
                or str(entry.get("team_id") or "") != team_id
                or _norm_serial(entry.get("cert_serial"))
                != _norm_serial(getattr(ctx.cert, "serial", ""))):
            return None
        raw = secret_store.b64decode(entry.get("profile"))
        if not raw:
            return None
        try:
            info = validate_profile(
                raw,
                team_id=team_id,
                app_id_identifier=identifier,
                cert_der=ctx.cert.der,
                cert_serial=ctx.cert.serial,
                udid=ctx.udid,
            )
        except Exception:
            return None
        if info.expires <= time.time():
            return None
        if ctx.mode == "refresh" \
                and info.expires <= self._previous_expires(ctx):
            return None
        return raw, info

    @staticmethod
    def _is_network_portal_error(exc: Exception) -> bool:
        """下载被网络断开（reset/截断/超时）才许缓存兜底；
        Apple 明确拒绝（resultCode）、会话失效不兜底——那时
        用缓存签下去只会把问题盖住。"""
        from .vendor.baristore import http as http_mod
        from .vendor.baristore.apple import portal as portal_mod

        if isinstance(exc, portal_mod.SessionEnded):
            return False
        if isinstance(exc, portal_mod.PortalError):
            if exc.code:
                return False
            text = str(exc).lower()
            return any(mark in text for mark in (
                "connection reset", "broke off", "truncated",
                "closed the connection", "did not answer",
                "dns lookup", "connection refused", "tls",
                "developer services:"))
        return isinstance(exc, http_mod.HttpError)

    def _profile_download_error(self, ctx: Context, identifier: str,
                                exc: Exception) -> StepError:
        """描述文件下载失败的用户文案：网络断开就说查 Wi-Fi，
        不提示处理证书/App ID 名额；有缓存但不能用时说明
        缓存的真实有效期，不冒充续期。"""
        if self._is_network_portal_error(exc):
            message = ("获取描述文件失败：网络连接被断开"
                       "（%s），检查 Wi-Fi 后重试。"
                       % _redact_text(str(exc)))
            entry = self._profile_cache_entry(ctx, identifier)
            expires = 0
            if entry:
                try:
                    expires = int(entry.get("expires") or 0)
                except (TypeError, ValueError):
                    expires = 0
            if expires:
                when = time.strftime(
                    "%Y-%m-%d", time.localtime(expires))
                if expires <= time.time():
                    message += ("缓存的描述文件已于 %s 过期，"
                                "不能用。" % when)
                elif ctx.mode == "refresh" and expires \
                        <= self._previous_expires(ctx):
                    message += ("缓存的描述文件有效期至 %s，"
                                "不比当前新，不能冒充续期。" % when)
            return StepError("portal", message)
        return StepError(
            "portal",
            f"获取描述文件失败：{_redact_text(str(exc))}")

    def _fetch_profile(self, ctx: Context, portal: Any, team_id: str,
                       app_ref: Any,
                       identifier: str) -> tuple[bytes, ProfileInfo]:
        """取描述文件统一入口：下载成功校验后存缓存；下载被
        网络断开时用可用缓存兜底并明确提示。validate 失败
        （证书/设备对不上）原样上抛 PackageError，调用方按
        既有逻辑补状态重取，不拿缓存盖过去。"""
        from .seal_package import validate_profile

        try:
            profile = portal.profile(team_id, app_ref)
        except Exception as exc:
            if self._is_network_portal_error(exc):
                cached = self._cached_profile(ctx, identifier, team_id)
                if cached is not None:
                    raw, info = cached
                    ctx.profile_from_cache = True
                    ctx.event(
                        "portal", "info",
                        "描述文件下载被网络断开，已用缓存的描述"
                        "文件继续签名，有效期至 "
                        + time.strftime(
                            "%Y-%m-%d", time.localtime(info.expires)))
                    return raw, info
            raise self._profile_download_error(
                ctx, identifier, exc) from exc
        info = validate_profile(
            profile,
            team_id=team_id,
            app_id_identifier=identifier,
            cert_der=ctx.cert.der,
            cert_serial=ctx.cert.serial,
            udid=ctx.udid,
        )
        ctx.profile_from_cache = False
        self._save_profile_cache(ctx, identifier, team_id, profile, info)
        return profile, info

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
            # 整套落库（私钥+本体+登记序列号同源）：之后导出 p12
            # 就是这次正在签名的这张，不会导出另一张。
            self._persist_certificate(ctx, ctx.cert)
            self._registry(ctx).update_meta(
                ctx.email,
                team_id=team_id,
                team_name=str(getattr(ctx.team, "name", "") or ""),
                team_free=bool(getattr(ctx.team, "free", True)),
                device_udid=ctx.udid,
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
                # 下载成功存缓存；被网络断开用缓存兜底（见
                # _fetch_profile）。validate 失败仍走下面的
                # 换证/补设备重取逻辑。
                try:
                    return self._fetch_profile(
                        ctx, portal, team_id, app_id, identifier)
                except PackageError as exc:
                    raise StepError(
                        "portal", str(exc), retryable=False) from exc

            try:
                profile, info = fetch_profile()
            except StepError as exc:
                # 本机证书已被撤销、或设备不在描述文件里：补齐
                # 状态后重取一次，不直接失败。
                if cert_local is not None and "证书" in exc.message:
                    # 本机证书已被描述文件证伪（撤销等）才允许换证；
                    # 换到的新证整套落库，登记/导出跟着换，不留旧证。
                    ctx.cert = self._certificate(
                        ctx, portal, team_id, _force_new=True)
                    self._persist_certificate(ctx, ctx.cert)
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
            if self._ensure_capabilities(
                    ctx, portal, team_id, app_id, info):
                profile, info = fetch_profile()
            self._report_degraded_capabilities(ctx, info)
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

    def _ensure_capabilities(self, ctx, portal, team_id, app_id,
                             info) -> bool:
        """包请求、描述文件没授权、门户能自动开通的 capability
        逐个开通（healthkit 等）。返回 True 表示有开通成功的、
        调用方应重取描述文件。开通失败只降级该能力，绝不停
        签名；无映射的 entitlement 不请求、同样降级。扩展请求
        的能力也开在主 App ID 上（共享主描述文件）。"""
        if ctx.package is None:
            return False
        missing = {
            key: capability
            for key, capability in requested_capabilities(
                ctx.package).items()
            if key not in info.entitlements
        }
        if not missing:
            return False
        add = getattr(portal, "add_capability", None)
        if add is None:
            return False
        enabled = False
        for key in sorted(missing):
            ctx.check_cancelled("portal")
            try:
                add(team_id, app_id, missing[key])
                enabled = True
                _log("portal: capability %s enabled" % missing[key])
            except CancelledError:
                raise
            except Exception as exc:
                _log("portal: capability %s refused: %s"
                     % (missing[key], _redact_text(str(exc))))
        return enabled

    def _report_degraded_capabilities(self, ctx, info) -> None:
        """开通后描述文件仍没授权的请求能力：明确告知已去掉
        继续签名（对应功能不可用），不假装全保留。App Group
        不在此列——缺组后面核对停下；内存有专门提示。"""
        if ctx.package is None:
            return
        ignored = {
            "application-identifier",
            "com.apple.developer.team-identifier",
            "keychain-access-groups",
            "get-task-allow",
            APP_GROUPS_ENTITLEMENT,
            MEMORY_LIMIT_ENTITLEMENT,
        }
        degraded = sorted({
            key
            for bundle in ctx.package.bundles
            for key, value in bundle.entitlements.items()
            if key not in ignored and value is not False
            and not (isinstance(value, (list, tuple)) and not value)
            and key not in info.entitlements
        })
        if degraded:
            ctx.event(
                "portal", "info",
                "这个账号开不了以下能力，已去掉继续签名"
                "（对应功能不可用）：" + "、".join(degraded))

    def _select_team(self, ctx: Context, portal: Any) -> Any:
        try:
            teams = portal.teams()
        except Exception as exc:
            from .vendor.baristore.apple import portal as portal_mod

            if not isinstance(exc, portal_mod.SessionEnded):
                raise StepError(
                    "portal",
                    f"读取开发者 Team 失败：{_redact_text(str(exc))}"
                ) from exc
            # 1100 会话过期：本地 token 看着没过期、门户却拒绝。
            # 先强制刷新 app token 再读一次；还不行就作废保存的
            # 会话并明确让用户重新登录，不再拿过期会话反复签名
            # 失败、也不误导去处理证书/App ID 名额。
            teams = None
            if ctx.gs is not None and ctx.account is not None:
                try:
                    from .vendor.baristore.apple import gsa

                    gsa.app_token(ctx.gs, ctx.account)
                    self._save_session(ctx)
                    teams = portal.teams()
                    _log("portal: session refreshed after 1100")
                except Exception as retry_exc:
                    _log("portal: session refresh failed: %s"
                         % _redact_text(str(retry_exc)))
            if teams is None:
                email = accounts_mod.normalize_email(
                    ctx.email or ctx.target_email)
                if email:
                    try:
                        ctx.vault.delete(
                            accounts_mod.session_entry(email))
                    except Exception:
                        pass
                self._shared.clear()
                raise StepError(
                    "portal",
                    "登录已失效（Apple code 1100）：请重新登录"
                    "这个 Apple ID 后再签名，账号和证书都不用动。",
                    retryable=False,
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
                     _retried: bool = False,
                     _force_new: bool = False) -> Any:
        """复用本机私钥对应的现有证书；没有才新建。

        顺序：本机全部私钥（当前账号优先）× 门户列表配对复用 →
        本机已配对证书（列表没刷出来也不新建顶掉正在使用的）→
        发 CSR → 7460 时先重查列表再配对 → 清掉已过期证书后
        重试一次 → 仍满额才问用户撤销哪张或去导入 p12。
        _force_new 只在描述文件已证伪本机证书（撤销等）时用。
        绝不一撞 7460 就取消，也不无限递归问撤销。"""
        from .vendor.baristore import crypto, der
        from .vendor.baristore.apple import portal as portal_mod

        candidates = self._candidate_signing_keys(ctx)

        def find_existing(entries: list) -> Any | None:
            # 私钥优先序外层：当前账号私钥配对的那张就是正在
            # 使用的，门户列表顺序不能让别的账号/旧条目的证书
            # 抢先被选中。序列号从本体解析，不取条目登记值。
            email = accounts_mod.normalize_email(
                ctx.email or ctx.target_email)
            for source, raw, key in candidates:
                modulus = crypto.rsa_public_pkcs1(key)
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
                    if not portal_mod.spki_matches(info.spki, modulus):
                        continue
                    cert = portal_mod.DevCert(
                        content, key, _der_serial(content),
                        str(entry.get("machineId") or ""))
                    if source != accounts_mod.key_entry(email):
                        self._adopt_signing_key(
                            ctx, source, raw, content)
                        ctx.event(
                            "portal", "info",
                            "已复用本机已有的签名证书，不用新建")
                    self._persist_certificate(ctx, cert)
                    return cert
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
        if not _force_new:
            # 本机已有配对证书但门户列表里没它（列表滞后/别的
            # Team）：用正在使用的这张让描述文件裁决，不发 CSR
            # 新建一张顶掉。描述文件证伪后调用方 _force_new 重来。
            local = self._paired_local_cert(ctx)
            if local is not None:
                self._persist_certificate(ctx, local)
                return local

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
                        ctx, portal, team_id, _retried=True,
                        _force_new=_force_new)
                self._ask_revoke_certificate(ctx, portal, team_id, entries)
                return self._certificate(
                    ctx, portal, team_id, _retried=True,
                    _force_new=_force_new)
            raise StepError(
                "portal",
                "Apple 说这个账号已有签名证书、名额已满，本机没有"
                "对应私钥。请在「我的 → 签名证书」导入桌面 Seal "
                "导出的 p12，或撤销一张旧证书后重试。",
                retryable=False,
            ) from exc
        # 只认私钥配对：requestId 对上但公钥对不上的证书不是
        # 这把钥匙的，拿它签名/写入就是错证书，宁可等列表刷新。
        for wait in CERT_POLL_WAITS:
            if wait:
                time.sleep(wait)
            for entry in portal.certificates(team_id):
                content = entry.get("certContent")
                if not isinstance(content, bytes):
                    continue
                try:
                    info = der.cert_info(content)
                    matches = portal_mod.spki_matches(info.spki, modulus)
                except ValueError:
                    matches = False
                if matches and not (
                        info.not_after and info.not_after < time.time()):
                    cert = portal_mod.DevCert(
                        content, key, _der_serial(content),
                        str(entry.get("machineId") or "") or machine_id)
                    self._persist_certificate(ctx, cert)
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
            id=portal_app_id, identifier=ctx.main_id,
            name=ctx.app_name or ctx.main_id)

        def fetch_fast_profile():
            # 与完整路径同一入口：下载成功存缓存，被网络断开
            # 用比上次记录新的缓存兜底（不新就不冒充续期）。
            return self._fetch_profile(
                ctx, portal, ctx.team.id, app_ref, ctx.main_id)

        try:
            profile, info = fetch_fast_profile()
            if self._ensure_capabilities(
                    ctx, portal, ctx.team.id, app_ref, info):
                # 缺 capability 就地开通再重取，不退完整路径；
                # 开通不了的降级剥掉继续续签，不停。
                profile, info = fetch_fast_profile()
            self._report_degraded_capabilities(ctx, info)
        except CancelledError:
            raise
        except StepError:
            # 下载被网络断开且无可用缓存：完整路径也会撞同一
            # 次下载，直接报网络错误，不退回去重复等重试。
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
        # 本体序列号+私钥配对核对一致才签；顺带整套落库，
        # 导出 p12 与这次签名用的是同一张。
        self._verify_signing_certificate(ctx)
        self._persist_certificate(ctx, ctx.cert)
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

    # -- handoff / open ----------------------------------------------------
    # Seal 已接入交接接口：按 Codex 的 Seal 读取做法，签/续签成功后
    # 先写加密交接包到 Seal Documents/Inbox（VendDocuments /Inbox、
    # VendContainer /Documents/Inbox），两条通道都失败才回退
    # Documents/InstallerHandoff，任一成功即成功；成功页按钮带一次性
    # 密钥打开 Seal 完成导入（账号会话+证书+配对，密码绝不进包）。
    # 另保留两条旧入口兜底，
    # 失败都不阻塞已成功的安装：
    # 1. 配对：Seal 的 Pairing.plist 在 Application Support，缺失时经
    #    house_arrest VendContainer 直写安装器刚验证过的配对记录；
    #    已有配对绝不覆盖。
    # 2. 证书：p12+描述文件 zip 先放进 Seal Documents/Inbox，
    #    两条通道都失败才回退 InstallerHandoff；Seal 打开时自动扫描
    #    并弹证书导入确认，用户点一次「导入证书」；同一张
    #    配对证书的无口令 p12 再单独放一份到 Documents 根目录
    #    SealCertificate.p12，供账号证书行「导入开发证书」直接选，
    #    私钥才落到账号那行（zip 导入只是独立导入证书）。
    #    两份各自记指纹、同证书不重复放、证书变了覆盖；p12 回读
    #    核对序列号与私钥配对、只含一张证书才放行。

    def handoff(self, ctx: Context) -> None:
        ctx.password = None
        # 清掉旧版留下的待交接链接，不再下发/打开
        try:
            ctx.vault.delete(secret_store.PENDING_BOOTSTRAP)
        except Exception:
            pass
        self._save_record(ctx)
        ctx.event("handoff", "info", "Seal 已安装，签名状态已记录。")
        if ctx.is_seal and ctx.session is not None and ctx.main_id:
            self._seed_seal_pairing(ctx)
            # 续签也走：指纹标记保证同一套证书+描述文件只放一次，
            # 证书换了/预置格式修了才补放，不会每次续签都弹导入。
            self._seed_seal_certificate(ctx)
            self._write_seal_handoff(ctx)

    def _write_seal_handoff(self, ctx: Context) -> None:
        """写加密交接包到 Seal Inbox，链接只留内存给成功页按钮。

        会话取保险库已保存的登录会话；无会话只打包证书+配对，
        email/teamID 照填。写包失败只提示，不阻塞已成功的安装，
        也不给按钮链接（包没送达点了也导不了）。
        """
        cert = ctx.cert
        if cert is None or not getattr(cert, "der", None) \
                or getattr(cert, "key", None) is None:
            return
        p12 = _verified_seed_p12(cert)
        if p12 is None:
            ctx.handoff_error = "本机私钥与签名证书对不上"
            ctx.event("handoff", "info",
                      "交接包没能写入 Seal：本机私钥与签名证书对不上，"
                      "打开 Seal 后手动登录并导入证书。")
            return
        serial = _der_serial(bytes(cert.der)) or str(
            getattr(cert, "serial", "") or "")
        email = accounts_mod.normalize_email(
            ctx.email or ctx.target_email
            or getattr(ctx.account, "email", ""))
        # session 字段以 _account_to_json(ctx.account) 为准
        # （本次登录/恢复的内存账号最新）；没有内存账号时退
        # 保险库已保存会话；都没有则 build_payload 给带
        # email 的空会话对象（Seal 必填校验，只导证书+配对）。
        session = None
        if ctx.account is not None:
            try:
                session = _account_to_json(ctx.account)
            except Exception:
                session = None
        if not session and email:
            try:
                session = secret_store.vault_get_json(
                    ctx.vault, accounts_mod.session_entry(email))
            except Exception:
                session = None
        profiles = _seed_profiles(
            bytes(cert.der),
            [bytes(data) for data, _info in ctx.profiles.values() if data])
        if not profiles:
            seen: list[bytes] = []
            for data, _info in ctx.profiles.values():
                if data and bytes(data) not in seen:
                    seen.append(bytes(data))
            profiles = seen
        payload = handoff_mod.build_payload(
            email=email,
            team_id=str(getattr(ctx.team, "id", "")
                        or ctx.record.get("team_id") or ""),
            session=session,
            cert_serial=serial,
            p12=p12,
            profiles=profiles,
            pairing=_seal_pairing_plist(ctx),
        )
        envelope, filename, link = handoff_mod.build_handoff_package(
            payload, serial)
        body = json.dumps(
            envelope, ensure_ascii=False, sort_keys=True).encode("utf-8")
        written, reason = _write_seal_documents_file(
            ctx,
            ("/Inbox/" + filename, "/InstallerHandoff/" + filename),
            body, "handoff-package")
        if not written:
            ctx.handoff_error = reason
            ctx.event("handoff", "info",
                      "交接包没能写入 Seal（%s），打开 Seal 后手动"
                      "登录并导入证书。" % reason)
            return
        # 密钥只在链接里：不写文件、不进日志、不进事件文案。
        ctx.handoff_url = link
        ctx.event("handoff", "info",
                  "交接包已写入 Seal，自动打开 Seal 确认导入"
                  "（10 分钟内有效）。")

    def _seed_seal_pairing(self, ctx: Context) -> None:
        payload = _seal_pairing_plist(ctx)
        if payload is None:
            return
        from .vendor.baristore.device import services

        directory = "/Library/Application Support/Seal"
        path = directory + "/Pairing.plist"
        afc = None
        try:
            afc = services.app_container(ctx.session, ctx.main_id, False)
            try:
                existing = afc.read_file(path, 1 << 20)
            except Exception:
                existing = b""
            if existing:
                ctx.event("handoff", "info", "Seal 已有配对，未覆盖。")
                return
            for parent in ("/Library", "/Library/Application Support",
                           directory):
                try:
                    afc.mkdir(parent)
                except Exception:
                    pass  # 已存在
            afc.write_file(path, io.BytesIO(payload), len(payload))
            ctx.event("handoff", "info", "配对已写入 Seal，打开即可用。")
        except Exception as exc:
            _log("handoff: pairing write failed "
                 "service=house_arrest/VendContainer path=%s error=%s"
                 % (path, _redact_text(str(exc)) or type(exc).__name__))
            ctx.event("handoff", "info",
                      "配对没能写入 Seal，打开 Seal 后在配对页导入或重新配对。")
        finally:
            if afc is not None:
                try:
                    afc.close()
                except Exception:
                    pass

    def _seed_seal_certificate(self, ctx: Context) -> None:
        cert = ctx.cert
        if cert is None or not getattr(cert, "der", None) \
                or getattr(cert, "key", None) is None:
            return
        # 回读核对不过就不放：宁可不预置，也不把私钥写到另一张
        # 证书名下。标记不写，下次签名还会重试。
        p12 = _verified_seed_p12(cert)
        if p12 is None:
            ctx.event("handoff", "info",
                      "证书没能放入 Seal：本机私钥与签名证书对不上，"
                      "可在签名证书页导出 p12 再导入。")
            return
        profiles = _seed_profiles(
            bytes(cert.der),
            [bytes(data) for data, _info in ctx.profiles.values() if data])
        if not profiles:
            # zip 放不了不连累 p12：账号证书行导入只需要 p12 本身。
            ctx.event("handoff", "info",
                      "描述文件里没有这张证书，证书包没放入 Seal，"
                      "只放 p12 文件。")
        # 两份各自记指纹：zip 已放过的旧版升级上来，只补 p12 文件；
        # 同证书不重复写（用户导入后删了文件也不会再冒出来），
        # 证书变了指纹变、覆盖旧文件。
        zip_fingerprint = hashlib.sha256(
            p12
            + b"".join(hashlib.sha256(p).digest()
                       for p in sorted(profiles))
        ).hexdigest() if profiles else ""
        zip_marker = "seal-cert-seeded:" + ctx.main_id
        p12_fingerprint = hashlib.sha256(bytes(cert.der)).hexdigest()
        p12_marker = "seal-cert-p12-seeded:" + ctx.main_id

        def _marked(marker: str, fingerprint: str) -> bool:
            try:
                return ctx.vault.get(marker) == fingerprint.encode()
            except Exception:
                return False

        zip_needed = bool(profiles) and not _marked(
            zip_marker, zip_fingerprint)
        p12_needed = not _marked(p12_marker, p12_fingerprint)
        if not zip_needed and not p12_needed:
            return
        payload = b""
        if zip_needed:
            buffer = io.BytesIO()
            with zipfile.ZipFile(buffer, "w",
                                 zipfile.ZIP_DEFLATED) as archive:
                # 命名与 Seal 自己的证书备份 zip 一致：一份 p12 +
                # profile-N.mobileprovision，Seal 只认恰好一份 p12。
                archive.writestr("certificate.p12", p12)
                for index, profile in enumerate(profiles):
                    archive.writestr(
                        "profile-%d.mobileprovision" % (index + 1), profile)
            payload = buffer.getvalue()

        # 两份各自写（Documents 通道失败回退 VendContainer，见
        # _write_seal_documents_file），任一份失败只提示、不阻塞
        # 另一份，失败的那份不记标记，下次签名重试。
        zip_done = p12_done = False
        if p12_needed:
            p12_done, _reason = _write_seal_documents_file(
                ctx, "/SealCertificate.p12", p12, "certificate-p12")
            if not p12_done:
                ctx.event("handoff", "info",
                          "证书文件没能放入 Seal，可在签名证书页"
                          "导出 p12 再导入。")
        if zip_needed:
            zip_done, _reason = _write_seal_documents_file(
                ctx,
                ("/Inbox/SealCertificate.zip",
                 "/InstallerHandoff/SealCertificate.zip"),
                payload, "certificate-zip")
            if not zip_done:
                ctx.event("handoff", "info",
                          "证书包没能放入 Seal，可在签名证书页"
                          "导出 p12 再导入。")
        try:
            if zip_done:
                ctx.vault.set(zip_marker, zip_fingerprint.encode())
            if p12_done:
                ctx.vault.set(p12_marker, p12_fingerprint.encode())
        except Exception:
            pass
        if p12_done:
            ctx.event("handoff", "info",
                      "证书已放入 Seal（序列号 %s）：在账号证书行点"
                      "「导入开发证书」选 SealCertificate.p12，密码"
                      "留空，导入后删掉这个文件。"
                      % _der_serial(bytes(cert.der)))
        elif zip_done:
            ctx.event("handoff", "info",
                      "证书已放入 Seal，序列号 %s，打开后点「导入证书」"
                      "确认，密码留空。" % _der_serial(bytes(cert.der)))

    def open(self, ctx: Context) -> None:
        from .vendor.baristore import ashell

        # 交接包写成功就自动用交接链接打开 Seal 完成导入，不等
        # 用户回页面点按钮（密钥只在链接里，不进日志/事件文案）；
        # 没交接包才普通打开。自动打开失败保留链接，成功页按钮
        # 兜底再点。
        target = ctx.handoff_url or "seal://"
        ctx.event("open", "info",
                  "正在打开 Seal 完成导入…" if ctx.handoff_url
                  else "正在打开 Seal…")
        opened = False
        try:
            opened = bool(ashell.open_url(target))
        except Exception:
            opened = False
        if opened and ctx.handoff_url:
            ctx.handoff_opened = True
            _log("open: Seal opened via installer-handoff link")
        if not opened:
            ctx.event("open", "info",
                      "没能自动打开 Seal，回安装器点「打开 Seal "
                      "完成导入」。" if ctx.handoff_url
                      else "Seal 已安装，请手动打开。")
            return
        ctx.record["opened_at"] = int(time.time())
        self._save_record(ctx)

# --- 辅助 -------------------------------------------------------------------


def _write_seal_documents_file(
        ctx: Context, rel_paths: str | tuple[str, ...],
        data: bytes, label: str) -> tuple[bool, str]:
    """写一份文件进 Seal 的 Documents，候选路径均以 / 开头。

    候选路径按传入顺序逐个尝试（交接包/证书 zip 先按 Codex 的
    Seal 读取路径写 /Inbox/...，两条通道都失败才回退
    /InstallerHandoff/...；p12 只传根目录单路径）。每个候选先走
    house_arrest VendDocuments（根即 Documents），失败再回退配对
    同款 VendContainer 写
    /Documents + 候选路径；任一写成功立即返回，不再写其余候选。

    父目录逐级检查/创建：read_dir 能读说明目录已存在，不重复
    mkdir；读不了才 mkdir，mkdir 失败必须打日志并记入本次失败
    原因，不再静默吞掉（仍继续尝试 write_file，避免目录已存在
    但 read_dir/mkdir 语义异常时错过可写机会）。每次失败与最终
    成功都打日志（服务/实际路径/错误，不打文件内容），返回
    (成功, 失败原因)；原因带通道、路径与错误码，透传页面提示。
    """
    from .vendor.baristore.device import services

    if isinstance(rel_paths, str):
        rel_paths = (rel_paths,)
    reasons: list[str] = []
    for rel_path in rel_paths:
        parent = rel_path.rsplit("/", 1)[0]
        for documents_only, prefix in ((True, ""), (False, "/Documents")):
            service = "VendDocuments" if documents_only else "VendContainer"
            path = prefix + rel_path
            attempt_errors: list[str] = []
            afc = None
            try:
                afc = services.app_container(
                    ctx.session, ctx.main_id, documents_only)
                current = ""
                for part in (prefix + parent).split("/"):
                    if not part:
                        continue
                    current += "/" + part
                    try:
                        afc.read_dir(current)
                        continue
                    except Exception:
                        pass
                    try:
                        afc.mkdir(current)
                    except Exception as exc:
                        reason = (_redact_text(str(exc))
                                  or type(exc).__name__)
                        attempt_errors.append(
                            "mkdir %s：%s" % (current, reason))
                        _log("handoff: %s mkdir failed "
                             "service=house_arrest/%s path=%s error=%s"
                             % (label, service, current, reason))
                afc.write_file(path, io.BytesIO(data), len(data))
                _log("handoff: %s write succeeded "
                     "service=house_arrest/%s path=%s"
                     % (label, service, path))
                return True, ""
            except Exception as exc:
                reason = _redact_text(str(exc)) or type(exc).__name__
                attempt_errors.append(reason)
                reasons.append("%s %s：%s" % (
                    service, path, "；".join(attempt_errors)))
                _log("handoff: %s write failed service=house_arrest/%s "
                     "path=%s error=%s" % (label, service, path, reason))
            finally:
                if afc is not None:
                    try:
                        afc.close()
                    except Exception:
                        pass
    return False, "；".join(reasons)


def _seal_pairing_plist(ctx: Context) -> bytes | None:
    """Seal PairingStore 能直接读的 RemotePairing plist。

    字段对齐 Seal normalizedRemotePairingDictionary：public_key /
    private_key（32 字节）/ identifier / alt_irk（16 字节）/ UDID。
    材料不全返回 None，绝不写半截配对。
    """
    record: dict = {}
    pairing = ctx.pairing_record
    host = getattr(pairing, "host", None)
    base_dict = getattr(host, "base_dict", None)
    if callable(base_dict):
        try:
            record = dict(base_dict())
        except Exception:
            record = {}
    if not record:
        try:
            raw = ctx.vault.get(secret_store.PAIRING_RECORD)
        except Exception:
            raw = None
        if raw:
            try:
                parsed = plistlib.loads(bytes(raw))
            except Exception:
                parsed = None
            if isinstance(parsed, dict):
                record = {key: parsed[key] for key in
                          ("public_key", "private_key", "identifier",
                           "alt_irk") if key in parsed}
    private = record.get("private_key")
    public = record.get("public_key")
    identifier = record.get("identifier")
    if not (isinstance(private, (bytes, bytearray)) and len(private) == 32
            and isinstance(public, (bytes, bytearray)) and len(public) == 32
            and isinstance(identifier, str) and identifier.strip()):
        return None
    result = {
        "public_key": bytes(public),
        "private_key": bytes(private),
        "identifier": identifier,
    }
    alt_irk = record.get("alt_irk")
    if isinstance(alt_irk, (bytes, bytearray)) and len(alt_irk) == 16:
        result["alt_irk"] = bytes(alt_irk)
    udid = ctx.udid or getattr(getattr(pairing, "peer", None), "udid", "")
    if udid:
        result["UDID"] = str(udid)
    return plistlib.dumps(result, fmt=plistlib.FMT_XML)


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

"""Seal IPA 检查、Info.plist 改写、描述文件校验与签名计划。

身份与改写规则按 BOOTSTRAP.md「安装器签名时必须对齐的细节」：
主 App `com.mjorb.seal.<TeamID>`，扩展在其下，扩展默认共享主描述文件；
ALTBundleID / ALTDevicePairingString / URL scheme / UTI 标记齐全；
entitlements 保留三项基础、请求且 profile 授权的能力（门户能
开通的先开通，开通不了的降级去掉不停签名），以及 profile 授权
的 App Group（主应用与全部扩展同一共享组，缺组核对停下）。
"""

from __future__ import annotations

import calendar
import datetime
import hashlib
import json
import pkgutil
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

from .identity import (
    CANONICAL_BUNDLE_ID,
    custom_extension_id,
    extension_bundle_id,
    mapped_bundle_id,
    mapped_extension_id,
    seal_bundle_id,
)
from .manifest import SealRelease

PAIRING_PLACEHOLDER = "<insert pairing file here>"
_INTERMEDIATES = (
    "AppleWWDRCAG3.pem",
    "AppleWWDRCAG4.pem",
    "AppleWWDRCAG5.pem",
    "AppleWWDRCAG6.pem",
    "AppleWWDRCAG2.pem",
)
_ROOTS = ("AppleRootCA.pem", "AppleRootCAG3.pem")
_TOPOLOGY_IGNORED = {
    "application-identifier",
    "com.apple.developer.team-identifier",
    "keychain-access-groups",
    "get-task-allow",
    "com.apple.security.application-groups",
}


class PackageError(Exception):
    pass


MEMORY_LIMIT_ENTITLEMENT = (
    "com.apple.developer.kernel.increased-memory-limit"
)
MEMORY_LIMIT_MODES = ("auto", "off", "on")
MAX_APP_NAME_CHARS = 60
MAX_ICON_PNG_BYTES = 2 * 1024 * 1024
_PNG_MAGIC = b"\x89PNG\r\n\x1a\n"


def clean_app_name(value: object) -> str:
    """校验自定义显示名：非空、≤60 字、无控制字符。非法抛 ValueError。"""
    if not isinstance(value, str):
        raise ValueError("应用名称无效：请输入 1–60 个字的名称。")
    name = value.strip()
    if not name or len(name) > MAX_APP_NAME_CHARS:
        raise ValueError("应用名称无效：请输入 1–60 个字的名称。")
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in name):
        raise ValueError("应用名称无效：不能包含控制字符。")
    return name


def clean_memory_limit(value: object) -> str:
    if value is None or value == "":
        return "auto"
    if value not in MEMORY_LIMIT_MODES:
        raise ValueError("内存限制选项无效：只能是 auto、off 或 on。")
    return str(value)


def validate_icon_png(data: object) -> bytes:
    """校验自定义图标：PNG 魔数 + IHDR、≤2 MB。非法抛 ValueError。"""
    if not isinstance(data, (bytes, bytearray)) or not data:
        raise ValueError("图标无效：请选择 PNG 图片。")
    raw = bytes(data)
    if len(raw) > MAX_ICON_PNG_BYTES:
        raise ValueError("图标太大了：PNG 不能超过 2 MB。")
    if not raw.startswith(_PNG_MAGIC) or raw[12:16] != b"IHDR":
        raise ValueError("图标无效：请选择 PNG 图片。")
    return raw


@dataclass
class BundleInfo:
    dir: str
    kind: str
    original_id: str
    name: str
    version: str
    build: str
    executable: str
    info: dict
    entitlements: dict = field(default_factory=dict)


@dataclass
class PackageInfo:
    path: Path
    main: BundleInfo
    extensions: list[BundleInfo]

    @property
    def bundles(self) -> list[BundleInfo]:
        return [self.main, *self.extensions]


def entitlements_digest(package: PackageInfo) -> str:
    """清单 entitlements 摘要：{原始 Bundle ID: 排序后的能力键} 的哈希。"""
    summary = {
        bundle.original_id: sorted(bundle.entitlements.keys())
        for bundle in package.bundles
    }
    canonical = json.dumps(summary, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(canonical).hexdigest()


def _inspect_bundles(path: Path) -> PackageInfo:
    """解析 IPA 的全部 bundle（主 App + 扩展），不做身份断言。"""
    from .vendor.baristore.sign import bundle as bundle_mod

    try:
        ipa = bundle_mod.Ipa(str(path))
        bundles = ipa.bundles()
    except Exception as exc:
        raise PackageError(f"安装包无法解析：{exc}") from exc

    infos: list[BundleInfo] = []
    with zipfile.ZipFile(str(path)) as reader:
        for bundle in bundles:
            if bundle.kind == bundle_mod.FRAMEWORK:
                continue
            entitlements = {}
            try:
                entitlements = ipa.signed_entitlements(
                    bundle.dir + "/" + bundle.executable, reader
                )
            except Exception:
                entitlements = {}
            infos.append(
                BundleInfo(
                    dir=bundle.dir,
                    kind=bundle.kind,
                    original_id=bundle.id,
                    name=bundle.name,
                    version=bundle.version,
                    build=str(bundle.info.get("CFBundleVersion") or ""),
                    executable=bundle.executable,
                    info=dict(bundle.info),
                    entitlements=dict(entitlements or {}),
                )
            )
    mains = [b for b in infos if b.kind == bundle_mod.APP]
    if len(mains) != 1:
        raise PackageError("安装包里主应用数量不对，已拒绝使用")
    main = mains[0]
    extensions = [b for b in infos if b.kind != bundle_mod.APP]
    if not main.original_id:
        raise PackageError("安装包没有 Bundle ID，已拒绝使用")
    return PackageInfo(path=path, main=main, extensions=extensions)


def inspect_any_ipa(path: Path) -> PackageInfo:
    """解析用户上传的任意 IPA（只做结构校验，签名时再核对能力）。"""
    return _inspect_bundles(path)


def inspect_ipa(path: Path, release: SealRelease | None = None) -> PackageInfo:
    """解析已校验哈希的 Seal IPA，核对身份/版本/扩展集合。"""
    package = _inspect_bundles(path)
    main, extensions = package.main, package.extensions
    if main.original_id != CANONICAL_BUNDLE_ID:
        raise PackageError(
            f"Seal IPA 的 Bundle ID 是 {main.original_id}，不是 {CANONICAL_BUNDLE_ID}，已拒绝使用"
        )
    for ext in extensions:
        if not ext.original_id.startswith(CANONICAL_BUNDLE_ID + "."):
            raise PackageError(f"Seal 扩展 Bundle ID 不在主 App 之下：{ext.original_id}")
    if release is not None:
        if release.bundle_id != CANONICAL_BUNDLE_ID:
            raise PackageError("清单里的 Bundle ID 与 Seal 不一致，已拒绝使用")
        if main.version != release.version:
            raise PackageError(
                f"Seal IPA 版本 {main.version} 与清单 {release.version} 不一致，已拒绝使用"
            )
        if release.build and main.build and str(release.build) != main.build:
            raise PackageError(
                f"Seal IPA 构建号 {main.build} 与清单 {release.build} 不一致，已拒绝使用"
            )
        if release.extensions:
            actual = tuple(sorted(ext.original_id for ext in extensions))
            if actual != tuple(sorted(release.extensions)):
                raise PackageError("Seal IPA 扩展集合与清单不一致，已拒绝使用")
    if release is not None and release.entitlements_sha256:
        if entitlements_digest(package) != release.entitlements_sha256:
            raise PackageError("Seal IPA entitlements 与清单摘要不一致，已拒绝使用")
    return package


def mapped_ids(
    package: PackageInfo, team_id: str, *, seal: bool = True,
    main_id_override: str = "",
) -> dict[str, str]:
    """bundle dir -> 签名后 Bundle ID。

    默认原 ID+TeamID（Seal 即 com.mjorb.seal.<TeamID>，随签名账号变）；
    给了 main_id_override（用户自定义或续签沿用的已登记身份）就用它，
    扩展同步挂到该 ID 之下。Seal 同样可改。
    """
    override = (main_id_override or "").strip()
    if seal and not override:
        main_mapped = seal_bundle_id(team_id)
        result = {package.main.dir: main_mapped}
        for ext in package.extensions:
            result[ext.dir] = extension_bundle_id(ext.original_id, main_mapped)
        return result
    main_mapped = override or mapped_bundle_id(package.main.original_id, team_id)
    result = {package.main.dir: main_mapped}
    for ext in package.extensions:
        if override:
            result[ext.dir] = custom_extension_id(
                ext.original_id, package.main.original_id, main_mapped
            )
        else:
            result[ext.dir] = mapped_extension_id(
                ext.original_id, package.main.original_id, main_mapped
            )
    return result


def independent_extension_dirs(package: PackageInfo) -> set[str]:
    """扩展一律共享主描述文件：没有独立扩展，不占 App ID 名额。"""
    return set()


APP_GROUPS_ENTITLEMENT = "com.apple.security.application-groups"


def mapped_app_groups(groups, team_id: str) -> list[str]:
    """Seal AppGroupIdentifierPolicy：原组名 + .<TeamID>（已带后缀不重复）。"""
    suffix = "." + team_id
    return sorted({
        g if g.endswith(suffix) else g + suffix
        for g in groups if isinstance(g, str) and g
    })


def requested_app_groups(package) -> list[str]:
    """主应用与全部扩展声明的 App Group（原名，去重排序）。"""
    wanted = set()
    for bundle in package.bundles:
        groups = bundle.entitlements.get(APP_GROUPS_ENTITLEMENT)
        if isinstance(groups, list):
            wanted.update(g for g in groups if isinstance(g, str) and g)
    return sorted(wanted)


# entitlement -> 门户 v1 bundleIdCapabilities 的 capability id
# （与 increased-memory-limit 同一条 PATCH 通道）。只收无 settings、
# 无需另行分配资源就能开通的：App Group 走注册绑定、内存走专门
# 流程、iCloud/Apple Pay/Wallet/ Sign in with Apple 等要 settings
# 或资源分配的不在此列——profile 没授权就降级剥掉，不停签名。
# 子键（如 healthkit.access 临床记录）需单独审批，同样不映射。
ENTITLEMENT_CAPABILITIES = {
    "com.apple.developer.healthkit": "HEALTHKIT",
    "com.apple.developer.homekit": "HOMEKIT",
    "com.apple.developer.associated-domains": "ASSOCIATED_DOMAINS",
    "com.apple.developer.siri": "SIRIKIT",
    "com.apple.developer.networking.wifi-info": "ACCESS_WIFI_INFORMATION",
    "com.apple.developer.networking.networkextension":
        "NETWORK_EXTENSIONS",
    "com.apple.developer.networking.vpn.api": "PERSONAL_VPN",
    "com.apple.developer.networking.multipath": "MULTIPATH",
    "com.apple.developer.networking.HotspotConfiguration": "HOT_SPOT",
    "com.apple.developer.nfc.readersession.formats": "NFC_TAG_READING",
    "aps-environment": "PUSH_NOTIFICATIONS",
    "inter-app-audio": "INTER_APP_AUDIO",
    "com.apple.InAppPurchase": "IN_APP_PURCHASE",
    "com.apple.developer.authentication-services."
    "autofill-credential-provider": "AUTOFILL_CREDENTIAL_PROVIDER",
    "com.apple.developer.ClassKit-environment": "CLASSKIT",
    "com.apple.developer.coremedia.hls.low-latency":
        "COREMEDIA_HLS_LOW_LATENCY",
    "com.apple.developer.on-demand-install-capable":
        "ON_DEMAND_INSTALL_CAPABLE",
    "com.apple.external-accessory.wireless-configuration":
        "WIRELESS_ACCESSORY_CONFIGURATION",
    "com.apple.developer.kernel.increased-debugging-memory-limit":
        "INCREASED_MEMORY_LIMIT_DEBUGGING",
    "com.apple.developer.kernel.extended-virtual-addressing":
        "EXTENDED_VIRTUAL_ADDRESSING",
}


def requested_capabilities(package) -> dict[str, str]:
    """包（主应用+全部扩展）请求且门户能自动开通的 capability。

    返回 {entitlement: capability id}。值 False/空列表视为没请求；
    拓扑键、App Group、内存限制不在此列（各有专门流程）。
    """
    wanted: dict[str, str] = {}
    for bundle in package.bundles:
        for key, value in bundle.entitlements.items():
            capability = ENTITLEMENT_CAPABILITIES.get(key)
            if capability is None or value is False:
                continue
            if isinstance(value, (list, tuple)) and not value:
                continue
            wanted[key] = capability
    return wanted


def rewrite_info(
    info: dict, *, original_id: str, mapped_id: str, is_main: bool,
    seal: bool = True, app_name: str = "",
    app_groups: list[str] | None = None,
) -> dict:
    """按原生 Seal 签名规则改写一份 Info.plist（不改 CFBundleIdentifier，
    那由签名计划的 Signing.new_id 负责；版本字段不改写）。

    app_name 非空时主 App 显示名改成它（CFBundleDisplayName 与
    CFBundleName 一起写，扩展名不动）。"""
    out = dict(info)
    out["ALTBundleID"] = original_id
    if app_groups:
        # Seal Box 靠 ALTAppGroups 找共享容器，必须与签名
        # entitlement 里的实际组名一致（映射后名字）。
        out["ALTAppGroups"] = list(app_groups)
    out["ALTDevicePairingString"] = PAIRING_PLACEHOLDER
    out.pop("DTXcode", None)
    out.pop("DTXcodeBuild", None)
    if is_main and app_name:
        out["CFBundleDisplayName"] = app_name
        out["CFBundleName"] = app_name
    if is_main and seal:
        out["SealOriginalBundleIdentifier"] = CANONICAL_BUNDLE_ID
        _ensure_url_schemes(out, mapped_id)
        _ensure_uti_markers(out, mapped_id)
    return out


def _ensure_url_schemes(info: dict, mapped_id: str) -> None:
    types = info.get("CFBundleURLTypes")
    entries = [dict(t) for t in types if isinstance(t, dict)] if isinstance(types, list) else []
    present: set[str] = set()
    for entry in entries:
        schemes = entry.get("CFBundleURLSchemes")
        if isinstance(schemes, list):
            present.update(s for s in schemes if isinstance(s, str))
    for scheme in ("seal", "sidestore", mapped_id.replace(".", "-")):
        if scheme not in present:
            entries.append(
                {
                    "CFBundleURLName": mapped_id,
                    "CFBundleURLSchemes": [scheme],
                    "CFBundleTypeRole": "Editor",
                }
            )
            present.add(scheme)
    info["CFBundleURLTypes"] = entries


def _ensure_uti_markers(info: dict, mapped_id: str) -> None:
    declared = info.get("UTExportedTypeDeclarations")
    entries = (
        [dict(d) for d in declared if isinstance(d, dict)]
        if isinstance(declared, list)
        else []
    )
    wanted = {
        "com.mjorb.seal.installed-app": {"com.mjorb.seal.bundle-id": [mapped_id]},
        f"com.mjorb.seal.installed.{mapped_id.lower()}": {
            "com.mjorb.seal.bundle-id": [mapped_id]
        },
    }
    by_id = {e.get("UTTypeIdentifier"): e for e in entries}
    for identifier, tag_spec in wanted.items():
        if identifier in by_id:
            by_id[identifier]["UTTypeTagSpecification"] = tag_spec
        else:
            entries.append(
                {
                    "UTTypeIdentifier": identifier,
                    "UTTypeDescription": "Seal Installed App",
                    "UTTypeConformsTo": ["public.data"],
                    "UTTypeTagSpecification": tag_spec,
                }
            )
    info["UTExportedTypeDeclarations"] = entries


def _authorized_value(requested, allowed):
    """profile 授权值与包请求值的交集，签进去的必须是具体值。

    profile 通配（"*" 或 ["*"]，associated-domains 常见）时保留
    包请求的具体值，绝不把 "*" 原样签进去；两边都是列表取交集
    （networkextension 只保留 profile 真授权的那几类）；交集空
    返回 None 表示该能力降级去掉。标量以 profile 为准
    （aps-environment 签 development 而非包里的 production）。
    """
    if allowed == "*":
        return requested
    if isinstance(allowed, list):
        if "*" in allowed:
            if isinstance(requested, list):
                kept = [v for v in requested if v != "*"]
                return kept or None
            return requested
        if isinstance(requested, list):
            kept = [v for v in requested if v in allowed]
            return kept or None
        return list(allowed) or None
    if allowed is True and not isinstance(requested, bool):
        return requested
    return allowed


def bundle_entitlements(
    bundle: BundleInfo,
    *,
    team_id: str,
    app_id_identifier: str,
    profile_entitlements: dict,
    seal: bool = True,
    is_main: bool = False,
    memory_limit: str = "auto",
    shared: bool = False,
) -> dict:
    """签名 entitlements：三项基础 + 请求且 profile 授权的能力。

    profile 授权的 App Group 主应用与全部扩展都写同一组
    （Seal 与 SealLiveProcess 靠它共享容器，剥掉就降经典模式；
    缺组在 portal 步核对停下，不在这里静默剥）。
    其余能力 profile 没授权一律降级去掉继续签（Seal 本体同样：
    healthkit 开通不了就去掉，对应功能不可用，其余照常），
    绝不因单个 capability 整单停止。门户能开通的已在 portal
    步先开通并重取 profile，到这里仍缺的就是开通不了的。

    memory_limit 只作用于主 App：on 必须 profile 已授权
    increased-memory-limit 才写 true，没授权明确报错不假装
    （用户显式选的，不降级）；off 删除该项（哪怕包和 profile
    都有）；auto 不动（走「请求且授权才保留」逻辑）。
    """
    result = {
        "application-identifier": f"{team_id}.{app_id_identifier}",
        "com.apple.developer.team-identifier": team_id,
        "get-task-allow": bool(profile_entitlements.get("get-task-allow", True)),
    }
    requested = set(bundle.entitlements.keys()) - _TOPOLOGY_IGNORED
    if is_main and memory_limit == "off":
        requested.discard(MEMORY_LIMIT_ENTITLEMENT)
    for key in sorted(requested):
        if key not in profile_entitlements:
            continue
        value = _authorized_value(
            bundle.entitlements.get(key), profile_entitlements[key])
        if value is not None:
            result[key] = value
    if is_main and memory_limit == "on":
        if MEMORY_LIMIT_ENTITLEMENT not in profile_entitlements:
            raise PackageError(
                "描述文件没有授权 increased-memory-limit（内存限制解除），"
                "已停止签名：这个账号开不了该能力，"
                "或门户请求还没生效，稍后重试。"
            )
        result[MEMORY_LIMIT_ENTITLEMENT] = True
    groups = profile_entitlements.get(APP_GROUPS_ENTITLEMENT)
    if isinstance(groups, list) and groups:
        result[APP_GROUPS_ENTITLEMENT] = list(groups)
    return result


def _unix(value: object) -> int:
    if isinstance(value, datetime.datetime):
        if value.tzinfo:
            return calendar.timegm(value.utctimetuple())
        return calendar.timegm(value.timetuple())
    return 0


@dataclass
class ProfileInfo:
    uuid: str
    expires: int
    entitlements: dict
    app_id_identifier: str


def validate_profile(
    profile: bytes,
    *,
    team_id: str,
    app_id_identifier: str,
    cert_der: bytes,
    cert_serial: str,
    udid: str,
) -> ProfileInfo:
    """按 Seal ProvisioningProfileBinding 的五项自检描述文件。"""
    from .vendor.baristore.sign import bundle as bundle_mod

    try:
        plist = bundle_mod.profile_plist(profile)
    except Exception as exc:
        raise PackageError(f"描述文件无法解析：{exc}") from exc
    teams = plist.get("TeamIdentifier")
    if not isinstance(teams, list) or team_id not in teams:
        raise PackageError("描述文件的 Team 与当前账号不一致，已停止")
    entitlements = plist.get("Entitlements")
    if not isinstance(entitlements, dict):
        raise PackageError("描述文件没有 entitlements，已停止")
    application_id = entitlements.get("application-identifier")
    if application_id != f"{team_id}.{app_id_identifier}":
        raise PackageError("描述文件的应用标识与签名身份不一致，已停止")
    expires = _unix(plist.get("ExpirationDate"))
    if not expires:
        raise PackageError("描述文件没有过期时间，已停止")
    certs = plist.get("DeveloperCertificates")
    if not isinstance(certs, list) or cert_der not in certs:
        raise PackageError("描述文件没有包含当前签名证书，已停止")
    # 声称的序列号必须与证书本体一致：登记/门户条目的旧序列号
    # 不能冒充正在使用的证书（本体解析不到时只认本体在 profile
    # 里这一条，不拿假序列号放行或误杀）。
    if cert_serial:
        try:
            from .certshare import serial_from_der

            real_serial = serial_from_der(bytes(cert_der))
        except Exception:
            real_serial = ""
        if real_serial and real_serial.upper().lstrip("0") != \
                str(cert_serial).strip().upper().lstrip("0"):
            raise PackageError(
                "签名证书序列号与证书本体不一致，已停止")
    devices = plist.get("ProvisionedDevices")
    if isinstance(devices, list) and devices:
        normalized = {str(d).replace("-", "").lower() for d in devices}
        if udid.replace("-", "").lower() not in normalized:
            raise PackageError("描述文件没有包含这台设备，已停止")
    return ProfileInfo(
        uuid=str(plist.get("UUID") or ""),
        expires=expires,
        entitlements=dict(entitlements),
        app_id_identifier=app_id_identifier,
    )


def _load_cert_der(name: str) -> bytes | None:
    """certs/ 里存 PEM 文本，签名链需要 DER，这里解码。"""
    import base64

    pem = pkgutil.get_data("seal_installer.vendor.baristore", "certs/" + name)
    if not pem:
        return None
    body = "".join(
        line.strip()
        for line in pem.decode("ascii").splitlines()
        if line.strip() and not line.startswith("-----")
    )
    return base64.b64decode(body)


def certificate_chain(leaf_der: bytes) -> list[bytes]:
    """叶子证书的 Apple 中间证书与根证书（vendor certs/）。"""
    from .vendor.baristore import der

    leaf = der.cert_info(leaf_der)
    for name in _INTERMEDIATES:
        cert = _load_cert_der(name)
        if not cert:
            continue
        try:
            info = der.cert_info(cert)
        except ValueError:
            continue
        if info.subject != leaf.issuer:
            continue
        chain = [cert]
        for root_name in _ROOTS:
            root = _load_cert_der(root_name)
            if root and der.cert_info(root).subject == info.issuer:
                chain.append(root)
                break
        return chain
    raise PackageError("Apple 签发的证书链不在已知 CA 列表里，已停止签名")


@dataclass
class SignResult:
    signed_path: Path
    size: int
    main_id: str
    ids: dict[str, str]
    expires: int


def _icon_file_bases(info: dict) -> list[str]:
    """Info.plist CFBundleIcons（含 ~ipad）声明的图标文件基名。"""
    bases: list[str] = []
    for key in ("CFBundleIcons", "CFBundleIcons~ipad"):
        icons = info.get(key)
        primary = icons.get("CFBundlePrimaryIcon") if isinstance(icons, dict) else None
        files = primary.get("CFBundleIconFiles") if isinstance(primary, dict) else None
        if not isinstance(files, list):
            continue
        for base in files:
            if not isinstance(base, str) or not base.strip():
                continue
            base = base.strip()
            if base.lower().endswith(".png"):
                base = base[:-4]
            if "/" in base or base in bases:
                continue
            bases.append(base)
    return bases


def _apply_icon(ipa, main_dir: str, info: dict, icon_png: bytes) -> dict:
    """把自定义图标写进主 App，返回可能改过的 Info.plist。

    有 CFBundleIcons 声明：替换声明基名对应的现有图标文件
    （.png/@2x/@3x），声明了但包里没有松散文件（图标在
    Assets.car 里）时补写 <基名>@2x.png 并去掉 CFBundleIconName，
    让系统用松散文件。无声明：写 AppIcon60x60@2x.png 并补
    CFBundleIcons 声明。
    """
    bases = _icon_file_bases(info)
    if not bases:
        ipa.put(f"{main_dir}/AppIcon60x60@2x.png", icon_png)
        out = dict(info)
        icons = dict(out.get("CFBundleIcons") or {})
        primary = dict(icons.get("CFBundlePrimaryIcon") or {})
        primary.pop("CFBundleIconName", None)
        primary["CFBundleIconFiles"] = ["AppIcon60x60"]
        icons["CFBundlePrimaryIcon"] = primary
        out["CFBundleIcons"] = icons
        return out
    for base in bases:
        replaced = False
        for suffix in (".png", "@2x.png", "@3x.png"):
            path = f"{main_dir}/{base}{suffix}"
            if path in ipa.files:
                ipa.put(path, icon_png)
                replaced = True
        if not replaced:
            ipa.put(f"{main_dir}/{base}@2x.png", icon_png)
    # 松散文件已就位；去掉 asset catalog 图标名避免系统优先用旧图
    out = dict(info)
    for key in ("CFBundleIcons", "CFBundleIcons~ipad"):
        icons = out.get(key)
        if isinstance(icons, dict) and isinstance(
            icons.get("CFBundlePrimaryIcon"), dict
        ):
            icons = dict(icons)
            primary = dict(icons["CFBundlePrimaryIcon"])
            if primary.pop("CFBundleIconName", None) is not None:
                icons["CFBundlePrimaryIcon"] = primary
                out[key] = icons
    return out


def sign_ipa(
    package: PackageInfo,
    *,
    team_id: str,
    cert_der: bytes,
    cert_key: object,
    profiles: dict[str, tuple[bytes, ProfileInfo]],
    out_path: Path,
    progress=None,
    seal: bool = True,
    main_id_override: str = "",
    app_name: str = "",
    memory_limit: str = "auto",
    icon_png: bytes | None = None,
) -> SignResult:
    """签名 IPA。Seal 按固定身份；任意应用原 ID+TeamID 或自定义 ID。

    `profiles` 只含主 App 一份：全部扩展共享主 profile
    （application-identifier 指向主 App），不占 App ID 名额。

    app_name/icon_png/memory_limit 是安装抽屉的自定义选项，只作用于
    主 App；Seal 官方包拒绝三者（改名/图标/内存能力会影响
    Seal 自身续签识别，见 orchestration 的开跑前校验，这里兜底）。
    """
    from .vendor.baristore import der
    from .vendor.baristore.sign import bundle as bundle_mod
    from .vendor.baristore.sign import codesign

    try:
        custom_name = clean_app_name(app_name) if app_name else ""
        memory_mode = clean_memory_limit(memory_limit)
        custom_icon = validate_icon_png(icon_png) if icon_png else None
    except ValueError as exc:
        raise PackageError(str(exc)) from exc
    if seal and (custom_name or custom_icon or memory_mode != "auto"):
        raise PackageError(
            "Seal 官方包不能改名、换图标或改内存限制："
            "会影响 Seal 自身续签，已停止签名。"
        )
    ids = mapped_ids(
        package, team_id, seal=seal, main_id_override=main_id_override
    )
    if package.main.dir not in profiles:
        raise PackageError("缺少主应用描述文件，已停止签名")
    main_profile, main_profile_info = profiles[package.main.dir]

    ipa = bundle_mod.Ipa(str(package.path))
    bundles = {b.dir: b for b in ipa.bundles() if b.kind != bundle_mod.FRAMEWORK}
    for info in package.bundles:
        bundle = bundles.get(info.dir)
        if bundle is None:
            raise PackageError(f"安装包里找不到 {info.name}，已停止签名")
        is_main = info.dir == package.main.dir
        profile_groups = (
            profiles.get(info.dir, (main_profile, main_profile_info))[1]
            .entitlements.get(APP_GROUPS_ENTITLEMENT))
        rewritten = rewrite_info(
            bundle.info,
            original_id=info.original_id,
            mapped_id=ids[info.dir],
            is_main=is_main,
            seal=seal,
            app_name=custom_name if is_main else "",
            app_groups=(list(profile_groups)
                        if isinstance(profile_groups, list) else None),
        )
        if is_main and custom_icon:
            rewritten = _apply_icon(
                ipa, info.dir, rewritten, custom_icon
            )
        ipa.write_info(info.dir, rewritten)
        bundle.info = rewritten

    plan_bundles: dict[str, object] = {}
    expires = main_profile_info.expires
    for info in package.bundles:
        if info.dir in profiles:
            profile, profile_info = profiles[info.dir]
            app_id_identifier = profile_info.app_id_identifier
            expires = min(expires, profile_info.expires)
        else:
            profile, profile_info = main_profile, main_profile_info
            app_id_identifier = ids[package.main.dir]
        entitlements = bundle_entitlements(
            info,
            team_id=team_id,
            app_id_identifier=app_id_identifier,
            profile_entitlements=profile_info.entitlements,
            seal=seal,
            is_main=info.dir == package.main.dir,
            memory_limit=memory_mode,
            shared=info.dir not in profiles,
        )
        plan_bundles[info.dir] = bundle_mod.Signing(ids[info.dir], profile, entitlements)

    leaf = der.cert_info(cert_der)
    # 私钥必须与证书本体配对：对不上签出来的包装不上/打不开，
    # 也说明写入的不是正在使用的那张，直接停。
    from .vendor.baristore import crypto
    from .vendor.baristore.apple import portal as portal_mod

    try:
        paired = portal_mod.spki_matches(
            leaf.spki, crypto.rsa_public_pkcs1(cert_key))
    except Exception:
        paired = False
    if not paired:
        raise PackageError(
            "本机私钥与签名证书对不上，已停止签名："
            "请导入正在使用的证书 p12 后重试。")
    common_name = der.name_value(leaf.subject, "2.5.4.3") or ""
    identity = codesign.Identity(
        cert_der, certificate_chain(cert_der), cert_key, team_id, common_name
    )
    plan = bundle_mod.Plan(identity, plan_bundles, {}, [])
    out_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os_chmod_dir(out_path.parent)
        packing = bundle_mod.sign(
            ipa,
            plan,
            str(out_path),
            (lambda done, total: progress(done, total)) if progress else (lambda d, t: None),
        )
        size = ipa.write(packing)
    except PackageError:
        raise
    except Exception as exc:
        raise PackageError(f"签名失败：{exc}") from exc
    return SignResult(
        signed_path=out_path,
        size=size,
        main_id=ids[package.main.dir],
        ids=ids,
        expires=expires,
    )


def os_chmod_dir(path: Path) -> None:
    import os

    try:
        os.chmod(path, 0o700)
    except OSError:
        pass


def sign_seal_ipa(package: PackageInfo, **kwargs) -> SignResult:
    """兼容入口：按 Seal 固定身份签名。"""
    kwargs["seal"] = True
    return sign_ipa(package, **kwargs)

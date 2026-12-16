"""Seal IPA 检查、Info.plist 改写、描述文件校验与签名计划。

身份与改写规则按 BOOTSTRAP.md「安装器签名时必须对齐的细节」：
主 App `com.mjorb.seal.<TeamID>`，扩展在其下，扩展默认共享主描述文件；
ALTBundleID / ALTDevicePairingString / URL scheme / UTI 标记齐全；
entitlements 只保留 Seal 本体需要的三项加扩展真正请求且 profile
授权的能力，无 App Group、无 keychain-access-groups。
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
    independent_extensions,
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
    扩展同步挂到该 ID 之下。Seal 同样可改，交接跟随实际身份。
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
    """不能共享主描述文件的扩展 dir 集合（与原生 Seal 策略一致）。"""
    by_id = independent_extensions(
        set(package.main.entitlements.keys()),
        {ext.original_id: set(ext.entitlements.keys()) for ext in package.extensions},
    )
    return {ext.dir for ext in package.extensions if ext.original_id in by_id}


def rewrite_info(
    info: dict, *, original_id: str, mapped_id: str, is_main: bool,
    seal: bool = True,
) -> dict:
    """按原生 Seal 签名规则改写一份 Info.plist（不改 CFBundleIdentifier，
    那由签名计划的 Signing.new_id 负责；版本字段不改写）。"""
    out = dict(info)
    out["ALTBundleID"] = original_id
    out["ALTDevicePairingString"] = PAIRING_PLACEHOLDER
    out.pop("DTXcode", None)
    out.pop("DTXcodeBuild", None)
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


def bundle_entitlements(
    bundle: BundleInfo,
    *,
    team_id: str,
    app_id_identifier: str,
    profile_entitlements: dict,
    seal: bool = True,
) -> dict:
    """签名 entitlements：三项基础 + 扩展真正请求且 profile 授权的能力。

    不写 App Group / keychain-access-groups（Seal 本体没有）。
    请求了 profile 没授权的能力时 fail-closed，不静默丢弃。
    """
    result = {
        "application-identifier": f"{team_id}.{app_id_identifier}",
        "com.apple.developer.team-identifier": team_id,
        "get-task-allow": bool(profile_entitlements.get("get-task-allow", True)),
    }
    requested = set(bundle.entitlements.keys()) - _TOPOLOGY_IGNORED
    for key in sorted(requested):
        if key not in profile_entitlements:
            if seal:
                raise PackageError(
                    f"{bundle.name} 请求了描述文件未授权的能力 {key}，已停止签名"
                )
            # 任意应用：免费账号给不了的能力只能去掉，否则装不上；
            # 对应功能在该应用里不可用，其余照常。
            continue
        result[key] = profile_entitlements[key]
    if not seal:
        # 描述文件实际授权的 App Group 带上（门户已注册时才有）。
        groups = profile_entitlements.get("com.apple.security.application-groups")
        if isinstance(groups, list) and groups:
            result["com.apple.security.application-groups"] = groups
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
) -> SignResult:
    """签名 IPA。Seal 按固定身份；任意应用原 ID+TeamID 或自定义 ID。

    `profiles` 以 bundle dir 为键：主 App 必有；独立扩展各有自己的；
    共享扩展不在其中，复用主 profile（application-identifier 指向主 App）。
    """
    from .vendor.baristore import der
    from .vendor.baristore.sign import bundle as bundle_mod
    from .vendor.baristore.sign import codesign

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
        rewritten = rewrite_info(
            bundle.info,
            original_id=info.original_id,
            mapped_id=ids[info.dir],
            is_main=info.dir == package.main.dir,
            seal=seal,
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
        )
        plan_bundles[info.dir] = bundle_mod.Signing(ids[info.dir], profile, entitlements)

    leaf = der.cert_info(cert_der)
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

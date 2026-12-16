"""Seal 签名身份规则，与原生 Seal 的 BundleIDPolicy 对齐。

原始 Bundle ID 是 com.mjorb.seal，正式签名身份追加 TeamID：
com.mjorb.seal.<TeamID>。安装器必须固定用这个身份，否则原生 Seal
自续签时可能变成另一个 App，数据接不上。
"""

from __future__ import annotations

import re

CANONICAL_BUNDLE_ID = "com.mjorb.seal"
_TEAM_RE = re.compile(r"^[A-Za-z0-9]{6,12}$")

# 参与描述文件拓扑判断时忽略的能力：它们由签名流程本身生成，
# 不代表扩展需要独立描述文件。与原生 Seal 的
# AppExtensionProfileStrategy.profileTopologyEntitlements 一致。
_TOPOLOGY_IGNORED = {
    "application-identifier",
    "com.apple.developer.team-identifier",
    "keychain-access-groups",
    "get-task-allow",
}


def seal_bundle_id(team_id: str) -> str:
    team = team_id.strip()
    if not _TEAM_RE.match(team):
        raise ValueError(f"TeamID 格式无效：{team_id!r}")
    return f"{CANONICAL_BUNDLE_ID}.{team}"


def extension_bundle_id(original: str, mapped_main: str) -> str:
    """把扩展 Bundle ID 映射到已映射的主 Bundle ID 之下。"""
    original_lower = original.lower()
    canonical_lower = CANONICAL_BUNDLE_ID.lower()
    if original_lower == mapped_main.lower() or original_lower.startswith(
        mapped_main.lower() + "."
    ):
        return original
    if original_lower.startswith(canonical_lower + "."):
        suffix = original[len(CANONICAL_BUNDLE_ID):]
        return mapped_main + suffix
    return original


def independent_extensions(
    main_entitlements: set[str] | None,
    extension_entitlements: dict[str, set[str] | None],
) -> set[str]:
    """返回不能安全共用主描述文件的扩展 Bundle ID 集合。

    规则与原生 Seal 一致：扩展能力读不出来（None）保守走独立；
    扩展请求了主 App 未声明的能力走独立；其余共享主描述文件，
    少耗 App ID 名额。
    """
    main = (main_entitlements or set()) - _TOPOLOGY_IGNORED
    result: set[str] = set()
    for bundle_id, entitlements in extension_entitlements.items():
        if entitlements is None:
            result.add(bundle_id)
            continue
        extra = (entitlements - _TOPOLOGY_IGNORED) - main
        if extra:
            result.add(bundle_id)
    return result


_BUNDLE_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$")


def validate_bundle_id(value: object) -> str:
    """校验用户自定义 Bundle ID，返回规范值；不合法抛 ValueError。

    反向域名：至少两段，每段字母/数字/连字符，段首尾不能是连字符，
    不许空段（连续点/首尾点）、通配符、空格与下划线。
    """
    if not isinstance(value, str):
        raise ValueError("Bundle ID 格式不对：要用反向域名，如 com.example.app。")
    text = value.strip()
    labels = text.split(".")
    if (
        not text
        or len(text) > 255
        or len(labels) < 2
        or any(not _BUNDLE_LABEL_RE.match(label) for label in labels)
    ):
        raise ValueError("Bundle ID 格式不对：要用反向域名，如 com.example.app。")
    return text


def mapped_bundle_id(original_id: str, team_id: str) -> str:
    """任意应用的签名身份：原 Bundle ID + TeamID 后缀（与 Seal 同规则）。"""
    team = team_id.strip()
    if not _TEAM_RE.match(team):
        raise ValueError(f"TeamID 格式无效：{team_id!r}")
    original = original_id.strip()
    if not original or original.lower().endswith("." + team.lower()):
        return original
    return f"{original}.{team}"


def mapped_extension_id(original: str, original_main: str, mapped_main: str) -> str:
    """扩展映射到已映射主 ID 之下；不在主 ID 之下的扩展保持原样加后缀。"""
    if original.lower().startswith(original_main.lower() + "."):
        return mapped_main + original[len(original_main):]
    if original.lower() == mapped_main.lower() or original.lower().startswith(
        mapped_main.lower() + "."
    ):
        return original
    return original


def custom_extension_id(original: str, original_main: str, custom_main: str) -> str:
    """自定义主 ID 时扩展一律挂到自定义 ID 之下。

    在原主 ID 之下的扩展保留原后缀；不在之下的用扩展末段作后缀，
    保证扩展 ID 以主 ID 为前缀（否则 installd 拒绝）。
    """
    if original.lower().startswith(original_main.lower() + "."):
        return custom_main + original[len(original_main):]
    if original.lower() == custom_main.lower() or original.lower().startswith(
        custom_main.lower() + "."
    ):
        return original
    return custom_main + "." + original.rsplit(".", 1)[-1]

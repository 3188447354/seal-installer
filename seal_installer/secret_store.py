"""秘密保管：把 vendor 核心的明文状态文件拦截进加密保险库。

vendor 核心（BariStore 抽取）默认把配对记录、Apple 会话、签名私钥、
anisette 身份以明文 plist/DER 写进状态目录。编排层在调用核心期间
安装守卫：

- vendor 的状态目录指向安装器状态目录；
- `state.write_private` 写敏感文件名时改存保险库，不落明文文件；
- 调用前把历史遗留的明文秘密文件迁入保险库并删除；
- 调用后断言状态目录里没有明文秘密文件，fail-closed。

直接读文件的 vendor 路径（配对 load_record、账号 load、签名私钥
load_key、anisette 身份读取）编排层一律不调用，改从保险库取内存对象。
"""

from __future__ import annotations

import base64
import json
import os
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

# 保险库条目名
PAIRING_RECORD = "pairing-record"
APPLE_SESSION = "apple-session"
# 登录过的 Apple ID 密码（加密保险库）：会话失效/重进安装器续签时
# 自动重新登录，不再让用户输密码；删账号时一并删除。
APPLE_PASSWORD = "apple-password"
ANISETTE_ROUTE = "anisette-route"
# Apple URL bag 缓存 {urls, saved_at}：端点本身不是秘密，但和
# 会话同住保险库，省得再开一条明文状态文件路径。
APPLE_URL_BAG = "apple-url-bag"
# 描述文件缓存 {key: {email,bundle_id,team_id,cert_serial,
# profile(b64),expires,saved_at}}：大响应被网络掐断时兜底，
# 不是秘密但含设备 UDID，与会话同住保险库不落明文。
PROVISIONING_PROFILES = "provisioning-profiles"
SIGNING_KEY = "signing-key"
INSTALLER_RECORD = "installer-record"
PENDING_BOOTSTRAP = "pending-bootstrap"
ANISETTE_IDENTITY_PREFIX = "anisette-identity:"
# Seal 同款稳定设备标识：跨官方服务器不变，ADI 按声明身份分别存。
ANISETTE_IDENTIFIER = "anisette-identifier"

# vendor 明文秘密文件名 -> 保险库条目名（anisette 身份按文件名区分）
_PLAIN_FILES = {
    "pairing.plist": PAIRING_RECORD,
    "account.plist": APPLE_SESSION + "-legacy-plist",
    "signing-key.der": SIGNING_KEY,
}


def vault_entry_for_filename(name: str) -> str | None:
    """敏感文件名对应的保险库条目；非敏感返回 None。"""
    if name in _PLAIN_FILES:
        return _PLAIN_FILES[name]
    if name.startswith("anisette-") and name.endswith(".plist"):
        return ANISETTE_IDENTITY_PREFIX + name
    return None


def is_secret_filename(name: str) -> bool:
    return vault_entry_for_filename(name) is not None


class SecretStoreError(Exception):
    pass


def _secure_delete(path: Path) -> None:
    try:
        size = path.stat().st_size
        with path.open("r+b") as handle:
            handle.write(b"\0" * size)
            handle.flush()
            os.fsync(handle.fileno())
    except OSError:
        pass
    try:
        path.unlink()
    except OSError:
        pass


def migrate_plaintext_secrets(state_dir: Path, vault: Any) -> list[str]:
    """把状态目录里遗留的明文秘密迁入保险库并删除，返回迁移的条目名。"""
    migrated: list[str] = []
    if not state_dir.is_dir():
        return migrated
    for child in sorted(state_dir.iterdir()):
        if not child.is_file():
            continue
        entry = vault_entry_for_filename(child.name)
        if entry is None:
            continue
        data = child.read_bytes()
        if data and vault.get(entry) is None:
            vault.set(entry, data)
            migrated.append(entry)
        _secure_delete(child)
    return migrated


def assert_no_plaintext_secrets(state_dir: Path) -> None:
    if not state_dir.is_dir():
        return
    leftovers = [
        child.name
        for child in state_dir.iterdir()
        if child.is_file() and is_secret_filename(child.name)
    ]
    if leftovers:
        raise SecretStoreError(
            "状态目录出现明文秘密文件，已拒绝继续：" + "、".join(sorted(leftovers))
        )


_GUARD_LOCK = threading.Lock()


@contextmanager
def vendor_state_guard(
    state_dir: Path, vault: Any, signing_key_entry: str | None = None
) -> Iterator[None]:
    """调用 vendor 核心期间的守卫：状态目录对齐 + 敏感写拦截进保险库。"""
    from .vendor.baristore import state as vendor_state

    state_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(state_dir, 0o700)
    except OSError:
        pass
    migrate_plaintext_secrets(state_dir, vault)

    with _GUARD_LOCK:
        original_home = vendor_state.home
        original_write = vendor_state.write_private

        def guarded_home() -> str:
            return str(state_dir)

        def guarded_write(target: str, data: Any) -> None:
            entry = vault_entry_for_filename(os.path.basename(str(target)))
            if entry == SIGNING_KEY and signing_key_entry:
                # 多账号：vendor 写签名私钥时落当前账号条目，不串账号。
                entry = signing_key_entry
            if entry is not None:
                raw = data if isinstance(data, (bytes, bytearray)) else str(data).encode()
                vault.set(entry, bytes(raw))
                return
            original_write(target, data)

        vendor_state.home = guarded_home  # type: ignore[assignment]
        vendor_state.write_private = guarded_write  # type: ignore[assignment]
        try:
            yield
        finally:
            vendor_state.home = original_home  # type: ignore[assignment]
            vendor_state.write_private = original_write  # type: ignore[assignment]
    assert_no_plaintext_secrets(state_dir)


# --- 保险库 JSON 辅助（会话/记录等结构化秘密） ---


def vault_get_json(vault: Any, name: str) -> dict | None:
    raw = vault.get(name)
    if raw is None:
        return None
    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    return data if isinstance(data, dict) else None


def vault_set_json(vault: Any, name: str, data: dict) -> None:
    vault.set(name, json.dumps(data, ensure_ascii=False, sort_keys=True).encode("utf-8"))


def b64encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64decode(text: Any) -> bytes:
    if not isinstance(text, str) or not text:
        return b""
    try:
        return base64.b64decode(text.encode("ascii"), validate=True)
    except ValueError:
        return b""


def reset_login_environment(vault: Any,
                            state_dir: Path | None = None) -> list[str]:
    """重置登录环境：清 ADI/设备身份标识/身份戳/路由/URL bag 缓存。

    只清登录环境条目：anisette 身份（ADI+keychain 标识）、稳定
    设备标识、各账号登录路线（身份戳 adv/claim）、URL bag 缓存。
    不删账号记录、登录会话、证书/私钥、配对、已安装记录。
    路线没了恢复登录走不通，下次密码登录全新 provision。
    返回实际清掉的条目名。
    """
    cleared = []
    # 状态目录遗留明文身份文件也要删：下次 vendor_state_guard
    # 会把它们迁回保险库，重置就白清了。
    if state_dir is not None and Path(state_dir).is_dir():
        for child in Path(state_dir).iterdir():
            if child.is_file() and (
                    (child.name.startswith("anisette-")
                     and child.name.endswith(".plist"))
                    or child.name == "anisette-server"):
                _secure_delete(child)
                cleared.append("file:" + child.name)
    for name in list(vault.names()):
        if (name in (ANISETTE_IDENTIFIER, ANISETTE_ROUTE, APPLE_URL_BAG)
                or name.startswith(ANISETTE_IDENTITY_PREFIX)
                or name.startswith(ANISETTE_ROUTE + ":")):
            if vault.delete(name):
                cleared.append(name)
    return cleared

"""p12 私钥证书导入导出（与桌面 Seal 共用一张证书）。

根因：免费 Team 同时最多 2 张开发证书。安装器与桌面 Seal 各自
生成私钥、各自向 Apple 建证，就会占满名额；之后任一侧再建证
只能撤销另一侧的，被撤销证书签的 App 立刻打不开——这就是
「抢证书」。Apple 门户只给证书本体、不给私钥，所以复用已有
证书的前提是拿到它的私钥：只能靠 p12 在两边互导，让两边用
同一张证书（同一私钥）签名，只占一个名额，互不撤销。

本模块只做本地真事：导出本机证书+私钥为带口令 p12、导入
p12 并校验私钥与证书配对/未过期。导入前是否属于该账号由
编排层向门户核对（证书必须在该 Team 列表里），核对不过
不落保险库，不冒充共用成功。
"""

from __future__ import annotations

import time
from typing import Any

from . import accounts as accounts_mod

MAX_P12_BYTES = 256 * 1024


class CertShareError(ValueError):
    pass


def serial_from_der(cert_der: bytes) -> str:
    """证书本体 → 序列号十六进制（大写、剥前导零，与门户口径一致）。"""
    from .vendor.baristore import der

    info = der.cert_info(cert_der)
    tlv, _rest = der.read(info.serial)
    serial = tlv.content.hex().upper().lstrip("0")
    return serial or "0"


def cert_meta(cert_der: bytes) -> tuple[str, str, int]:
    """(序列号, CN 名字, 到期 epoch)；解析失败抛 CertShareError。"""
    from .vendor.baristore import der

    try:
        info = der.cert_info(cert_der)
    except Exception as exc:
        raise CertShareError("这不是一张可读的证书。") from exc
    name = der.name_value(info.subject, "2.5.4.3") or ""
    return serial_from_der(cert_der), name, int(info.not_after or 0)


def _check_pair(cert_der: bytes, key: Any) -> tuple[str, str, int]:
    from .vendor.baristore import crypto, der
    from .vendor.baristore.apple import portal as portal_mod

    serial, name, expires = cert_meta(cert_der)
    try:
        info = der.cert_info(cert_der)
        matched = portal_mod.spki_matches(
            info.spki, crypto.rsa_public_pkcs1(key))
    except Exception as exc:
        raise CertShareError("证书私钥不可读。") from exc
    if not matched:
        raise CertShareError("p12 里的私钥与证书对不上，已取消。")
    if expires and expires < time.time():
        raise CertShareError("这张证书已过期，导入了也不能签名。")
    return serial, name, expires


def export_p12(vault: Any, email: str, password: str) -> bytes:
    """本机证书+私钥 → 带口令 p12（导出到文件 App）。

    本机只有私钥、还没拿到证书本体时如实报错：先在安装器里
    签名/续签一次，证书本体才会存进保险库。
    """
    email = accounts_mod.normalize_email(email)
    if not email:
        raise CertShareError("没有选中的 Apple ID。")
    if not password:
        raise CertShareError("请给导出的 p12 设置口令，导入时要输同一个。")
    cert_der = vault.get(accounts_mod.cert_entry(email))
    raw_key = vault.get(accounts_mod.key_entry(email))
    if not cert_der or not raw_key:
        raise CertShareError(
            "本机还没有可导出的证书：先用这个账号在安装器里签名或续签一次，"
            "再回来导出。")
    from .vendor.baristore import crypto
    from .vendor.baristore.sign import p12 as p12_mod

    try:
        key = crypto.rsa_from_der(bytes(raw_key))
    except Exception as exc:
        raise CertShareError("本机签名私钥不可读，无法导出。") from exc
    serial, _name, _expires = _check_pair(bytes(cert_der), key)
    # 登记里正在使用的序列号与本机存的本体不一致时不导：
    # 导出去的是另一张，Seal 导入后私钥已保存却不是使用中
    # 那张。先签名/续签一次让整套落库对齐，再导出。
    account = accounts_mod.AccountRegistry(vault).get(email) or {}
    recorded = str(account.get("cert_serial") or "").strip() \
        .upper().lstrip("0")
    if recorded and recorded != serial.upper().lstrip("0"):
        raise CertShareError(
            "本机存的证书与正在使用的证书不一致，已取消导出："
            "先用这个账号签名或续签一次，再回来导出。")
    return p12_mod.pkcs12(bytes(cert_der), key, password, "Seal")


def open_import_p12(data: bytes, password: str) -> tuple[bytes, Any, str, str, int]:
    """打开待导入 p12 并校验配对/未过期。

    返回 (证书 DER, 私钥对象, 序列号, 名字, 到期)。只校验文件
    本身；是否属于该 Apple ID 由调用方查门户确认后再落库。
    """
    if not data:
        raise CertShareError("p12 文件是空的。")
    if len(data) > MAX_P12_BYTES:
        raise CertShareError("p12 文件超过 256 KB，不像证书文件。")
    from .vendor.baristore.sign import p12 as p12_mod

    try:
        cert_der, key = p12_mod.open_p12(bytes(data), password or "")
    except Exception as exc:
        message = str(exc)
        if "password" in message.lower():
            raise CertShareError("p12 口令不对，请输导出时设置的口令。") from exc
        raise CertShareError("这不是可读的 p12 证书文件。") from exc
    serial, name, expires = _check_pair(cert_der, key)
    return cert_der, key, serial, name, expires


def adopt_imported(vault: Any, email: str, cert_der: bytes, key: Any,
                   serial: str, name: str, expires: int) -> None:
    """门户核对通过后落库：私钥+证书本体+登记一起换成共用证书。

    旧私钥直接被替换——之后安装器与桌面 Seal 用同一张证书，
    不再各建一张。调用方必须先完成门户核对。
    """
    from .vendor.baristore import crypto

    email = accounts_mod.normalize_email(email)
    # 落库前再验一遍：私钥配对 + 声称序列号与本体一致，
    # 任一对不上不写，原证书/私钥原样保留。
    real_serial, real_name, real_expires = _check_pair(
        bytes(cert_der), key)
    if str(serial or "").strip().upper().lstrip("0") \
            != real_serial.upper().lstrip("0"):
        raise CertShareError(
            "p12 证书序列号与证书本体不一致，已取消导入。")
    serial, name, expires = real_serial, real_name, real_expires
    vault.set(accounts_mod.key_entry(email), crypto.rsa_to_der(key))
    vault.set(accounts_mod.cert_entry(email), bytes(cert_der))
    registry = accounts_mod.AccountRegistry(vault)
    registry.update_meta(
        email, cert_serial=serial, cert_name=name, cert_expires=expires)

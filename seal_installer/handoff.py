"""Seal 交接包：安装器 → Seal 的加密一次性交接。

协议（Seal 侧已接入，按规格原样）：
- 包文件按 Codex 的 Seal 读取做法先写到
  Seal Documents/Inbox/seal-handoff-<uuid>.json（VendDocuments
  /Inbox、VendContainer /Documents/Inbox），两条通道都失败才回退
  Documents/InstallerHandoff/seal-handoff-<uuid>.json，任一成功
  即成功。信封 {v:1, id, created, expires=created+600,
  alg:"AES-256-GCM",
  nonce, ciphertext, certSerial}，nonce/ciphertext 为标准 base64。
- 明文 payload {email, teamID, session, certificate:{serial, p12,
  profiles}, pairing}，p12/profiles/pairing 为标准 base64，
  pairing 可为空串；session 为 _account_to_json 字段
  （email/adsid/idms_token/session_key/c/first_name/last_name/
  xcode_token/xcode_expiry_ms，session_key/c 为 base64 字符串），
  无会话时也给至少带 email 的对象（Seal 必填校验）。
- AAD = id 的 UTF-8 字节；ciphertext = 密文||16 字节 tag。
- 一次性 32 字节密钥只出现在打开 Seal 的按钮链接里
  （seal://installer-handoff?id=<uuid>&key=<base64url>），
  不落盘、不进包、不进日志。Apple ID 密码绝不进包。
"""

from __future__ import annotations

import base64
import json
import os
import time
import uuid
from typing import Any

HANDOFF_TTL_SECONDS = 600
_ALG = "AES-256-GCM"


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def clean_session(session: Any, email: str = "") -> dict:
    """会话原样打包，但任何密码字段一律剔除（防御性）。

    会话本就没有密码（只有 adsid/idms_token/session_key/c/
    xcode_token 等）；这里再兜一层，键名带 password/passwd
    的不进包。Seal 校验 session 必须是对象，无会话时也给
    至少带 email 的对象，不能省略。
    """
    cleaned = {}
    if isinstance(session, dict):
        for key, value in session.items():
            name = str(key)
            lowered = name.lower()
            if "password" in lowered or "passwd" in lowered:
                continue
            cleaned[name] = value
    if email and not cleaned.get("email"):
        cleaned["email"] = str(email)
    return cleaned


def build_payload(*, email: str, team_id: str, session: Any,
                  cert_serial: str, p12: bytes,
                  profiles: list[bytes],
                  pairing: bytes | None) -> dict:
    return {
        "email": str(email or ""),
        "teamID": str(team_id or ""),
        "session": clean_session(session, email),
        "certificate": {
            "serial": str(cert_serial or ""),
            "p12": _b64(bytes(p12)),
            "profiles": [_b64(bytes(p)) for p in profiles if p],
        },
        "pairing": _b64(bytes(pairing)) if pairing else "",
    }


def build_handoff_package(payload: dict, cert_serial: str, *,
                          now: int | None = None,
                          key: bytes | None = None,
                          nonce: bytes | None = None,
                          package_id: str | None = None,
                          ) -> tuple[dict, str, str]:
    """加密打包，返回 (信封 dict, 文件名, 打开 Seal 的链接)。

    密钥默认随机生成，只进链接；调用方不得把链接写进文件/日志。
    key/nonce/package_id/now 仅供测试注入。
    """
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    package_id = package_id or str(uuid.uuid4())
    created = int(time.time()) if now is None else int(now)
    key = os.urandom(32) if key is None else bytes(key)
    nonce = os.urandom(12) if nonce is None else bytes(nonce)
    if len(key) != 32:
        raise ValueError("交接密钥必须是 32 字节")
    if len(nonce) != 12:
        raise ValueError("交接 nonce 必须是 12 字节")
    plaintext = json.dumps(
        payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
    ciphertext = AESGCM(key).encrypt(
        nonce, plaintext, package_id.encode("utf-8"))
    envelope = {
        "v": 1,
        "id": package_id,
        "created": created,
        "expires": created + HANDOFF_TTL_SECONDS,
        "alg": _ALG,
        "nonce": _b64(nonce),
        "ciphertext": _b64(ciphertext),
        "certSerial": str(cert_serial or ""),
    }
    filename = "seal-handoff-%s.json" % package_id
    link = "seal://installer-handoff?id=%s&key=%s" % (
        package_id, _b64url(key))
    return envelope, filename, link

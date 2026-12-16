"""签名发布清单校验：安装器与 Seal IPA 只认 Seal 发布密钥签名的内容。

信封格式：
{
  "manifest": { ... 清单本体，含 sequence / expires_at ... },
  "key_id": "seal-release-1",
  "signature": "<base64 Ed25519 签名，签 canonical JSON 字节>"
}

镜像只是不可信传输通道；签名、序号防回滚和失效时间都通过，
清单才可信。
"""

from __future__ import annotations

import base64
import json
from datetime import datetime, timezone


class ReleaseError(Exception):
    pass


def canonical_json(data: dict) -> bytes:
    return json.dumps(
        data, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def verify_signed_manifest(
    text: str,
    public_key_bytes: bytes,
    min_sequence: int = 0,
    now: datetime | None = None,
) -> dict:
    try:
        envelope = json.loads(text)
    except ValueError as exc:
        raise ReleaseError("清单信封不是合法 JSON") from exc
    manifest = envelope.get("manifest")
    signature_b64 = envelope.get("signature")
    if not isinstance(manifest, dict) or not isinstance(signature_b64, str):
        raise ReleaseError("清单信封缺少 manifest 或 signature")
    try:
        signature = base64.b64decode(signature_b64.encode("ascii"), validate=True)
    except ValueError as exc:
        raise ReleaseError("清单签名不是合法 base64") from exc

    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    try:
        Ed25519PublicKey.from_public_bytes(public_key_bytes).verify(
            signature, canonical_json(manifest)
        )
    except InvalidSignature as exc:
        raise ReleaseError("清单签名校验失败，拒绝使用") from exc

    sequence = manifest.get("sequence")
    if not isinstance(sequence, int) or sequence < min_sequence:
        raise ReleaseError("清单序号回滚，拒绝使用")
    expires_at = manifest.get("expires_at")
    if expires_at:
        try:
            expiry = datetime.fromisoformat(str(expires_at).replace("Z", "+00:00"))
        except ValueError as exc:
            raise ReleaseError("清单 expires_at 格式无效") from exc
        if expiry.tzinfo is None:
            expiry = expiry.replace(tzinfo=timezone.utc)
        if (now or datetime.now(timezone.utc)) > expiry:
            raise ReleaseError("清单已过期，拒绝使用")
    return manifest

"""可选记住保险库口令：默认关，开启存本机，关闭清除。

风险说明（页面开关旁原文）：口令存在本机 a-Shell 容器里，
同一容器里的其他脚本也能读到；关掉开关立即清除。
文件 0600，口令用本机随机密钥 AES-GCM 加密存放，
不以明文落盘（防随手翻看，不防同容器脚本）。
"""

from __future__ import annotations

import base64
import json
import os
import secrets
from pathlib import Path

_FILE = "remember-passphrase.json"


def _path(state_dir: Path) -> Path:
    return Path(state_dir) / _FILE


def _write_private(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / (".tmp-" + secrets.token_hex(8))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def is_remembered(state_dir: Path) -> bool:
    return _path(state_dir).is_file()


def save(state_dir: Path, passphrase: str) -> None:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    key = secrets.token_bytes(32)
    nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(key).encrypt(
        nonce, passphrase.encode("utf-8"), b"seal-remember-passphrase")
    payload = {
        "version": 1,
        "key": base64.b64encode(key).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
    }
    _write_private(_path(state_dir),
                   json.dumps(payload).encode("utf-8"))


def load(state_dir: Path) -> str | None:
    path = _path(state_dir)
    if not path.is_file():
        return None
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        payload = json.loads(path.read_text(encoding="utf-8"))
        plain = AESGCM(base64.b64decode(payload["key"])).decrypt(
            base64.b64decode(payload["nonce"]),
            base64.b64decode(payload["ciphertext"]),
            b"seal-remember-passphrase",
        )
        return plain.decode("utf-8")
    except Exception:
        clear(state_dir)  # 坏文件不留着反复失败
        return None


def clear(state_dir: Path) -> None:
    try:
        _path(state_dir).unlink()
    except OSError:
        pass

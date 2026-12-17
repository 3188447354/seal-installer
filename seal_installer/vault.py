"""加密保险库：Apple 会话、签名私钥、配对私钥、anisette 身份的保管。

0600 防不住同一 a-Shell 容器内的其他脚本，所以敏感状态必须加密：
随机数据密钥用 AES-256-GCM 加密每条秘密（条目名作 AAD 绑定用途），
数据密钥再由用户口令经 PBKDF2-HMAC-SHA256 派生的密钥封装。
解锁只在内存中存在，lock() 后清除引用。
"""

from __future__ import annotations

import base64
import json
import os
import secrets
from pathlib import Path

PBKDF2_ITERATIONS = 600_000
_SALT_BYTES = 16
_KEY_BYTES = 32
_NONCE_BYTES = 12


class VaultError(Exception):
    pass


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


def _derive_key(passphrase: str, salt: bytes, iterations: int) -> bytes:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(), length=_KEY_BYTES, salt=salt, iterations=iterations
    )
    return kdf.derive(passphrase.encode("utf-8"))


def _aesgcm(key: bytes):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    return AESGCM(key)


def _atomic_write_private(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    tmp = path.parent / (".tmp-" + secrets.token_hex(8))
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(tmp, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


class Vault:
    def __init__(self, path: Path, data_key: bytes, envelope: dict,
                 passphrase: str | None = None):
        self.path = path
        self._data_key: bytes | None = data_key
        self._envelope = envelope
        # 仅内存：供「记住口令」开关开启时存本机；lock() 清除。
        self._passphrase = passphrase

    @property
    def passphrase(self) -> str | None:
        return self._passphrase if self._data_key is not None else None

    @classmethod
    def create(cls, path: Path, passphrase: str) -> "Vault":
        if path.exists():
            raise VaultError("保险库已存在，拒绝覆盖")
        if len(passphrase) < 1:
            raise VaultError("保险库口令至少 1 位")
        salt = secrets.token_bytes(_SALT_BYTES)
        wrap_key = _derive_key(passphrase, salt, PBKDF2_ITERATIONS)
        data_key = secrets.token_bytes(_KEY_BYTES)
        nonce = secrets.token_bytes(_NONCE_BYTES)
        wrapped = _aesgcm(wrap_key).encrypt(nonce, data_key, b"seal-vault-data-key")
        envelope = {
            "version": 1,
            "kdf": {
                "name": "pbkdf2-sha256",
                "iterations": PBKDF2_ITERATIONS,
                "salt": _b64(salt),
            },
            "wrapped_key": {"nonce": _b64(nonce), "ciphertext": _b64(wrapped)},
            "entries": {},
        }
        vault = cls(path, data_key, envelope, passphrase)
        vault._save()
        return vault

    @classmethod
    def unlock(cls, path: Path, passphrase: str) -> "Vault":
        try:
            envelope = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise VaultError("保险库文件不可读") from exc
        if envelope.get("version") != 1:
            raise VaultError("保险库版本不受支持")
        kdf = envelope.get("kdf") or {}
        if kdf.get("name") != "pbkdf2-sha256":
            raise VaultError("保险库 KDF 不受支持")
        iterations = int(kdf.get("iterations") or 0)
        if iterations < 100_000:
            raise VaultError("保险库 KDF 迭代次数过低，拒绝解锁")
        wrap_key = _derive_key(passphrase, _unb64(kdf["salt"]), iterations)
        wrapped = envelope["wrapped_key"]
        try:
            data_key = _aesgcm(wrap_key).decrypt(
                _unb64(wrapped["nonce"]),
                _unb64(wrapped["ciphertext"]),
                b"seal-vault-data-key",
            )
        except Exception as exc:
            raise VaultError("口令错误或保险库已损坏") from exc
        return cls(path, data_key, envelope, passphrase)

    def _require_unlocked(self) -> bytes:
        if self._data_key is None:
            raise VaultError("保险库已锁定")
        return self._data_key

    def _save(self) -> None:
        data = json.dumps(self._envelope, ensure_ascii=False, sort_keys=True).encode()
        _atomic_write_private(self.path, data)

    def set(self, name: str, value: bytes) -> None:
        key = self._require_unlocked()
        nonce = secrets.token_bytes(_NONCE_BYTES)
        ciphertext = _aesgcm(key).encrypt(nonce, value, name.encode("utf-8"))
        self._envelope["entries"][name] = {
            "nonce": _b64(nonce),
            "ciphertext": _b64(ciphertext),
        }
        self._save()

    def get(self, name: str) -> bytes | None:
        key = self._require_unlocked()
        entry = self._envelope["entries"].get(name)
        if entry is None:
            return None
        try:
            return _aesgcm(key).decrypt(
                _unb64(entry["nonce"]),
                _unb64(entry["ciphertext"]),
                name.encode("utf-8"),
            )
        except Exception as exc:
            raise VaultError(f"保险库条目损坏：{name}") from exc

    def delete(self, name: str) -> bool:
        self._require_unlocked()
        if name not in self._envelope["entries"]:
            return False
        del self._envelope["entries"][name]
        self._save()
        return True

    def names(self) -> list[str]:
        self._require_unlocked()
        return sorted(self._envelope["entries"])

    def lock(self) -> None:
        self._data_key = None
        self._passphrase = None

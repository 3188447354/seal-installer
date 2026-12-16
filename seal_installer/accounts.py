"""多 Apple ID 账号登记表：全部存加密保险库。

结构（保险库条目）：
- accounts-registry: JSON {version, current, accounts:[{email, team_id,
  team_name, cert_serial, added_at, last_login_at}]}
- apple-session:<email小写> / anisette-route:<email> / signing-key:<email>
  每账号独立会话、登录路线、证书私钥，切换不串。

旧版单账号条目（apple-session / anisette-route / signing-key）首次
读取时自动迁移成第一个账号并设为当前，登录态不丢；迁移后删旧条目。
只有私钥没有会话的旧数据先留着，第一个账号登录时认领。
"""

from __future__ import annotations

import time
from typing import Any

from . import secret_store

REGISTRY_ENTRY = "accounts-registry"


def normalize_email(email: Any) -> str:
    return str(email or "").strip().lower()


def session_entry(email: str) -> str:
    return secret_store.APPLE_SESSION + ":" + normalize_email(email)


def route_entry(email: str) -> str:
    return secret_store.ANISETTE_ROUTE + ":" + normalize_email(email)


def key_entry(email: str) -> str:
    return secret_store.SIGNING_KEY + ":" + normalize_email(email)


class AccountRegistry:
    def __init__(self, vault: Any):
        self.vault = vault
        self._data: dict | None = None

    # -- 载入 / 迁移 -----------------------------------------------------

    def _load(self) -> dict:
        if self._data is not None:
            return self._data
        data = secret_store.vault_get_json(self.vault, REGISTRY_ENTRY)
        if not data or not isinstance(data.get("accounts"), list):
            data = {"version": 1, "current": "", "accounts": []}
            self._migrate_legacy(data)
            self._data = data
            if data["accounts"]:
                self._save()
            return data
        data.setdefault("current", "")
        self._data = data
        return data

    def _migrate_legacy(self, data: dict) -> None:
        session = secret_store.vault_get_json(
            self.vault, secret_store.APPLE_SESSION
        )
        email = normalize_email((session or {}).get("email"))
        if not email:
            return
        record = secret_store.vault_get_json(
            self.vault, secret_store.INSTALLER_RECORD
        ) or {}
        secret_store.vault_set_json(self.vault, session_entry(email), session)
        route = secret_store.vault_get_json(
            self.vault, secret_store.ANISETTE_ROUTE
        )
        if route:
            secret_store.vault_set_json(self.vault, route_entry(email), route)
        raw_key = self.vault.get(secret_store.SIGNING_KEY)
        if raw_key:
            self.vault.set(key_entry(email), raw_key)
        now = int(time.time())
        data["accounts"] = [{
            "email": email,
            "team_id": str(record.get("team_id") or ""),
            "team_name": str(record.get("team_name") or ""),
            "cert_serial": str(record.get("cert_serial") or ""),
            "added_at": now,
            "last_login_at": now,
        }]
        data["current"] = email
        for legacy in (
            secret_store.APPLE_SESSION,
            secret_store.ANISETTE_ROUTE,
            secret_store.SIGNING_KEY,
        ):
            self.vault.delete(legacy)

    def _save(self) -> None:
        secret_store.vault_set_json(self.vault, REGISTRY_ENTRY, self._load())

    def reload(self) -> None:
        self._data = None

    # -- 查询 -------------------------------------------------------------

    def accounts(self) -> list[dict]:
        return [dict(a) for a in self._load()["accounts"] if a.get("email")]

    def get(self, email: str) -> dict | None:
        email = normalize_email(email)
        for account in self._load()["accounts"]:
            if normalize_email(account.get("email")) == email:
                return dict(account)
        return None

    def current_email(self) -> str:
        data = self._load()
        current = normalize_email(data.get("current"))
        if current and self.get(current):
            return current
        accounts = self.accounts()
        return normalize_email(accounts[0]["email"]) if accounts else ""

    def current(self) -> dict | None:
        email = self.current_email()
        return self.get(email) if email else None

    def has_session(self, email: str) -> bool:
        return self.vault.get(session_entry(email)) is not None

    def has_key(self, email: str) -> bool:
        return self.vault.get(key_entry(email)) is not None

    def public(self) -> list[dict]:
        """给页面的账号列表：只有邮箱和状态，不下发会话/私钥/序列号。"""
        current = self.current_email()
        result = []
        for account in self.accounts():
            email = normalize_email(account["email"])
            result.append({
                "email": email,
                "current": email == current,
                "logged_in": self.has_session(email),
                "key_ready": self.has_key(email),
                "cert_ready": bool(account.get("cert_serial"))
                or self.has_key(email),
                # 签名抽屉换账号时默认 Bundle ID 随 TeamID 更新要用
                "team_id": str(account.get("team_id") or ""),
                "team_name": str(account.get("team_name") or ""),
            })
        return result

    # -- 变更 -------------------------------------------------------------

    def upsert(self, email: str, **meta: Any) -> dict:
        email = normalize_email(email)
        data = self._load()
        now = int(time.time())
        for account in data["accounts"]:
            if normalize_email(account.get("email")) == email:
                for key, value in meta.items():
                    if value:
                        account[key] = value
                account["last_login_at"] = now
                self._save()
                return dict(account)
        account = {
            "email": email,
            "team_id": str(meta.get("team_id") or ""),
            "team_name": str(meta.get("team_name") or ""),
            "cert_serial": str(meta.get("cert_serial") or ""),
            "added_at": now,
            "last_login_at": now,
        }
        data["accounts"].append(account)
        if not data.get("current"):
            data["current"] = email
        self._adopt_legacy(email)
        self._save()
        return dict(account)

    def _adopt_legacy(self, email: str) -> None:
        """无会话旧数据（只有私钥/路线）由第一个新账号认领，不丢证书。"""
        raw_key = self.vault.get(secret_store.SIGNING_KEY)
        if raw_key and not self.has_key(email):
            self.vault.set(key_entry(email), raw_key)
            self.vault.delete(secret_store.SIGNING_KEY)
        route = secret_store.vault_get_json(
            self.vault, secret_store.ANISETTE_ROUTE
        )
        if route and self.vault.get(route_entry(email)) is None:
            secret_store.vault_set_json(self.vault, route_entry(email), route)
            self.vault.delete(secret_store.ANISETTE_ROUTE)

    def update_meta(self, email: str, **meta: Any) -> None:
        if self.get(email):
            self.upsert(email, **meta)

    def set_current(self, email: str) -> bool:
        email = normalize_email(email)
        if not self.get(email):
            return False
        self._load()["current"] = email
        self._save()
        return True

    def delete(self, email: str) -> bool:
        """删账号：会话+路线+证书私钥+登记一起删；当前账号删了顺延下一个。"""
        email = normalize_email(email)
        data = self._load()
        if not self.get(email):
            return False
        data["accounts"] = [
            a for a in data["accounts"]
            if normalize_email(a.get("email")) != email
        ]
        for entry in (session_entry(email), route_entry(email), key_entry(email)):
            self.vault.delete(entry)
        if normalize_email(data.get("current")) == email:
            data["current"] = (
                normalize_email(data["accounts"][0]["email"])
                if data["accounts"] else ""
            )
        self._save()
        return True

"""多 Apple ID 账号登记表：全部存加密保险库。

结构（保险库条目）：
- accounts-registry: JSON {version, current, accounts:[{email, team_id,
  team_name, cert_serial, cert_name, cert_expires, appid_used,
  appid_available, appid_max, appid_used_at, added_at, last_login_at}]}
  cert_name/cert_expires 是门户成功时从真实证书（CN/到期）记录的，
  本地没有证书本体（只有私钥），旧数据为空/0；appid_used 是门户
  未过期 App ID 的 distinct 数（wd usedBundleIDCount 口径，含扩展），
  appid_available/appid_max 是 listAppIds 回复里 Apple 自己给的
  availableQuantity/maxQuantity——可签名额只认这个真数，绝不用
  10-已用数推算（7 天滑动窗口下两者本就不相等）。旧版只记
  appid_used 的记录没有 available，显示「未提供」并触发真查刷新。
- apple-session:<email小写> / anisette-route:<email> / signing-key:<email>
  每账号独立会话、登录路线、证书私钥，切换不串。

旧版单账号条目（apple-session / anisette-route / signing-key）首次
读取时自动迁移成第一个账号并设为当前，登录态不丢；迁移后删旧条目。
只有私钥没有会话的旧数据先留着，第一个账号登录时认领。

删除墓碑：registry 里 deleted 记删过的邮箱。后台补记线程持有
删除前的缓存迟到写入（update_meta/upsert）时，墓碑挡住复活——
否则账号回来但会话已删，列表显示「去验证」删不掉。只有用户
显式重新登录（upsert revive=True）才清墓碑。所有变更先重读
保险库，不拿旧缓存整份写回。
"""

from __future__ import annotations

import time
from typing import Any

from . import secret_store

REGISTRY_ENTRY = "accounts-registry"
APPID_USED_TTL = 7 * 86400  # 名额记录超过一周不再可信（窗口早已滚动）


def normalize_email(email: Any) -> str:
    return str(email or "").strip().lower()


def session_entry(email: str) -> str:
    return secret_store.APPLE_SESSION + ":" + normalize_email(email)


def password_entry(email: str) -> str:
    return secret_store.APPLE_PASSWORD + ":" + normalize_email(email)


def route_entry(email: str) -> str:
    return secret_store.ANISETTE_ROUTE + ":" + normalize_email(email)


def key_entry(email: str) -> str:
    return secret_store.SIGNING_KEY + ":" + normalize_email(email)


def cert_entry(email: str) -> str:
    """本机证书本体（DER）：门户拿到证书时存保险库，页面直接解析
    真实到期，不依赖登记表里有没有记 cert_expires。"""
    return "signing-cert:" + normalize_email(email)


class AccountRegistry:
    def __init__(self, vault: Any):
        self.vault = vault
        self._data: dict | None = None

    # -- 载入 / 迁移 -----------------------------------------------------

    def _load(self, force: bool = False) -> dict:
        if self._data is not None and not force:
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
        if not isinstance(data.get("deleted"), list):
            data["deleted"] = []
        self._data = data
        return data

    def _deleted(self, data: dict) -> list:
        deleted = data.get("deleted")
        if not isinstance(deleted, list):
            deleted = []
            data["deleted"] = deleted
        return deleted

    def is_deleted(self, email: str) -> bool:
        email = normalize_email(email)
        return email in {
            normalize_email(e) for e in self._deleted(self._load(True))}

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
            "cert_name": str(record.get("cert_name") or ""),
            "cert_expires": int(record.get("cert_expires") or 0),
            "appid_used": None,
            "appid_available": None,
            "appid_max": None,
            "appid_used_at": 0,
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

    def _cert_meta_from_local(self, email: str) -> tuple[str, int]:
        """从保险库里的本机证书本体解析 (CN, 到期 epoch)；
        没存过/解析不到 ("", 0)。"""
        try:
            raw = self.vault.get(cert_entry(email))
            if not raw:
                return "", 0
            from .vendor.baristore import der

            info = der.cert_info(bytes(raw))
            name = der.name_value(info.subject, "2.5.4.3") or ""
            return name, int(info.not_after or 0)
        except Exception:
            return "", 0

    @staticmethod
    def _quota(account: dict) -> tuple[int | None, int | None,
                                        int | None, int]:
        """(appid_used, can_sign, appid_max, quota_at)。

        can_sign 只认 Apple 返回的 availableQuantity 原值；没查过、
        Apple 没给、或记录超过 7 天都给 None（页面显示「Apple
        未提供」/「—」并触发真查），不用 10-已用数冒充。"""
        recorded_at = account.get("appid_used_at")
        if not isinstance(recorded_at, int) or not recorded_at:
            return None, None, None, 0
        if time.time() - recorded_at > APPID_USED_TTL:
            return None, None, None, recorded_at

        def clean(value: Any) -> int | None:
            if isinstance(value, bool) or not isinstance(value, int):
                return None
            return value if value >= 0 else None

        return (clean(account.get("appid_used")),
                clean(account.get("appid_available")),
                clean(account.get("appid_max")),
                recorded_at)

    def public(self) -> list[dict]:
        """给页面的账号列表：邮箱/状态/证书序列号，不下发会话/私钥。

        序列号是 wd 签名证书页明示字段（本机已认证页面），非凭据。"""
        current = self.current_email()
        result = []
        accounts = self.accounts()
        legacy_key = bool(self.vault.get(secret_store.SIGNING_KEY))
        for account in accounts:
            email = normalize_email(account["email"])
            cert_expires = account.get("cert_expires")
            cert_name = str(account.get("cert_name") or "")
            if not (isinstance(cert_expires, int) and cert_expires > 0):
                # 登记没记到期（旧数据）：解析本机证书本体，并回写
                # 登记，之后直接读登记。
                local_name, local_expires = self._cert_meta_from_local(email)
                if local_expires > 0:
                    cert_expires = local_expires
                    cert_name = cert_name or local_name
                    self.update_meta(
                        email, cert_name=cert_name,
                        cert_expires=local_expires,
                    )
            appid_used, can_sign, appid_max, quota_at = \
                self._quota(account)
            # 旧单账号私钥还没认领时，单账号归属无歧义，算本机密钥
            key_ready = self.has_key(email) or (
                legacy_key and len(accounts) == 1)
            result.append({
                "email": email,
                "current": email == current,
                "logged_in": self.has_session(email),
                "key_ready": key_ready,
                "cert_ready": bool(account.get("cert_serial"))
                or key_ready
                or bool(self.vault.get(cert_entry(email))),
                # 真实证书名/到期：登记记录或本机证书本体解析
                "cert_name": cert_name,
                "cert_serial": str(account.get("cert_serial") or ""),
                "cert_expires": (
                    int(cert_expires)
                    if isinstance(cert_expires, int) and cert_expires > 0
                    else None
                ),
                # 已签名数=门户未过期 distinct App ID；可签名=
                # Apple availableQuantity 原值；无数据 null
                "appid_used": appid_used,
                "can_sign": can_sign,
                "appid_max": appid_max,
                "appid_quota_at": quota_at,
                # 签名抽屉换账号时默认 Bundle ID 随 TeamID 更新要用
                "team_id": str(account.get("team_id") or ""),
                "team_name": str(account.get("team_name") or ""),
            })
        return result

    # -- 变更 -------------------------------------------------------------

    def upsert(self, email: str, revive: bool = False,
               **meta: Any) -> dict:
        email = normalize_email(email)
        # 变更前重读：别的实例/线程刚删的账号不能被旧缓存盖回来
        data = self._load(True)
        deleted = self._deleted(data)
        if email in {normalize_email(e) for e in deleted}:
            if not revive:
                # 已删账号的迟到写入（后台补记/会话恢复）：不复活
                return {}
            data["deleted"] = [
                e for e in deleted if normalize_email(e) != email]
        now = int(time.time())
        for account in data["accounts"]:
            if normalize_email(account.get("email")) == email:
                changed = False
                for key, value in meta.items():
                    # 空字符串/None 不覆盖旧值（调用方常传空占位）；
                    # 0 是真值（名额为 0）要能写。名额三字段例外：
                    # 传 None 表示 Apple 没给/清掉，照写；任一字段
                    # 出现即刷新名额时间戳（同一次门户查询）。
                    if key in ("appid_used", "appid_available",
                               "appid_max"):
                        if account.get(key) != value:
                            account[key] = value
                            changed = True
                        if account.get("appid_used_at") != now:
                            account["appid_used_at"] = now
                            changed = True
                    elif key == "cert_expires" and not value:
                        pass  # 解析不到到期（0）不覆盖已记录的真实值
                    elif value is not None and value != "":
                        if account.get(key) != value:
                            account[key] = value
                            changed = True
                # 无变化不写保险库：登录恢复/门户步反复 upsert
                # 同一份 meta 时不再整文件重写。
                if changed:
                    account["last_login_at"] = now
                    self._save()
                return dict(account)
        account = {
            "email": email,
            "team_id": str(meta.get("team_id") or ""),
            "team_name": str(meta.get("team_name") or ""),
            "cert_serial": str(meta.get("cert_serial") or ""),
            "cert_name": str(meta.get("cert_name") or ""),
            "cert_expires": int(meta.get("cert_expires") or 0),
            "appid_used": meta.get("appid_used"),
            "appid_available": meta.get("appid_available"),
            "appid_max": meta.get("appid_max"),
            "appid_used_at": now if any(
                key in meta for key in
                ("appid_used", "appid_available", "appid_max")) else 0,
            "team_free": meta.get("team_free"),
            "device_udid": str(meta.get("device_udid") or ""),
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
        self._load(True)
        if self.get(email) and not self.is_deleted(email):
            self.upsert(email, **meta)

    def set_current(self, email: str) -> bool:
        email = normalize_email(email)
        self._load(True)
        if not self.get(email) or self.is_deleted(email):
            return False
        if normalize_email(self._load().get("current")) != email:
            self._load()["current"] = email
            self._save()
        return True

    def delete(self, email: str) -> bool:
        """彻底删账号：登记+会话+路线+私钥+证书本体+旧单账号残留
        +安装记录归属一起清，并留墓碑防后台旧缓存复活。

        登记里没有也照清残留条目（已残留记录能清掉），幂等。
        旧单账号条目只在属于这个邮箱（旧会话邮箱对上）或删完
        一个账号不剩时清，不误删其他账号的旧私钥。"""
        email = normalize_email(email)
        if not email:
            return False
        data = self._load(True)
        data["accounts"] = [
            a for a in data["accounts"]
            if normalize_email(a.get("email")) != email
        ]
        deleted = self._deleted(data)
        if email not in {normalize_email(e) for e in deleted}:
            deleted.append(email)
        for entry in (session_entry(email), route_entry(email),
                      key_entry(email), cert_entry(email),
                      password_entry(email)):
            self.vault.delete(entry)
        legacy_session = secret_store.vault_get_json(
            self.vault, secret_store.APPLE_SESSION)
        legacy_email = normalize_email((legacy_session or {}).get("email"))
        if legacy_email == email or not data["accounts"]:
            for legacy in (
                    secret_store.APPLE_SESSION,
                    secret_store.APPLE_SESSION + "-legacy-plist",
                    secret_store.ANISETTE_ROUTE,
                    secret_store.SIGNING_KEY):
                self.vault.delete(legacy)
        # 安装记录归属指向已删账号时清掉，免得快照反推把
        # Team/归属再写回已删账号名下
        record = secret_store.vault_get_json(
            self.vault, secret_store.INSTALLER_RECORD)
        if isinstance(record, dict) and normalize_email(
                record.get("signing_email")) == email:
            record["signing_email"] = ""
            secret_store.vault_set_json(
                self.vault, secret_store.INSTALLER_RECORD, record)
        if normalize_email(data.get("current")) == email:
            data["current"] = (
                normalize_email(data["accounts"][0]["email"])
                if data["accounts"] else ""
            )
        self._save()
        return True

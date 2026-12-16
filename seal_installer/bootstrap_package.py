"""Bootstrap 迁移包：加密一次性包 + 无口令 P12。

包格式按 BOOTSTRAP.md：文件只含信封
`{version, packageID, createdAt, expiresAt, sealedBox}`，
sealedBox 是 base64(nonce || AES-256-GCM 密文)，AAD 绑定 packageID；
随机密钥经 `seal://bootstrap?package=...&key=...` 一次性交给 Seal。
明文载荷字段与 Seal 现有类型一一对应。
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import uuid
from datetime import datetime, timedelta, timezone

PACKAGE_VERSION = 1
PACKAGE_TTL = timedelta(minutes=30)
BOOTSTRAP_FILENAME = "SealBootstrap.sealbootstrap"


class BootstrapError(Exception):
    pass


def normalized_serial(serial: str) -> str:
    """与 Seal AccountSecret.normalizedSerial 一致：去空白、大写、剥前导零。"""
    cleaned = "".join(str(serial).split()).upper()
    stripped = cleaned.lstrip("0")
    return stripped or cleaned


def mask_email(email: str) -> str:
    local, _, domain = str(email).partition("@")
    if not domain:
        return "***"
    shown = local[:1] + "***" if local else "***"
    return f"{shown}@{domain}"


def no_password_p12(cert_der: bytes, key: object, name: str = "Seal") -> bytes:
    """真无口令 PKCS#12：未加密 key bag、无 MAC。

    Seal 侧用 ALTCertificate(p12Data:password:nil) 打开，空口令加密
    的包不保证能开，所以这里构造不加密的 PFX。
    """
    from .vendor.baristore import crypto, der

    attrs = der.set_of(
        der.seq(
            der.oid("1.2.840.113549.1.9.20"),
            der.set_of(der.tlv(0x1E, name.encode("utf-16-be"))),
        ),
        der.seq(
            der.oid("1.2.840.113549.1.9.21"),
            der.set_of(der.octets(hashlib.sha1(cert_der).digest())),
        ),
    )
    cert_bag = der.seq(
        der.oid("1.2.840.113549.1.12.10.1.3"),  # certBag
        der.ctx(
            0,
            der.seq(
                der.oid("1.2.840.113549.1.9.22.1"),  # x509Certificate
                der.ctx(0, der.octets(cert_der)),
            ),
        ),
        attrs,
    )
    key_bag = der.seq(
        der.oid("1.2.840.113549.1.12.10.1.1"),  # keyBag（未加密）
        der.ctx(0, crypto.rsa_to_der(key)),
        attrs,
    )

    def content_info(safe_contents: bytes) -> bytes:
        return der.seq(
            der.oid("1.2.840.113549.1.7.1"),  # data
            der.ctx(0, der.octets(safe_contents)),
        )

    auth_safe = der.seq(
        content_info(der.seq(cert_bag)),
        content_info(der.seq(key_bag)),
    )
    return der.seq(der.integer(3), content_info(auth_safe))


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_payload(
    *,
    package_id: str,
    created_at: datetime,
    expires_at: datetime,
    account_record_id: str,
    email: str,
    password: str | None,
    adsid: str,
    auth_token: str,
    team_id: str,
    team_name: str,
    is_free_team: bool,
    cert_der: bytes,
    cert_key: object,
    cert_serial: str,
    cert_machine_id: str,
    profile_uuid: str,
    extension_profile_uuid: str,
    app_ids: list[str],
    bundle_id: str,
    extension_bundle_id: str,
    device_udid: str,
    seal_version: str,
    seal_build: str,
    pairing_plist: bytes,
    host_alt_irk_hex: str,
    pairing_validated_at: str | None,
    anisette: dict | None,
) -> dict:
    """组装与 Seal 现有类型对应的明文载荷（见 BOOTSTRAP.md）。"""
    p12_b64 = base64.b64encode(no_password_p12(cert_der, cert_key)).decode("ascii")
    serial_key = normalized_serial(cert_serial)
    # Accounts.json 用 JSONEncoder 默认日期：自 2001-01-01 起的秒数。
    apple_epoch = datetime(2001, 1, 1, tzinfo=timezone.utc)
    last_verified = (created_at - apple_epoch).total_seconds()
    return {
        "version": PACKAGE_VERSION,
        "packageID": package_id,
        "createdAt": _iso(created_at),
        "expiresAt": _iso(expires_at),
        "target": {
            "bundleIdentifier": bundle_id,
            "originalBundleIdentifier": "com.mjorb.seal",
            "teamID": team_id,
            "certificateSerialNumber": cert_serial,
            "provisioningProfileUUID": profile_uuid,
            "deviceUDID": device_udid,
            "sealVersion": seal_version,
            "sealBuild": seal_build,
        },
        "account": {
            "record": {
                "id": account_record_id,
                "maskedEmail": mask_email(email),
                "accountIdentifier": adsid,
                "teamID": team_id,
                "teamName": team_name,
                "isFreeTeam": is_free_team,
                "status": "verified",
                "verificationFailureReason": None,
                "certificateSerialNumber": cert_serial,
                "selectedCertificateSerialNumber": cert_serial,
                "lastVerifiedAt": last_verified,
            },
            "secret": {
                "email": email,
                "accountIdentifier": adsid,
                "dsid": adsid,
                "authToken": auth_token,
                "password": password,
                "certificateP12": p12_b64,
                "certificateSerialNumber": cert_serial,
                "certificateMachineIdentifier": cert_machine_id or None,
                "certificateP12BySerial": {serial_key: p12_b64},
                "certificateMachineIdentifierBySerial": (
                    {serial_key: cert_machine_id} if cert_machine_id else {}
                ),
            },
            "active": True,
        },
        "pairing": {
            "plistBase64": base64.b64encode(pairing_plist).decode("ascii"),
            "deviceUDID": device_udid,
            "hostAltIRKHex": host_alt_irk_hex,
            "validatedAt": pairing_validated_at,
        },
        "anisette": anisette,
        "identity": {
            "extensionBundleIdentifier": extension_bundle_id,
            "extensionProfileUUID": extension_profile_uuid,
            "appIDs": list(app_ids),
        },
    }


def encrypt_package(
    payload: dict, *, now: datetime | None = None
) -> tuple[bytes, str, str]:
    """加密载荷，返回 (信封字节, packageID, base64url 密钥)。"""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    created = now or datetime.now(timezone.utc)
    package_id = str(payload.get("packageID") or uuid.uuid4())
    payload = dict(payload)
    payload["packageID"] = package_id
    payload.setdefault("createdAt", _iso(created))
    payload.setdefault("expiresAt", _iso(created + PACKAGE_TTL))
    key = secrets.token_bytes(32)
    nonce = secrets.token_bytes(12)
    plaintext = json.dumps(
        payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    sealed = AESGCM(key).encrypt(nonce, plaintext, package_id.encode("utf-8"))
    envelope = {
        "version": PACKAGE_VERSION,
        "packageID": package_id,
        "createdAt": payload["createdAt"],
        "expiresAt": payload["expiresAt"],
        "sealedBox": base64.b64encode(nonce + sealed).decode("ascii"),
    }
    key_b64url = base64.urlsafe_b64encode(key).decode("ascii").rstrip("=")
    return (
        json.dumps(envelope, ensure_ascii=False, sort_keys=True).encode("utf-8"),
        package_id,
        key_b64url,
    )


def decrypt_package(envelope_bytes: bytes, key_b64url: str) -> dict:
    """解密信封（测试与 Seal 侧规格对照用）。"""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    try:
        envelope = json.loads(envelope_bytes.decode("utf-8"))
        package_id = str(envelope["packageID"])
        sealed = base64.b64decode(envelope["sealedBox"].encode("ascii"), validate=True)
        padded = key_b64url + "=" * (-len(key_b64url) % 4)
        key = base64.urlsafe_b64decode(padded.encode("ascii"))
    except (ValueError, KeyError, TypeError) as exc:
        raise BootstrapError("bootstrap 包格式无效") from exc
    if len(sealed) <= 12 or len(key) != 32:
        raise BootstrapError("bootstrap 包格式无效")
    try:
        plaintext = AESGCM(key).decrypt(
            sealed[:12], sealed[12:], package_id.encode("utf-8")
        )
    except Exception as exc:
        raise BootstrapError("bootstrap 包解密失败") from exc
    payload = json.loads(plaintext.decode("utf-8"))
    if payload.get("packageID") != package_id:
        raise BootstrapError("bootstrap 包 ID 不一致")
    return payload


def bootstrap_url(package_id: str, key_b64url: str) -> str:
    return f"seal://bootstrap?package={package_id}&key={key_b64url}"

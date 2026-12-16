"""应用登记表与上传 IPA 解析。

登记表存 state_dir/apps.json（StateStore 原子写 0600），上传的 IPA
存 state_dir/apps/<id>.ipa。记录同时带待安装与已安装信息：一个应用
可以既在待安装（有包可装/更新）又在已安装（装过且未过期记录），
与原生 Seal 列表一致。秘密不进登记表（只有名字/版本/包名/大小/
时间/到期/签名身份；签名身份含 TeamID，只在本机页面显示时脱敏处理
由 web 层负责，登记表本身是本机 0600 文件）。
"""

from __future__ import annotations

import base64
import os
import plistlib
import re
import threading
import time
import uuid
import zipfile
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .identity import CANONICAL_BUNDLE_ID
from .state import StateStore

MAX_UPLOAD_BYTES = 2 * 1024 * 1024 * 1024
MAX_UNCOMPRESSED_BYTES = 6 * 1024 * 1024 * 1024
MAX_ENTRIES = 200_000
MAX_ICON_BYTES = 300 * 1024
_BUNDLE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]*[A-Za-z0-9]$")
SEAL_APP_ID = "seal-official"


class AppError(Exception):
    """用户可读的登记/上传错误。"""


@dataclass
class AppRecord:
    id: str
    source: str  # seal / upload
    name: str
    version: str = ""
    build: str = ""
    bundle_id: str = ""
    size: int = 0
    imported_at: int = 0
    installed_at: int = 0
    expires: int = 0
    ipa_file: str = ""  # state_dir/apps/ 下文件名；Seal 官方包为空（清单下载）
    icon: str = ""  # data URI；Seal 用页面内嵌图标，这里为空
    signed_id: str = ""
    team_id: str = ""
    cert_serial: str = ""
    installed_version: str = ""
    signing_email: str = ""  # 签这个应用的 Apple ID，续签自动用它

    @property
    def is_seal(self) -> bool:
        return self.source == "seal"

    @property
    def pending(self) -> bool:
        if self.is_seal:
            return True  # 官方包永远可装/更新
        return bool(self.ipa_file) and self.imported_at >= self.installed_at

    @property
    def installed(self) -> bool:
        return bool(self.installed_at)

    def public(self, *, drawer: bool = False) -> dict:
        """给页面的字段。

        待安装不带签名身份与 TeamID；已安装抽屉要显示 Bundle ID 与
        证书序列号（用户自己的数据，只给本机会话快照），drawer=True
        时才带 signed_id / cert_serial，仍不带 team_id 原始字段。
        """
        data = {
            "id": self.id,
            "source": self.source,
            "name": self.name,
            "version": self.version,
            "installed_version": self.installed_version or self.version,
            "bundle_id": self.bundle_id,
            "size": self.size,
            "imported_at": self.imported_at,
            "installed_at": self.installed_at,
            "expires": self.expires,
            "icon": self.icon,
            "pending": self.pending,
            "installed": self.installed,
        }
        if drawer:
            data["signed_id"] = self.signed_id
            data["cert_serial"] = self.cert_serial
            data["signing_email"] = self.signing_email
        return data


@dataclass
class UploadInfo:
    name: str
    version: str
    build: str
    bundle_id: str
    icon: str = ""


def _icon_data_uri(data: bytes) -> str:
    if not data or len(data) > MAX_ICON_BYTES:
        return ""
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        if b"CgBI" in data[:64]:
            return ""  # Apple 私有压缩 PNG，浏览器显示不了
        mime = "image/png"
    elif data.startswith(b"\xff\xd8\xff"):
        mime = "image/jpeg"
    else:
        return ""
    return f"data:{mime};base64," + base64.b64encode(data).decode("ascii")


def _extract_icon(reader: zipfile.ZipFile, app_dir: str, info: dict) -> str:
    names = set(reader.namelist())
    candidates: list[str] = []
    icons = info.get("CFBundleIcons")
    primary = icons.get("CFBundlePrimaryIcon") if isinstance(icons, dict) else None
    files = primary.get("CFBundleIconFiles") if isinstance(primary, dict) else None
    if isinstance(files, list):
        for base in files:
            if not isinstance(base, str):
                continue
            for suffix in ("@3x.png", "@2x.png", ".png", "@3x.jpg", "@2x.jpg", ".jpg"):
                candidate = f"{app_dir}/{base}{suffix}"
                if candidate in names:
                    candidates.append(candidate)
    if not candidates:
        prefix = app_dir + "/"
        for name in names:
            leaf = name[len(prefix):] if name.startswith(prefix) else ""
            if "/" not in leaf and leaf.lower().startswith("appicon") and (
                leaf.lower().endswith((".png", ".jpg", ".jpeg"))
            ):
                candidates.append(name)
    best = ""
    best_size = -1
    for candidate in candidates:
        try:
            entry = reader.getinfo(candidate)
        except KeyError:
            continue
        if entry.file_size > MAX_ICON_BYTES or entry.file_size <= best_size:
            continue
        try:
            uri = _icon_data_uri(reader.read(candidate))
        except Exception:
            continue
        if uri:
            best, best_size = uri, entry.file_size
    return best


def inspect_upload(path: Path) -> UploadInfo:
    """校验上传文件是 IPA 并解析名字/版本/包名/图标；非法抛 AppError。"""
    try:
        reader = zipfile.ZipFile(str(path))
    except (zipfile.BadZipFile, OSError, ValueError):
        raise AppError("这个文件不是 IPA（不是有效的压缩包）。")
    with reader:
        infos = reader.infolist()
        if len(infos) > MAX_ENTRIES:
            raise AppError("这个包文件太多，已拒绝。")
        total = 0
        main_info_name = ""
        for entry in infos:
            name = entry.filename
            if name.startswith("/") or ".." in name.split("/"):
                raise AppError("这个包里有不安全的路径，已拒绝。")
            total += entry.file_size
            if total > MAX_UNCOMPRESSED_BYTES:
                raise AppError("这个包解开后太大了，已拒绝。")
            if (
                name.startswith("Payload/")
                and name.endswith(".app/Info.plist")
                and name.count("/") == 2
            ):
                if main_info_name:
                    raise AppError("这个包里有多个主应用，已拒绝。")
                main_info_name = name
        if not main_info_name:
            raise AppError("这个包里没有应用（缺少 Payload 里的 .app）。")
        try:
            info = plistlib.loads(reader.read(main_info_name))
        except Exception:
            raise AppError("这个包的应用信息读不出来，已拒绝。")
        if not isinstance(info, dict):
            raise AppError("这个包的应用信息读不出来，已拒绝。")

        def text(key: str) -> str:
            value = info.get(key)
            return value.strip() if isinstance(value, str) else ""

        bundle_id = text("CFBundleIdentifier")
        if not bundle_id or not _BUNDLE_ID_RE.match(bundle_id):
            raise AppError("这个包没有有效的 Bundle ID，已拒绝。")
        executable = text("CFBundleExecutable")
        app_dir = main_info_name[: -len("/Info.plist")]
        if not executable or f"{app_dir}/{executable}" not in set(reader.namelist()):
            raise AppError("这个包缺少可执行文件，已拒绝。")
        name = (
            text("CFBundleDisplayName")
            or text("CFBundleName")
            or executable
        )
        return UploadInfo(
            name=name[:80],
            version=text("CFBundleShortVersionString")[:40],
            build=text("CFBundleVersion")[:40],
            bundle_id=bundle_id,
            icon=_extract_icon(reader, app_dir, info),
        )


class AppRegistry:
    """应用登记表：线程安全，变更即落盘。"""

    def __init__(self, state_dir: Path):
        self.state_dir = Path(state_dir)
        self.apps_dir = self.state_dir / "apps"
        self._store = StateStore(self.state_dir / "apps.json")
        self._lock = threading.Lock()
        self._records: dict[str, AppRecord] = {}
        self._load()

    def _load(self) -> None:
        try:
            data = self._store.load()
        except Exception:
            data = {}
        for item in data.get("apps", []) if isinstance(data, dict) else []:
            if not isinstance(item, dict) or not item.get("id"):
                continue
            fields = {k: item[k] for k in AppRecord.__dataclass_fields__ if k in item}
            try:
                record = AppRecord(**fields)
            except TypeError:
                continue
            self._records[record.id] = record

    def _save_locked(self) -> None:
        self._store.save(
            {"apps": [asdict(r) for r in self._records.values()]}
        )

    def records(self) -> list[AppRecord]:
        with self._lock:
            return list(self._records.values())

    def get(self, app_id: str) -> AppRecord | None:
        with self._lock:
            return self._records.get(app_id)

    def ensure_seal_official(
        self,
        *,
        version: str = "",
        size: int = 0,
        installed_at: int = 0,
        expires: int = 0,
        signed_id: str = "",
        team_id: str = "",
        cert_serial: str = "",
        signing_email: str = "",
    ) -> AppRecord:
        """Seal 官方包默认一条待安装记录；版本/大小来自清单或安装记录。"""
        with self._lock:
            record = self._records.get(SEAL_APP_ID)
            if record is None:
                record = AppRecord(
                    id=SEAL_APP_ID,
                    source="seal",
                    name="Seal",
                    bundle_id=CANONICAL_BUNDLE_ID,
                    imported_at=int(time.time()),
                )
                self._records[SEAL_APP_ID] = record
            if version:
                record.version = version
            if size:
                record.size = int(size)
            if installed_at and installed_at >= record.installed_at:
                record.installed_at = int(installed_at)
                record.installed_version = version or record.installed_version
            if expires:
                record.expires = int(expires)
            if signed_id:
                record.signed_id = signed_id
            if team_id:
                record.team_id = team_id
            if cert_serial:
                record.cert_serial = cert_serial
            if signing_email:
                record.signing_email = signing_email.strip().lower()
            self._save_locked()
            return record

    def add_upload(self, temp_path: Path, info: UploadInfo) -> AppRecord:
        """把已落盘的临时上传文件登记为待安装（同包名覆盖旧包）。"""
        size = temp_path.stat().st_size
        with self._lock:
            existing = next(
                (
                    r
                    for r in self._records.values()
                    if r.source == "upload" and r.bundle_id == info.bundle_id
                ),
                None,
            )
            record = existing or AppRecord(
                id=uuid.uuid4().hex[:16], source="upload", name=info.name
            )
            self.apps_dir.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(self.apps_dir, 0o700)
            except OSError:
                pass
            filename = f"{record.id}.ipa"
            target = self.apps_dir / filename
            os.replace(temp_path, target)
            try:
                os.chmod(target, 0o600)
            except OSError:
                pass
            record.name = info.name
            record.version = info.version
            record.build = info.build
            record.bundle_id = info.bundle_id
            record.size = size
            record.imported_at = int(time.time())
            record.ipa_file = filename
            if info.icon:
                record.icon = info.icon
            self._records[record.id] = record
            self._save_locked()
            return record

    def ipa_path(self, record: AppRecord) -> Path | None:
        if not record.ipa_file:
            return None
        path = self.apps_dir / Path(record.ipa_file).name
        return path if path.exists() else None

    def mark_installed(
        self,
        app_id: str,
        *,
        version: str = "",
        expires: int = 0,
        signed_id: str = "",
        team_id: str = "",
        cert_serial: str = "",
        signing_email: str = "",
    ) -> AppRecord | None:
        with self._lock:
            record = self._records.get(app_id)
            if record is None:
                return None
            record.installed_at = int(time.time())
            if version:
                record.installed_version = version
                if record.is_seal:
                    record.version = version
            if expires:
                record.expires = int(expires)
            if signed_id:
                record.signed_id = signed_id
            if team_id:
                record.team_id = team_id
            if cert_serial:
                record.cert_serial = cert_serial
            if signing_email:
                record.signing_email = signing_email.strip().lower()
            self._save_locked()
            return record

    def delete(self, app_id: str, which: str) -> bool:
        """which=pending 删包与待安装记录；which=installed 只删登记不卸载。"""
        with self._lock:
            record = self._records.get(app_id)
            if record is None:
                return False
            if which == "pending":
                if record.is_seal:
                    return False  # 官方包常驻待安装
                if record.ipa_file:
                    try:
                        (self.apps_dir / Path(record.ipa_file).name).unlink()
                    except OSError:
                        pass
                    record.ipa_file = ""
                record.imported_at = 0
                if not record.installed:
                    del self._records[app_id]
            elif which == "installed":
                record.installed_at = 0
                record.expires = 0
                record.installed_version = ""
                if not record.pending and not record.is_seal:
                    if record.ipa_file:
                        try:
                            (self.apps_dir / Path(record.ipa_file).name).unlink()
                        except OSError:
                            pass
                    del self._records[app_id]
            else:
                return False
            self._save_locked()
            return True

    def snapshot(self) -> dict:
        records = self.records()
        pending = [r for r in records if r.pending]
        installed = [r for r in records if r.installed]
        pending.sort(key=lambda r: (not r.is_seal, -r.imported_at))
        installed.sort(key=lambda r: r.expires or 1 << 62)
        return {
            "pending": [r.public() for r in pending],
            "installed": [r.public(drawer=True) for r in installed],
        }

"""应用登记表与上传 IPA 解析。

登记表存 state_dir/apps.json（StateStore 原子写 0600），上传的 IPA
存 state_dir/apps/<id>.ipa。记录同时带待安装与已安装信息：一个应用
已安装只放真正签名安装成功过的：installed_at 与签名身份
signed_id 必须同时有（signed_id 只在安装成功/保险库安装记录
同步时写入），只有 installed_at 的旧误登记加载时自愈清理，
待安装包不会因此冒进已安装。秘密不进登记表（只有名字/版本/包名/大小/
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

from .assetcar import MAX_CAR_BYTES, convert_cgbi_png, extract_car_icon
from .identity import CANONICAL_BUNDLE_ID, is_seal_bundle_id
from .state import StateStore

MAX_UPLOAD_BYTES = 2 * 1024 * 1024 * 1024
MAX_UNCOMPRESSED_BYTES = 6 * 1024 * 1024 * 1024
MAX_ENTRIES = 200_000
MAX_ICON_BYTES = 300 * 1024
_BUNDLE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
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
    portal_app_id: str = ""  # 门户 App ID 记录 id（appIdId），真实值
    team_id: str = ""
    cert_serial: str = ""
    installed_version: str = ""
    signing_email: str = ""  # 签这个应用的 Apple ID，续签自动用它
    # 包结构详情（上传解析/清单已知；known=False 表示还没拿到真实数据）
    extensions: list = field(default_factory=list)  # [{name, bundle_id}]
    extensions_known: bool = False
    plugins: list = field(default_factory=list)  # [{name}]
    plugins_known: bool = False
    memory_limit: bool | None = None  # 包 entitlements 是否含 increased-memory-limit；解析不到 None
    # 安装时选的自定义（续签沿用已装的这套，含完整重装）
    custom_name: str = ""
    memory_limit_mode: str = "auto"  # auto / off / on
    icon_file: str = ""  # state_dir/apps/ 下自定义图标 PNG 文件名

    @property
    def is_seal(self) -> bool:
        return self.source == "seal"

    @property
    def is_seal_package(self) -> bool:
        """Seal 本体包（官方记录或用户上传的 Seal IPA）。

        交接/签名身份按这个认，不按 source：只装上传包后，
        上传的 Seal 也必须走 bootstrap 交接。"""
        return self.is_seal or is_seal_bundle_id(self.bundle_id)

    @property
    def pending(self) -> bool:
        # 内置 Seal 已去掉：待安装只放用户上传的包；
        # 已装的 Seal 记录保留在已安装可续签，不再回待安装。
        if self.is_seal:
            return False
        return bool(self.ipa_file) and self.imported_at >= self.installed_at

    @property
    def installed(self) -> bool:
        # 真正签名安装成功过才算：时间 + 签名身份缺一不可。
        return bool(self.installed_at and self.signed_id)

    def public(self, *, drawer: bool = False) -> dict:
        """给页面的字段。

        待安装不带签名身份与 TeamID；已安装抽屉要显示 Bundle ID 与
        证书序列号（用户自己的数据，只给本机会话快照），drawer=True
        时才带 signed_id / cert_serial，仍不带 team_id 原始字段。
        """
        data = {
            "id": self.id,
            "source": self.source,
            "is_seal_package": self.is_seal_package,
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
            "extensions": [dict(e) for e in self.extensions],
            "extensions_known": self.extensions_known,
            "plugins": [dict(p) for p in self.plugins],
            "plugins_known": self.plugins_known,
            "memory_limit": self.memory_limit,
            "custom_name": self.custom_name,
            "memory_limit_mode": self.memory_limit_mode,
            "custom_icon": bool(self.icon_file),
        }
        if drawer:
            data["signed_id"] = self.signed_id
            data["portal_app_id"] = self.portal_app_id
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
    extensions: list = field(default_factory=list)
    plugins: list = field(default_factory=list)
    memory_limit: bool | None = None


MEMORY_LIMIT_ENTITLEMENT = (
    "com.apple.developer.kernel.increased-memory-limit"
)


def _icon_data_uri(data: bytes) -> str:
    if not data:
        return ""
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        if b"CgBI" in data[:64]:
            # Apple 私有 CgBI PNG 浏览器显示不了，先转标准 PNG
            converted = convert_cgbi_png(data)
            if not converted:
                return ""
            data = converted
        mime = "image/png"
    elif data.startswith(b"\xff\xd8\xff"):
        mime = "image/jpeg"
    else:
        return ""
    if len(data) > MAX_ICON_BYTES:
        return ""
    return f"data:{mime};base64," + base64.b64encode(data).decode("ascii")


def _png_width(data: bytes) -> int:
    if len(data) >= 24 and data.startswith(b"\x89PNG\r\n\x1a\n"):
        return int.from_bytes(data[16:20], "big")
    return 0


def _extract_icon(reader: zipfile.ZipFile, app_dir: str, info: dict) -> str:
    names = set(reader.namelist())
    candidates: list[str] = []
    icon_name = ""
    for key in ("CFBundleIcons", "CFBundleIcons~ipad"):
        icons = info.get(key)
        primary = (
            icons.get("CFBundlePrimaryIcon")
            if isinstance(icons, dict) else None
        )
        if not isinstance(primary, dict):
            continue
        if not icon_name:
            value = primary.get("CFBundleIconName")
            if isinstance(value, str):
                icon_name = value.strip()
        files = primary.get("CFBundleIconFiles")
        if isinstance(files, list):
            for base in files:
                if not isinstance(base, str):
                    continue
                for suffix in ("@3x.png", "@2x.png", ".png",
                               "@3x.jpg", "@2x.jpg", ".jpg"):
                    candidate = f"{app_dir}/{base}{suffix}"
                    if candidate in names and candidate not in candidates:
                        candidates.append(candidate)
    if not candidates:
        prefix = app_dir + "/"
        for name in names:
            leaf = name[len(prefix):] if name.startswith(prefix) else ""
            if "/" not in leaf and leaf.lower().startswith("appicon") and (
                leaf.lower().endswith((".png", ".jpg", ".jpeg"))
            ):
                candidates.append(name)
    # 散装图标优先（CgBI 在 _icon_data_uri 里转标准 PNG）；
    # 尺寸偏好 120~256，其次更大、再其次更小。
    scored: list[tuple[tuple, bytes]] = []
    for candidate in candidates:
        try:
            entry = reader.getinfo(candidate)
        except KeyError:
            continue
        if entry.file_size > 4 * 1024 * 1024:
            continue
        try:
            data = reader.read(candidate)
        except Exception:
            continue
        width = _png_width(data)
        if 120 <= width <= 256:
            rank = (0, width)
        elif width > 256:
            rank = (1, width)
        else:
            rank = (2, -width)
        scored.append((rank, data))
    scored.sort(key=lambda item: item[0])
    for _rank, data in scored:
        uri = _icon_data_uri(data)
        if uri:
            return uri
    # 散装没有/读不出：图标只在 Assets.car 里，提取主图标。
    car_name = f"{app_dir}/Assets.car"
    if car_name in names:
        try:
            entry = reader.getinfo(car_name)
            if entry.file_size <= MAX_CAR_BYTES:
                png = extract_car_icon(reader.read(car_name), icon_name)
                if png:
                    return _icon_data_uri(png)
        except Exception:
            pass
    return ""


def inspect_package_icon(path: Path) -> str:
    """已导入 IPA 补图标：解析本地包主图标，失败返回空串。"""
    try:
        reader = zipfile.ZipFile(str(path))
    except (zipfile.BadZipFile, OSError, ValueError):
        return ""
    with reader:
        for name in reader.namelist():
            if (
                name.startswith("Payload/")
                and name.endswith(".app/Info.plist")
                and name.count("/") == 2
            ):
                try:
                    info = plistlib.loads(reader.read(name))
                except Exception:
                    return ""
                if not isinstance(info, dict):
                    return ""
                return _extract_icon(
                    reader, name[: -len("/Info.plist")], info)
    return ""


def _main_entitlements(
    reader: zipfile.ZipFile, app_dir: str, executable: str
) -> dict | None:
    """主可执行文件签名里的 entitlements；无签名/解析不到返回 None，
    有签名但无 entitlements 槽返回 {}。只读 Mach-O 头与签名尾，
    不把整个可执行文件读进内存。"""
    from .vendor.baristore.sign import codesign

    name = f"{app_dir}/{executable}"
    try:
        entry = reader.getinfo(name)
    except KeyError:
        return None
    try:
        with reader.open(entry) as handle:
            head = codesign.read_exact(handle, 4096)
            if head[:4] == b"\xca\xfe\xba\xbe":  # fat：取第一个 64 位切片
                slices = [
                    s for s in codesign.fat_slices(head)
                    if s[0] & codesign.CPU_ARCH_ABI64
                ]
                if not slices:
                    return None
                _cpu, _sub, offset, size, _align = slices[0]
                handle.seek(offset)
                first = codesign.read_exact(handle, 4)
                if not codesign.is_thin(first):
                    return None
                head = codesign.read_head(handle, size, first)
                thin = codesign.Thin(head, size)
                if not thin.signature:
                    return None
                _off, dataoff, datasize = thin.signature
                if datasize > 1 << 24:
                    return None
                handle.seek(offset + dataoff)
                signature = codesign.read_exact(handle, datasize)
            elif codesign.is_thin(head[:4]):
                handle.seek(0)
                first = codesign.read_exact(handle, 4)
                head = codesign.read_head(handle, entry.file_size, first)
                thin = codesign.Thin(head, entry.file_size)
                if not thin.signature:
                    return None
                _off, dataoff, datasize = thin.signature
                if datasize > 1 << 24:
                    return None
                handle.seek(dataoff)
                signature = codesign.read_exact(handle, datasize)
            else:
                return None
    except Exception:
        return None
    raw = codesign.entitlements_in(signature)
    if raw is None:
        return {}
    try:
        parsed = plistlib.loads(raw)
    except Exception:
        return None
    return parsed if isinstance(parsed, dict) else None


def package_details(reader: zipfile.ZipFile, app_dir: str,
                    info: dict) -> dict:
    """从已打开的 IPA 解析 extensions/plugins/memory_limit。

    extensions：主 App PlugIns/ 与 Extensions/ 下的 .appex（名字取其
    Info.plist 显示名，拿不到用目录名），bundle_id 取其
    CFBundleIdentifier。plugins：PlugIns/ 下非 .appex 的直接子项 +
    Frameworks/ 下的 .dylib（注入类插件的常见落点；.framework 是
    正常框架不算）。memory_limit：主包签名 entitlements 是否含
    increased-memory-limit，解析不到 None。
    """
    names = reader.namelist()
    extensions: list[dict] = []
    plugins: list[dict] = []
    seen_plugins: set[str] = set()
    appex_dirs: set[str] = set()
    for name in names:
        for container in ("PlugIns", "Extensions"):
            prefix = f"{app_dir}/{container}/"
            if not name.startswith(prefix):
                continue
            rest = name[len(prefix):]
            child = rest.split("/", 1)[0]
            if not child:
                continue
            if child.endswith(".appex"):
                appex_dirs.add(prefix + child)
            elif container == "PlugIns" and child not in seen_plugins:
                seen_plugins.add(child)
                plugins.append({"name": child})
        frameworks_prefix = f"{app_dir}/Frameworks/"
        if name.startswith(frameworks_prefix):
            rest = name[len(frameworks_prefix):]
            if "/" not in rest and rest.endswith(".dylib") \
                    and rest not in seen_plugins:
                seen_plugins.add(rest)
                plugins.append({"name": rest})
    for appex_dir in sorted(appex_dirs):
        ext_name = appex_dir.rsplit("/", 1)[-1][: -len(".appex")]
        bundle_id = ""
        try:
            ext_info = plistlib.loads(
                reader.read(appex_dir + "/Info.plist")
            )
        except Exception:
            ext_info = None
        if isinstance(ext_info, dict):
            for key in ("CFBundleDisplayName", "CFBundleName"):
                value = ext_info.get(key)
                if isinstance(value, str) and value.strip():
                    ext_name = value.strip()
                    break
            value = ext_info.get("CFBundleIdentifier")
            if isinstance(value, str):
                bundle_id = value.strip()
        extensions.append({"name": ext_name, "bundle_id": bundle_id})
    plugins.sort(key=lambda p: p["name"].lower())
    executable = info.get("CFBundleExecutable")
    memory_limit: bool | None = None
    if isinstance(executable, str) and executable:
        entitlements = _main_entitlements(reader, app_dir, executable)
        if entitlements is not None:
            memory_limit = MEMORY_LIMIT_ENTITLEMENT in entitlements
    return {
        "extensions": extensions,
        "plugins": plugins,
        "memory_limit": memory_limit,
    }


def inspect_package_details(path: Path) -> dict | None:
    """解析任意 IPA 文件的包结构详情；不是 IPA/无主 App 返回 None。"""
    try:
        reader = zipfile.ZipFile(str(path))
    except (zipfile.BadZipFile, OSError, ValueError):
        return None
    with reader:
        main_info_name = ""
        for name in reader.namelist():
            if (
                name.startswith("Payload/")
                and name.endswith(".app/Info.plist")
                and name.count("/") == 2
            ):
                main_info_name = name
                break
        if not main_info_name:
            return None
        try:
            info = plistlib.loads(reader.read(main_info_name))
        except Exception:
            return None
        if not isinstance(info, dict):
            return None
        app_dir = main_info_name[: -len("/Info.plist")]
        return package_details(reader, app_dir, info)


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
        main_entry_name = ""
        normalized_names = set()
        for entry in infos:
            # Windows 重打包的包用反斜杠/带 ./ 前缀，归一化后再认
            name = entry.filename.replace("\\", "/")
            while name.startswith("./"):
                name = name[2:]
            normalized_names.add(name)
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
                if main_info_name and name != main_info_name:
                    raise AppError("这个包里有多个主应用，已拒绝。")
                # 同一主 Info.plist 重复条目（重打包常见）不算多个
                main_info_name = name
                main_entry_name = entry.filename
        if not main_info_name:
            raise AppError("这个包里没有应用（缺少 Payload 里的 .app）。")
        try:
            info = plistlib.loads(reader.read(main_entry_name))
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
        if not executable or f"{app_dir}/{executable}" not in normalized_names:
            raise AppError("这个包缺少可执行文件，已拒绝。")
        name = (
            text("CFBundleDisplayName")
            or text("CFBundleName")
            or executable
        )
        # 图标/包结构解析失败只降级为空，绝不拦导入本身
        try:
            details = package_details(reader, app_dir, info)
        except Exception:
            details = {"extensions": [], "plugins": [],
                       "memory_limit": None}
        try:
            icon = _extract_icon(reader, app_dir, info)
        except Exception:
            icon = ""
        return UploadInfo(
            name=name[:80],
            version=text("CFBundleShortVersionString")[:40],
            build=text("CFBundleVersion")[:40],
            bundle_id=bundle_id,
            icon=icon,
            extensions=details["extensions"],
            plugins=details["plugins"],
            memory_limit=details["memory_limit"],
        )


class AppRegistry:
    """应用登记表：线程安全，变更即落盘。"""

    def __init__(self, state_dir: Path):
        self.state_dir = Path(state_dir)
        self.apps_dir = self.state_dir / "apps"
        self._store = StateStore(self.state_dir / "apps.json")
        self._lock = threading.Lock()
        self._records: dict[str, AppRecord] = {}
        # 已安装 Seal 记录被用户删除的墓碑（删除时刻的
        # installed_at）：保险库旧安装记录同步不许复活它，
        # 只有更新的真安装才重新登记。
        self._seal_deleted_installed_at = 0
        self._details_attempted: set[str] = set()
        self._icon_attempted: set[str] = set()
        self._load()

    def _load(self) -> None:
        healed = False
        try:
            data = self._store.load()
        except Exception:
            data = {}
        if isinstance(data, dict):
            try:
                self._seal_deleted_installed_at = int(
                    data.get("seal_deleted_installed_at") or 0)
            except (TypeError, ValueError):
                self._seal_deleted_installed_at = 0
        for item in data.get("apps", []) if isinstance(data, dict) else []:
            if not isinstance(item, dict) or not item.get("id"):
                continue
            fields = {k: item[k] for k in AppRecord.__dataclass_fields__ if k in item}
            try:
                record = AppRecord(**fields)
            except TypeError:
                continue
            if record.is_seal and not record.installed:
                # 旧数据自愈：内置 Seal 待安装记录移除；
                # 真正装成功过的 Seal 记录保留可续签。
                healed = True
                continue
            if record.installed_at and not record.signed_id:
                # 旧误登记自愈：没签名身份=没真正装成功过，清掉
                # 已安装痕迹，只保留待安装包本身。
                record.installed_at = 0
                record.expires = 0
                record.installed_version = ""
                healed = True
            self._records[record.id] = record
        if healed:
            try:
                self._save_locked()
            except Exception:
                pass

    def _save_locked(self) -> None:
        self._store.save({
            "apps": [asdict(r) for r in self._records.values()],
            "seal_deleted_installed_at":
                self._seal_deleted_installed_at,
        })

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
    ) -> AppRecord | None:
        """仅同步已装 Seal 的安装记录（续签用）；不再创建待安装官方包。

        清单下载 Seal 逻辑停用但保留：恢复时去掉此守卫即可。
        """
        with self._lock:
            record = self._records.get(SEAL_APP_ID)
            if record is None and installed_at and \
                    installed_at <= self._seal_deleted_installed_at:
                # 用户删过这条已安装记录，旧保险库记录不复活
                return None
            if record is None and not (installed_at and signed_id):
                return None
            if record is None and signed_id:
                # 上传的 Seal 包安装后保险库记录也会同步到这里：
                # 已有同签名身份的上传记录就认它，不再造一条
                # seal-official 重复记录（已安装列表出现两个 Seal）。
                existing = next(
                    (r for r in self._records.values()
                     if r.installed
                     and r.signed_id.lower() == signed_id.lower()),
                    None,
                )
                if existing is not None:
                    return existing
            if record is None:
                record = AppRecord(
                    id=SEAL_APP_ID,
                    source="seal",
                    name="Seal",
                    bundle_id=CANONICAL_BUNDLE_ID,
                    imported_at=int(time.time()),
                )
                self._records[SEAL_APP_ID] = record
            # 版本只认真实安装：保险库安装记录是上次经安装器装的
            # 版本，桌面后来更新过就以设备对账的真实版本为准。
            # 同一次安装的重复同步不许把设备修正过的版本盖回旧值；
            # 只有更新的安装（installed_at 更大）才更新版本。
            newer_install = installed_at > record.installed_at
            if version and (newer_install or not record.installed_version):
                record.version = version
            if size:
                record.size = int(size)
            # 同一次/更旧安装的重复同步不许盖掉设备对账修正的
            # 签名 ID 与已安装包的到期时间（旧保险库记录会把
            # 已续签的新有效期盖回旧值）。
            if signed_id and (newer_install or not record.signed_id):
                record.signed_id = signed_id
            # 没有签名身份不认已安装（保险库记录残缺时不误登记）
            if (installed_at and record.signed_id
                    and installed_at >= record.installed_at):
                record.installed_at = int(installed_at)
                if version and (newer_install
                                or not record.installed_version):
                    record.installed_version = version
                if expires and (newer_install or not record.expires):
                    record.expires = int(expires)
            if team_id and (newer_install or not record.team_id):
                record.team_id = team_id
            if cert_serial and (newer_install or not record.cert_serial):
                record.cert_serial = cert_serial
            if signing_email and (newer_install
                                  or not record.signing_email):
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
            record.extensions = [dict(e) for e in info.extensions]
            record.extensions_known = True
            record.plugins = [dict(p) for p in info.plugins]
            record.plugins_known = True
            record.memory_limit = info.memory_limit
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

    def update_details(
        self,
        app_id: str,
        *,
        extensions: list | None = None,
        plugins: list | None = None,
        memory_limit: bool | None = None,
        memory_known: bool = False,
    ) -> None:
        """回填包结构详情（清单已知扩展/缓存包解析），只填真实数据。"""
        with self._lock:
            record = self._records.get(app_id)
            if record is None:
                return
            if extensions is not None:
                record.extensions = [dict(e) for e in extensions]
                record.extensions_known = True
            if plugins is not None:
                record.plugins = [dict(p) for p in plugins]
                record.plugins_known = True
            if memory_known:
                record.memory_limit = memory_limit
            self._save_locked()

    def mark_installed(
        self,
        app_id: str,
        *,
        version: str = "",
        expires: int = 0,
        signed_id: str = "",
        portal_app_id: str = "",
        team_id: str = "",
        cert_serial: str = "",
        signing_email: str = "",
        install_options: dict | None = None,
    ) -> AppRecord | None:
        """install_options 非 None 时（本次是安装）把自定义名/图标/
        内存模式存登记，续签沿用；续签传 None 不动已存自定义。"""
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
            if portal_app_id:
                record.portal_app_id = portal_app_id
            if team_id:
                record.team_id = team_id
            if cert_serial:
                record.cert_serial = cert_serial
            if signing_email:
                record.signing_email = signing_email.strip().lower()
            if install_options is not None:
                record.custom_name = str(
                    install_options.get("app_name") or ""
                )
                mode = str(install_options.get("memory_limit") or "auto")
                record.memory_limit_mode = (
                    mode if mode in ("auto", "off", "on") else "auto"
                )
                icon_png = install_options.get("icon_png")
                if icon_png:
                    self.apps_dir.mkdir(parents=True, exist_ok=True)
                    filename = f"{record.id}-icon.png"
                    target = self.apps_dir / filename
                    target.write_bytes(bytes(icon_png))
                    try:
                        os.chmod(target, 0o600)
                    except OSError:
                        pass
                    record.icon_file = filename
                else:
                    if record.icon_file:
                        try:
                            (self.apps_dir / Path(record.icon_file).name
                             ).unlink()
                        except OSError:
                            pass
                    record.icon_file = ""
            self._save_locked()
            return record

    def icon_path(self, record: AppRecord) -> Path | None:
        if not record.icon_file:
            return None
        path = self.apps_dir / Path(record.icon_file).name
        return path if path.exists() else None

    def update_identity(
        self, app_id: str, *, team_id: str = "", signing_email: str = ""
    ) -> None:
        """回填旧登记缺失的 Team/签名账号，不动安装时间与到期。"""
        with self._lock:
            record = self._records.get(app_id)
            if record is None:
                return
            changed = False
            if team_id and not record.team_id:
                record.team_id = team_id
                changed = True
            if signing_email and not record.signing_email:
                record.signing_email = signing_email.strip().lower()
                changed = True
            if changed:
                self._save_locked()

    def _drop_icon_locked(self, record: AppRecord) -> None:
        if record.icon_file:
            try:
                (self.apps_dir / Path(record.icon_file).name).unlink()
            except OSError:
                pass
            record.icon_file = ""

    def delete(self, app_id: str, which: str) -> bool:
        """which=pending 删包与待安装记录；which=installed 只删登记不卸载。"""
        with self._lock:
            record = self._records.get(app_id)
            if record is None:
                return False
            if which == "pending":
                # A queued bulk action may arrive after installation finished.
                if not record.pending:
                    return False
                if record.ipa_file:
                    try:
                        (self.apps_dir / Path(record.ipa_file).name).unlink()
                    except OSError:
                        pass
                    record.ipa_file = ""
                record.imported_at = 0
                if not record.installed:
                    self._drop_icon_locked(record)
                    del self._records[app_id]
            elif which == "installed":
                if record.is_seal and record.installed_at:
                    self._seal_deleted_installed_at = max(
                        self._seal_deleted_installed_at,
                        record.installed_at)
                record.installed_at = 0
                record.expires = 0
                record.installed_version = ""
                # 删已安装登记：自定义名/图标/内存模式随登记一起清，
                # 待安装包还在时下次安装重新选。
                record.custom_name = ""
                record.memory_limit_mode = "auto"
                self._drop_icon_locked(record)
                if not record.pending:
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

    def reconcile_installed(self, device_apps) -> list:
        """与设备完整已装列表对账：登记已安装但设备上没有的
        （桌面已卸载）移除已安装记录；待安装包保留可重装，
        无待安装包的记录整条删。返回被移除的 app id 列表。
        调用方必须只在确认拿到完整列表后调用。

        device_apps 为 {签名 Bundle ID: {version, build}} 时，
        已安装版本以设备实际安装信息为准自愈修正（桌面更新过
        的版本不许再显示旧登记/清单版本）；纯集合只对账存在性。
        """
        # Bundle ID 大小写不敏感匹配：登记与设备回的大小写
        # 不一致时不许误判桌面卸载、也不许漏修正版本。
        if isinstance(device_apps, dict):
            device_info = {
                str(k).lower(): v for k, v in device_apps.items()}
            device_original = {
                str(k).lower(): str(k) for k in device_apps}
            device_bundle_ids = set(device_info)
        else:
            device_info = {}
            device_original = {str(k).lower(): str(k)
                               for k in device_apps}
            device_bundle_ids = set(device_original)
        removed = []
        changed = False
        with self._lock:
            for record in list(self._records.values()):
                if not record.installed:
                    continue
                # 桌面换证书重签后签名 ID 后缀会变（如 Seal 换
                # Team）：按原 Bundle ID 前缀认同一应用，更新
                # 签名 ID 与真实版本，不误判卸载。
                device_id = record.signed_id.lower()
                if device_id not in device_bundle_ids and record.bundle_id:
                    prefix = record.bundle_id.lower() + "."
                    for candidate in device_bundle_ids:
                        if candidate.startswith(prefix):
                            device_id = candidate
                            break
                if device_id in device_bundle_ids:
                    if device_id != record.signed_id.lower():
                        # 保留设备回的原始大小写
                        record.signed_id = device_original.get(
                            device_id, device_id)
                        changed = True
                    info = device_info.get(device_id) or {}
                    real_version = str(info.get("version") or "")[:40]
                    real_build = str(info.get("build") or "")[:40]
                    if real_version and (
                            record.installed_version != real_version
                            or (record.is_seal
                                and record.version != real_version)):
                        record.installed_version = real_version
                        if record.is_seal:
                            record.version = real_version
                        changed = True
                    if real_build and record.build != real_build:
                        record.build = real_build
                        changed = True
                    continue
                removed.append(record.id)
                record.installed_at = 0
                record.expires = 0
                record.installed_version = ""
                record.portal_app_id = ""
                record.custom_name = ""
                record.memory_limit_mode = "auto"
                self._drop_icon_locked(record)
                if not record.pending:
                    if record.ipa_file:
                        try:
                            (self.apps_dir
                             / Path(record.ipa_file).name).unlink()
                        except OSError:
                            pass
                    del self._records[record.id]
            if removed or changed:
                self._save_locked()
        return removed

    def update_portal_app_ids(self, email: str, mapping: dict,
                              expires_map: dict | None = None) -> None:
        """仅补门户 ID。兼容旧调用方的 expires_map，App ID 到期不证明已装包续签。"""
        wanted = {str(k).lower(): str(v) for k, v in mapping.items() if v}
        if not wanted:
            return
        changed = False
        with self._lock:
            for record in self._records.values():
                if not record.installed:
                    continue
                if email and record.signing_email and \
                        record.signing_email != email.strip().lower():
                    continue
                value = wanted.get(record.signed_id.lower(), "")
                if value and record.portal_app_id != value:
                    record.portal_app_id = value
                    changed = True
            if changed:
                self._save_locked()

    def _backfill_details(self) -> None:
        """旧登记首次快照时解析本地 IPA 回填包详情与图标（图标
        只在 Assets.car/CgBI 时旧版提取不到，登记里是空的）；
        解析失败本进程内不重试，known 保持 False 如实标注。"""
        for record in self.records():
            if record.is_seal:
                continue
            need_details = (
                not record.extensions_known
                and record.id not in self._details_attempted
            )
            need_icon = (
                not record.icon
                and record.id not in self._icon_attempted
            )
            if not need_details and not need_icon:
                continue
            path = self.ipa_path(record)
            if path is None:
                continue
            if need_details:
                self._details_attempted.add(record.id)
                details = inspect_package_details(path)
                if details is not None:
                    self.update_details(
                        record.id,
                        extensions=details["extensions"],
                        plugins=details["plugins"],
                        memory_limit=details["memory_limit"],
                        memory_known=True,
                    )
            if need_icon:
                self._icon_attempted.add(record.id)
                icon = inspect_package_icon(path)
                if icon:
                    with self._lock:
                        current = self._records.get(record.id)
                        if current is not None and not current.icon:
                            current.icon = icon
                            self._save_locked()

    def snapshot(self) -> dict:
        self._backfill_details()
        records = self.records()
        pending = [r for r in records if r.pending]
        installed = [r for r in records if r.installed]
        pending.sort(key=lambda r: (not r.is_seal, -r.imported_at))
        installed.sort(key=lambda r: r.expires or 1 << 62)
        return {
            "pending": [r.public() for r in pending],
            "installed": [r.public(drawer=True) for r in installed],
        }

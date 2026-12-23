"""安装器自更新：只输 seal（mjorb 兼容）查新版，签名清单校验后自动更新。

信任链与首次 curl 安装一致：清单必须经 Ed25519 发布密钥签名
（序号防回滚、未过期），安装包 SHA-256 必须与清单一致，
解包只收 seal_installer/ 与 bin/seal、bin/mjorb，拒绝路径穿越与链接。
无网/校验失败/已是最新都返回状态，调用方用当前版继续打开，
绝不阻塞使用。
"""

from __future__ import annotations

import hashlib
import io
import os
import re
import shutil
import tarfile
import time
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from . import __version__
from .release import ReleaseError, verify_signed_manifest

_MAX_MANIFEST_BYTES = 256 * 1024
_MAX_TARBALL_BYTES = 32 * 1024 * 1024
_MAX_MEMBER_BYTES = 16 * 1024 * 1024
_MAX_MEMBERS = 600
_VERSION_RE = re.compile(r"^\d+(\.\d+){1,3}$")


@dataclass
class StagedUpdate:
    """已下载校验、暂存待换入的新版（签名进行中不换文件）。"""
    version: str
    staging: Path
    app_dir: Path
    bin_path: Path | None = None


@dataclass
class UpdateResult:
    status: str  # updated / staged / current / unavailable / failed
    version: str = __version__
    message: str = ""
    staged: StagedUpdate | None = None


def _version_key(version: str) -> tuple[int, ...] | None:
    if not _VERSION_RE.match(version or ""):
        return None
    return tuple(int(part) for part in version.split("."))


def _fetch(url: str, limit: int, timeout: float) -> bytes:
    if urlsplit(url).scheme != "https":
        raise ValueError("只接受 https 地址")
    request = urllib.request.Request(
        url, headers={"User-Agent": "SealInstaller",
                      "Cache-Control": "no-cache",
                      "Pragma": "no-cache"}
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        if urlsplit(response.geturl()).scheme != "https":
            raise ValueError("重定向到非 https 地址")
        data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError("下载内容过大")
    return data


def fetch_installer_info(manifest_urls, public_key: bytes | None,
                         min_sequence: int, timeout: float = 6.0,
                         fetcher=None) -> dict | None:
    """拉签名清单，返回 installer 段；任一环节失败返回 None。"""
    if not manifest_urls or not public_key:
        return None
    fetch = fetcher or _fetch
    for url in manifest_urls:
        # Pages/CDN 给 manifest.json 带 max-age=600 缓存：不加
        # 时间戳绕缓存，发版后 10 分钟内查到的还是旧清单，
        # 自动更新会误判「已是最新」。
        bust = ("&" if "?" in url else "?") + f"_={int(time.time())}"
        try:
            text = fetch(url + bust, _MAX_MANIFEST_BYTES,
                         timeout).decode("utf-8")
            manifest = verify_signed_manifest(text, public_key, min_sequence)
        except Exception:
            continue
        info = manifest.get("installer")
        if isinstance(info, dict) and _version_key(str(info.get("version") or "")):
            return info
    return None


def _safe_members(archive: tarfile.TarFile) -> dict[str, tarfile.TarInfo]:
    """只收 <root>/seal_installer/** 与 <root>/bin/{seal,mjorb} 普通文件。"""
    members: dict[str, tarfile.TarInfo] = {}
    names = archive.getnames()
    if len(names) > _MAX_MEMBERS:
        raise ValueError("安装包文件过多")
    for member in archive.getmembers():
        name = member.name
        parts = [p for p in name.split("/") if p not in ("", ".")]
        if name.startswith("/") or ".." in parts or len(parts) < 2:
            continue
        rel = "/".join(parts[1:])  # 去掉 seal-installer-<version> 根
        if rel in ("bin/seal", "bin/mjorb") or rel.startswith("seal_installer/"):
            if member.isdir():
                continue
            if not member.isfile() or member.issym() or member.islnk():
                raise ValueError("安装包含链接，拒绝")
            if member.size > _MAX_MEMBER_BYTES:
                raise ValueError("安装包单文件过大")
            members[rel] = member
    if "seal_installer/__init__.py" not in members or \
            "seal_installer/page.html" not in members:
        raise ValueError("安装包缺少程序文件")
    return members


def _extract(data: bytes, staging: Path) -> None:
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        members = _safe_members(archive)
        for rel, member in members.items():
            source = archive.extractfile(member)
            if source is None:
                raise ValueError("安装包文件不可读")
            target = staging / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(source.read())


def install_dir() -> Path | None:
    """a-Shell 安装布局的程序目录（.seal/app）；仓库布局返回 None。"""
    here = Path(__file__).resolve().parent.parent
    if here.name == "app" and here.parent.name == ".seal":
        return here
    return None


def _swap_in(staging: Path, app_dir: Path, bin_path: Path | None) -> None:
    """staging/seal_installer 原子换入 app_dir，失败回滚旧版。"""
    new_pkg = staging / "seal_installer"
    live_pkg = app_dir / "seal_installer"
    backup = app_dir / ".seal_installer.old"
    shutil.rmtree(backup, ignore_errors=True)
    moved_old = False
    try:
        if live_pkg.exists():
            os.replace(live_pkg, backup)
            moved_old = True
        os.replace(new_pkg, live_pkg)
    except OSError:
        if moved_old and not live_pkg.exists():
            os.replace(backup, live_pkg)
        raise
    shutil.rmtree(backup, ignore_errors=True)
    # seal 与 mjorb 两个启动器一起换；包里只有一个时复制给两个名字，
    # mjorb 兼容启动器一并保留。
    launchers = [staging / "bin" / name for name in ("seal", "mjorb")]
    launchers = [item for item in launchers if item.is_file()]
    if bin_path is not None and launchers:
        try:
            bin_path.parent.mkdir(parents=True, exist_ok=True)
            for index, name in enumerate(("seal", "mjorb")):
                source = launchers[min(index, len(launchers) - 1)]
                dest = bin_path.parent / name
                tmp = bin_path.parent / f".{name}.new"
                shutil.copyfile(source, tmp)
                os.chmod(tmp, 0o755)
                os.replace(tmp, dest)
        except OSError:
            pass  # 命令启动器更新失败不回滚程序包


def stage_update(manifest_urls, public_key: bytes | None,
                 min_sequence: int, *, timeout: float = 6.0,
                 app_dir: Path | None = None,
                 bin_path: Path | None = None,
                 current_version: str | None = None,
                 fetcher=None) -> UpdateResult:
    """查新版并下载校验暂存，不换入运行中的程序文件。

    页面服务后台自动更新用：签名/续签进行中只暂存，等空闲再
    apply_staged 换入并重启进程。任何失败都返回状态不抛错，
    旧版原样保留。
    """
    fetch = fetcher or _fetch
    if current_version is None:
        # exec 重启失败时磁盘已是新版、进程还是旧版：按磁盘版
        # 比较，同一版不重复下载换入，更高版照常更新。
        target0 = app_dir if app_dir is not None else install_dir()
        on_disk = disk_version(target0) if target0 is not None else __version__
        current_version = max(
            (__version__, on_disk),
            key=lambda v: _version_key(v) or ())
    info = fetch_installer_info(
        manifest_urls, public_key, min_sequence, timeout, fetcher)
    if info is None:
        return UpdateResult("unavailable", current_version,
                            "查不到新版（无网或清单未配置），用当前版打开。")
    version = str(info.get("version") or "")
    if (_version_key(version) or ()) <= (_version_key(current_version) or ()):
        return UpdateResult("current", current_version)
    target = app_dir if app_dir is not None else install_dir()
    if target is None:
        return UpdateResult("unavailable", current_version,
                            "开发布局不自更新。")
    url = str(info.get("tarball_url") or "")
    expected = str(info.get("tarball_sha256") or "").lower()
    size = info.get("tarball_size")
    if not url or len(expected) != 64:
        return UpdateResult("failed", current_version, "清单缺少安装包信息。")
    staging = target.parent / ".update-staging"
    try:
        data = fetch(url, _MAX_TARBALL_BYTES, max(timeout, 20.0))
        if isinstance(size, int) and size > 0 and len(data) != size:
            raise ValueError("安装包大小不一致")
        if hashlib.sha256(data).hexdigest() != expected:
            raise ValueError("安装包校验失败（SHA-256 不一致）")
        shutil.rmtree(staging, ignore_errors=True)
        staging.mkdir(parents=True)
        _extract(data, staging)
        # 包内版本必须与清单一致，防张冠李戴
        init_text = (staging / "seal_installer" / "__init__.py").read_text(
            encoding="utf-8", errors="replace")
        if f'"{version}"' not in init_text:
            raise ValueError("安装包版本与清单不一致")
        # 语法全检：坏包不许换入，防更新后进程起不来变砖
        for py in (staging / "seal_installer").rglob("*.py"):
            compile(py.read_text(encoding="utf-8"), str(py), "exec")
        if bin_path is None and app_dir is None:
            candidate = Path.home() / "Documents" / "bin" / "seal"
            bin_path = candidate if candidate.parent.is_dir() else None
    except Exception as exc:
        shutil.rmtree(staging, ignore_errors=True)
        return UpdateResult("failed", current_version,
                            f"更新失败（{exc}），用当前版打开。")
    return UpdateResult(
        "staged", version, f"新版 {version} 已下载校验。",
        staged=StagedUpdate(version, staging, target, bin_path))


def apply_staged(staged: StagedUpdate) -> UpdateResult:
    """把暂存新版原子换入；失败回滚旧版（_swap_in 内保证）。"""
    try:
        _swap_in(staged.staging, staged.app_dir, staged.bin_path)
    except Exception as exc:
        return UpdateResult("failed", __version__,
                            f"更新失败（{exc}），用当前版打开。")
    shutil.rmtree(staged.staging, ignore_errors=True)
    return UpdateResult("updated", staged.version,
                        f"已更新到 {staged.version}。")


def discard_staged(staged: StagedUpdate | None) -> None:
    if staged is not None:
        shutil.rmtree(staged.staging, ignore_errors=True)


def check_and_update(manifest_urls, public_key: bytes | None,
                     min_sequence: int, *, timeout: float = 6.0,
                     app_dir: Path | None = None,
                     bin_path: Path | None = None,
                     current_version: str = __version__,
                     fetcher=None) -> UpdateResult:
    """查新版并立即更新（启动时用）；任何失败都返回状态不抛错。"""
    result = stage_update(
        manifest_urls, public_key, min_sequence, timeout=timeout,
        app_dir=app_dir, bin_path=bin_path,
        current_version=current_version, fetcher=fetcher)
    if result.status != "staged" or result.staged is None:
        return result
    return apply_staged(result.staged)


def disk_version(app_dir: Path | None = None) -> str:
    """磁盘上程序包的版本（页面实时刷新盯它）；读不到给当前版。"""
    target = app_dir if app_dir is not None else install_dir()
    if target is None:
        return __version__
    try:
        text = (target / "seal_installer" / "__init__.py").read_text(
            encoding="utf-8", errors="replace")
    except OSError:
        return __version__
    match = re.search(r'__version__\s*=\s*"([^"]+)"', text)
    return match.group(1) if match else __version__

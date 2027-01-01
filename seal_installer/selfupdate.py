"""安装器自更新：只输 seal（mjorb 兼容）查新版，签名清单校验后自动更新。

信任链与首次 curl 安装一致：清单必须经 Ed25519 发布密钥签名
（序号防回滚、未过期），安装包 SHA-256 必须与清单一致，
解包只收 seal_installer/ 与 bin/seal、bin/mjorb，拒绝路径穿越与链接。
无网/校验失败/已是最新都返回状态，调用方用当前版继续打开，
绝不阻塞使用。
"""

from __future__ import annotations

import collections
import hashlib
import http.client
import io
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import threading
import ssl
import tarfile
import time
import urllib.error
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
    # 失败时给用户看的一句话原因（版本行直接显示，不许静默失败）
    reason: str = ""


# 下载停滞判定（MJ 2026-12-24）：不设硬性总时长杀掉正在
# 下载的包；低于 1KB/s 持续 15 秒才判定卡死、换线路。
# 连接超时 10 秒，总上限 300 秒只作兜底，有进度就下完。
_STALL_SPEED_LIMIT = 1024
_STALL_SECONDS = 15.0
_CONNECT_TIMEOUT = 10
_DOWNLOAD_TOTAL_TIMEOUT = 300.0


class _StallTimeout(TimeoutError):
    """下载卡住（低速持续过久）：换线路，不在原地重试。"""


def failure_reason(exc: BaseException) -> str:
    """把更新失败翻成一句人话，版本行和日志共用。"""
    if isinstance(exc, urllib.error.HTTPError):
        return f"下载被拒（HTTP {exc.code}）"
    if isinstance(exc, urllib.error.URLError):
        inner = exc.reason
        if isinstance(inner, BaseException):
            return failure_reason(inner)
        return "连不上下载服务器"
    if isinstance(exc, _StallTimeout):
        return "下载卡住（速度太低），网络不稳"
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return "下载超时，网络不稳"
    if isinstance(exc, ssl.SSLError):
        return "安全连接失败，网络可能被拦截"
    if isinstance(exc, http.client.IncompleteRead):
        return "下载中断，网络不稳"
    if isinstance(exc, (ConnectionResetError, BrokenPipeError,
                        ConnectionAbortedError)):
        return "连接被断开，网络不稳"
    if isinstance(exc, (tarfile.TarError, SyntaxError)):
        return "新版包损坏"
    if isinstance(exc, OSError):
        if exc.errno == 28:
            return "手机剩余空间不够"
        if exc.errno in (1, 13, 30):
            return "没权限写入安装器目录"
        if exc.errno in (51, 65, 101, 110):
            return "连不上下载服务器"
        text = (exc.strerror or str(exc)).strip()
        return f"系统错误：{text}" if text else "系统错误"
    if isinstance(exc, ValueError):
        text = str(exc).strip()
        # 本模块抛的 ValueError 本来就是人话（校验/大小/版本不一致）
        if text and len(text) <= 40 and not text.isascii():
            return text
        return "新版包校验不通过"
    return f"未知错误（{type(exc).__name__}）"


def _retryable(exc: BaseException) -> bool:
    """网络类失败才重试；校验/包损坏/卡住同线路重试也没用。"""
    if isinstance(exc, _StallTimeout):
        return False
    if isinstance(exc, urllib.error.HTTPError):
        return exc.code in (403, 408, 429) or exc.code >= 500
    if isinstance(exc, ValueError):
        return "大小不一致" in str(exc)  # 下载被截断
    return isinstance(exc, (OSError, http.client.HTTPException))


def _version_key(version: str) -> tuple[int, ...] | None:
    if not _VERSION_RE.match(version or ""):
        return None
    return tuple(int(part) for part in version.split("."))


# Range 分片大小：真机 a-Shell 里 Python socket 拉 >16KB 响应
# 必被掐（URL bag 精确断在 16010 字节、更新包大小不一致），
# 系统 curl 拉 348KB 却没事——是 Python socket 路径的问题。
# 每片 8KB 独立请求，单片响应远在截断线以下；片失败只重
# 这一片，不用整包重来。
_RANGE_SLICE = 8192
_SLICE_RETRY_DELAYS = (0.5, 1.5)


class _StallGuard:
    """速率停滞判定：低于 speed_limit 持续 window 秒才判卡死。

    前 window 秒是宽限期（建连/慢启动）；之后看最近 window
    秒的平均速率，有正常进度永远不触发，总时长再长也让它
    下完（300 秒总上限在 deadline 处兜底）。
    """

    def __init__(self, speed_limit: int = _STALL_SPEED_LIMIT,
                 window: float = _STALL_SECONDS, now=None):
        self.speed_limit = speed_limit
        self.window = window
        self.started = time.monotonic() if now is None else now
        self.total = 0
        self.samples = collections.deque([(self.started, 0)])

    def add(self, count: int, now=None) -> None:
        self.total += count
        self._check(time.monotonic() if now is None else now)

    def check(self, now=None) -> None:
        self._check(time.monotonic() if now is None else now)

    def _check(self, now: float) -> None:
        self.samples.append((now, self.total))
        cutoff = now - self.window
        # 保留窗口外最后一个样本作速率起点
        while len(self.samples) > 2 and self.samples[1][0] <= cutoff:
            self.samples.popleft()
        if now - self.started < self.window:
            return
        since, base = self.samples[0]
        span = now - since
        if span >= self.window and \
                (self.total - base) / span < self.speed_limit:
            raise _StallTimeout(
                "下载卡住（低于 1KB/s 持续 15 秒）")


def _read_body(response, limit: int, deadline: float,
               on_bytes=None) -> bytes:
    chunks: list[bytes] = []
    total = 0
    read_chunk = getattr(response, "read1", None) or response.read
    while True:
        if time.monotonic() > deadline:
            raise TimeoutError("下载超时")
        chunk = read_chunk(65536)
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise ValueError("下载内容过大")
        chunks.append(chunk)
        if on_bytes is not None:
            on_bytes(len(chunk), total)
    return b"".join(chunks)


def _fetch_slice(url: str, start: int, limit: int, timeout: float,
                 deadline: float, on_bytes=None
                 ) -> tuple[int, bytes, int | None]:
    """拉一片 [start, start+8KB)；返回 (状态, 数据, 总大小|None)。

    服务器不支持 Range 时回 200 全量，数据就是整包，调用方
    直接用（回退整包下载）。206 校验 Content-Range 起点与
    片长，截断片抛错由调用方单片重试。socket 超时按停滞
    窗口封顶：15 秒没数据就是卡住，换线路而不是原地耗。
    """
    end = start + _RANGE_SLICE - 1
    request = urllib.request.Request(
        url, headers={"User-Agent": "SealInstaller",
                      "Cache-Control": "no-cache",
                      "Pragma": "no-cache",
                      "Accept-Encoding": "identity",
                      "Range": f"bytes={start}-{end}"}
    )
    try:
        with urllib.request.urlopen(
                request, timeout=min(timeout, _STALL_SECONDS)) as response:
            if urlsplit(response.geturl()).scheme != "https":
                raise ValueError("重定向到非 https 地址")
            status = getattr(response, "status", 200)
            if status != 206:
                return status, _read_body(
                    response, limit, deadline, on_bytes), None
            content_range = response.headers.get("Content-Range") or ""
            match = re.match(r"bytes (\d+)-(\d+)/(\d+|\*)", content_range)
            if not match or int(match.group(1)) != start:
                raise ValueError("安装包大小不一致")
            want = int(match.group(2)) - start + 1
            data = _read_body(response, _RANGE_SLICE, deadline, on_bytes)
            if len(data) != want:
                raise ValueError("安装包大小不一致")
            total = None if match.group(3) == "*" else int(match.group(3))
            return status, data, total
    except _StallTimeout:
        raise
    except (socket.timeout, TimeoutError) as exc:
        if str(exc) == "下载超时":  # 300 秒总上限，不是停滞
            raise
        raise _StallTimeout(
            "下载卡住（15 秒没数据）") from exc


def _fetch(url: str, limit: int, timeout: float,
           deadline: float | None = None, on_percent=None,
           expected_size: int | None = None) -> bytes:
    if urlsplit(url).scheme != "https":
        raise ValueError("只接受 https 地址")
    # Range 分片拼装（主地址与 b64 镜像都走这里）：每片独立
    # 请求、单片重试；服务器不支持 Range 回 200 全量就整包
    # 用。停滞按速率判定（_StallGuard），不按总时长一刀切；
    # deadline 是 300 秒兜底上限。on_percent 报 0-100 进度，
    # 终端据此画进度条，不再静默没反应。
    if deadline is None:
        deadline = time.monotonic() + _DOWNLOAD_TOTAL_TIMEOUT
    guard = _StallGuard()
    last_percent = -1

    def emit(done: int, total: int | None) -> None:
        nonlocal last_percent
        if on_percent is None:
            return
        denom = total or expected_size
        if not denom:
            return
        percent = min(100, int(done * 100 / denom))
        if percent != last_percent:
            last_percent = percent
            try:
                on_percent(percent)
            except Exception:
                pass

    parts: list[bytes] = []
    total_size: int | None = None
    start = 0
    emit(0, expected_size)
    while True:
        if time.monotonic() > deadline:
            raise TimeoutError("下载超时")
        guard.check()
        last_exc: BaseException | None = None
        for attempt in range(len(_SLICE_RETRY_DELAYS) + 1):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("下载超时")
            base = start

            def on_bytes(count: int, _total: int, base=base) -> None:
                guard.add(count)
                emit(base + _total, total_size)

            try:
                status, data, total_size = _fetch_slice(
                    url, start, limit, min(timeout, remaining), deadline,
                    on_bytes)
                break
            except urllib.error.HTTPError as exc:
                # 416 且已拼到尾（总大小未知时探尾）：拼装完成
                if exc.code == 416 and parts:
                    emit(start, start)
                    return b"".join(parts)
                raise
            except Exception as exc:
                last_exc = exc
                if attempt >= len(_SLICE_RETRY_DELAYS) or \
                        not _retryable(exc):
                    raise
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("下载超时") from exc
                time.sleep(min(_SLICE_RETRY_DELAYS[attempt], remaining))
        else:  # pragma: no cover - 上面必 break 或 raise
            raise last_exc or ValueError("下载失败")
        if status != 206:
            if len(data) > limit:
                raise ValueError("下载内容过大")
            emit(len(data), len(data))
            return data
        parts.append(data)
        start += len(data)
        if start > limit:
            raise ValueError("下载内容过大")
        emit(start, total_size)
        if total_size is not None:
            if start >= total_size:
                if start != total_size:
                    raise ValueError("安装包大小不一致")
                emit(start, total_size)
                return b"".join(parts)
        elif len(data) < _RANGE_SLICE:
            emit(start, start)
            return b"".join(parts)


def _curl_fetch(url: str, limit: int, deadline: float | None = None,
                on_percent=None,
                expected_size: int | None = None) -> bytes:
    """系统 curl 下整包到临时文件，返回字节。

    真机实证：Python socket 拉大响应被截断/滴水，系统 curl
    拉整包没事（安装行就是 curl）。停滞判定交给 curl：
    --speed-limit 1024 --speed-time 15，低于 1KB/s 持续
    15 秒才停；连接超时 10 秒；--max-time 只作 300 秒兜底，
    有进度就下完。进度按临时文件大小报百分比，终端画条。
    失败抛错不带服务器地址，调用方换镜像/回退 Python 分片。
    """
    if urlsplit(url).scheme != "https":
        raise ValueError("只接受 https 地址")
    curl = shutil.which("curl")
    if not curl:
        raise FileNotFoundError("curl 不存在")
    remaining = _DOWNLOAD_TOTAL_TIMEOUT
    if deadline is not None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("下载超时")
    max_time = max(1, int(min(_DOWNLOAD_TOTAL_TIMEOUT, remaining) + 0.999))
    fd, tmp_name = tempfile.mkstemp(prefix="seal-update-",
                                   suffix=".download")
    os.close(fd)
    tmp = Path(tmp_name)
    stop = threading.Event()

    def watch_file() -> None:
        last = -1
        while not stop.wait(0.25):
            if on_percent is None or not expected_size:
                continue
            try:
                done = tmp.stat().st_size
            except OSError:
                continue
            percent = min(99, int(done * 100 / expected_size))
            if percent != last:
                last = percent
                try:
                    on_percent(percent)
                except Exception:
                    pass

    watcher = threading.Thread(target=watch_file, daemon=True)
    try:
        if on_percent is not None and expected_size:
            try:
                on_percent(0)
            except Exception:
                pass
        cmd = [curl, "--fail", "--location",
               "--connect-timeout", str(_CONNECT_TIMEOUT),
               "--speed-limit", str(_STALL_SPEED_LIMIT),
               "--speed-time", str(int(_STALL_SECONDS)),
               "--max-time", str(max_time),
               "--max-filesize", str(limit),
               "--proto", "=https", "--proto-redir", "=https",
               "--progress-bar", "--output", str(tmp), url]
        try:
            proc = subprocess.Popen(
                cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        except OSError as exc:
            raise ConnectionError("curl 启动失败") from exc
        watcher.start()
        try:
            # 读掉 curl 进度输出防管道堵死；内容不进报错
            # （里面带服务器地址），进度改按文件大小报。
            if proc.stderr is not None:
                read_chunk = getattr(proc.stderr, "read1", None) \
                    or proc.stderr.read
                while read_chunk(4096):
                    pass
            returncode = proc.wait(timeout=max_time + 10)
        except subprocess.TimeoutExpired as exc:
            proc.kill()
            proc.wait()
            raise _StallTimeout("下载卡住，已停止") from exc
        finally:
            stop.set()
            watcher.join(timeout=1)
        if returncode != 0:
            if returncode == 28:  # curl 超时/低速停滞
                raise _StallTimeout(
                    "下载卡住（低于 1KB/s 持续 15 秒）")
            if returncode == 60:
                raise ssl.SSLError("安全连接失败")
            if returncode == 63:
                raise ValueError("下载内容过大")
            raise ConnectionError("下载失败，连接没通")
        try:
            data = tmp.read_bytes()
        except OSError as exc:
            raise ConnectionError("下载文件读不到") from exc
        if len(data) > limit:
            raise ValueError("下载内容过大")
        if on_percent is not None and expected_size:
            try:
                on_percent(100)
            except Exception:
                pass
        return data
    finally:
        stop.set()
        tmp.unlink(missing_ok=True)


def fetch_installer_info(manifest_urls, public_key: bytes | None,
                         min_sequence: int, timeout: float = 6.0,
                         fetcher=None,
                         deadline: float | None = None) -> dict | None:
    """拉签名清单，返回 installer 段；任一环节失败返回 None。"""
    info, _notice = fetch_installer_info_ex(
        manifest_urls, public_key, min_sequence, timeout, fetcher, deadline)
    return info


def fetch_installer_info_ex(manifest_urls, public_key: bytes | None,
                            min_sequence: int, timeout: float = 6.0,
                            fetcher=None,
                            deadline: float | None = None):
    """(installer 段, 密钥轮换提示版本)。清单能解析、版本更新，
    但签名对不上本机公钥（发布密钥轮换）时返回提示版本，
    让界面明说重新跑安装命令，而不是只报查不到新版。"""
    if not manifest_urls or not public_key:
        return None, None

    def fetch(url, limit, fetch_timeout):
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("检查更新超时")
            fetch_timeout = min(fetch_timeout, remaining)
        if fetcher is None:
            return _fetch(url, limit, fetch_timeout, deadline=deadline)
        data = fetcher(url, limit, fetch_timeout)
        if deadline is not None and time.monotonic() > deadline:
            raise TimeoutError("检查更新超时")
        return data

    for url in manifest_urls:
        # Pages/CDN 给 manifest.json 带 max-age=600 缓存：不加
        # 时间戳绕缓存，发版后 10 分钟内查到的还是旧清单，
        # 自动更新会误判「已是最新」。
        bust = ("&" if "?" in url else "?") + f"_={int(time.time())}"
        try:
            text = fetch(url + bust, _MAX_MANIFEST_BYTES,
                         timeout).decode("utf-8")
            manifest = verify_signed_manifest(text, public_key, min_sequence)
        except Exception as exc:
            if "签名校验失败" in str(exc):
                try:
                    env = json.loads(text)
                    ver = str((env.get("manifest") or {})
                              .get("installer", {}).get("version") or "")
                    if _version_key(ver):
                        return None, ver
                except Exception:
                    pass
            continue
        info = manifest.get("installer")
        if isinstance(info, dict) and _version_key(str(info.get("version") or "")):
            return info, None
    return None, None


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
                 fetcher=None, on_progress=None,
                 total_timeout: float | None = None,
                 curl_fetcher=None) -> UpdateResult:
    """查新版并下载校验暂存，不换入运行中的程序文件。

    页面服务后台自动更新用：签名/续签进行中只暂存，等空闲再
    apply_staged 换入并重启进程。任何失败都返回状态不抛错，
    旧版原样保留。on_progress(status, version) 在查到新版
    （available）、开始下载（downloading）、换线路（retry）
    与下载百分比（percent:N）时回调，终端据此画进度条。
    下载优先系统 curl 整包（停滞判定），失败回退 Python
    分片/镜像（同样停滞判定）；总上限 300 秒兜底，有进度
    就下完，不硬杀正在下载的包。curl_fetcher 供测试注入；
    注入 fetcher 时默认不用 curl，避免测试打真网。
    """

    def progress(status: str, version: str) -> None:
        if on_progress is not None:
            try:
                on_progress(status, version)
            except Exception:
                pass
    if total_timeout is None:
        total_timeout = _DOWNLOAD_TOTAL_TIMEOUT
    deadline = time.monotonic() + total_timeout

    def fetch(url, limit, fetch_timeout, on_percent=None,
              expected_size=None):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("下载超时")
        fetch_timeout = min(fetch_timeout, remaining)
        if fetcher is None:
            data = _fetch(url, limit, fetch_timeout, deadline=deadline,
                          on_percent=on_percent,
                          expected_size=expected_size)
        else:
            data = fetcher(url, limit, fetch_timeout)
        if time.monotonic() > deadline:
            raise TimeoutError("下载超时")
        return data

    if current_version is None:
        # exec 重启失败时磁盘已是新版、进程还是旧版：按磁盘版
        # 比较，同一版不重复下载换入，更高版照常更新。
        target0 = app_dir if app_dir is not None else install_dir()
        on_disk = disk_version(target0) if target0 is not None else __version__
        current_version = max(
            (__version__, on_disk),
            key=lambda v: _version_key(v) or ())
    info, rotated = fetch_installer_info_ex(
        manifest_urls, public_key, min_sequence, timeout, fetcher,
        deadline=deadline)
    if info is None and rotated and \
            (_version_key(rotated) or ()) > (_version_key(current_version) or ()):
        return UpdateResult(
            "failed", rotated,
            "发布密钥已轮换，旧版无法自动更新到 %s。"
            "请在 a-Shell 里重新跑安装命令："
            "curl -fsSL https://3188447354.github.io/seal-installer/install.sh | sh"
            % rotated,
            reason="发布密钥已轮换，请重新跑安装命令")
    if info is None:
        if time.monotonic() >= deadline:
            return UpdateResult(
                "unavailable", current_version,
                "检查更新超时，用当前版打开。",
                reason="检查更新超时")
        return UpdateResult("unavailable", current_version,
                            "查不到新版（无网或清单未配置），用当前版打开。",
                            reason="查不到新版（无网或清单未配置）")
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
        return UpdateResult("failed", version, "清单缺少安装包信息。",
                            reason="清单缺少安装包信息")
    progress("available", version)
    # 镜像兜底：清单同目录的 seal-installer.tar.gz（Pages 主机
    # 真机能通，github.com release 跳转常被掐）。镜像不存在时
    # 404 一次就过，不影响主地址重试；SHA 校验保证镜像可信。
    mirrors = []
    for manifest_url in manifest_urls or ():
        base = str(manifest_url).split("?", 1)[0].rsplit("/", 1)[0]
        if not base.startswith("https://"):
            continue
        # .b64 是发布时放 Pages 的文本镜像（快照推送拒二进制），
        # 纯 .tar.gz 镜像留作以后能直放二进制时的兼容。
        for name in ("seal-installer.tar.gz.b64",
                     "seal-installer.tar.gz"):
            mirror = f"{base}/{name}"
            if mirror != url and mirror not in mirrors:
                mirrors.append(mirror)
    staging = target.parent / ".update-staging"
    progress("downloading", version)
    try:
        if curl_fetcher is not None:
            curl_fetch = curl_fetcher
        elif fetcher is None and shutil.which("curl"):
            curl_fetch = _curl_fetch
        else:
            curl_fetch = None
        data = _download_tarball(
            fetch, url, mirrors, expected, size,
            max(timeout, 30.0), deadline=deadline,
            curl_fetch=curl_fetch,
            on_percent=lambda n: progress(f"percent:{n}", version),
            on_retry=lambda: progress("retry", version))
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
        reason = failure_reason(exc)
        # version 给新版本号：版本行要显示「有新版 X，原因」，
        # 给当前版会被页面当成没新版只报一句无头失败。
        return UpdateResult("failed", version,
                            f"更新到 {version} 失败（{reason}），"
                            "用当前版打开。",
                            reason=reason)
    return UpdateResult(
        "staged", version, f"新版 {version} 已下载校验。",
        staged=StagedUpdate(version, staging, target, bin_path))


def _verify_download(data: bytes, candidate: str, expected: str,
                     size) -> bytes:
    """验大小/SHA（b64 镜像先解码）；不对抛错，绝不换入。"""
    if candidate.endswith(".b64"):
        import base64

        try:
            data = base64.b64decode(
                b"".join(data.split()), validate=True)
        except Exception:
            raise ValueError("安装包校验失败（镜像解码失败）")
    if isinstance(size, int) and size > 0 and len(data) != size:
        raise ValueError("安装包大小不一致")
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError("安装包校验失败（SHA-256 不一致）")
    return data


def _expected_wire_size(candidate: str, size) -> int | None:
    """进度条分母：b64 镜像按编码后大小估。"""
    if not isinstance(size, int) or size <= 0:
        return None
    if candidate.endswith(".b64"):
        return size * 4 // 3 + 1024
    return size


def _download_tarball(fetch, url: str, mirrors: list[str],
                      expected: str, size, timeout: float,
                      deadline: float | None = None,
                      curl_fetch=None, on_percent=None,
                      on_retry=None) -> bytes:
    """下载安装包并验大小/SHA；卡住/失败快速换线路。

    顺序：curl 主地址 → curl 镜像 → curl 主地址重试；curl
    不存在或全失败，再 Python 分片主地址 → 镜像。主地址
    卡住（停滞判定约 15 秒）立刻切镜像，不在主地址耗满
    预算；有正常进度不打断，总上限 deadline 兜底。全部
    失败抛主地址的异常（原因最有代表性，镜像 404 不盖掉
    真因），报错不带服务器地址。
    """
    if deadline is None:
        deadline = time.monotonic() + _DOWNLOAD_TOTAL_TIMEOUT
    phases: list[tuple[str, list[str]]] = []
    if curl_fetch is not None:
        phases.append(("curl", [url] + mirrors + [url]))
    phases.append(("python", [url] + mirrors))
    primary_exc: BaseException | None = None
    last_exc: BaseException | None = None
    attempts = 0
    for phase, plan in phases:
        for candidate in plan:
            if time.monotonic() >= deadline:
                raise TimeoutError("下载超时")
            if attempts and on_retry is not None:
                try:
                    on_retry()
                except Exception:
                    pass
            attempts += 1
            wire_size = _expected_wire_size(candidate, size)
            try:
                if phase == "curl":
                    data = curl_fetch(
                        candidate, _MAX_TARBALL_BYTES * 2,
                        deadline=deadline, on_percent=on_percent,
                        expected_size=wire_size)
                else:
                    data = fetch(
                        candidate, _MAX_TARBALL_BYTES * 2, timeout,
                        on_percent=on_percent, expected_size=wire_size)
                return _verify_download(data, candidate, expected, size)
            except Exception as exc:
                last_exc = exc
                if candidate == url and primary_exc is None:
                    primary_exc = exc
                if time.monotonic() >= deadline:
                    raise TimeoutError("下载超时") from exc
                if phase == "curl" and isinstance(
                        exc, FileNotFoundError):
                    break  # curl 不存在：直接回退 Python 分片
                # 不在这里睡：换线路要快，停滞判定已经等过
                # 15 秒，再睡只会让终端继续没反应。
                continue
    raise primary_exc or last_exc or ValueError("下载失败")


def apply_staged(staged: StagedUpdate) -> UpdateResult:
    """把暂存新版原子换入；失败回滚旧版（_swap_in 内保证）。"""
    try:
        _swap_in(staged.staging, staged.app_dir, staged.bin_path)
    except Exception as exc:
        reason = failure_reason(exc)
        return UpdateResult("failed", staged.version,
                            f"更新到 {staged.version} 失败（{reason}），"
                            "用当前版打开。",
                            reason=reason)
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
                     fetcher=None, on_progress=None,
                     total_timeout: float | None = None,
                     curl_fetcher=None) -> UpdateResult:
    """查新版并立即更新（启动时用）；任何失败都返回状态不抛错。

    同版本不下载（stage_update 直接返回 current）；有新版才
    下载换入，on_progress 透传给终端打印下载进度。
    """
    result = stage_update(
        manifest_urls, public_key, min_sequence, timeout=timeout,
        app_dir=app_dir, bin_path=bin_path,
        current_version=current_version, fetcher=fetcher,
        on_progress=on_progress,
        total_timeout=total_timeout,
        curl_fetcher=curl_fetcher)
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

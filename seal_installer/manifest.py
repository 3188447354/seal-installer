"""Seal IPA 发布清单：选择版本、下载、校验。

清单是安装器唯一的下载依据：写明版本、最低 iOS、大小、SHA-256
和多个镜像地址。下载后先验大小与哈希，校验不过绝不进入签名。
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_VERSION_RE = re.compile(r"^\d+(\.\d+)*$")


class ManifestError(Exception):
    pass


@dataclass(frozen=True)
class SealRelease:
    version: str
    build: int
    min_ios: str
    size: int
    sha256: str
    urls: tuple[str, ...]
    bundle_id: str = "com.mjorb.seal"
    extensions: tuple[str, ...] = ()
    entitlements_sha256: str = ""

    @property
    def filename(self) -> str:
        return f"Seal-{self.version}.ipa"


def _version_key(version: str) -> tuple[int, ...]:
    if not _VERSION_RE.match(version):
        raise ManifestError(f"版本号格式无效：{version!r}")
    return tuple(int(part) for part in version.split("."))


def _check_url(url: str) -> None:
    parsed = urlparse(url)
    if parsed.scheme == "https":
        return
    # 本地开发/测试允许 http://127.0.0.1 与 file://，正式清单必须 https。
    if parsed.scheme == "http" and parsed.hostname in ("127.0.0.1", "localhost"):
        return
    if parsed.scheme == "file":
        return
    raise ManifestError(f"下载地址必须使用 https：{url}")


def parse_manifest(data: dict) -> list[SealRelease]:
    if data.get("schema") != 1:
        raise ManifestError("清单 schema 不受支持")
    releases: list[SealRelease] = []
    for item in data.get("releases", []):
        sha256 = str(item.get("sha256", "")).lower()
        if not _SHA256_RE.match(sha256):
            raise ManifestError("清单里有无效的 sha256")
        size = int(item.get("size", 0))
        if size <= 0:
            raise ManifestError("清单里有无效的文件大小")
        urls = tuple(str(u) for u in item.get("urls", []))
        if not urls:
            raise ManifestError("清单里有版本没有下载地址")
        for url in urls:
            _check_url(url)
        version = str(item.get("version", ""))
        _version_key(version)
        # 清单没写 min_ios 时按 Seal 本体最低系统 17.4，不硬编码 27：
        # 已有配对记录的低版本设备不许被清单默认值挡在下载外。
        min_ios = str(item.get("min_ios", "17.4"))
        _version_key(min_ios)
        extensions = tuple(
            str(e) for e in item.get("extensions", []) if isinstance(e, str)
        )
        entitlements_sha = str(item.get("entitlements_sha256", "")).lower()
        if entitlements_sha and not _SHA256_RE.match(entitlements_sha):
            raise ManifestError("清单里有无效的 entitlements_sha256")
        releases.append(
            SealRelease(
                version=version,
                build=int(item.get("build", 0)),
                min_ios=min_ios,
                size=size,
                sha256=sha256,
                urls=urls,
                bundle_id=str(item.get("bundle_id", "com.mjorb.seal")),
                extensions=extensions,
                entitlements_sha256=entitlements_sha,
            )
        )
    if not releases:
        raise ManifestError("清单里没有可用版本")
    return releases


def load_manifest(text: str) -> list[SealRelease]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ManifestError(f"清单不是合法 JSON：{exc}") from exc
    return parse_manifest(data)


def select_release(releases: list[SealRelease], ios_version: str) -> SealRelease:
    """选当前系统能装的最高版本；系统版本读不到时选最高版本不拦截，
    真装不上由安装阶段如实报错，不在下载前误挡。"""
    if not ios_version:
        return max(releases, key=lambda r: (_version_key(r.version), r.build))
    ios_key = _version_key(ios_version)
    usable = [r for r in releases if _version_key(r.min_ios) <= ios_key]
    if not usable:
        raise ManifestError(f"没有支持 iOS {ios_version} 的 Seal 版本")
    return max(usable, key=lambda r: (_version_key(r.version), r.build))


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_file(path: Path, release: SealRelease) -> None:
    actual_size = path.stat().st_size
    if actual_size != release.size:
        raise ManifestError(
            f"Seal IPA 大小不对：清单 {release.size}，实际 {actual_size}"
        )
    actual_sha = sha256_file(path)
    if actual_sha != release.sha256:
        raise ManifestError("Seal IPA 校验失败（SHA-256 不一致），已拒绝使用")


class _RestrictedRedirect(urllib.request.HTTPRedirectHandler):
    """重定向只去清单镜像域名，禁止 https 降级。"""

    def __init__(self, allowed_hosts: set[str]):
        self.allowed_hosts = allowed_hosts

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urlparse(newurl)
        host = (parsed.hostname or "").lower()
        github_asset = (
            "github.com" in self.allowed_hosts
            and host.endswith(".githubusercontent.com")
        )
        if parsed.scheme == "https" and (host in self.allowed_hosts or github_asset):
            return super().redirect_request(req, fp, code, msg, headers, newurl)
        if parsed.scheme == "http" and host in ("127.0.0.1", "localhost"):
            return super().redirect_request(req, fp, code, msg, headers, newurl)
        raise ManifestError(f"下载重定向到未允许的地址：{newurl}")


def _download_one(
    url: str,
    part: Path,
    expected_size: int,
    timeout: float,
    allowed_hosts: set[str] | None = None,
) -> None:
    """下载到 .part 文件，支持断点续传；边写边限大小，超限立即停。"""
    offset = part.stat().st_size if part.exists() else 0
    if offset > expected_size:
        part.unlink()
        offset = 0
    if offset == expected_size:
        return
    request = urllib.request.Request(url, headers={"User-Agent": "SealInstaller"})
    if offset:
        request.add_header("Range", f"bytes={offset}-")
    opener = urllib.request.build_opener(
        _RestrictedRedirect(allowed_hosts or set())
    )
    with opener.open(request, timeout=timeout) as response:
        status = getattr(response, "status", 200)
        mode = "ab" if offset and status == 206 else "wb"
        written = offset if mode == "ab" else 0
        with part.open(mode) as handle:
            while True:
                chunk = response.read(1024 * 256)
                if not chunk:
                    break
                written += len(chunk)
                if written > expected_size:
                    raise ManifestError("Seal IPA 下载超过清单大小，已停止")
                handle.write(chunk)


def download_release(
    release: SealRelease, dest_dir: Path, timeout: float = 60.0
) -> Path:
    """按镜像顺序下载 Seal IPA，校验通过后原子落位。"""
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / release.filename
    if dest.exists():
        try:
            verify_file(dest, release)
            return dest
        except ManifestError:
            dest.unlink()
    part = dest.with_suffix(dest.suffix + ".part")
    allowed_hosts = {
        (urlparse(u).hostname or "").lower() for u in release.urls
    }
    errors: list[str] = []
    for url in release.urls:
        # 真机 github 下载常 TLS 握手超时/中途断：同地址重试
        # 3 次，.part 断点续传，不用从头下。
        for _attempt in range(3):
            try:
                _download_one(url, part, release.size, timeout,
                              allowed_hosts)
                verify_file(part, release)
                os.replace(part, dest)
                return dest
            except Exception as exc:
                errors.append(f"{url}: {exc}")
                if part.exists() and part.stat().st_size > release.size:
                    part.unlink()
    raise ManifestError("Seal IPA 下载失败：" + "；".join(errors))

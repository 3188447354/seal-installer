"""User-initiated public HTTPS imports. Never forward browser or Apple credentials."""
from __future__ import annotations

import hashlib
import http.client
import io
import ipaddress
import json
import socket
import time
from urllib.parse import quote, urljoin, urlsplit

from .apps import MAX_UPLOAD_BYTES


class ImportProblem(ValueError):
    pass


def address(url):
    if (not isinstance(url, str) or not url or len(url) > 4096
            or any(ord(c) < 33 or c == "\\" for c in url)):
        raise ImportProblem("请输入有效的 HTTPS 链接")
    u = urlsplit(url)
    if (u.scheme != "https" or not u.hostname or u.username is not None
            or u.port not in (None, 443) or "%" in u.hostname):
        raise ImportProblem("仅支持不含登录信息的公网 HTTPS 链接")
    return u


def public_ip(host):
    answers = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    for answer in answers:
        ip = ipaddress.ip_address(answer[4][0])
        if (not ip.is_global or ip.is_multicast or ip.is_reserved
                or getattr(ip, "ipv4_mapped", None) or getattr(ip, "sixtofour", None)):
            raise ImportProblem("不能访问本地或保留地址")
    return answers[0][4][0]


class PublicConnection(http.client.HTTPSConnection):
    def connect(self):
        # Pin the checked numeric address, retaining the original TLS hostname.
        sock = socket.create_connection((public_ip(self.host), 443), self.timeout)
        try:
            self.sock = self._context.wrap_socket(sock, server_hostname=self.host)
        except BaseException:
            sock.close()
            raise


def download(url, stream, limit, digest="", progress=None):
    deadline = time.monotonic() + (900 if limit == MAX_UPLOAD_BYTES else 45)
    for _ in range(6):
        u = address(url)
        conn = PublicConnection(u.hostname.encode("idna").decode(), timeout=25)
        try:
            target = quote(u.path or "/", safe="/%:@!$&'()*+,;=-._~")
            if u.query:
                target += "?" + quote(u.query, safe="/%:@!$&'()*+,;=-._~?")
            conn.request("GET", target, headers={"User-Agent": "Seal-Installer"})
            with conn.getresponse() as response:
                if response.status in (301, 302, 303, 307, 308):
                    url = urljoin(url, response.getheader("Location") or "")
                    continue
                if response.status != 200:
                    raise ImportProblem(f"下载失败（HTTP {response.status}）")
                size = response.length
                if size is not None and size > limit:
                    raise ImportProblem("文件超过大小限制")
                sha = hashlib.sha256()
                count = 0
                while True:
                    if time.monotonic() > deadline:
                        raise ImportProblem("下载超时，请重试")
                    chunk = response.read1(256 * 1024)
                    if not chunk:
                        break
                    count += len(chunk)
                    if count > limit:
                        raise ImportProblem("文件超过大小限制")
                    if progress:
                        progress(count, size)
                    sha.update(chunk)
                    stream.write(chunk)
                if not count or (size is not None and size != count):
                    raise ImportProblem("下载不完整，请重试")
                if digest and sha.hexdigest() != digest.lower():
                    raise ImportProblem("文件与源提供的 SHA-256 不符")
                return url
        finally:
            conn.close()
    raise ImportProblem("重定向次数过多")


def read_source(url, progress=None):
    buf = io.BytesIO()
    final = download(url, buf, 5 * 1024 * 1024, progress=progress)
    data = json.loads(buf.getvalue().decode("utf-8-sig"))
    if not isinstance(data, dict) or not isinstance(data.get("apps"), list):
        raise ImportProblem("源需要包含 apps 数组")
    apps = []
    for item in data["apps"]:
        if not isinstance(item, dict):
            continue
        versions = item.get("versions")
        choices = versions if isinstance(versions, list) and versions else [item]
        for version in choices:
            if not isinstance(version, dict):
                continue
            link = version.get("downloadURL") or version.get("downloadUrl")
            if not isinstance(link, str) or not link.strip():
                continue
            try:
                link = urljoin(final, link.strip())
                address(link)
            except ValueError:
                continue
            apps.append({
                "name": str(item.get("name") or item.get("bundleIdentifier") or "IPA")[:120],
                "bundle": str(item.get("bundleIdentifier") or "")[:250],
                "version": str(version.get("version") or "")[:48],
                "url": link, "sha256": str(version.get("sha256") or "")[:128],
            })
            break
        if len(apps) >= 1000:
            break
    if data["apps"] and not apps:
        raise ImportProblem("源中没有可用的 HTTPS 下载地址")
    return {"name": str(data.get("name") or address(url).hostname)[:120], "apps": apps}

"""HTTP/1.1 client: what Seal asks of one. GET, HEAD, POST, PUT and
PATCH with headers and a body, redirects followed, gzip and deflate answers
unpacked, a body read whole or a piece at a time, a time limit, and a
connection kept for the next request to the same host (GrandSlam's client
keeps none). Plus the WebSocket anisette provisioning talks over.

TLS checks against the system's roots and Apple's own root (GrandSlam and
the developer services present certificates under it). Errors name their
cause (DNS, refused, reset, TLS, time), not only "request failed"."""

import base64
import http.client
import json as _json
import os
import pkgutil
import re
import select
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
import urllib.parse
import urllib.request
import zlib

IDLE = 45.0          # an idle kept connection older than this is dropped


class HttpError(Exception):
    def __init__(self, message, timeout=False):
        super().__init__(message)
        self.timeout = timeout


def _tls_context():
    ctx = ssl.create_default_context()
    if not ctx.cert_store_stats().get("x509_ca"):
        try:
            import certifi
            ctx.load_verify_locations(certifi.where())
        except (ImportError, OSError):
            pass
    for name in ("AppleRootCA.pem", "AppleRootCAG3.pem"):
        ctx.load_verify_locations(
            cadata=pkgutil.get_data(__package__, "certs/" + name).decode("ascii")
        )
    return ctx


_CTX = None
_CTX_LOCK = threading.Lock()


def tls_context():
    global _CTX
    with _CTX_LOCK:
        if _CTX is None:
            _CTX = _tls_context()
        return _CTX


def cause(e):
    """What went wrong, in words."""
    if isinstance(e, HttpError):
        return str(e)
    if isinstance(e, socket.gaierror):
        return "DNS lookup failed (%s)" % (e.strerror or e)
    if isinstance(e, (socket.timeout, TimeoutError)):
        return "it did not answer in time"
    if isinstance(e, ConnectionRefusedError):
        return "connection refused"
    if isinstance(e, ConnectionResetError):
        return "connection reset"
    if isinstance(e, ssl.SSLCertVerificationError):
        return "TLS certificate not trusted (%s)" % e.verify_message
    if isinstance(e, ssl.SSLError):
        return "TLS failed (%s)" % (e.reason or e)
    if isinstance(e, (http.client.RemoteDisconnected, http.client.IncompleteRead)):
        return "the server closed the connection"
    if isinstance(e, OSError) and e.strerror:
        return e.strerror
    return str(e) or type(e).__name__


class Headers:
    """Header fields in order; names compare without case."""

    def __init__(self, pairs=()):
        self.pairs = []
        if isinstance(pairs, Headers):
            pairs = pairs.pairs
        for k, v in (pairs.items() if isinstance(pairs, dict) else pairs):
            self[k] = v

    def get(self, name, default=None):
        low = name.lower()
        for k, v in self.pairs:
            if k.lower() == low:
                return v
        return default

    def __contains__(self, name):
        return self.get(name) is not None

    def __setitem__(self, name, value):
        value = str(value).replace("\r", " ").replace("\n", " ")
        low = name.lower()
        self.pairs = [(k, v) for k, v in self.pairs if k.lower() != low] + [(name, value)]

    def update(self, other):
        for k, v in (other.pairs if isinstance(other, Headers) else other.items()):
            self[k] = v

    def copy(self):
        return Headers(self.pairs)

    def remove(self, name):
        low = name.lower()
        self.pairs = [(k, v) for k, v in self.pairs if k.lower() != low]


class Response:
    def __init__(self, raw, conn, url, release):
        self.raw = raw
        self.status = raw.status
        self.url = url
        self.headers = Headers(raw.getheaders())
        self._conn = conn
        self._release = release
        encoding = (self.headers.get("Content-Encoding") or "").lower()
        self._inflate = zlib.decompressobj(47) if encoding in ("gzip", "x-gzip", "deflate") else None
        self._inflate_tail = b""
        self._done = False

    @property
    def ok(self):
        return 200 <= self.status < 300

    def content_length(self):
        if self._inflate is not None:
            return None
        try:
            return int(self.headers.get("Content-Length"))
        except (TypeError, ValueError):
            return None

    def chunk(self, size=8192):
        """The next piece of the body as the server meant it (b"" at its
        end). Decompression output is capped per piece so a compressed
        bomb cannot expand without bound in one call.

        Small reads on purpose: on the phone a large answer (URL bag,
        provisioning profile) kept dying after exactly 16010 bytes --
        about one TLS record (16 KiB max) -- when read1 was asked for
        a megabyte at once. Draining in 8 KiB pieces, with the small
        receive window set at connect time, paces the sender instead
        of letting it blast a whole record into a path that resets."""
        while not self._done:
            if self._inflate is not None and self._inflate_tail:
                data = self._inflate.decompress(self._inflate_tail, 1 << 18)
                self._inflate_tail = self._inflate.unconsumed_tail
                if data:
                    return data
                continue
            try:
                data = self.raw.read1(size) if hasattr(self.raw, "read1") else self.raw.read(size)
            except Exception as e:
                self.close(False)
                raise HttpError("the answer broke off: %s" % cause(e), isinstance(e, socket.timeout)) from e
            if not data:
                self._done = True
                if self._inflate is not None and not self._inflate.eof:
                    # gzip/deflate 流没走到结尾就断了：flush 只会给出
                    # 半截明文，当完整响应解析必然炸在 XML/JSON 中间。
                    self.close(False)
                    raise HttpError("the answer broke off: "
                                    "compressed body truncated")
                tail = self._inflate.flush() if self._inflate is not None else b""
                self.close(not self.raw.will_close)
                return tail
            if self._inflate is not None:
                data = self._inflate.decompress(data, 1 << 18)
                self._inflate_tail = self._inflate.unconsumed_tail
                if not data:
                    continue
            return data
        return b""

    def read(self, limit=64 << 20):
        parts = []
        total = 0
        expected = self.content_length()
        while True:
            piece = self.chunk()
            if not piece:
                if expected is not None and total != expected:
                    # 连接提前断开时 read1 只回半截再回空，不核对
                    # Content-Length 就会把截断包当完整响应交上去，
                    # 上层在 XML 第 374 行之类的地方炸 parse 错误。
                    raise HttpError(
                        "the answer broke off: %d of %d bytes"
                        % (total, expected))
                return b"".join(parts)
            total += len(piece)
            if total > limit:
                self.close(False)
                raise HttpError("the answer is larger than %d bytes" % limit)
            parts.append(piece)

    def text(self):
        return self.read().decode("utf-8", "replace")

    def json(self):
        try:
            return _json.loads(self.read() or b"null")
        except ValueError as e:
            raise HttpError("the answer is not JSON (%s)" % e) from e

    def close(self, keep=False):
        if self._conn is not None:
            self._release(self._conn, keep and self._done)
            self._conn = None


def _dropped(conn):
    """Whether a kept connection is gone: an idle one has nothing to read
    unless the server closed it, or its network did (Wi-Fi turned off: a
    request on it waited out its whole timeout, as urllib3 checks before it
    reuses one)."""
    if conn.sock is None:
        return True
    try:
        return bool(select.select([conn.sock], [], [], 0)[0])
    except (OSError, ValueError):
        return True


def _proxy_for(scheme, host):
    if urllib.request.proxy_bypass(host):
        return None
    proxy = urllib.request.getproxies().get(scheme)
    if not proxy:
        return None
    p = urllib.parse.urlsplit(proxy if "://" in proxy else "http://" + proxy)
    return p.hostname, p.port or 80


class _CurlRaw:
    """curl 子进程结果适配成 Response 认的 raw 形状。"""

    will_close = True

    def __init__(self, status, header_pairs, body):
        self.status = status
        self._headers = header_pairs
        self._body = body
        self._pos = 0

    def getheaders(self):
        return list(self._headers)

    def read1(self, size=8192):
        piece = self._body[self._pos:self._pos + size]
        self._pos += len(piece)
        return piece

    read = read1


def _write_private(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def _curl_quote(value):
    return '"' + str(value).replace("\\", "\\\\").replace('"', '\\"') + '"'


def _curl_request(method, url, headers, body, timeout):
    """经系统 curl 发一次请求，返回 _CurlRaw；任何失败抛 HttpError。

    真机证据：a-Shell 里 Python socket 拉 >16KB 响应必被掐
    （URL bag 精确断在 16010 字节），系统 curl 拉几百 KB 没事
    ——网络栈不同。大响应（描述文件、URL bag）优先走 curl。

    请求头（含 token）与请求体只经 0600 临时文件传递，绝不进
    argv（进程列表可见）也不进日志；临时目录用完即删。只收
    https、不跟重定向（3xx 交回 Python 传输按原规则处理、
    跨源剥敏感头）、不读环境代理（与凭据流量不走代理一致）。
    gzip 不让 curl 解，留给 Response 按 Content-Encoding 解，
    与 Python 路径行为一致。
    """
    u = urllib.parse.urlsplit(url)
    if u.scheme != "https" or not u.hostname:
        raise HttpError("curl transport: not an https address")
    budget = max(5.0, min(float(timeout), 30.0))
    with tempfile.TemporaryDirectory(prefix="seal-http-") as tmp:
        config_path = os.path.join(tmp, "curl.conf")
        head_path = os.path.join(tmp, "head")
        body_out_path = os.path.join(tmp, "body.out")
        lines = [
            "url = %s" % _curl_quote(url),
            "request = %s" % _curl_quote(method),
            "output = %s" % _curl_quote(body_out_path),
            "dump-header = %s" % _curl_quote(head_path),
            "max-time = %s" % _curl_quote("%.1f" % budget),
            "connect-timeout = %s" % _curl_quote(
                "%.1f" % min(15.0, budget)),
            "noproxy = %s" % _curl_quote("*"),
            "proto = %s" % _curl_quote("=https"),
            "silent",
            "show-error",
        ]
        for name, value in headers.pairs:
            if name.lower() in ("content-length", "host"):
                continue    # curl 按请求体/地址自己算，重复会冲突
            lines.append("header = %s" % _curl_quote(
                "%s: %s" % (name, value)))
        if body is not None or method in ("POST", "PUT", "PATCH"):
            body_in_path = os.path.join(tmp, "body.in")
            _write_private(body_in_path, body or b"")
            lines.append("data-binary = %s" % _curl_quote(
                "@" + body_in_path))
        _write_private(config_path,
                       ("\n".join(lines) + "\n").encode("utf-8"))
        try:
            proc = subprocess.run(
                ["curl", "-K", config_path],
                capture_output=True, timeout=budget + 5)
        except (OSError, subprocess.SubprocessError) as e:
            # curl 不存在/子进程不可用/超时：上层回退 Python 传输
            raise HttpError("curl transport unavailable: %s"
                            % type(e).__name__) from e
        if proc.returncode != 0:
            # stderr 可能带地址，只报退出码，不进日志原文
            raise HttpError("curl transport failed (exit %d)"
                            % proc.returncode)
        try:
            with open(head_path, "rb") as f:
                head = f.read(256 * 1024)
            if os.path.getsize(body_out_path) > (64 << 20):
                raise HttpError("the answer is larger than %d bytes"
                                % (64 << 20))
            with open(body_out_path, "rb") as f:
                data = f.read()
        except OSError as e:
            raise HttpError("curl transport: %s" % cause(e)) from e
    # dump-header 可能含多段（100-continue 等），取最后一段
    blocks = [b for b in re.split(rb"\r?\n\r?\n", head) if b.strip()]
    if not blocks:
        raise HttpError("curl transport: no answer head")
    head_lines = blocks[-1].splitlines()
    match = re.match(rb"HTTP/[\d.]+ (\d{3})", head_lines[0])
    if not match:
        raise HttpError("curl transport: bad answer head")
    status = int(match.group(1))
    if status in (301, 302, 303, 307, 308):
        # 重定向交回 Python 路径（跨源剥头规则在那边）
        raise HttpError("curl transport: redirect")
    pairs = []
    for line in head_lines[1:]:
        if b":" in line:
            name, value = line.split(b":", 1)
            pairs.append((name.decode("latin-1").strip(),
                          value.decode("latin-1").strip()))
    return _CurlRaw(status, pairs, data)


class Client:
    """`fresh`: a new connection for every request. Thread-safe."""

    def __init__(self, timeout=30.0, user_agent=None, fresh=False, allow_proxy=False):
        self.timeout = timeout
        self.user_agent = user_agent
        self.fresh = fresh
        # Credential traffic must not silently follow environment proxies.
        self.allow_proxy = allow_proxy
        self._idle = {}
        self._lock = threading.Lock()

    def _connect(self, scheme, host, port, timeout):
        proxy = _proxy_for(scheme, host) if self.allow_proxy else None
        if scheme == "https":
            if proxy:
                c = http.client.HTTPSConnection(proxy[0], proxy[1], timeout=timeout, context=tls_context())
                c.set_tunnel(host, port)
            else:
                c = http.client.HTTPSConnection(host, port, timeout=timeout, context=tls_context())
        elif proxy:
            c = http.client.HTTPConnection(proxy[0], proxy[1], timeout=timeout)
            c.set_tunnel(host, port)
        else:
            c = http.client.HTTPConnection(host, port, timeout=timeout)
        # Connect now (not lazily at putrequest) so the receive
        # window can be shrunk before the request goes out: large
        # Apple answers kept resetting after one TLS record
        # (16010 bytes) on the phone's network path. A 16 KiB
        # window paces the sender record by record; these answers
        # are tens of KB, so the throughput cost is nil. Best
        # effort only -- a platform refusing the option must not
        # break the request. (Pre-assigning a raw socket does not
        # work: HTTPConnection.connect replaces it.)
        try:
            c.connect()
        except Exception:
            try:
                c.close()
            except Exception:
                pass
            raise
        try:
            c.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 16384)
        except (OSError, AttributeError):
            pass
        return c

    def _take(self, key, timeout):
        if not self.fresh:
            with self._lock:
                pool = self._idle.get(key, [])
                while pool:
                    conn, since = pool.pop()
                    if time.monotonic() - since < IDLE and not _dropped(conn):
                        conn.timeout = timeout
                        if conn.sock is not None:
                            conn.sock.settimeout(timeout)
                        return conn, True
                    conn.close()
        return self._connect(key[0], key[1], key[2], timeout), False

    def _release_to(self, key):
        def release(conn, keep):
            if keep and not self.fresh:
                with self._lock:
                    self._idle.setdefault(key, []).append((conn, time.monotonic()))
            else:
                conn.close()
        return release

    def request(self, method, url, headers=None, body=None, json=None, timeout=None, redirects=10, via_curl=False):
        """The answer's head; read its body with `read`, `json`, `chunk`.
        `headers`: Headers, a dict or pairs (the caller's are never changed).
        1.3.0 made a JSON request's Headers again from Headers, which it could
        not go through: every text-message or call code (PUT and POST
        /auth/verify/phone…) failed with "'Headers' object is not
        iterable"."""
        headers = headers.copy() if isinstance(headers, Headers) else Headers(headers or {})
        if json is not None:
            body = _json.dumps(json, separators=(",", ":")).encode()
            if "Content-Type" not in headers:
                headers["Content-Type"] = "application/json"
        if self.user_agent and "User-Agent" not in headers:
            headers["User-Agent"] = self.user_agent
        if "Accept-Encoding" not in headers:
            # gzip alone: Apple answered "gzip, deflate" with a
            # 30 KB identity body that the phone's network kept
            # cutting after one TLS record; a gzipped body is a
            # fraction of that on the wire. Callers that want the
            # other road set the header themselves (portal profile
            # downloads alternate the two across retries).
            headers["Accept-Encoding"] = "gzip"
        timeout = self.timeout if timeout is None else timeout
        if isinstance(body, str):
            body = body.encode()
        if via_curl:
            # 大响应优先系统 curl（Python socket 真机 >16KB 必断）；
            # curl 不可用/失败/重定向一律回退下面的 Python 传输，
            # 绝不比原来更差。只给只读大响应开（描述文件下载、
            # URL bag），失败重发无副作用。
            try:
                raw = _curl_request(method, url, headers, body, timeout)
                return Response(raw, None, url, lambda conn, keep: None)
            except HttpError:
                pass
        for _ in range(redirects + 1):
            u = urllib.parse.urlsplit(url)
            if u.scheme not in ("http", "https") or not u.hostname:
                raise HttpError("not a web address: %s" % url[:80])
            port = u.port or (443 if u.scheme == "https" else 80)
            key = (u.scheme, u.hostname, port)
            target = (u.path or "/") + ("?" + u.query if u.query else "")
            resp = self._send(key, method, target, headers, body, timeout, url)
            if resp.status in (301, 302, 303, 307, 308) and resp.headers.get("Location"):
                location = urllib.parse.urljoin(url, resp.headers.get("Location"))
                resp.read()
                nxt = urllib.parse.urlsplit(location)
                if u.scheme == "https" and nxt.scheme != "https":
                    raise HttpError("refusing redirect from https to %s" % nxt.scheme)
                if (nxt.scheme, nxt.hostname, nxt.port) != (u.scheme, u.hostname, u.port):
                    # Cross-origin: strip every credential-bearing header.
                    for name in [k for k, _ in headers.pairs
                                 if k.lower() in ("authorization", "cookie")
                                 or k.lower().startswith(("x-apple-", "x-mme-"))]:
                        headers.remove(name)
                if resp.status == 303 or (resp.status in (301, 302) and method == "POST"):
                    method, body = "GET", None
                url = location
                continue
            return resp
        raise HttpError("too many redirects")

    def _send(self, key, method, target, headers, body, timeout, url):
        for attempt in range(2):
            try:
                # _take connects eagerly now; a reset/EOF during
                # connect gets the same one fresh retry as a reset
                # during the request itself.
                conn, kept = self._take(key, timeout)
            except (http.client.RemoteDisconnected, BrokenPipeError,
                    ConnectionResetError, ssl.SSLEOFError) as e:
                if attempt == 0:
                    continue
                raise HttpError(cause(e)) from e
            except Exception as e:
                raise HttpError(
                    cause(e),
                    isinstance(e, (socket.timeout, TimeoutError))) from e
            try:
                conn.putrequest(method, target, skip_accept_encoding=True)
                for k, v in headers.pairs:
                    conn.putheader(k, v)
                if body is not None or method in ("POST", "PUT", "PATCH"):
                    conn.putheader("Content-Length", str(len(body or b"")))
                conn.endheaders(body)
                raw = conn.getresponse()
            except (http.client.RemoteDisconnected, BrokenPipeError,
                    ConnectionResetError, ssl.SSLEOFError) as e:
                conn.close()
                if attempt == 0:
                    continue        # TLS EOF/断连：新连接再试一次，别一次失败就报死
                raise HttpError(cause(e)) from e
            except Exception as e:
                conn.close()
                raise HttpError(cause(e), isinstance(e, (socket.timeout, TimeoutError))) from e
            return Response(raw, conn, url, self._release_to(key))
        raise HttpError("no answer")

    def get(self, url, **kw):
        return self.request("GET", url, **kw)

    def head(self, url, **kw):
        return self.request("HEAD", url, **kw)

    def post(self, url, **kw):
        return self.request("POST", url, **kw)

    def put(self, url, **kw):
        return self.request("PUT", url, **kw)

    def patch(self, url, **kw):
        return self.request("PATCH", url, **kw)


class WebSocket:
    """A WebSocket's text messages (RFC 6455, client side)."""

    def __init__(self, sock, rest):
        self.sock = sock
        self.buf = bytearray(rest)

    def _read(self, n):
        while len(self.buf) < n:
            data = self.sock.recv(65536)
            if not data:
                raise HttpError("the WebSocket closed")
            self.buf += data
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def _send(self, opcode, payload):
        mask = os.urandom(4)
        n = len(payload)
        head = bytes((0x80 | opcode,))
        if n < 126:
            head += bytes((0x80 | n,))
        elif n < 65536:
            head += bytes((0x80 | 126,)) + struct.pack(">H", n)
        else:
            head += bytes((0x80 | 127,)) + struct.pack(">Q", n)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self.sock.sendall(head + mask + masked)

    def send_text(self, text):
        self._send(1, text.encode())

    def next_text(self, timeout):
        """The next text message (pings answered); None once it closed."""
        self.sock.settimeout(timeout)
        message, kind = bytearray(), None
        try:
            while True:
                b0, b1 = self._read(2)
                n = b1 & 0x7F
                if n == 126:
                    n = struct.unpack(">H", self._read(2))[0]
                elif n == 127:
                    n = struct.unpack(">Q", self._read(8))[0]
                mask = self._read(4) if b1 & 0x80 else None
                payload = self._read(n)
                if mask:
                    payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
                opcode = b0 & 0x0F
                if opcode == 8:
                    return None
                if opcode == 9:
                    self._send(10, payload)
                    continue
                if opcode == 10:
                    continue
                if opcode in (1, 2):
                    kind = opcode
                message += payload
                if b0 & 0x80:
                    if kind == 1:
                        return message.decode("utf-8", "replace")
                    message, kind = bytearray(), None
        except (socket.timeout, TimeoutError) as e:
            raise HttpError("the WebSocket did not answer in time", True) from e
        except OSError as e:
            raise HttpError(cause(e)) from e

    def close(self):
        try:
            self._send(8, b"\x03\xe8")
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass


def websocket(url, timeout=30.0):
    u = urllib.parse.urlsplit(url)
    secure = u.scheme == "wss"
    port = u.port or (443 if secure else 80)
    try:
        proxy = _proxy_for("https" if secure else "http", u.hostname)
        if proxy:
            raw = socket.create_connection(proxy, timeout=timeout)
            raw.sendall(("CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n\r\n" % (u.hostname, port, u.hostname, port)).encode())
            reply = b""
            while b"\r\n\r\n" not in reply:
                data = raw.recv(4096)
                if not data:
                    raise HttpError("the proxy closed the connection")
                reply += data
            if b" 200" not in reply.split(b"\r\n", 1)[0]:
                raise HttpError("the proxy refused: %s" % reply.split(b"\r\n", 1)[0].decode("latin-1"))
        else:
            raw = socket.create_connection((u.hostname, port), timeout=timeout)
        sock = tls_context().wrap_socket(raw, server_hostname=u.hostname) if secure else raw
        key = base64.b64encode(os.urandom(16)).decode()
        target = (u.path or "/") + ("?" + u.query if u.query else "")
        host = u.hostname if u.port in (None, 443 if secure else 80) else "%s:%d" % (u.hostname, port)
        sock.sendall(("GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                      "Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n" % (target, host, key)).encode())
        head = b""
        while b"\r\n\r\n" not in head:
            data = sock.recv(4096)
            if not data:
                raise HttpError("the server closed the WebSocket before answering")
            head += data
    except HttpError:
        raise
    except Exception as e:
        raise HttpError(cause(e), isinstance(e, (socket.timeout, TimeoutError))) from e
    end = head.index(b"\r\n\r\n") + 4
    status = head.split(b"\r\n", 1)[0]
    if b" 101" not in status:
        sock.close()
        raise HttpError("no WebSocket: %s" % status.decode("latin-1"))
    return WebSocket(sock, head[end:])

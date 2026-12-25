"""One log for everything: timestamped lines in ~/.seal/installer.log
(its newest part only, see `trim`), and the last lines in memory for the
page and `seal log`."""

import collections
import os
import re
import sys
import threading
import time

from . import state

KEEP = 400
MAX_FILE = 2 << 20          # a log file longer than this ...
TRIMMED = 512 << 10         # ... is cut to its last this many bytes

_lock = threading.Lock()
_recent = collections.deque(maxlen=KEEP)
_file = None
_written = 0

_REDACTIONS = [
    # 服务器地址：报错和日志都不带域名/URL（MJ 2026-12-24）。
    # 前面是 / 的是包内路径（Payload/WeChat.app/WeChat），不是域名，别误伤。
    # 安装行是用户主动要的命令，不走这里。
    (re.compile(r"\b(?:https?|wss?)://[^\s<>\"')\]]+"), "服务器"),
    (re.compile(r"(?<![\w@./-])(?!(?:com|org|net)\.)(?:[A-Za-z0-9-]+\.)+"
                r"(?:xyz|com|io|app|net|org|cc|cn)(?::\d+)?"
                r"(?:/[^\s<>\"')\]]*)?"), "服务器"),
    # IPv6 地址（时间戳纯数字冒号串不命中：要求含十六进制字母）
    (re.compile(r"\b(?=[0-9A-Fa-f:]*[A-Fa-f])"
                r"[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{0,4}){2,7}\b"),
     "***IP***"),
    # email
    (re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), "***@***"),
    # device UDID shapes
    (re.compile(r"\b[0-9A-Fa-f]{8}-[0-9A-Fa-f]{16}\b"), "***UDID***"),
    (re.compile(r"\b[0-9A-Fa-f]{40}\b"), "***UDID***"),
    # URL query strings
    (re.compile(r"(https?://[^\s?]+)\?[^\s]*"), r"\1?***"),
    # key=value secrets
    (re.compile(r"(?i)\b(password|passwd|token|secret|adi_pb|private_key|session|cookie)\b\s*[:=]\s*\S+"),
     r"\1=***"),
    # long hex / base64 blobs
    (re.compile(r"\b[0-9A-Fa-f]{48,}\b"), "***"),
    (re.compile(r"\b[A-Za-z0-9+/]{64,}={0,2}\b"), "***"),
    # IPv4 addresses
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "***IP***"),
]


def redact(text):
    """Central log redaction: secrets and identifiers never reach disk."""
    out = str(text)
    for pattern, replacement in _REDACTIONS:
        out = pattern.sub(replacement, out)
    return out


def trim(path):
    """Cuts a log that grew past MAX_FILE to its last lines: it is only
    ever appended to."""
    try:
        size = os.path.getsize(path)
        if size <= MAX_FILE:
            return
        with open(path, "rb") as f:
            f.seek(size - TRIMMED)
            tail = f.read()
    except OSError:
        return
    start = tail.find(b"\n") + 1
    try:
        state.write_private(path, tail[start:])
    except OSError:
        pass


def stamp(now=None):
    """日志时间按 Asia/Shanghai 本地显示（+08:00）。此前用 UTC
    （Z 后缀），上海用户看到的时间差 8 小时、对不上。上海无
    夏令时，固定 +8 即本地时间，不依赖 a-Shell 的 TZ 环境。"""
    if now is None:
        now = time.time()
    local = now + 8 * 3600
    return time.strftime("%H:%M:%S", time.gmtime(local)) + \
        ".%03d+08:00" % int(now % 1 * 1000)


def line(text):
    """One line, written whole (two threads' lines never run into each
    other)."""
    global _file, _written
    entry = "%s %s" % (stamp(), redact(text))
    if state.dev_mode() and os.environ.get("SEAL_INSTALLER_ECHO"):
        print(entry, file=sys.stderr, flush=True)
    with _lock:
        path = state.path("installer.log")
        if _written % 1000 == 0:
            if _file is not None:
                _file.close()
                _file = None
            trim(path)
        _written += 1
        try:
            if _file is None:
                state.ensure_private_dir(state.home())
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
                try:
                    os.chmod(path, 0o600)
                except OSError:
                    pass
                _file = os.fdopen(fd, "a", encoding="utf-8")
            _file.write(entry + "\n")
            _file.flush()
        except OSError:
            _file = None
        _recent.append(entry)


def recent():
    with _lock:
        return list(_recent)


def clear():
    """Deletes the log file and the in-memory tail. The open append
    handle must be closed first: unlinking under it would send later
    lines to the deleted inode and no new file would appear.
    Returns False (keeping the in-memory tail, so the page still shows
    what is really on disk) when the file cannot be removed/truncated."""
    global _file, _written
    with _lock:
        if _file is not None:
            try:
                _file.close()
            except OSError:
                pass
            _file = None
        path = state.path("installer.log")
        try:
            os.remove(path)
        except FileNotFoundError:
            pass
        except OSError:
            try:
                with open(path, "wb"):
                    pass
                os.chmod(path, 0o600)
            except OSError:
                return False
        _recent.clear()
        _written = 0
        return True

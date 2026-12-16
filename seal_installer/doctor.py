"""seal doctor：安装前环境检查。

检查宿主、Python、cryptography、存储、Wi-Fi、回环 VPN 和
RemotePairing 端口。每项给出状态和修复办法，不让用户猜。
"""

from __future__ import annotations

import os
import platform
import re
import shutil
import socket
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from .state import default_state_dir

LOOPBACK_HOST = "10.7.0.1"
REMOTE_PAIRING_PORT = 49152
MIN_FREE_BYTES = 500 * 1024 * 1024


@dataclass(frozen=True)
class CheckResult:
    name: str
    status: str  # ok / warn / fail / info
    detail: str
    fix: str = ""


def check_host() -> CheckResult:
    term = os.environ.get("TERM_PROGRAM", "")
    if term == "a-Shell":
        return CheckResult("宿主", "ok", "a-Shell / a-Shell mini")
    return CheckResult(
        "宿主",
        "warn",
        f"当前不在 a-Shell 里（TERM_PROGRAM={term or '未设置'}）",
        "正式安装请在 a-Shell mini 里运行 seal install",
    )


def check_python() -> CheckResult:
    version = platform.python_version()
    if sys.version_info >= (3, 10):
        return CheckResult("Python", "ok", version)
    return CheckResult("Python", "fail", version, "需要 Python 3.10 以上")


def check_cryptography() -> CheckResult:
    try:
        import cryptography
    except ImportError:
        in_ashell = os.environ.get("TERM_PROGRAM") == "a-Shell"
        return CheckResult(
            "cryptography",
            "fail" if in_ashell else "warn",
            "未找到 cryptography 模块",
            "a-Shell mini 自带该模块；缺失说明宿主版本异常，请更新 a-Shell mini",
        )
    return CheckResult("cryptography", "ok", cryptography.__version__)


def check_storage(state_dir: Path | None = None) -> CheckResult:
    target = state_dir or default_state_dir()
    try:
        target.mkdir(parents=True, exist_ok=True)
        probe = target / ".doctor-probe"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
    except OSError as exc:
        return CheckResult(
            "存储", "fail", f"{target} 不可写：{exc}", "检查 a-Shell 文件权限"
        )
    free = shutil.disk_usage(target).free
    free_mb = free // (1024 * 1024)
    if free < MIN_FREE_BYTES:
        return CheckResult(
            "存储",
            "fail",
            f"可用空间 {free_mb} MB",
            "至少留出 500 MB 给 Seal IPA 下载与签名",
        )
    return CheckResult("存储", "ok", f"{target} 可写，可用 {free_mb} MB")


def parse_ifconfig(text: str) -> dict[str, str]:
    """解析 ifconfig 输出，返回接口名到 IPv4 地址（只收 en* 接口）。"""
    result: dict[str, str] = {}
    current: str | None = None
    for line in text.splitlines():
        header = re.match(r"^([A-Za-z0-9]+):\s", line)
        if header:
            current = header.group(1)
            continue
        inet = re.search(r"\binet\s+(\d+\.\d+\.\d+\.\d+)\b", line)
        if current and inet and current.startswith("en"):
            address = inet.group(1)
            if not address.startswith("127."):
                result[current] = address
    return result


def check_wifi() -> CheckResult:
    try:
        output = subprocess.run(
            ["ifconfig"], capture_output=True, text=True, timeout=5
        ).stdout
    except (OSError, subprocess.TimeoutExpired):
        return CheckResult("Wi-Fi", "warn", "无法运行 ifconfig", "确认已连接 Wi-Fi")
    interfaces = parse_ifconfig(output)
    if interfaces:
        detail = "，".join(f"{name} {addr}" for name, addr in interfaces.items())
        return CheckResult("Wi-Fi", "ok", detail)
    return CheckResult(
        "Wi-Fi",
        "fail",
        "没有检测到 Wi-Fi 接口地址",
        "连接 Wi-Fi 后重试；蜂窝网络下设备服务不可达",
    )


def probe_loopback_udp(timeout: float = 1.5) -> bool:
    """回环探测：给 10.7.0.1 的自身端口发 UDP，只有回环 VPN 能送回来。"""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.bind(("0.0.0.0", 0))
        port = sock.getsockname()[1]
        sock.settimeout(timeout)
        sock.sendto(b"seal-doctor", (LOOPBACK_HOST, port))
        data, _ = sock.recvfrom(64)
        return data == b"seal-doctor"
    except OSError:
        return False
    finally:
        sock.close()


def probe_loopback_tcp(timeout: float = 1.5) -> bool:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        listener.bind(("0.0.0.0", 0))
        listener.listen(1)
        listener.settimeout(timeout)
        port = listener.getsockname()[1]
        client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            client.settimeout(timeout)
            client.connect((LOOPBACK_HOST, port))
            conn, _ = listener.accept()
            conn.close()
            return True
        finally:
            client.close()
    except OSError:
        return False
    finally:
        listener.close()


def check_loopback() -> CheckResult:
    if probe_loopback_udp() or probe_loopback_tcp():
        return CheckResult("回环 VPN", "ok", f"{LOOPBACK_HOST} 回环通")
    return CheckResult(
        "回环 VPN",
        "fail",
        f"{LOOPBACK_HOST} 没有回环响应",
        "打开 Clash Mi 回环配置或 LocalDevVPN 后重试",
    )


def check_remote_pairing_port(timeout: float = 1.5) -> CheckResult:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        sock.connect((LOOPBACK_HOST, REMOTE_PAIRING_PORT))
        return CheckResult(
            "RemotePairing", "ok", f"{LOOPBACK_HOST}:{REMOTE_PAIRING_PORT} 可达"
        )
    except OSError:
        return CheckResult(
            "RemotePairing",
            "warn",
            f"{LOOPBACK_HOST}:{REMOTE_PAIRING_PORT} 未响应",
            "重启设备后端口会回到 49152；或由安装器自动搜索端口",
        )
    finally:
        sock.close()


def run_doctor(offline: bool = False) -> list[CheckResult]:
    results = [check_host(), check_python(), check_cryptography(), check_storage()]
    if offline:
        results.append(CheckResult("网络检查", "info", "已跳过（--offline）"))
        return results
    results.append(check_wifi())
    results.append(check_loopback())
    results.append(check_remote_pairing_port())
    return results


_MARKS = {"ok": "✓", "warn": "!", "fail": "✗", "info": "·"}


def render(results: list[CheckResult]) -> str:
    lines = []
    for result in results:
        lines.append(f"{_MARKS.get(result.status, '?')} {result.name}：{result.detail}")
        if result.fix and result.status in ("warn", "fail"):
            lines.append(f"    → {result.fix}")
    return "\n".join(lines)


def has_failure(results: list[CheckResult]) -> bool:
    return any(result.status == "fail" for result in results)

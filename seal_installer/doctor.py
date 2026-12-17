"""mjorb doctor：安装前环境检查。

检查宿主、Python、cryptography、存储、Wi-Fi、回环 VPN
和 RemotePairing 端口。签名续签必须 Wi-Fi 和回环隧道
都通，蜂窝数据不能代替 Wi-Fi。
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
        "正式安装请在 a-Shell mini 里运行 mjorb install",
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
    return CheckResult("存储", "ok", f"可写，可用 {free_mb} MB")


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


def check_wifi(state: dict | None = None) -> CheckResult:
    """Wi-Fi 硬门槛：签名续签必须 Wi-Fi + 回环隧道，蜂窝可用
    也不能代替 Wi-Fi；测不到同样不放行，但文案只说未检测到，
    不误报成已确认未连接。"""
    if state is None:
        state = network_state()
    wifi, cellular = state.get("wifi"), state.get("cellular")
    if wifi:
        return CheckResult("Wi-Fi", "ok", "Wi-Fi 已连接")
    if wifi is False:
        detail = ("Wi-Fi 未连接（蜂窝数据可用，但不能代替 Wi-Fi）"
                  if cellular else "Wi-Fi 未连接")
        return CheckResult(
            "Wi-Fi", "fail", detail,
            "连接 Wi-Fi 后重试；签名续签需要 Wi-Fi 和回环隧道",
        )
    return CheckResult(
        "Wi-Fi", "fail", "未检测到 Wi-Fi",
        "连接 Wi-Fi 后重试；签名续签需要 Wi-Fi 和回环隧道",
    )


#: 旧名兼容：语义已是 Wi-Fi 硬门槛，不再是 Wi-Fi/蜂窝任一。
check_network = check_wifi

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


def check_loopback(state: dict | None = None) -> CheckResult:
    looped = (
        state.get("loopback") if state is not None
        else probe_loopback_udp() or probe_loopback_tcp()
    )
    if looped:
        return CheckResult("回环 VPN", "ok", f"{LOOPBACK_HOST} 回环通")
    return CheckResult(
        "回环 VPN",
        "fail",
        f"{LOOPBACK_HOST} 没有回环响应",
        "打开 Clash Mi 回环配置或 LocalDevVPN 后重试",
    )


def network_state(loopback_timeout: float = 1.0) -> dict:
    """页面设备状态用的一次网络探测：wifi/cellular/loopback 各
    True/False/None（测不到给 None，不猜）。

    wifi/cellular 来自 vendor netinfo 的 ifconfig 解析（en* 有地址=
    Wi-Fi 已连，pdp_ip* 有地址=蜂窝数据开）；ifconfig 读不到时两者
    None。loopback 是 doctor 的真实回环探测（UDP 不通再 TCP），
    最长阻塞约 2×loopback_timeout 秒，调用方应放后台线程并缓存，
    不要在快照请求里同步跑。
    """
    wifi = cellular = None
    try:
        from .vendor.baristore.pairing import netinfo

        info = netinfo.discover()
    except Exception:
        info = {}
    interfaces = info.get("interfaces") if isinstance(info, dict) else None
    if interfaces:
        wifi = bool(info.get("wifi"))
        cellular = any(
            re.fullmatch(r"pdp_ip\d+", str(iface.get("name") or ""))
            and (
                any(
                    not str(entry.get("addr") or "").startswith(
                        ("127.", "169.254.")
                    )
                    for entry in iface.get("inet") or []
                )
                or any(
                    not str(addr).lower().startswith("fe80")
                    for addr in iface.get("inet6") or []
                )
            )
            for iface in interfaces
            if isinstance(iface, dict)
        )
    elif isinstance(info, dict) and info.get("wifi"):
        # ifconfig 无输出但路由地址推断出 Wi-Fi（netinfo 兜底）
        wifi = True
    loopback = probe_loopback_udp(loopback_timeout) or probe_loopback_tcp(
        loopback_timeout
    )
    return {"wifi": wifi, "cellular": cellular, "loopback": loopback}


def check_remote_pairing_port(timeout: float = 1.5) -> CheckResult:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        sock.connect((LOOPBACK_HOST, REMOTE_PAIRING_PORT))
        return CheckResult(
            "设备配对服务", "ok", f"{LOOPBACK_HOST}:{REMOTE_PAIRING_PORT} 可达"
        )
    except OSError:
        return CheckResult(
            "设备配对服务",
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
    state = network_state()
    results.append(check_wifi(state))
    results.append(check_loopback(state))
    if state.get("loopback"):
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


#: 页面只显示一句原因+下一步（技术明细只进诊断日志）：
#: 按检查项映射成用户能照做的话，不带接口名/IP/端口/版本号。
_SUMMARY = {
    "宿主": "请在 a-Shell mini 里运行安装器后重试。",
    "Python": "运行环境版本过低，请更新 a-Shell mini 后重试。",
    "cryptography": "运行环境缺少签名组件，请更新 a-Shell mini 后重试。",
    "存储": "存储空间不足或不可写，请清理空间后重试。",
    "Wi-Fi": "签名续签需要 Wi-Fi 和回环隧道，请连接 Wi-Fi 后重试。",
    "网络": "签名续签需要 Wi-Fi 和回环隧道，请连接 Wi-Fi 后重试。",
    "回环 VPN": "签名续签需要 Wi-Fi 和回环隧道，请开启回环工具后重试。",
    "设备配对服务": "设备配对服务未响应，请重启 iPhone 后重试。",
}


def summary_sentence(results: list[CheckResult]) -> str | None:
    """首个未通过项的一句原因+下一步；全过返回 None。

    fail 优先于 warn；同级按检查顺序（Wi-Fi 在回环之前：
    隧道已连、Wi-Fi 未连时明确报需连接 Wi-Fi）。
    配对服务 info 不算失败、不报红。
    """
    for status in ("fail", "warn"):
        for result in results:
            if result.status == status and not (
                status == "warn" and result.name == "设备配对服务"
            ):
                return _SUMMARY.get(
                    result.name, "设备连接未通过，请检查后重试。")
    return None

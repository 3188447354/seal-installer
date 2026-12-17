import os
import stat
import tempfile
import unittest
from pathlib import Path

from seal_installer.doctor import (
    CheckResult, check_loopback, check_wifi, has_failure,
    parse_ifconfig, render, run_doctor, summary_sentence,
)
from seal_installer.state import StateStore, redact

IFCONFIG_SAMPLE = """lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tinet 192.168.1.23 netmask 0xffffff00 broadcast 192.168.1.255
en2: flags=8963<UP,BROADCAST,SMART,RUNNING,PROMISC,SIMPLEX,MULTICAST> mtu 1500
\tinet6 fe80::1%en2 prefixlen 64 scopeid 0x8
"""


class DoctorTests(unittest.TestCase):
    def test_parse_ifconfig(self):
        self.assertEqual(parse_ifconfig(IFCONFIG_SAMPLE), {"en0": "192.168.1.23"})

    def test_summary_sentence_one_line_no_tech_detail(self):
        results = [
            CheckResult("宿主", "ok", "a-Shell / a-Shell mini"),
            CheckResult("Wi-Fi", "fail", "Wi-Fi 未连接", "连接 Wi-Fi"),
            CheckResult("回环 VPN", "fail", "10.7.0.1 没有回环响应", "打开回环"),
            CheckResult("设备配对服务", "info", "10.7.0.1:49152 未响应"),
        ]
        line = summary_sentence(results)
        self.assertEqual(line, "签名续签需要 Wi-Fi 和回环隧道，请连接 Wi-Fi 后重试。")
        for tech in ("en0", "192.168", "10.7.0.1", "49152", "***IP***"):
            self.assertNotIn(tech, line)

    def test_cellular_with_tunnel_still_needs_wifi(self):
        # 截图场景：5G、回环已连接、Wi-Fi 未连 -> 硬门槛不放行，
        # 文案准确：隧道已连、需连接 Wi-Fi 才能签名续签
        state = {"wifi": False, "cellular": True, "loopback": True}
        results = [check_wifi(state), check_loopback(state)]
        self.assertTrue(has_failure(results))
        self.assertEqual(results[0].status, "fail")
        self.assertIn("不能代替 Wi-Fi", results[0].detail)
        self.assertEqual(results[1].status, "ok")
        self.assertEqual(
            summary_sentence(results),
            "签名续签需要 Wi-Fi 和回环隧道，请连接 Wi-Fi 后重试。")

    def test_wifi_admission_matrix(self):
        self.assertEqual(check_wifi(
            {"wifi": True, "cellular": False}).status, "ok")
        self.assertEqual(check_wifi(
            {"wifi": False, "cellular": True}).status, "fail")
        self.assertEqual(check_wifi(
            {"wifi": False, "cellular": False}).status, "fail")
        unknown = check_wifi({"wifi": None, "cellular": True})
        self.assertEqual(unknown.status, "fail")
        self.assertIn("未检测到", unknown.detail)

    def test_summary_sentence_warn_and_ok(self):
        self.assertIsNone(summary_sentence(
            [CheckResult("Wi-Fi", "ok", "Wi-Fi 已连接"),
             CheckResult("回环 VPN", "ok", "回环通")]))
        # 动态端口不在 49152 是常态，不报红
        self.assertIsNone(summary_sentence([CheckResult(
            "设备配对服务", "info", "10.7.0.1:49152 未响应")]))

    def test_offline_doctor_renders(self):
        results = run_doctor(offline=True)
        text = render(results)
        self.assertIn("Python", text)
        self.assertIn("已跳过", text)


class StateTests(unittest.TestCase):
    def test_roundtrip_and_permissions(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state.json"
            store = StateStore(path)
            store.save({"team": "ABCDE12345"})
            self.assertEqual(store.load(), {"team": "ABCDE12345"})
            mode = stat.S_IMODE(os.stat(path).st_mode)
            self.assertEqual(mode, 0o600)

    def test_redact(self):
        data = {
            "apple_id": "user@example.com",
            "password": "hunter2",
            "nested": {"session_token": "abc", "team": "ABCDE12345"},
        }
        result = redact(data)
        self.assertEqual(result["password"], "***")
        self.assertEqual(result["nested"]["session_token"], "***")
        self.assertEqual(result["nested"]["team"], "ABCDE12345")
        self.assertEqual(result["apple_id"], "user@example.com")


if __name__ == "__main__":
    unittest.main()

import os
import stat
import tempfile
import unittest
from pathlib import Path

from seal_installer.doctor import parse_ifconfig, render, run_doctor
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

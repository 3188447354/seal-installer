import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from seal_installer.vendor.baristore import log as vendor_log
from seal_installer.vendor.baristore import state as vendor_state
from seal_installer.vendor.baristore.apple import anisette, gsa


class LogRedactionTests(unittest.TestCase):
    def test_redacts_secrets_and_identifiers(self):
        text = (
            "login user@example.com token=abc123 "
            "udid 00008110-001A2B3C4D5E6F70 ip 192.168.1.23 "
            "url https://example.com/x?key=secret"
        )
        out = vendor_log.redact(text)
        self.assertNotIn("user@example.com", out)
        self.assertNotIn("abc123", out)
        self.assertNotIn("00008110", out)
        self.assertNotIn("192.168.1.23", out)
        self.assertNotIn("key=secret", out)

    def test_redacts_server_addresses(self):
        # 报错和日志不带服务器地址（MJ 2026-12-24）
        for text in (
            "https://ani.749863.xyz/v3/client_info failed",
            "ani.749863.xyz: timeout",
            "gsa: trying ani.749863.xyz as advertised",
            "https://gsa.apple.com/grandslam?k=1",
            "developerservices2.apple.com refused",
        ):
            out = vendor_log.redact(text)
            self.assertNotIn("749863", out)
            self.assertNotIn("apple.com", out)
            self.assertIn("服务器", out)
        # 时间戳、Bundle ID、版本号、文件名不能被误伤
        keep = "09:37:40 com.example.app com.mjorb.seal.CT8QZ7352B v1.1.36.27 SealCertificate.p12"
        self.assertEqual(vendor_log.redact(keep), keep)


class LogClearTests(unittest.TestCase):
    def test_clear_deletes_file_and_recent_then_recreates(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = {"SEAL_INSTALLER_HOME": tmp, "SEAL_INSTALLER_DEV": "1"}
            with mock.patch.dict(os.environ, env, clear=False):
                # 先关掉先前测试留下的旧句柄，否则行会写进旧路径
                vendor_log.clear()
                vendor_log.line("before clear")
                log_path = Path(tmp) / "installer.log"
                self.assertTrue(log_path.exists())
                self.assertTrue(any("before clear" in line
                                    for line in vendor_log.recent()))
                self.assertTrue(vendor_log.clear())
                self.assertFalse(log_path.exists())
                self.assertEqual(vendor_log.recent(), [])
                vendor_log.line("after clear")
                text = log_path.read_text(encoding="utf-8")
                self.assertIn("after clear", text)
                self.assertNotIn("before clear", text)
                vendor_log.clear()


class StateHardeningTests(unittest.TestCase):
    def test_write_private_permissions_and_no_temp_left(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "sub", "secret.bin")
            vendor_state.write_private(target, b"data")
            self.assertEqual(Path(target).read_bytes(), b"data")
            self.assertEqual(oct(os.stat(target).st_mode & 0o777), "0o600")
            leftovers = [p for p in Path(tmp).rglob("*") if ".tmp-" in p.name]
            self.assertEqual(leftovers, [])

    def test_env_home_ignored_without_dev_mode(self):
        with mock.patch.dict(os.environ, {"SEAL_INSTALLER_HOME": "/tmp/evil"}, clear=False):
            os.environ.pop("SEAL_INSTALLER_DEV", None)
            self.assertNotEqual(vendor_state.home(), "/tmp/evil")
        with mock.patch.dict(
            os.environ,
            {"SEAL_INSTALLER_HOME": "/tmp/dev-home", "SEAL_INSTALLER_DEV": "1"},
            clear=False,
        ):
            self.assertEqual(vendor_state.home(), "/tmp/dev-home")


class AnisetteTrustTests(unittest.TestCase):
    def test_fallback_upstream_policy(self):
        with mock.patch.object(anisette, "policy", return_value=(None, True)), \
             mock.patch.object(anisette, "servers", return_value=list(anisette.SERVERS)):
            self.assertEqual(anisette.fallbacks(anisette.SERVERS[0]),
                             list(anisette.SERVERS[1:]))
        with mock.patch.object(anisette, "policy",
                               return_value=(anisette.SERVERS[0], False)):
            self.assertEqual(anisette.fallbacks(anisette.SERVERS[0]), [])

    def test_routes_upstream_order(self):
        with mock.patch.object(anisette, "policy", return_value=(None, True)), \
             mock.patch.object(anisette, "servers", return_value=list(anisette.SERVERS)):
            self.assertEqual(anisette.routes(), list(anisette.SERVERS))


if __name__ == "__main__":
    unittest.main()


class RouteAdmissionTests(unittest.TestCase):
    def test_route_requires_wifi_and_tunnel(self):
        # 蜂窝可用、Wi-Fi 未连：route 预拦 NO_WIFI，隧道通也不放行
        from seal_installer.vendor.baristore.device import session
        from seal_installer.vendor.baristore.pairing import netinfo

        with mock.patch.object(netinfo, "wifi_joined", return_value=False), \
                mock.patch.object(session, "looped", return_value=True), \
                mock.patch.object(
                    session, "override_endpoint", return_value=None):
            self.assertEqual(session.route(), session.NO_WIFI)
        with mock.patch.object(netinfo, "wifi_joined", return_value=True), \
                mock.patch.object(session, "looped", return_value=True), \
                mock.patch.object(
                    session, "override_endpoint", return_value=None):
            self.assertIsNone(session.route())
        with mock.patch.object(netinfo, "wifi_joined", return_value=True), \
                mock.patch.object(session, "looped", return_value=False), \
                mock.patch.object(
                    session, "override_endpoint", return_value=None), \
                mock.patch.object(session, "VPN_WAIT", 0):
            self.assertEqual(session.route(), session.NO_VPN)

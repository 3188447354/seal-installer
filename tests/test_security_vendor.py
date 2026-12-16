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
    def test_no_silent_fallback(self):
        self.assertEqual(anisette.fallbacks(anisette.SERVERS[0]), [])

    def test_candidate_servers_fixed_list_only(self):
        with mock.patch.object(anisette, "chosen", return_value=None), mock.patch.object(
            gsa, "saved_route", return_value=None
        ), mock.patch.object(anisette, "added", return_value=[]):
            self.assertEqual(gsa.candidate_servers(None), list(anisette.SERVERS))

    def test_saved_route_rejects_unknown_server(self):
        with mock.patch.object(
            vendor_state, "read_text", return_value="https://evil.example\nadvertised\n"
        ), mock.patch.object(anisette, "added", return_value=[]):
            self.assertIsNone(gsa.saved_route())


if __name__ == "__main__":
    unittest.main()

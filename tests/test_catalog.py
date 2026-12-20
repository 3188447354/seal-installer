"""Offline coverage for catalog imports and their existing signing handoff."""
import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from seal_installer import catalog
from seal_installer.orchestration import InstallerConfig
from seal_installer.web import AppService, GuideServer
from test_apps import FakeVault, make_ipa


class Response(io.BytesIO):
    def __init__(self, content, status=200, location=None):
        super().__init__(content)
        self.status = status
        self.length = len(content)
        self.location = location

    def getheader(self, name):
        return self.location


class CatalogTest(unittest.TestCase):
    def test_public_https_only(self):
        for url in ("http://example.org", "https://a:b@example.org/",
                    "file:///tmp/test", "https://example.org:1234", "https://a\nb"):
            with self.assertRaises(ValueError):
                catalog.address(url)
        for addr in ("127.0.0.1", "192.168.0.1", "169.254.169.254", "::1",
                     "224.0.0.1", "::ffff:127.0.0.1"):
            with self.assertRaises(catalog.ImportProblem):
                catalog.public_ip(addr)

    @patch("seal_installer.catalog.PublicConnection")
    def test_redirect_and_versioned_relative_download(self, connection):
        payload = {"name": "源", "apps": [
            {"name": "Demo", "versions": [{"version": "2", "downloadURL": "demo.ipa"}]},
            {"name": "Old", "downloadURL": "https://example.com/old.ipa"},
            {"name": "Bad", "downloadURL": "file:///bad"}]}
        connection.return_value.getresponse.side_effect = [
            Response(b"", 302, "/sub/source.json"), Response(json.dumps(payload).encode())]
        data = catalog.read_source("https://example.org/catalog")
        self.assertEqual(len(data["apps"]), 2)
        self.assertEqual(data["apps"][0]["url"], "https://example.org/sub/demo.ipa")
        self.assertEqual(data["apps"][0]["version"], "2")

    @patch("seal_installer.catalog.PublicConnection")
    def test_redirect_downgrade_rejected(self, connection):
        connection.return_value.getresponse.return_value = Response(b"", 302, "http://example.org")
        with self.assertRaises(catalog.ImportProblem):
            catalog.read_source("https://example.org/source")

    @patch("seal_installer.catalog.PublicConnection")
    def test_size_truncation_and_checksum(self, connection):
        truncated = Response(b"x")
        truncated.length = 3
        unknown = Response(b"12345")
        unknown.length = None
        for response, digest in [(Response(b"12345"), ""), (unknown, ""),
                                 (truncated, ""), (Response(b"x"), "f"*64)]:
            connection.return_value.getresponse.return_value = response
            with self.assertRaises(catalog.ImportProblem):
                catalog.download("https://example.org/x", io.BytesIO(), 4, digest)

    @patch("seal_installer.catalog.PublicConnection")
    def test_import_checks_identity_and_cleans_temp(self, connection):
        with tempfile.TemporaryDirectory() as tmp:
            ipa = Path(tmp) / "app.ipa"
            make_ipa(ipa)
            blob = ipa.read_bytes()
            service = AppService(InstallerConfig(state_dir=Path(tmp)), FakeVault())
            guide = GuideServer(lambda *args: None, app_service=service)
            payload = {"action": "import_link", "url": "https://example.org/app.ipa",
                       "sha256": hashlib.sha256(blob).hexdigest()}
            for bundle, expected in [("com.other", 400), ("com.example.demo", 200)]:
                connection.return_value.getresponse.return_value = Response(blob)
                status, data = guide.handle_action(dict(payload, bundle=bundle))
                self.assertEqual(status, expected)
                self.assertFalse(list(service.registry.apps_dir.glob(".upload-*")))
                self.assertEqual(len(service.registry.snapshot()["pending"]), int(expected == 200))
            self.assertEqual(service.prepare(data["app"]["id"], "install").bundle_id, "com.example.demo")
            guide.bridge.begin("install")
            self.assertEqual(guide.handle_action(payload)[0], 409)

    def test_cancel_removes_partial_download(self):
        with tempfile.TemporaryDirectory() as tmp:
            service = AppService(InstallerConfig(state_dir=Path(tmp)), FakeVault())
            guide = GuideServer(lambda *args: None, app_service=service)

            def slow_download(url, stream, limit, digest, progress):
                stream.write(b"partial")
                progress(7, 100)
                self.assertEqual(guide._transfer["received"], 7)
                self.assertEqual(guide.handle_action({"action": "cancel_download"})[0], 200)
                progress(8, 100)

            with patch.object(catalog, "download", slow_download):
                status, data = guide.handle_action({
                    "action": "import_link", "url": "https://example.org/demo.ipa"})
            self.assertEqual((status, data["error"]), (400, "已取消下载"))
            self.assertIsNone(guide._transfer)
            self.assertFalse(list(service.registry.apps_dir.iterdir()))

    def test_batch_position_resets(self):
        from types import SimpleNamespace
        seen = []
        def runner(*args, **kwargs):
            snap = guide.bridge.snapshot()
            seen.append((snap["queue_position"], snap["queue_total"]))
            return {}
        guide = GuideServer(runner)
        self.assertTrue(guide._start_queue([("refresh", SimpleNamespace(id=str(i))) for i in range(2)]))
        guide._runner_thread.join(3)
        self.assertEqual(seen, [(1, 2), (2, 2)])
        self.assertTrue(guide.bridge.begin("install"))
        self.assertEqual(guide.bridge.snapshot()["queue_total"], 0)

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PAGE = (ROOT / "seal_installer" / "page.html").read_text(encoding="utf-8")
WEB = (ROOT / "seal_installer" / "web.py").read_text(encoding="utf-8")


class FileInputTest(unittest.TestCase):
    def test_file_inputs_not_display_none(self):
        # a-Shell WKWebView: display:none 的 file input 在 label 里
        # 点了可能不弹文件选择器；必须视觉隐藏但可触发。
        self.assertNotIn('id="upload-input" accept=".ipa,application/octet-stream,application/zip" class="hidden"', PAGE)
        self.assertNotIn('id="import-pairing-input" accept=".mobiledevicepairing,.plist,.mobilepair,.json,.txt,application/octet-stream" class="hidden"', PAGE)
        self.assertIn(".file-input", PAGE)

    def test_import_pairing_uses_api_session_recovery(self):
        seg = PAGE.split('$("import-pairing-input")', 1)[1].split('$("nav-apps")', 1)[0]
        self.assertIn('api("/api/import-pairing"', seg)
        self.assertNotIn('fetch("/api/import-pairing"', seg)


class ChunkedUploadTest(unittest.TestCase):
    def test_server_decodes_chunked_bodies(self):
        self.assertIn("Transfer-Encoding", WEB)
        self.assertIn("chunked", WEB)


class ChunkedIntegrationTest(unittest.TestCase):
    def test_chunked_upload_reaches_accept(self):
        import http.client, json, tempfile
        from urllib.parse import urlsplit
        from seal_installer.web import GuideServer
        got = {}
        class FakeService:
            busy_provider = None
            def snapshot_extra(self): return {}
            def new_upload_temp(self):
                fd, name = tempfile.mkstemp()
                import os; os.close(fd)
                return Path(name)
            def accept_upload(self, path):
                got["data"] = Path(path).read_bytes()
                return 200, {"ok": True}
        server = GuideServer(lambda m, cb, c: {}, "install",
                             log_provider=lambda: [],
                             app_service=FakeService()).start()
        try:
            code = urlsplit(server.url).query.split("=", 1)[1]
            conn = http.client.HTTPConnection("127.0.0.1", server.port, timeout=5)
            body = json.dumps({"code": code}).encode()
            conn.request("POST", "/api/bootstrap", body=body,
                         headers={"Content-Type": "application/json",
                                  "X-Seal-Request": "1"})
            resp = conn.getresponse(); data = json.loads(resp.read()); conn.close()
            payload = b"PK\x03\x04" + b"x" * 100000
            conn = http.client.HTTPConnection("127.0.0.1", server.port, timeout=5)
            conn.putrequest("POST", "/api/upload")
            conn.putheader("Content-Type", "application/octet-stream")
            conn.putheader("Transfer-Encoding", "chunked")
            conn.putheader("X-Seal-Request", "1")
            conn.putheader("X-Seal-CSRF", data["csrf"])
            conn.putheader("X-Seal-Session", data["session"])
            conn.endheaders()
            for i in range(0, len(payload), 16384):
                chunk = payload[i:i+16384]
                conn.send(b"%x\r\n" % len(chunk) + chunk + b"\r\n")
            conn.send(b"0\r\n\r\n")
            resp = conn.getresponse(); resp.read(); conn.close()
            self.assertEqual(resp.status, 200)
            self.assertEqual(got.get("data"), payload)
        finally:
            server.stop()


class LoginErrorTest(unittest.TestCase):
    def test_29004_is_identity_refused(self):
        from seal_installer.vendor.baristore.apple import gsa
        with self.assertRaises(gsa.IdentityRefused):
            gsa.check({"Status": {"ec": -29004, "em": "environment mismatch"}})


if __name__ == "__main__":
    unittest.main()

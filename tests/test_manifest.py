import hashlib
import http.server
import json
import tempfile
import threading
import unittest
from pathlib import Path

from seal_installer.manifest import (
    ManifestError,
    download_release,
    load_manifest,
    select_release,
)

IPA_BYTES = b"fake-seal-ipa-bytes" * 100


def manifest_text(urls, version="1.2.0", min_ios="27.0"):
    return json.dumps(
        {
            "schema": 1,
            "releases": [
                {
                    "version": version,
                    "build": 120,
                    "min_ios": min_ios,
                    "size": len(IPA_BYTES),
                    "sha256": hashlib.sha256(IPA_BYTES).hexdigest(),
                    "urls": urls,
                }
            ],
        }
    )


class ParseTests(unittest.TestCase):
    def test_parse_and_select(self):
        releases = load_manifest(manifest_text(["https://example.com/Seal.ipa"]))
        chosen = select_release(releases, "27.2")
        self.assertEqual(chosen.version, "1.2.0")

    def test_rejects_http_url(self):
        with self.assertRaises(ManifestError):
            load_manifest(manifest_text(["http://example.com/Seal.ipa"]))

    def test_rejects_bad_sha(self):
        data = json.loads(manifest_text(["https://example.com/Seal.ipa"]))
        data["releases"][0]["sha256"] = "xyz"
        with self.assertRaises(ManifestError):
            load_manifest(json.dumps(data))

    def test_select_rejects_old_ios(self):
        releases = load_manifest(manifest_text(["https://example.com/Seal.ipa"]))
        with self.assertRaises(ManifestError):
            select_release(releases, "26.0")


class DownloadTests(unittest.TestCase):
    def setUp(self):
        handler = http.server.SimpleHTTPRequestHandler
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        (root / "Seal.ipa").write_bytes(IPA_BYTES)
        self.server = http.server.ThreadingHTTPServer(
            ("127.0.0.1", 0), lambda *a, **kw: handler(*a, directory=str(root), **kw)
        )
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.server.server_address[1]

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.tmp.cleanup()

    def test_download_and_verify(self):
        url = f"http://127.0.0.1:{self.port}/Seal.ipa"
        releases = load_manifest(manifest_text([url]))
        dest_dir = Path(self.tmp.name) / "downloads"
        path = download_release(releases[0], dest_dir)
        self.assertEqual(path.read_bytes(), IPA_BYTES)

    def test_mirror_fallback(self):
        bad = f"http://127.0.0.1:{self.port}/missing.ipa"
        good = f"http://127.0.0.1:{self.port}/Seal.ipa"
        releases = load_manifest(manifest_text([bad, good]))
        path = download_release(releases[0], Path(self.tmp.name) / "dl2")
        self.assertEqual(path.read_bytes(), IPA_BYTES)


if __name__ == "__main__":
    unittest.main()

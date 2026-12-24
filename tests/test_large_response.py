"""大响应截断根治：自更新 Range 分片 + curl 子进程传输。

真机证据：a-Shell 里 Python socket 拉 >16KB 必断（URL bag
16010 字节、更新包 size mismatch、描述文件 reset），系统
curl 拉 348KB 没事。自更新改 8KB Range 分片拼装；描述文件
下载与 URL bag 优先 curl、失败回退 Python 传输。
"""
import gzip
import os
import subprocess
import unittest
import urllib.error
from types import SimpleNamespace
from unittest import mock

from seal_installer import selfupdate
from seal_installer.vendor.baristore import http

PAYLOAD = bytes(range(256)) * 200          # 51200 字节，跨多片
URL = "https://example.com/seal-installer.tar.gz"


class FakeSliceResponse:
    def __init__(self, status, body, headers=None, url=URL):
        self.status = status
        self._body = body
        self._pos = 0
        self.headers = headers or {}
        self._url = url

    def geturl(self):
        return self._url

    def read1(self, size=65536):
        piece = self._body[self._pos:self._pos + size]
        self._pos += len(piece)
        return piece

    read = read1

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def range_server(payload=PAYLOAD, fail_starts=()):
    """支持 Range 的假服务器；fail_starts 里的起点第一次断连。"""
    seen = []
    failed = set()

    def urlopen(request, timeout=None):
        range_header = request.get_header("Range")
        seen.append(range_header)
        start, end = (int(x) for x in
                      range_header.removeprefix("bytes=").split("-"))
        if start in fail_starts and start not in failed:
            failed.add(start)
            raise ConnectionResetError("reset")
        piece = payload[start:end + 1]
        return FakeSliceResponse(206, piece, {
            "Content-Range": "bytes %d-%d/%d"
                             % (start, start + len(piece) - 1,
                                len(payload)),
            "Content-Length": str(len(piece)),
        })

    return urlopen, seen


class RangeFetchTest(unittest.TestCase):
    def _fetch(self, urlopen, limit=1 << 20):
        with mock.patch.object(selfupdate.urllib.request, "urlopen",
                               urlopen), \
                mock.patch.object(selfupdate.time, "sleep",
                                  lambda s: None):
            return selfupdate._fetch(URL, limit, 30.0)

    def test_slices_assembled_in_order(self):
        urlopen, seen = range_server()
        self.assertEqual(self._fetch(urlopen), PAYLOAD)
        self.assertEqual(seen[0], "bytes=0-8191")
        self.assertEqual(seen[1], "bytes=8192-16383")
        # 51200 = 6 整片 + 2048 尾片
        self.assertEqual(len(seen), 7)
        self.assertEqual(seen[-1], "bytes=49152-57343")

    def test_failed_slice_retried_alone(self):
        urlopen, seen = range_server(fail_starts={16384})
        self.assertEqual(self._fetch(urlopen), PAYLOAD)
        # 失败片只重这一片，前面拼好的不重拉
        self.assertEqual(seen.count("bytes=16384-24575"), 2)
        self.assertEqual(seen.count("bytes=0-8191"), 1)

    def test_truncated_slice_retried(self):
        urlopen, seen = range_server()
        calls = {"n": 0}

        def flaky(request, timeout=None):
            resp = urlopen(request, timeout)
            calls["n"] += 1
            if calls["n"] == 2:
                resp._body = resp._body[:4000]   # 片被掐短
            return resp

        self.assertEqual(self._fetch(flaky), PAYLOAD)

    def test_no_range_support_falls_back_to_whole(self):
        seen = []

        def urlopen(request, timeout=None):
            seen.append(request.get_header("Range"))
            return FakeSliceResponse(200, PAYLOAD)

        self.assertEqual(self._fetch(urlopen), PAYLOAD)
        self.assertEqual(len(seen), 1)

    def test_exact_multiple_of_slice(self):
        payload = b"x" * (8192 * 2)
        urlopen, seen = range_server(payload)
        self.assertEqual(self._fetch(urlopen), payload)
        self.assertEqual(len(seen), 2)

    def test_limit_enforced_across_slices(self):
        urlopen, _ = range_server()
        with self.assertRaises(ValueError):
            self._fetch(urlopen, limit=10000)


def fake_curl(body=b"profile-bytes", status=200, extra_headers=(),
              capture=None):
    """假 curl：读 -K 配置，把响应头/体写到配置指定的文件。"""
    def run(argv, capture_output=True, timeout=None):
        if capture is not None:
            capture["argv"] = list(argv)
            capture["timeout"] = timeout
        config_path = argv[argv.index("-K") + 1]
        with open(config_path, encoding="utf-8") as f:
            config = f.read()
        if capture is not None:
            capture["config"] = config
            capture["config_path"] = config_path
            capture["config_mode"] = os.stat(config_path).st_mode & 0o777
        paths = {}
        for line in config.splitlines():
            for key in ("output", "dump-header", "data-binary"):
                if line.startswith(key + " = "):
                    paths[key] = line.split('"')[1].lstrip("@")
        if capture is not None:
            capture["paths"] = dict(paths)
            if "data-binary" in paths:
                with open(paths["data-binary"], "rb") as f:
                    capture["sent_body"] = f.read()
        head = ["HTTP/2 %d" % status,
                "Content-Length: %d" % len(body)]
        head += ["%s: %s" % pair for pair in extra_headers]
        with open(paths["dump-header"], "wb") as f:
            f.write(("\r\n".join(head) + "\r\n\r\n").encode())
        with open(paths["output"], "wb") as f:
            f.write(body)
        return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")

    return run


class CurlTransportTest(unittest.TestCase):
    def test_curl_success_headers_and_body_via_temp_files(self):
        capture = {}
        client = http.Client(timeout=60, fresh=True)
        with mock.patch.object(http.subprocess, "run",
                               fake_curl(capture=capture)):
            resp = client.post(
                "https://developerservices2.apple.com/x",
                headers=http.Headers(
                    [("X-Apple-GS-Token", "secret-token"),
                     ("Accept-Encoding", "identity")]),
                body=b"<plist/>", via_curl=True)
            self.assertEqual(resp.status, 200)
            self.assertEqual(resp.read(), b"profile-bytes")
        # 敏感头/请求体只在临时文件里，argv 只有 curl -K 路径
        self.assertNotIn("secret-token", " ".join(capture["argv"]))
        self.assertIn("secret-token", capture["config"])
        self.assertEqual(capture["sent_body"], b"<plist/>")
        self.assertEqual(capture["config_mode"], 0o600)
        # 临时文件用完删除
        self.assertFalse(os.path.exists(capture["config_path"]))
        for path in capture["paths"].values():
            self.assertFalse(os.path.exists(path), path)
        # 超时受控：curl 预算封顶 30 秒，子进程多给 5 秒收尾
        self.assertLessEqual(capture["timeout"], 35)

    def test_curl_gzip_body_inflated_like_python_path(self):
        packed = gzip.compress(b"y" * 40000)
        client = http.Client(timeout=60, fresh=True)
        with mock.patch.object(
                http.subprocess, "run",
                fake_curl(body=packed,
                          extra_headers=[("Content-Encoding", "gzip")])):
            resp = client.get("https://gsa.apple.com/lookup",
                              via_curl=True)
            self.assertEqual(resp.read(), b"y" * 40000)

    def _python_fallback(self, curl_run):
        """curl 失败时应回退 Python 传输并拿到它的响应。"""
        client = http.Client(timeout=5, fresh=True)
        pieces = [b"from-python"]
        raw = SimpleNamespace(
            status=200, will_close=True,
            getheaders=lambda: [("Content-Length", "11")],
            read1=lambda size=8192: pieces.pop(0) if pieces else b"")
        conn = mock.Mock()
        conn.getresponse.return_value = raw
        client._take = lambda key, timeout: (conn, False)
        with mock.patch.object(http.subprocess, "run", curl_run):
            resp = client.post(
                "https://developerservices2.apple.com/x",
                body=b"<plist/>", via_curl=True)
            self.assertEqual(resp.read(), b"from-python")
        conn.putrequest.assert_called_once()

    def test_curl_missing_falls_back(self):
        def run(argv, capture_output=True, timeout=None):
            raise FileNotFoundError("curl")

        self._python_fallback(run)

    def test_curl_nonzero_exit_falls_back_and_cleans_up(self):
        capture = {}

        def run(argv, capture_output=True, timeout=None):
            capture["config_path"] = argv[argv.index("-K") + 1]
            return SimpleNamespace(returncode=56, stdout=b"",
                                   stderr=b"recv failure")

        self._python_fallback(run)
        self.assertFalse(os.path.exists(capture["config_path"]))

    def test_curl_timeout_falls_back(self):
        def run(argv, capture_output=True, timeout=None):
            raise subprocess.TimeoutExpired(argv, timeout)

        self._python_fallback(run)

    def test_curl_redirect_falls_back(self):
        # 3xx 交回 Python 路径处理跨源剥头，curl 不跟
        self._python_fallback(fake_curl(status=302))

    def test_without_via_curl_subprocess_never_runs(self):
        client = http.Client(timeout=5, fresh=True)
        pieces = [b"ok"]
        raw = SimpleNamespace(
            status=200, will_close=True,
            getheaders=lambda: [("Content-Length", "2")],
            read1=lambda size=8192: pieces.pop(0) if pieces else b"")
        conn = mock.Mock()
        conn.getresponse.return_value = raw
        client._take = lambda key, timeout: (conn, False)
        with mock.patch.object(
                http.subprocess, "run",
                side_effect=AssertionError("curl 不该被调用")):
            self.assertEqual(
                client.get("https://gsa.apple.com/x").read(), b"ok")


if __name__ == "__main__":
    unittest.main()

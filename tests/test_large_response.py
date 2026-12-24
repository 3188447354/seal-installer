"""自更新 Range 分片下载（安装器自身更新，非 BariStore
网络/签名链路；Apple 传输已复刻上游，无 curl/Range）。"""
import unittest
from unittest import mock

from seal_installer import selfupdate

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


if __name__ == "__main__":
    unittest.main()

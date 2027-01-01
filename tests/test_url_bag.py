import json
import plistlib
import time
import unittest
from types import SimpleNamespace
from unittest import mock

from seal_installer import orchestration, secret_store, web
from seal_installer.vendor.baristore import http
from seal_installer.vendor.baristore.apple import anisette, gsa, portal

ADV = {"client_info": "<MacBookPro16,2> <Mac OS X;26.7.1;25G241> "
                      "<com.apple.AuthKit/1 (com.apple.akd/1.0)>",
       "user_agent": "akd/1.0 CFNetwork/3860.100.1 Darwin/25.0.0"}
URLS = {"gsService": "https://gsa.apple.com/grandslam/GsService2",
        "validateCode": "https://gsa.apple.com/grandslam/GsService2/validate"}
GOOD = plistlib.dumps({"urls": URLS})
TRUNCATED = GOOD[:len(GOOD) // 2]


class FakeResponse:
    def __init__(self, body=b"", status=200, error=None):
        self.body, self.status, self.error = body, status, error

    @property
    def ok(self):
        return 200 <= self.status < 300

    def read(self):
        if self.error:
            raise self.error
        return self.body


class FakeClient:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = 0
        self.kw = None

    def get(self, url, headers=None, **kw):
        self.calls += 1
        self.kw = kw
        return self.responses.pop(0)


def make_gs(responses, **kw):
    client = FakeClient(responses)
    fake_anisette = SimpleNamespace(info=ADV)
    with mock.patch.object(anisette.Anisette, "for_claim",
                           return_value=fake_anisette), \
            mock.patch.object(gsa, "http_client", return_value=client), \
            mock.patch.object(gsa.time, "sleep", lambda s: None):
        gs = gsa.GrandSlam("https://ani.749863.xyz", ADV,
                           anisette.ADVERTISED, **kw)
    return gs, client


class UrlBagFetchTest(unittest.TestCase):
    """上游 BariStore：URL bag 每次现拉，只对 503 重试一次，不缓存。"""

    def test_503_retried_once_then_complete(self):
        gs, client = make_gs([FakeResponse(status=503), FakeResponse(GOOD)])
        self.assertEqual(client.calls, 2)
        self.assertEqual(gs.bag, URLS)

    def test_truncated_xml_raises_url_bag_failed(self):
        with self.assertRaises(gsa.UrlBagFailed):
            make_gs([FakeResponse(TRUNCATED)])

    def test_fetch_failure_raises_url_bag_failed(self):
        with self.assertRaises(gsa.UrlBagFailed):
            make_gs([FakeResponse(error=http.HttpError("broke off"))])

    def test_no_urls_raises(self):
        with self.assertRaises(gsa.UrlBagFailed):
            make_gs([FakeResponse(plistlib.dumps({"other": 1}))])


class HttpCompletenessTest(unittest.TestCase):
    def _response(self, chunks, headers, remaining=0):
        raw = SimpleNamespace(
            status=200, will_close=True, close=lambda: None, length=remaining,
            getheaders=lambda: headers,
            read1=lambda size=1 << 20: chunks.pop(0) if chunks else b"")
        return http.Response(raw, None, "https://gsa.apple.com/x",
                             lambda conn, keep: None)

    def test_content_length_short_read_is_error_not_partial(self):
        resp = self._response([b"abc"], [("Content-Length", "10")],
                              remaining=7)
        with self.assertRaises(http.HttpError) as cm:
            resp.read()
        self.assertIn("broke off", str(cm.exception))

    def test_content_length_exact_read_ok(self):
        resp = self._response([b"ab", b"cd"], [("Content-Length", "4")])
        self.assertEqual(resp.read(), b"abcd")


class FakeVault:
    def __init__(self):
        self.data = {}

    def get(self, name):
        return self.data.get(name)

    def set(self, name, value):
        self.data[name] = value

    def delete(self, name):
        self.data.pop(name, None)


class PortalTruncatedTest(unittest.TestCase):
    """上游原样：200 解析不出不重试直接报错；5xx 解析不出才退避重试。"""

    def _portal(self, responses):
        p = portal.Portal.__new__(portal.Portal)
        p.account = SimpleNamespace(ended=False)
        p.tv = False
        p._headers = lambda: http.Headers()
        p.gs = SimpleNamespace(http=SimpleNamespace(
            post=lambda url, headers=None, body=None, **kw:
            responses.pop(0)))
        return p

    def test_200_parse_failure_not_retried(self):
        responses = [FakeResponse(TRUNCATED)]
        p = self._portal(responses)
        with mock.patch.object(portal.time, "sleep", lambda s: None):
            with self.assertRaises(portal.PortalError):
                p.call("listTeams")
        self.assertEqual(responses, [])

    def test_500_parse_failure_retried(self):
        good = plistlib.dumps({"resultCode": 0, "teams": []})
        responses = [FakeResponse(TRUNCATED, status=500),
                     FakeResponse(good)]
        p = self._portal(responses)
        with mock.patch.object(portal.time, "sleep", lambda s: None):
            reply = p.call("listTeams")
        self.assertEqual(reply["resultCode"], 0)
        self.assertEqual(responses, [])


class ErrorCopyTest(unittest.TestCase):
    def test_network_truncation_not_blamed_on_password(self):
        fix = web._fix_for(
            "login", "Apple 登录失败：Apple's URL bag: no element found")
        self.assertNotIn("账号密码", fix)
        self.assertIn("Wi-Fi", fix)

    def test_wrong_password_still_says_check_password(self):
        fix = web._fix_for("login", "Apple ID 或密码不对，已停止。确认后重试。")
        self.assertIn("密码", fix)


if __name__ == "__main__":
    unittest.main()

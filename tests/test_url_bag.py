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
    """上游拉取原样：只对 503 重试一次；截断不重拉，
    靠缓存/内置兜底（安装器保留的缓存兜底）。"""

    def test_503_retried_once_then_complete(self):
        saved = []
        gs, client = make_gs(
            [FakeResponse(status=503), FakeResponse(GOOD)],
            on_bag=saved.append)
        self.assertEqual(client.calls, 2)
        self.assertEqual(client.kw, {})     # 无 curl 等偏离参数
        self.assertEqual(gs.bag, URLS)
        self.assertEqual(saved, [URLS])

    def test_truncated_xml_not_refetched_builtin_fallback(self):
        gs, client = make_gs([FakeResponse(TRUNCATED)])
        self.assertEqual(client.calls, 1)
        self.assertEqual(gs.url("gsService"),
                         gsa.URL_BAG.rsplit("/lookup", 1)[0])

    def test_fresh_cache_used_without_fetch(self):
        cached = {"urls": URLS, "saved_at": int(time.time())}
        gs, client = make_gs([], cached_bag=cached)
        self.assertEqual(client.calls, 0)
        self.assertEqual(gs.bag, URLS)

    def test_stale_cache_fallback_when_fetch_truncates(self):
        cached = {"urls": URLS, "saved_at": 1}
        gs, client = make_gs([FakeResponse(TRUNCATED)],
                             cached_bag=cached)
        self.assertEqual(client.calls, 1)
        self.assertEqual(gs.bag, URLS)
        self.assertEqual(gs.bag_source, "cache")

    def test_no_cache_builtin_gsservice_fallback(self):
        gs, _ = make_gs([FakeResponse(error=http.HttpError(
            "the answer broke off: the server closed the connection"))])
        # 只用现有 URL_BAG 常量派生，不编造其他端点
        self.assertEqual(gs.url("gsService"),
                         gsa.URL_BAG.rsplit("/lookup", 1)[0])

    def test_non_apple_cached_urls_rejected(self):
        cached = {"urls": {"gsService": "https://evil.example/x"},
                  "saved_at": int(time.time())}
        gs, client = make_gs([FakeResponse(GOOD)], cached_bag=cached)
        self.assertEqual(client.calls, 1)
        self.assertEqual(gs.bag, URLS)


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


class VaultCacheTest(unittest.TestCase):
    def test_orchestration_passes_and_saves_vault_cache(self):
        vault = FakeVault()
        secret_store.vault_set_json(
            vault, secret_store.APPLE_URL_BAG,
            {"urls": URLS, "saved_at": 123})
        core = orchestration.VendorCore.__new__(orchestration.VendorCore)
        ctx = SimpleNamespace(vault=vault)
        seen = {}

        def fake_grandslam(server, adv, claim, **kw):
            seen.update(kw)
            kw["on_bag"](URLS)
            return SimpleNamespace(bag=URLS)

        with mock.patch.object(gsa, "GrandSlam", side_effect=fake_grandslam):
            core._make_grand_slam(ctx, gsa, "https://ani.749863.xyz",
                                  ADV, anisette.ADVERTISED)
        self.assertEqual(seen["cached_bag"]["urls"], URLS)
        saved = secret_store.vault_get_json(
            vault, secret_store.APPLE_URL_BAG)
        self.assertEqual(saved["urls"], URLS)
        self.assertGreater(saved["saved_at"], 123)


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

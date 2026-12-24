"""描述文件缓存兜底 + 大响应传输韧性。

真机日志：URL bag 每次精确截断 16010/30579 字节（约一个
TLS 记录），portal downloadTeamProvisioningProfile 反复
connection reset，小响应 listAppIds 正常。下载成功存保险库，
被网络断开时用未过期、证书/团队一致的缓存继续签；续签时
缓存不比上次新不能冒充续期。"""

from __future__ import annotations

import datetime
import gzip
import plistlib
import socket
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from seal_installer import secret_store, web
from seal_installer.orchestration import (
    Callbacks,
    Context,
    InstallerConfig,
    StepError,
    VendorCore,
)
from seal_installer.vendor.baristore import http
from seal_installer.vendor.baristore.apple import portal as portal_mod
from tests.test_orchestration import FakeVault
from tests.test_snapshot_options import TEAM, make_cert

IDENTIFIER = f"com.example.demo.{TEAM}"
RESET = portal_mod.PortalError(
    "developer services: connection reset")


def profile_bytes(cert_der, expires):
    return plistlib.dumps({
        "TeamIdentifier": [TEAM],
        "Entitlements": {
            "application-identifier": f"{TEAM}.{IDENTIFIER}",
            "com.apple.developer.team-identifier": TEAM,
            "get-task-allow": True,
        },
        "ExpirationDate": expires,
        "DeveloperCertificates": [cert_der],
        "ProvisionedDevices": ["udid"],
        "UUID": "profile-uuid",
    })


class ProfileCacheTest(unittest.TestCase):
    def _ctx(self, tmp, *, mode="install", previous=0):
        key, cert_der = make_cert()
        events = []
        ctx = Context(
            config=InstallerConfig(state_dir=Path(tmp),
                                   offline_doctor=True),
            callbacks=Callbacks(on_event=events.append),
            vault=FakeVault(), mode=mode,
            app_source="upload", app_name="Demo",
            app_record={"expires": previous} if previous else {})
        ctx.email = "a@example.com"
        ctx.udid = "udid"
        ctx.cert = SimpleNamespace(
            der=cert_der, key=key, serial="1234")
        ctx._events = events
        return ctx, cert_der

    def _portal(self, outcome):
        def profile(team, app):
            if isinstance(outcome, Exception):
                raise outcome
            return outcome
        return SimpleNamespace(profile=profile)

    def _fetch(self, ctx, portal):
        return VendorCore()._fetch_profile(
            ctx, portal, TEAM,
            SimpleNamespace(id="42", identifier=IDENTIFIER),
            IDENTIFIER)

    def _seed_cache(self, ctx, cert_der, expires_dt):
        raw = profile_bytes(cert_der, expires_dt)
        core = VendorCore()
        info = SimpleNamespace(expires=int(expires_dt.timestamp()))
        core._save_profile_cache(ctx, IDENTIFIER, TEAM, raw, info)
        return raw

    def test_download_success_saved_then_reset_uses_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx, cert_der = self._ctx(tmp)
            expires = datetime.datetime.now(
                datetime.timezone.utc) + datetime.timedelta(days=6)
            raw = profile_bytes(cert_der, expires)
            got, info = self._fetch(ctx, self._portal(raw))
            self.assertEqual(got, raw)
            self.assertFalse(ctx.profile_from_cache)
            cache = secret_store.vault_get_json(
                ctx.vault, secret_store.PROVISIONING_PROFILES)
            self.assertEqual(len(cache), 1)
            entry = next(iter(cache.values()))
            self.assertEqual(entry["bundle_id"], IDENTIFIER)
            self.assertEqual(entry["team_id"], TEAM)
            self.assertEqual(entry["cert_serial"], "1234")
            self.assertEqual(entry["expires"], int(expires.timestamp()))

            got2, info2 = self._fetch(ctx, self._portal(RESET))
            self.assertEqual(got2, raw)
            self.assertTrue(ctx.profile_from_cache)
            # 有效期是缓存的真实过期，如实进 ctx/页面
            self.assertEqual(info2.expires, int(expires.timestamp()))
            messages = [e.message for e in ctx._events]
            self.assertTrue(any(
                "缓存的描述文件" in m and "有效期至" in m
                for m in messages), messages)

    def test_refresh_cache_not_newer_cannot_pose_as_renewal(self):
        with tempfile.TemporaryDirectory() as tmp:
            expires = datetime.datetime.now(
                datetime.timezone.utc) + datetime.timedelta(days=3)
            ctx, cert_der = self._ctx(
                tmp, mode="refresh",
                previous=int(expires.timestamp()))
            self._seed_cache(ctx, cert_der, expires)
            with self.assertRaises(StepError) as caught:
                self._fetch(ctx, self._portal(RESET))
            message = caught.exception.message
            self.assertIn("网络连接被断开", message)
            self.assertIn("不能冒充续期", message)
            self.assertIn("Wi-Fi", message)
            self.assertFalse(ctx.profile_from_cache)

    def test_refresh_cache_newer_than_record_is_used(self):
        with tempfile.TemporaryDirectory() as tmp:
            expires = datetime.datetime.now(
                datetime.timezone.utc) + datetime.timedelta(days=6)
            ctx, cert_der = self._ctx(
                tmp, mode="refresh",
                previous=int(expires.timestamp()) - 86400)
            raw = self._seed_cache(ctx, cert_der, expires)
            got, info = self._fetch(ctx, self._portal(RESET))
            self.assertEqual(got, raw)
            self.assertTrue(ctx.profile_from_cache)
            self.assertEqual(info.expires, int(expires.timestamp()))

    def test_expired_cache_not_used(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx, cert_der = self._ctx(tmp)
            expired = datetime.datetime.now(
                datetime.timezone.utc) - datetime.timedelta(days=1)
            self._seed_cache(ctx, cert_der, expired)
            with self.assertRaises(StepError) as caught:
                self._fetch(ctx, self._portal(RESET))
            self.assertIn("已于", caught.exception.message)
            self.assertIn("过期", caught.exception.message)

    def test_apple_refusal_and_session_end_do_not_use_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx, cert_der = self._ctx(tmp)
            expires = datetime.datetime.now(
                datetime.timezone.utc) + datetime.timedelta(days=6)
            self._seed_cache(ctx, cert_der, expires)
            for outcome in (
                    portal_mod.PortalError("refused", 9401),
                    portal_mod.SessionEnded("session expired")):
                with self.assertRaises(StepError) as caught:
                    self._fetch(ctx, self._portal(outcome))
                self.assertNotIn(
                    "网络连接被断开", caught.exception.message)
                self.assertFalse(ctx.profile_from_cache)

    def test_other_certificate_cache_not_used(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx, cert_der = self._ctx(tmp)
            expires = datetime.datetime.now(
                datetime.timezone.utc) + datetime.timedelta(days=6)
            self._seed_cache(ctx, cert_der, expires)
            ctx.cert = SimpleNamespace(
                der=cert_der, key=ctx.cert.key, serial="9999")
            with self.assertRaises(StepError):
                self._fetch(ctx, self._portal(RESET))

    def test_no_cache_network_error_copy(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx, _ = self._ctx(tmp)
            with self.assertRaises(StepError) as caught:
                self._fetch(ctx, self._portal(RESET))
            message = caught.exception.message
            self.assertIn("网络连接被断开", message)
            self.assertIn("检查 Wi-Fi", message)
            fix = web._fix_for("portal", message)
            self.assertIn("Wi-Fi", fix)
            self.assertNotIn("名额", fix)
            self.assertNotIn("证书", fix)


class ProfileDownloadRetryTest(unittest.TestCase):
    def test_large_download_retries_alternating_encodings(self):
        p = portal_mod.Portal.__new__(portal_mod.Portal)
        p.account = SimpleNamespace(ended=False)
        p._headers = lambda: http.Headers()
        good = plistlib.dumps({
            "resultCode": 0,
            "provisioningProfile": {"encodedProfile": b"profile-bytes"},
        })
        seen = []

        class Resp:
            status = 200

            def read(self):
                return good

        def post(url, headers=None, body=None, **kw):
            seen.append((headers.get("Accept-Encoding"),
                         headers.get("Connection"),
                         kw.get("via_curl")))
            if len(seen) < 3:
                raise http.HttpError("connection reset")
            return Resp()

        p.gs = SimpleNamespace(http=SimpleNamespace(post=post))
        sleeps = []
        with mock.patch.object(portal_mod.time, "sleep",
                               sleeps.append):
            raw = p.profile(
                TEAM, SimpleNamespace(id="42", identifier=IDENTIFIER))
        self.assertEqual(raw, b"profile-bytes")
        self.assertEqual(
            seen, [("gzip", "close", True), ("identity", "close", True),
                   ("gzip", "close", True)])
        self.assertEqual(
            sleeps, list(portal_mod.PROFILE_RETRY_WAITS[:2]))
        self.assertGreater(
            len(portal_mod.PROFILE_RETRY_WAITS),
            len(portal_mod.RETRY_WAITS))


class HttpResilienceTest(unittest.TestCase):
    def _response(self, body, headers=()):
        sizes = []
        chunks = [body[i:i + 16010]
                  for i in range(0, len(body), 16010)]

        def read1(size=1 << 20):
            sizes.append(size)
            return chunks.pop(0) if chunks else b""

        raw = SimpleNamespace(
            status=200, will_close=True,
            getheaders=lambda: list(headers), read1=read1)
        return http.Response(
            raw, None, "https://developerservices2.apple.com/x",
            lambda conn, keep: None), sizes

    def test_body_read_in_small_pieces(self):
        body = b"x" * 40000
        response, sizes = self._response(
            body, [("Content-Length", str(len(body)))])
        self.assertEqual(response.read(), body)
        self.assertTrue(sizes)
        self.assertLessEqual(max(sizes), 8192)

    def test_gzip_body_read_in_small_pieces(self):
        body = b"y" * 40000
        packed = gzip.compress(body)
        response, sizes = self._response(
            packed, [("Content-Encoding", "gzip")])
        self.assertEqual(response.read(), body)
        self.assertLessEqual(max(sizes), 8192)

    def test_connect_shrinks_receive_window(self):
        sock = mock.Mock()
        conn = mock.Mock()
        conn.sock = sock
        client = http.Client(timeout=5, fresh=True)
        with mock.patch.object(
                http.http.client, "HTTPSConnection",
                return_value=conn):
            got = client._connect("https", "gsa.apple.com", 443, 5)
        self.assertIs(got, conn)
        conn.connect.assert_called_once_with()
        sock.setsockopt.assert_called_once_with(
            socket.SOL_SOCKET, socket.SO_RCVBUF, 16384)

    def test_connect_reset_retried_once(self):
        client = http.Client(timeout=5, fresh=True)
        pieces = [b"ok"]
        raw = SimpleNamespace(
            status=200, will_close=True,
            getheaders=lambda: [("Content-Length", "2")],
            read1=lambda size=8192: pieces.pop(0) if pieces else b"")
        conn = mock.Mock()
        conn.getresponse.return_value = raw
        takes = [ConnectionResetError("reset"), (conn, False)]

        def take(key, timeout):
            outcome = takes.pop(0)
            if isinstance(outcome, Exception):
                raise outcome
            return outcome

        client._take = take
        response = client.request("GET", "https://gsa.apple.com/x")
        self.assertEqual(response.read(), b"ok")
        self.assertEqual(takes, [])


if __name__ == "__main__":
    unittest.main()

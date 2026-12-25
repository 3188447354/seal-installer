"""2026-12-25 真机截图两错的回归：

1. 微信签名失败 the existing signature is not at the end of the binary
   ——旧签名后有尾随字节（页填充/胖切片对齐/附加数据）时应截断重签，
   不是整包拒绝；且报错路径 Payload/WeChat.app/WeChat 被域名脱敏
   误伤成 Payload/服务器。
2. 登录 TLS failed (EOF occurred in violation of protocol)
   ——握手被对端/代理节点掐断，应自动新连接重试一次；仍失败时
   按网络中断提示查 Wi-Fi/代理，不误导重置登录环境。
"""

from __future__ import annotations

import ssl
import unittest
from unittest import mock

from seal_installer.vendor.baristore import http as bhttp
from seal_installer.vendor.baristore.log import redact
from seal_installer.vendor.baristore.sign import codesign
from seal_installer.web import _can_reset_login_env, _fix_for, redact_text
from tests.test_snapshot_options import macho, make_cert, signed_macho


def resign(data: bytes) -> bytes:
    key, cert_der = make_cert()
    identity = codesign.Identity(
        cert_der, [], key, "TEAM123456", "Apple Development: t (TEAM123456)")
    return codesign.sign_macho(
        data, codesign.Target("com.example.demo", None), identity)


class TrailingBytesSignTests(unittest.TestCase):
    def test_signed_binary_with_trailing_padding_resigns(self):
        signed = signed_macho({})
        for tail in (b"\0" * 4096, b"JUNK" * 100, b"\0" * 13):
            out = resign(signed + tail)
            # 重签产物自身可再签（签名在尾部、结构自洽）
            self.assertTrue(resign(out))

    def test_unsigned_binary_with_trailing_junk_signs(self):
        out = resign(macho() + b"\0" * 8192)
        self.assertTrue(resign(out))

    def test_signature_running_past_binary_still_refused(self):
        signed = bytearray(signed_macho({}))
        # 把 LC_CODE_SIGNATURE 的 datasize 改到越界
        import struct
        ncmds = struct.unpack_from("<I", signed, 16)[0]
        off = 32
        for _ in range(ncmds):
            cmd, size = struct.unpack_from("<II", signed, off)
            if cmd == 0x1D:  # LC_CODE_SIGNATURE
                struct.pack_into("<I", signed, off + 12, len(signed) * 2)
                break
            off += size
        with self.assertRaises(codesign.SignError):
            resign(bytes(signed))


class RedactPathTests(unittest.TestCase):
    def test_bundle_path_not_redacted_as_domain(self):
        text = "Payload/WeChat.app/WeChat the existing signature"
        self.assertEqual(redact(text), text)
        self.assertEqual(redact_text(text), text)

    def test_server_domain_still_redacted(self):
        self.assertNotIn("ani.749863.xyz", redact("connect ani.749863.xyz failed"))
        self.assertNotIn("example.com", redact("see https://example.com/x"))


class TlsEofTests(unittest.TestCase):
    def test_cause_names_eof_as_closed_connection(self):
        msg = bhttp.cause(ssl.SSLEOFError("EOF occurred in violation of protocol"))
        self.assertIn("closed the connection", msg)

    def test_send_retries_once_on_tls_eof(self):
        client = bhttp.Client()
        calls = []

        class FakeResp:
            status = 200
            headers = bhttp.Headers()

            def getheaders(self):
                return []

        class FakeConn:
            timeout = None
            sock = None

            def __init__(self, fail):
                self.fail = fail

            def putrequest(self, *a, **k):
                pass

            def putheader(self, *a, **k):
                pass

            def endheaders(self, body=None):
                if self.fail:
                    raise ssl.SSLEOFError(
                        "EOF occurred in violation of protocol (_ssl.c:1028)")

            def getresponse(self):
                return FakeResp()

            def close(self):
                pass

        def fake_take(key, timeout):
            calls.append(1)
            return FakeConn(fail=len(calls) == 1), False

        with mock.patch.object(client, "_take", fake_take):
            resp = client._send(
                ("https", "gsa.apple.com", 443, None),
                "POST", "/grandslam", bhttp.Headers(), b"{}", 5.0,
                "https://gsa.apple.com/grandslam")
        self.assertEqual(resp.status, 200)
        self.assertEqual(len(calls), 2)

    def test_login_eof_is_network_not_reset(self):
        msg = ("Apple 登录失败： the server closed the connection (TLS EOF)")
        self.assertFalse(_can_reset_login_env("login", msg))
        fix = _fix_for("login", msg)
        self.assertIn("代理", fix)
        self.assertIn("不用重置环境", fix)


if __name__ == "__main__":
    unittest.main()

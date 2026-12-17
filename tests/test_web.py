"""本地引导页面测试：一次性引导、CSRF/Origin、动作白名单、
快照脱敏、提问往返、取消中断。"""

from __future__ import annotations

import http.client
import json
import re
import tempfile
import threading
import time
import unittest
from pathlib import Path
from urllib.parse import urlsplit

from seal_installer.orchestration import CancelledError, Event
from seal_installer.web import GuideServer, clear_log_files


def wait_for(predicate, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.02)
    return predicate()


class Client:
    def __init__(self, port):
        self.port = port
        self.cookie = ""
        self.csrf = ""
        self.session = ""

    def request(self, method, path, body=None, headers=None, host=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        payload = None
        hdrs = dict(headers or {})
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        if self.cookie:
            hdrs.setdefault("Cookie", self.cookie)
        if self.session:
            hdrs.setdefault("X-Seal-Session", self.session)
        if host is not None:
            conn.putrequest(method, path, skip_host=True)
            conn.putheader("Host", host)
            for key, value in hdrs.items():
                conn.putheader(key, value)
            if payload is not None:
                conn.putheader("Content-Length", str(len(payload)))
            conn.endheaders(payload)
        else:
            conn.request(method, path, body=payload, headers=hdrs)
        response = conn.getresponse()
        data = response.read()
        result = (response.status, dict(response.getheaders()), data)
        conn.close()
        return result

    def bootstrap(self, url):
        code = urlsplit(url).query.split("=", 1)[1]
        status, headers, body = self.request("GET", "/")
        assert status == 200, status
        status, _h, payload = self.request(
            "POST", "/api/bootstrap", body={"code": code},
            headers={"X-Seal-Request": "1"},
        )
        assert status == 200, status
        data = json.loads(payload)
        self.session = data["session"]
        self.csrf = data["csrf"]
        return headers, body

    def state(self):
        status, _headers, body = self.request("GET", "/api/state")
        assert status == 200, status
        return json.loads(body)["state"]

    def action(self, payload, csrf=True, origin=None, custom=True):
        headers = {}
        if custom:
            headers["X-Seal-Request"] = "1"
        if csrf:
            headers["X-Seal-CSRF"] = self.csrf
        if origin is not None:
            headers["Origin"] = origin
        status, _headers, body = self.request(
            "POST", "/api/action", body=payload, headers=headers
        )
        return status, json.loads(body or b"{}")


class GuideServerTests(unittest.TestCase):
    def setUp(self):
        self.servers = []

    def tearDown(self):
        for server in self.servers:
            server.stop()

    def make_server(self, runner, log_provider=None, log_clearer=None):
        server = GuideServer(
            runner, "install", log_provider=log_provider or (lambda: []),
            log_clearer=log_clearer,
        ).start()
        self.servers.append(server)
        client = Client(server.port)
        return server, client

    def test_bootstrap_one_time_and_session_required(self):
        server, client = self.make_server(lambda mode, cb, cancelled: {})
        # 页面外壳可打开（不含秘密），API 无会话被拒
        status, _h, _b = client.request("GET", "/")
        self.assertEqual(status, 200)
        status, _h, _b = client.request("GET", "/api/state")
        self.assertEqual(status, 401)
        # 错误引导码被拒
        status, _h, _b = client.request(
            "POST", "/api/bootstrap", body={"code": "wrong-code"},
            headers={"X-Seal-Request": "1"},
        )
        self.assertEqual(status, 403)
        # 正确引导码换会话，页面带 CSP nonce 与 CSRF
        headers, body = client.bootstrap(server.url)
        self.assertIn("default-src 'none'", headers["Content-Security-Policy"])
        self.assertIn("nonce-", headers["Content-Security-Policy"])
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
        self.assertIn("画中画", body.decode("utf-8"))
        self.assertNotIn(b"__CSRF_TOKEN__", body)
        # 引导码在本次运行内可重复换会话（内置浏览器重载丢会话）
        replay = Client(server.port)
        status, _h, _b = replay.request(
            "POST", "/api/bootstrap",
            body={"code": urlsplit(server.url).query.split("=", 1)[1]},
            headers={"X-Seal-Request": "1"},
        )
        self.assertEqual(status, 200)
        # 重换/轮换后旧会话仍可用：多页并存，不许互相踢掉
        # （旧页面拿旧令牌进入不该报会话失效）
        status, _h, _b = client.request("GET", "/api/state")
        self.assertEqual(status, 200)
        status, _data = client.action({"action": "cancel"})
        self.assertEqual(status, 200)

    def test_expired_session_rebuilds_with_bootstrap_code(self):
        # 切后台超时：旧令牌 401 后页面用引导码自动重建，不成死路
        server, client = self.make_server(lambda mode, cb, cancelled: {})
        client.bootstrap(server.url)
        for record in server._sessions.values():
            record["expires"] = 0
        status, _h, _b = client.request("GET", "/api/state")
        self.assertEqual(status, 401)
        client.bootstrap(server.url)  # 页面 recoverSession 同路径
        status, _h, _b = client.request("GET", "/api/state")
        self.assertEqual(status, 200)

    def test_restart_recovery_remembered_passphrase_silent(self):
        # 服务重启后旧页面：旧引导码失效，记住口令开着静默恢复
        server, client = self.make_server(lambda mode, cb, cancelled: {})
        client.bootstrap(server.url)
        old_url, port = server.url, server.port
        server.stop()
        self.servers.remove(server)
        restarted = GuideServer(
            lambda mode, cb, cancelled: {}, "install",
            log_provider=lambda: [], port=port,
            unlock_verifier=lambda passphrase: passphrase is None,
        ).start()
        self.servers.append(restarted)
        self.assertEqual(restarted.port, port)  # 固定端口旧页面找得到
        stale = Client(port)
        stale.session = client.session
        status, _h, _b = stale.request("GET", "/api/state")
        self.assertEqual(status, 401)
        status, _h, _b = stale.request(
            "POST", "/api/bootstrap",
            body={"code": urlsplit(old_url).query.split("=", 1)[1]},
            headers={"X-Seal-Request": "1"})
        self.assertEqual(status, 403)
        status, _h, payload = stale.request(
            "POST", "/api/unlock", body={"remembered": True},
            headers={"X-Seal-Request": "1"})
        self.assertEqual(status, 200)
        data = json.loads(payload)
        stale.session, stale.csrf = data["session"], data["csrf"]
        status, _h, _b = stale.request("GET", "/api/state")
        self.assertEqual(status, 200)

    def test_restart_recovery_passphrase_prompt(self):
        # 记住口令关着：静默恢复失败，输对口令在原页恢复；错口令拒绝
        server = GuideServer(
            lambda mode, cb, cancelled: {}, "install",
            log_provider=lambda: [],
            unlock_verifier=lambda passphrase: passphrase == "correct-pass",
        ).start()
        self.servers.append(server)
        client = Client(server.port)
        status, _h, payload = client.request(
            "POST", "/api/unlock", body={"remembered": True},
            headers={"X-Seal-Request": "1"})
        self.assertEqual(status, 403)
        self.assertIn("请输入保险库口令", payload.decode())
        status, _h, payload = client.request(
            "POST", "/api/unlock", body={"passphrase": "wrong-pass"},
            headers={"X-Seal-Request": "1"})
        self.assertEqual(status, 403)
        self.assertIn("口令不对", payload.decode())
        status, _h, payload = client.request(
            "POST", "/api/unlock", body={"passphrase": "correct-pass"},
            headers={"X-Seal-Request": "1"})
        self.assertEqual(status, 200)
        data = json.loads(payload)
        client.session, client.csrf = data["session"], data["csrf"]
        status, _h, _b = client.request("GET", "/api/state")
        self.assertEqual(status, 200)
        status, _data = client.action({"action": "cancel"})
        self.assertEqual(status, 200)

    def test_csrf_origin_host_and_action_whitelist(self):
        server, client = self.make_server(lambda mode, cb, cancelled: {})
        client.bootstrap(server.url)
        # 缺 CSRF
        status, _ = client.action({"action": "cancel"}, csrf=False)
        self.assertEqual(status, 403)
        # 缺自定义头
        status, _ = client.action({"action": "cancel"}, custom=False)
        self.assertEqual(status, 403)
        # 错误 Origin
        status, _ = client.action(
            {"action": "cancel"}, origin="http://evil.example"
        )
        self.assertEqual(status, 403)
        # 正确 Origin 放行
        status, data = client.action(
            {"action": "cancel"}, origin=f"http://127.0.0.1:{server.port}"
        )
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"])
        # 动作白名单外拒绝（商店/JIT 类动作不存在）
        for bad in ("install_ipa", "openjit", "export_pairing", "update"):
            status, _ = client.action({"action": bad})
            self.assertEqual(status, 400, bad)
        # 错误 Host（DNS rebinding 形态）拒绝
        status, _h, _b = client.request(
            "GET", "/api/state", host="evil.example"
        )
        self.assertEqual(status, 403)

    def test_question_roundtrip_and_snapshot_redaction(self):
        answers = {}

        def runner(mode, callbacks, cancelled):
            callbacks.on_event(
                Event("login", "info",
                      "登录 user@example.com 设备 00008110-001234567890ABCD")
            )
            callbacks.show_pairing_code("123456", 1)
            answers["password"] = callbacks.ask_text("Apple ID 密码", True)
            answers["choice"] = callbacks.ask_choice(
                "选择 Team", "用哪个 Team？", ["甲团队", "乙团队"]
            )
            answers["confirm"] = callbacks.ask_confirm("确认", "继续？")
            answers["code"] = callbacks.ask_code(
                "输入验证码", [("sms", "改用短信")]
            )
            return {
                "mode": mode,
                "version": "1.2.0",
                "expires": 1893456000,
                "profile_only": False,
                "main_id": "com.mjorb.seal.ABC1234567",
            }

        server, client = self.make_server(
            runner,
            log_provider=lambda: ["token=abc123 user@example.com"],
        )
        client.bootstrap(server.url)
        status, _ = client.action({"action": "start", "mode": "install"})
        self.assertEqual(status, 200)
        # 重复 start 被拒
        status, _ = client.action({"action": "start", "mode": "install"})
        self.assertEqual(status, 409)

        state = wait_for(lambda: client.state()["question"] and client.state())
        self.assertEqual(state["pairing"]["code"], "123456")
        snapshot_text = json.dumps(state, ensure_ascii=False)
        self.assertNotIn("user@example.com", snapshot_text)
        self.assertNotIn("00008110", snapshot_text)
        question = state["question"]
        self.assertEqual(question["kind"], "text")
        self.assertTrue(question["secret"])
        status, _ = client.action(
            {"action": "answer", "question_id": question["id"],
             "value": "hunter2-secret"}
        )
        self.assertEqual(status, 200)

        state = wait_for(
            lambda: (client.state()["question"] or {}).get("kind") == "choice"
            and client.state()
        )
        self.assertEqual(state["question"]["options"], ["甲团队", "乙团队"])
        status, _ = client.action(
            {"action": "answer", "question_id": state["question"]["id"],
             "index": 1}
        )
        self.assertEqual(status, 200)

        state = wait_for(
            lambda: (client.state()["question"] or {}).get("kind") == "confirm"
            and client.state()
        )
        status, _ = client.action(
            {"action": "answer", "question_id": state["question"]["id"],
             "confirmed": True}
        )
        self.assertEqual(status, 200)

        state = wait_for(
            lambda: (client.state()["question"] or {}).get("kind") == "code"
            and client.state()
        )
        # 非法验证码拒绝，合法 6 位放行
        status, _ = client.action(
            {"action": "answer", "question_id": state["question"]["id"],
             "value": "12"}
        )
        self.assertEqual(status, 409)
        status, _ = client.action(
            {"action": "answer", "question_id": state["question"]["id"],
             "value": "654321"}
        )
        self.assertEqual(status, 200)

        state = wait_for(
            lambda: client.state()["phase"] == "done" and client.state()
        )
        self.assertEqual(answers["password"], "hunter2-secret")
        self.assertEqual(answers["choice"], "乙团队")
        self.assertTrue(answers["confirm"])
        self.assertEqual(answers["code"], "654321")
        # 结果快照不带 main_id/Team，密码不进快照
        snapshot_text = json.dumps(state, ensure_ascii=False)
        self.assertNotIn("ABC1234567", snapshot_text)
        self.assertNotIn("hunter2-secret", snapshot_text)
        self.assertEqual(state["result"]["version"], "1.2.0")
        self.assertIsNone(state["pairing"])

        # 日志端点脱敏
        status, _h, body = client.request("GET", "/api/log")
        self.assertEqual(status, 200)
        self.assertNotIn(b"abc123", body)
        self.assertNotIn(b"user@example.com", body)

    def test_cancel_interrupts_question(self):
        def runner(mode, callbacks, cancelled):
            answer = callbacks.ask_text("Apple ID 邮箱", False)
            if answer is None:
                raise CancelledError("login")
            return {}

        server, client = self.make_server(runner)
        client.bootstrap(server.url)
        status, _ = client.action({"action": "start"})
        self.assertEqual(status, 200)
        state = wait_for(lambda: client.state()["question"] and client.state())
        self.assertEqual(state["question"]["kind"], "text")
        status, _ = client.action({"action": "cancel"})
        self.assertEqual(status, 200)
        state = wait_for(
            lambda: client.state()["phase"] == "cancelled" and client.state()
        )
        self.assertIsNone(state["question"])

    def test_clear_log_requires_confirm_and_calls_clearer(self):
        calls = []
        server, client = self.make_server(
            lambda mode, cb, cancelled: {},
            log_clearer=lambda: calls.append(1) or True,
        )
        client.bootstrap(server.url)
        status, _ = client.action({"action": "clear_log"})
        self.assertEqual(status, 400)
        self.assertEqual(calls, [])
        status, _ = client.action(
            {"action": "clear_log", "confirmed": True})
        self.assertEqual(status, 200)
        self.assertEqual(calls, [1])

    def test_clear_log_failure_reported(self):
        server, client = self.make_server(
            lambda mode, cb, cancelled: {},
            log_clearer=lambda: False,
        )
        client.bootstrap(server.url)
        status, data = client.action(
            {"action": "clear_log", "confirmed": True})
        self.assertEqual(status, 500)
        self.assertIn("清空日志失败", data["error"])

    def test_clear_log_files_deletes_both_locations(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "installer.log").write_text("old\n")
            (base / "logs").mkdir()
            (base / "logs" / "installer.log").write_text("older\n")
            self.assertTrue(clear_log_files(
                base, vendor_clear=lambda: True))
            self.assertFalse((base / "installer.log").exists())
            self.assertFalse((base / "logs" / "installer.log").exists())

    def test_quit_stops_server(self):
        server, client = self.make_server(lambda mode, cb, cancelled: {})
        client.bootstrap(server.url)
        status, _ = client.action({"action": "quit"})
        self.assertEqual(status, 200)
        self.assertTrue(server.wait(timeout=5))


if __name__ == "__main__":
    unittest.main()

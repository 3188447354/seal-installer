"""一键续签全部：显著入口、队列汇总、单失败不挡、取消停队列。"""

from __future__ import annotations

import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace

from seal_installer.orchestration import CancelledError, StepError
from seal_installer.web import GuideServer

PAGE = (Path(__file__).resolve().parents[1]
        / "seal_installer" / "page.html").read_text(encoding="utf-8")


def wait_phase(server, phases, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        snap = server.bridge.snapshot()
        if snap["phase"] in phases:
            return snap
        time.sleep(0.01)
    return server.bridge.snapshot()


class StubService:
    def __init__(self, apps):
        self.apps = apps
        self.installed = []

    def snapshot_extra(self):
        return {}

    def refresh_jobs(self):
        return [("refresh", app) for app in self.apps]

    def on_installed(self, app, result, options=None, mode="install"):
        self.installed.append(app.id)


def app(app_id, name):
    return SimpleNamespace(id=app_id, name=name)


class RefreshAllQueueTest(unittest.TestCase):
    def make(self, runner, apps):
        server = GuideServer(
            runner, "refresh", app_service=StubService(apps),
            log_provider=lambda: [])
        self.addCleanup(server.stop)
        return server

    def test_all_success_reports_count(self):
        apps = [app("a", "甲"), app("b", "乙")]
        server = self.make(
            lambda mode, cb, cancelled, job_app, options=None:
            SimpleNamespace(mode="refresh", version="1", expires=123,
                            profile_only=True),
            apps)
        status, _ = server.handle_action({"action": "refresh_all"})
        self.assertEqual(status, 200)
        snap = wait_phase(server, {"done", "failed"})
        self.assertEqual(snap["phase"], "done")
        self.assertEqual(snap["queue_total"], 2)
        self.assertEqual(snap["queue_done"], 2)
        self.assertEqual(snap["queue_failed"], 0)
        self.assertIn("2 个应用", snap["result"]["summary"])

    def test_one_failure_does_not_block_rest_and_summary_counts(self):
        apps = [app("a", "甲"), app("b", "乙"), app("c", "丙")]

        def runner(mode, cb, cancelled, job_app, options=None):
            if job_app.id == "b":
                raise StepError("portal", "门户拒绝")
            return SimpleNamespace(mode="refresh", version="1",
                                   expires=123, profile_only=True)

        server = self.make(runner, apps)
        server.handle_action({"action": "refresh_all"})
        snap = wait_phase(server, {"done", "failed"})
        self.assertEqual(snap["phase"], "failed")
        self.assertEqual(snap["queue_done"], 2)
        self.assertEqual(snap["queue_failed"], 1)
        self.assertIn("成功 2/3", snap["error"]["message"])
        self.assertIn("乙", snap["error"]["message"])
        self.assertEqual(server.app_service.installed, ["a", "c"])

    def test_cancel_stops_queue_and_reports_done_count(self):
        apps = [app("a", "甲"), app("b", "乙"), app("c", "丙")]
        started = threading.Event()

        def runner(mode, cb, cancelled, job_app, options=None):
            if job_app.id == "b":
                started.set()
                cancelled.wait(5)
                raise CancelledError("pair", "已取消。")
            return SimpleNamespace(mode="refresh", version="1",
                                   expires=123, profile_only=True)

        server = self.make(runner, apps)
        server.handle_action({"action": "refresh_all"})
        self.assertTrue(started.wait(5))
        status, _ = server.handle_action({"action": "cancel"})
        self.assertEqual(status, 200)
        snap = wait_phase(server, {"cancelled", "done", "failed"})
        self.assertEqual(snap["phase"], "cancelled")
        self.assertEqual(snap["queue_done"], 1)
        self.assertIn("已续签 1/3", snap["error"]["message"])
        self.assertEqual(server.app_service.installed, ["a"])


class RefreshAllPageTest(unittest.TestCase):
    def test_prominent_one_tap_entry_with_count(self):
        self.assertIn('class="big refresh-all hidden" id="refresh-all"', PAGE)
        self.assertIn("一键续签全部", PAGE)
        self.assertIn("refreshAllLabel", PAGE)

    def test_queue_drawer_shows_position_app_and_summary(self):
        self.assertIn("一键续签全部 ", PAGE)
        self.assertIn("state.queue_done", PAGE)
        self.assertIn("result.summary", PAGE)
        # 关掉抽屉后队列下一个不重弹（提问/配对除外）
        self.assertIn('drawerSuppressedFor !== "queue"', PAGE)


if __name__ == "__main__":
    unittest.main()

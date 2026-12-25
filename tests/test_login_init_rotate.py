"""2026-12-25 真机 -20970：advertised 身份两次被拒后直接停，
current-Mac 声明从没试过。源码核查结论：

- 密码页面→web→orchestration→SRP 全程原样传递，无改写；
- 邮箱只 trim 不小写（vendor login() 是小写的，orchestration 绕过了）；
- -20970 可能出在 init（验密码证明前）或 complete（证明被判错），
  旧日志不分阶段，且 WrongPassword 一律立即停、不轮换声明。

修法：check 带 stage；init 被拒轮换下一声明（不算密码尝试），
complete 被拒仍立即停；邮箱统一小写。
"""

from __future__ import annotations

import unittest

from seal_installer.vendor.baristore.apple import gsa


class WrongPasswordStageTests(unittest.TestCase):
    def test_check_tags_init_stage(self):
        with self.assertRaises(gsa.WrongPassword) as cm:
            gsa.check({"Status": {"ec": -20970, "em": "incorrect"}}, "init")
        self.assertEqual(cm.exception.stage, "init")

    def test_check_tags_complete_stage(self):
        with self.assertRaises(gsa.WrongPassword) as cm:
            gsa.check({"Status": {"ec": -20970, "em": "incorrect"}}, "complete")
        self.assertEqual(cm.exception.stage, "complete")

    def test_check_ok_no_raise(self):
        gsa.check({"Status": {"ec": 0}}, "init")
        gsa.check({}, "complete")

    def test_orchestration_rotates_only_on_init(self):
        import inspect

        from seal_installer import orchestration

        src = inspect.getsource(orchestration.VendorCore._fresh_login)
        self.assertIn('getattr(exc, "stage", "") == "init"', src)
        self.assertIn("email = email.strip().lower()", src)
        self.assertIn('check(r1, "init")',
                      inspect.getsource(gsa.srp_login))
        self.assertIn('check(r2, "complete")',
                      inspect.getsource(gsa.srp_login))


if __name__ == "__main__":
    unittest.main()

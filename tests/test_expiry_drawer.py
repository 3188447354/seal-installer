"""已安装应用抽屉「有效期至」必须显示真实日期。

骨架 buildMetaCard 的标签与 updateMeta 的键按字符串匹配，
对不上时 updateMeta 静默跳过、行内永远空白（截图：描述文件
有效但有效期至空）。守住两处键集合完全一致。
"""

import re
import unittest
from pathlib import Path

PAGE = (
    Path(__file__).resolve().parent.parent / "seal_installer" / "page.html"
).read_text(encoding="utf-8")


class ExpiryDrawerTest(unittest.TestCase):
    def test_meta_card_keys_match_update_keys(self):
        build = re.search(
            r"buildMetaCard\(\s*\[([^\]]+)\]\)", PAGE)
        self.assertIsNotNone(build)
        build_keys = re.findall(r'"([^"]+)"', build.group(1))
        update = re.search(
            r"updateMeta\(nodes\.metaVals, \[(.*?)\]\);", PAGE, re.S)
        self.assertIsNotNone(update)
        update_keys = re.findall(r'\["([^"]+)",', update.group(1))
        self.assertEqual(build_keys, update_keys)
        self.assertIn("有效期至", build_keys)

    def test_expiry_row_renders_real_date(self):
        # 有效期至行取 app.expires 真实时间戳格式化，无数据显 —
        self.assertIn(
            '["有效期至", app.expires ? fmtExpiry(app.expires) : "—"',
            PAGE)


if __name__ == "__main__":
    unittest.main()

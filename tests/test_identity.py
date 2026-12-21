import unittest

from seal_installer.identity import (
    extension_bundle_id,
    independent_extensions,
    seal_bundle_id,
)


class SealBundleIDTests(unittest.TestCase):
    def test_appends_team(self):
        self.assertEqual(seal_bundle_id("ABCDE12345"), "com.mjorb.seal.ABCDE12345")

    def test_rejects_bad_team(self):
        with self.assertRaises(ValueError):
            seal_bundle_id("bad team!")
        with self.assertRaises(ValueError):
            seal_bundle_id("")


class ExtensionBundleIDTests(unittest.TestCase):
    def test_maps_suffix_under_mapped_main(self):
        self.assertEqual(
            extension_bundle_id(
                "com.mjorb.seal.LiveActivity", "com.mjorb.seal.ABCDE12345"
            ),
            "com.mjorb.seal.ABCDE12345.LiveActivity",
        )

    def test_keeps_already_mapped(self):
        self.assertEqual(
            extension_bundle_id(
                "com.mjorb.seal.ABCDE12345.LiveActivity",
                "com.mjorb.seal.ABCDE12345",
            ),
            "com.mjorb.seal.ABCDE12345.LiveActivity",
        )


class IndependentExtensionsTests(unittest.TestCase):
    # 扩展一律共享主描述文件，不占 App ID 名额
    def test_shared_when_subset(self):
        result = independent_extensions(
            {"com.apple.security.application-groups"},
            {"ext.a": {"com.apple.security.application-groups"}},
        )
        self.assertEqual(result, set())

    def test_shared_even_with_extra_entitlement(self):
        result = independent_extensions(
            set(),
            {"ext.a": {"com.apple.developer.kernel.increased-memory-limit"}},
        )
        self.assertEqual(result, set())

    def test_shared_even_when_unreadable(self):
        result = independent_extensions(set(), {"ext.a": None})
        self.assertEqual(result, set())

    def test_topology_ignored_entitlements(self):
        result = independent_extensions(
            set(),
            {"ext.a": {"application-identifier", "get-task-allow"}},
        )
        self.assertEqual(result, set())


if __name__ == "__main__":
    unittest.main()

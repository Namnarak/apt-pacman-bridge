# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
import tempfile
import unittest
from pathlib import Path

from apt_pacman_bridge.errors import BridgeError
from apt_pacman_bridge.preferences import AptPreferences, load_preferences


class AptPreferencesTests(unittest.TestCase):
    def _load(self, content: str):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        path = Path(root.name) / "preferences.toml"
        path.write_text(content, encoding="utf-8")
        return load_preferences(path)

    def test_missing_file_uses_apt_default_priority(self):
        with tempfile.TemporaryDirectory() as directory:
            prefs = load_preferences(Path(directory) / "missing.toml")
        self.assertEqual(prefs.default_priority, 500)
        self.assertEqual(prefs.pins, ())

    def test_package_repository_suite_and_version_pin_matches(self):
        prefs = self._load('''
schema_version = 1
default_priority = 500

[[pins]]
package = "demo-*"
repository = "vendor"
suite = "stable"
version = "2.*"
priority = 990
''')
        self.assertEqual(prefs.priority_for("demo-app", "vendor", "stable", "2.1-1"), 990)
        self.assertEqual(prefs.priority_for("demo-app", "vendor", "stable", "1.9-1"), 500)
        self.assertEqual(prefs.priority_for("demo-app", "other", "stable", "2.1-1"), 500)

    def test_priority_precedes_version_ordering_inputs(self):
        prefs = self._load('''
[[pins]]
package = "demo-app"
repository = "stable-vendor"
priority = 990
''')
        self.assertGreater(
            prefs.priority_for("demo-app", "stable-vendor", "stable", "1.0-1"),
            prefs.priority_for("demo-app", "testing-vendor", "testing", "9.0-1"),
        )

    def test_negative_priority_excludes_candidate(self):
        prefs = self._load('''
[[pins]]
package = "demo-app"
repository = "untrusted"
priority = -1
''')
        self.assertLess(prefs.priority_for("demo-app", "untrusted", "stable", "9.0"), 0)
        self.assertEqual(prefs.priority_for("demo-app", "trusted", "stable", "1.0"), 500)

    def test_highest_priority_wins_and_specificity_breaks_ties(self):
        prefs = self._load('''
[[pins]]
package = "demo-*"
priority = 700

[[pins]]
package = "demo-app"
repository = "vendor"
priority = 700
''')
        decision = prefs.decision("demo-app", "vendor", "stable", "1.0")
        self.assertEqual(decision.priority, 700)
        self.assertEqual(decision.rule.repository, "vendor")

    def test_later_rule_breaks_equal_priority_and_specificity_tie(self):
        prefs = self._load('''
[[pins]]
package = "demo-app"
priority = 650

[[pins]]
package = "demo-app"
priority = 750
''')
        self.assertEqual(prefs.priority_for("demo-app", "vendor", "stable", "1.0"), 750)

    def test_global_catch_all_pin_is_rejected(self):
        with self.assertRaisesRegex(BridgeError, "global catch-all"):
            self._load('''[[pins]]\npriority = 990\n''')

    def test_zero_priority_is_rejected(self):
        with self.assertRaisesRegex(BridgeError, "excluding zero"):
            self._load('''[[pins]]\npackage = "demo-app"\npriority = 0\n''')

    def test_boolean_priority_is_not_accepted_as_integer(self):
        with self.assertRaises(BridgeError):
            self._load('''[[pins]]\npackage = "demo-app"\npriority = true\n''')

    def test_unknown_configuration_fields_are_rejected(self):
        with self.assertRaisesRegex(BridgeError, "Unknown APT preferences"):
            self._load('''schema_version = 1\nmagic = true\n''')

    def test_unknown_pin_fields_are_rejected(self):
        with self.assertRaisesRegex(BridgeError, "Unknown pins"):
            self._load('''[[pins]]\npackage = "demo-app"\npriority = 500\norigin = "foo"\n''')

    def test_unsafe_package_repository_suite_and_version_patterns_are_rejected(self):
        invalid = (
            'package = "../evil"',
            'repository = "../evil"',
            'suite = "../evil"',
            'version = "2.0\\nmalicious"',
        )
        for selector in invalid:
            with self.subTest(selector=selector):
                with self.assertRaises(BridgeError):
                    self._load(f'[[pins]]\n{selector}\npriority = 500\n')

    def test_held_packages_are_loaded_and_validated(self):
        prefs = self._load('''schema_version = 1\nheld_packages = [\"demo-app\", \"lib-runtime\"]\n''')
        self.assertEqual(prefs.held_packages, ("demo-app", "lib-runtime"))

    def test_duplicate_or_invalid_held_package_names_are_rejected(self):
        invalid = (
            'held_packages = ["demo-app", "demo-app"]',
            'held_packages = ["../unsafe"]',
            'held_packages = "demo-app"',
        )
        for value in invalid:
            with self.subTest(value=value):
                with self.assertRaisesRegex(BridgeError, "held_packages"):
                    self._load(value + "\n")

    def test_regular_file_with_no_follow_open_is_accepted(self):
        prefs = self._load('''schema_version = 1\n''')
        self.assertEqual(prefs.default_priority, 500)

    def test_dangling_symlink_preferences_file_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            link = Path(directory) / "preferences.toml"
            link.symlink_to(Path(directory) / "missing-target.toml")
            with self.assertRaisesRegex(BridgeError, "non-symlink"):
                load_preferences(link)

    def test_symlink_preferences_file_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "target.toml"
            target.write_text('schema_version = 1\n', encoding="utf-8")
            link = root / "preferences.toml"
            link.symlink_to(target)
            with self.assertRaisesRegex(BridgeError, "non-symlink"):
                load_preferences(link)


if __name__ == "__main__":
    unittest.main()

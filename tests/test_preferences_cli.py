# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from apt_pacman_bridge.preferences import AptPreferences, PinRule
from apt_pacman_bridge.preferences_cli import main


class AptPreferencesCliTests(unittest.TestCase):
    def test_show_prints_default_and_pin_rules(self):
        preferences = AptPreferences(
            default_priority=500,
            pins=(PinRule(package="demo-*", repository="vendor", suite="stable", priority=990),),
            held_packages=("demo-app",),
            path=Path("/tmp/preferences.toml"),
        )
        with patch("apt_pacman_bridge.preferences_cli.load_preferences", return_value=preferences), \
             patch("builtins.print") as output:
            self.assertEqual(main(["show"]), 0)
        rendered = " ".join(str(call.args[0]) for call in output.call_args_list)
        self.assertIn("priority=990", rendered)
        self.assertIn("repository=vendor", rendered)
        self.assertIn("demo-*", rendered)
        self.assertIn("demo-app", rendered)
        self.assertIn("Held Debian packages", rendered)

    def test_show_displays_held_packages_even_without_pin_rules(self):
        preferences = AptPreferences(
            held_packages=("demo-app",),
            path=Path("/tmp/preferences.toml"),
        )
        with patch("apt_pacman_bridge.preferences_cli.load_preferences", return_value=preferences), \
             patch("builtins.print") as output:
            self.assertEqual(main(["show"]), 0)
        rendered = " ".join(str(call.args[0]) for call in output.call_args_list)
        self.assertIn("No pin rules configured", rendered)
        self.assertIn("Held Debian packages: demo-app", rendered)

    def test_validate_reports_valid_schema_and_rule_count(self):
        preferences = AptPreferences(
            pins=(PinRule(package="demo-app", priority=700),),
            path=Path("/tmp/preferences.toml"),
        )
        with patch("apt_pacman_bridge.preferences_cli.load_preferences", return_value=preferences), \
             patch("builtins.print") as output:
            self.assertEqual(main(["validate"]), 0)
        self.assertTrue(any("pin rules: 1" in str(call.args[0]) for call in output.call_args_list))


if __name__ == "__main__":
    unittest.main()

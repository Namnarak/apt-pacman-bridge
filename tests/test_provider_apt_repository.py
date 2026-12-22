# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
import unittest
from unittest.mock import patch

from apt_pacman_bridge.providers import apt_repository
from apt_pacman_bridge.registry import PROVIDERS


class AptRepositoryProviderTests(unittest.TestCase):
    @patch("apt_pacman_bridge.providers.apt_repository.install_from_repositories", return_value=0)
    def test_single_package_install_is_handled(self, installer):
        self.assertEqual(apt_repository.handle("install", ["-y", "demo-app"]), 0)
        installer.assert_called_once_with("demo-app", version=None, assume_yes=True)

    @patch("apt_pacman_bridge.providers.apt_repository.install_from_repositories", return_value=None)
    def test_unknown_package_falls_through_to_compatibility_backend(self, installer):
        self.assertIsNone(apt_repository.handle("install", ["demo-app"]))

    @patch("apt_pacman_bridge.providers.apt_repository.install_many_from_repositories", return_value=0)
    def test_multi_package_install_uses_one_transaction(self, installer):
        self.assertEqual(apt_repository.handle("install", ["-y", "demo-app", "other-app"]), 0)
        installer.assert_called_once_with(["demo-app", "other-app"], assume_yes=True)

    @patch("apt_pacman_bridge.providers.apt_repository.install_many_from_repositories", return_value=None)
    def test_multi_package_missing_from_signed_repositories_falls_through(self, installer):
        self.assertIsNone(apt_repository.handle("install", ["demo-app", "other-app"]))

    def test_package_scoped_upgrade_is_not_misrouted_as_an_install(self):
        self.assertIsNone(apt_repository.handle("upgrade", ["demo-app"]))

    def test_multiple_version_pins_fall_through(self):
        self.assertIsNone(apt_repository.handle("install", ["demo-app=1.0", "other-app=2.0"]))

    def test_unsupported_flags_fall_through(self):
        self.assertIsNone(apt_repository.handle("install", ["--only-upgrade", "demo-app"]))

    def test_provider_is_registered_after_vendor_specific_provider(self):
        self.assertEqual(PROVIDERS[-1].name, "generic-apt-repositories")

    @patch("apt_pacman_bridge.providers.apt_repository.package_records")
    @patch("apt_pacman_bridge.providers.apt_repository.list_repositories")
    def test_show_selects_highest_version_without_lexicographic_sort(self, repos, records):
        from types import SimpleNamespace
        repos.return_value = [SimpleNamespace(name="vendor", enabled=True)]
        records.return_value = [
            {"Package": "demo-app", "Version": "1.9.0", "Architecture": "amd64"},
            {"Package": "demo-app", "Version": "1.10.0", "Architecture": "amd64"},
        ]
        with patch("builtins.print") as output:
            self.assertEqual(apt_repository.handle("show", ["demo-app"]), 0)
        self.assertIn("1.10.0", output.call_args_list[0].args[0])


if __name__ == "__main__":
    unittest.main()

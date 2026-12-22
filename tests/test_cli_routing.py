# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
import sys
import unittest
from unittest.mock import patch

from apt_pacman_bridge import cli


class CliRoutingTests(unittest.TestCase):
    @patch("apt_pacman_bridge.cli._fallback", return_value=23)
    @patch("apt_pacman_bridge.cli.dispatch")
    def test_bare_apt_update_goes_to_general_backend(self, provider, fallback):
        with patch.object(sys, "argv", ["/usr/bin/apt", "update"]):
            self.assertEqual(cli.main(), 23)
        provider.assert_not_called()
        fallback.assert_called_once_with("apt", ["update"])

    @patch("apt_pacman_bridge.cli._fallback", return_value=24)
    @patch("apt_pacman_bridge.cli.dispatch", return_value=None)
    def test_bare_apt_upgrade_is_not_scoped_to_one_provider(self, provider, fallback):
        with patch.object(sys, "argv", ["/usr/bin/apt", "upgrade"]):
            self.assertEqual(cli.main(), 24)
        provider.assert_called_once_with("upgrade", [])
        fallback.assert_called_once_with("apt", ["upgrade"])

    @patch("apt_pacman_bridge.cli._fallback", return_value=27)
    @patch("apt_pacman_bridge.cli.dispatch", return_value=None)
    def test_package_scoped_apt_upgrade_still_falls_through_instead_of_installing(self, provider, fallback):
        with patch.object(sys, "argv", ["/usr/bin/apt", "upgrade", "demo-app"]):
            self.assertEqual(cli.main(), 27)
        provider.assert_called_once_with("upgrade", ["demo-app"])
        fallback.assert_called_once_with("apt", ["upgrade", "demo-app"])

    @patch("apt_pacman_bridge.cli.system_migration_cli.main", return_value=1)
    def test_system_migration_compare_command_uses_dedicated_cli(self, migration_main):
        with patch.object(sys, "argv", ["/usr/bin/apt-pacman-bridge", "system-migration", "compare", "/tmp/source.json", "--json"]):
            self.assertEqual(cli.main(), 1)
        migration_main.assert_called_once_with(["compare", "/tmp/source.json", "--json"])

    @patch("apt_pacman_bridge.cli.system_migration_cli.main", return_value=0)
    def test_system_migration_command_uses_its_dedicated_cli(self, migration_main):
        with patch.object(sys, "argv", ["/usr/bin/apt-pacman-bridge", "system-migration", "export", "/tmp/system.json"]):
            self.assertEqual(cli.main(), 0)
        migration_main.assert_called_once_with(["export", "/tmp/system.json"])

    @patch("apt_pacman_bridge.cli.upgrade_cli.main", return_value=0)
    def test_explicit_bridge_upgrade_uses_read_only_planner_cli(self, planner):
        with patch.object(sys, "argv", ["/usr/bin/apt-pacman-bridge", "upgrade", "--plan-only", "demo-app"]):
            self.assertEqual(cli.main(), 0)
        planner.assert_called_once_with(["--plan-only", "demo-app"])

    @patch("apt_pacman_bridge.cli._fallback", return_value=25)
    @patch("apt_pacman_bridge.cli.dispatch", return_value=None)
    def test_multi_package_install_falls_back(self, provider, fallback):
        with patch.object(sys, "argv", ["/usr/bin/apt", "install", "vlc", "claude-desktop"]):
            self.assertEqual(cli.main(), 25)
        provider.assert_called_once_with("install", ["vlc", "claude-desktop"])
        fallback.assert_called_once_with("apt", ["install", "vlc", "claude-desktop"])

    @patch("apt_pacman_bridge.cli.dispatch", return_value=0)
    def test_explicit_repository_update_uses_provider_command(self, provider):
        with patch.object(sys, "argv", ["/usr/bin/apt-pacman-bridge", "repo", "update", "claude-desktop"]):
            self.assertEqual(cli.main(), 0)
        provider.assert_called_once_with("repo-update", ["claude-desktop"])

    @patch("apt_pacman_bridge.cli._fallback", return_value=26)
    @patch("apt_pacman_bridge.cli.dispatch", return_value=None)
    def test_unrecognized_install_option_falls_back(self, provider, fallback):
        with patch.object(sys, "argv", ["/usr/bin/apt", "install", "--only-upgrade", "claude-desktop"]):
            self.assertEqual(cli.main(), 26)
        provider.assert_called_once_with("install", ["--only-upgrade", "claude-desktop"])
        fallback.assert_called_once_with("apt", ["install", "--only-upgrade", "claude-desktop"])

    def test_repo_add_and_list_commands(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            key = root / "vendor.asc"
            key.write_text("placeholder public key")
            with patch.dict("os.environ", {"XDG_CONFIG_HOME": str(root / "config")}):
                with patch.object(sys, "argv", [
                    "/usr/bin/apt-pacman-bridge", "repo", "add", "--name", "vendor",
                    "--uri", "https://packages.example/linux/", "--suite", "stable",
                    "--component", "main", "--keyring", str(key),
                    "--fingerprint", "A" * 40,
                ]):
                    self.assertEqual(cli.main(), 0)
                with patch.object(sys, "argv", ["/usr/bin/apt-pacman-bridge", "repo", "list"]):
                    self.assertEqual(cli.main(), 0)

    def test_repo_commands_work_from_module_entrypoint(self):
        with patch.object(sys, "argv", ["__main__.py", "repo", "list"]):
            with patch("apt_pacman_bridge.repo_cli.main", return_value=0) as repo_main:
                self.assertEqual(cli.main(), 0)
                repo_main.assert_called_once_with(["list"])

    @patch("apt_pacman_bridge.repo_cli.install_from_repositories", return_value=0)
    def test_repo_install_uses_shared_verified_installer(self, installer):
        with patch.object(sys, "argv", [
            "/usr/bin/apt-pacman-bridge", "repo", "install", "demo-app",
            "--repo", "vendor", "--version", "1.2.3-1", "--build-only",
            "--output-dir", "/tmp/pkg-output",
        ]):
            self.assertEqual(cli.main(), 0)
        installer.assert_called_once_with(
            "demo-app", repository_name="vendor", version="1.2.3-1",
            assume_yes=False, build_only=True, output_dir="/tmp/pkg-output",
        )

    def test_deb_build_accepts_multiple_files_and_uses_transaction_builder(self):
        from types import SimpleNamespace
        from apt_pacman_bridge import deb_cli
        plan = SimpleNamespace(package_paths=("/tmp/a.pkg.tar.zst", "/tmp/b.pkg.tar.zst"))
        with patch("apt_pacman_bridge.deb_cli.build_deb_transaction", return_value=plan) as build:
            self.assertEqual(deb_cli.main(["build", "a.deb", "b.deb", "--output-dir", "/tmp/out"]), 0)
        build.assert_called_once_with(["a.deb", "b.deb"], "/tmp/out")

    def test_deb_install_invokes_one_combined_pacman_operation(self):
        from types import SimpleNamespace
        from apt_pacman_bridge import deb_cli
        artifacts = (
            SimpleNamespace(provenance=lambda: {"debian_name": "a", "source_type": "local-deb"}),
            SimpleNamespace(provenance=lambda: {"debian_name": "b", "source_type": "local-deb"}),
        )
        plan = SimpleNamespace(package_paths=("/tmp/a.pkg.tar.zst", "/tmp/b.pkg.tar.zst"), artifacts=artifacts)
        with (
            patch("apt_pacman_bridge.deb_cli.build_deb_transaction", return_value=plan),
            patch("apt_pacman_bridge.deb_cli.install_pacman_packages", return_value=0) as install,
        ):
            self.assertEqual(deb_cli.main(["install", "a.deb", "b.deb", "--yes"]), 0)
        install.assert_called_once_with(
            plan.package_paths, assume_yes=True,
            provenance=[artifact.provenance() for artifact in artifacts],
        )

    @patch("apt_pacman_bridge.deb_cli.inspect_deb")
    @patch("apt_pacman_bridge.deb_cli.inspect_summary", return_value="fixture")
    def test_deb_inspect_command_does_not_build_or_install(self, summary, inspect):
        from types import SimpleNamespace
        inspect.return_value = SimpleNamespace(installable_by_policy=lambda: None)
        with patch.object(sys, "argv", ["/usr/bin/apt-pacman-bridge", "deb", "inspect", "./demo.deb"]):
            self.assertEqual(cli.main(), 0)
        inspect.assert_called_once()
        summary.assert_called_once()

    def test_compat_commands_work_from_module_entrypoint(self):
        with patch.object(sys, "argv", ["__main__.py", "compat", "list"]):
            with patch("apt_pacman_bridge.compat_cli.main", return_value=0) as compat_main:
                self.assertEqual(cli.main(), 0)
                compat_main.assert_called_once_with(["list"])

    @patch("apt_pacman_bridge.repo_cli.install_many_from_repositories", return_value=0)
    def test_repo_install_accepts_multiple_packages(self, installer):
        from apt_pacman_bridge import repo_cli
        self.assertEqual(repo_cli.main(["install", "demo-app", "other-app", "--build-only"]), 0)
        installer.assert_called_once_with(
            ["demo-app", "other-app"], repository_name=None,
            assume_yes=False, build_only=True, output_dir=None,
        )

    def test_lifecycle_commands_work_from_module_entrypoint(self):
        with patch.object(sys, "argv", ["__main__.py", "lifecycle", "history"]):
            with patch("apt_pacman_bridge.lifecycle_cli.main", return_value=0) as lifecycle_main:
                self.assertEqual(cli.main(), 0)
                lifecycle_main.assert_called_once_with(["history"])

    def test_repo_install_rejects_global_version_for_multiple_packages(self):
        from apt_pacman_bridge import repo_cli
        from apt_pacman_bridge.errors import BridgeError
        with self.assertRaises(BridgeError):
            repo_cli.main(["install", "demo-app", "other-app", "--version", "1.0"])


if __name__ == "__main__":
    unittest.main()

# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from apt_pacman_bridge.errors import BridgeError
from apt_pacman_bridge.repo_cli import main as repo_main
from apt_pacman_bridge.upgrade_cli import main, render_plan


class UpgradeCliTests(unittest.TestCase):
    def test_plan_mode_is_required(self):
        with self.assertRaises(SystemExit) as raised:
            main([])
        self.assertEqual(raised.exception.code, 2)

    def test_cli_invokes_executor_plan_for_all_managed_packages(self):
        plan = SimpleNamespace(items=(), repositories=(), blockers=(), downgrades=(), closure=None)
        executor = SimpleNamespace(plan=lambda packages: plan)
        with patch("apt_pacman_bridge.upgrade_cli.AptUpgradeExecutor", return_value=executor) as factory, \
             patch("builtins.print"):
            self.assertEqual(main(["--plan-only"]), 0)
        factory.assert_called_once_with(repository_name=None)

    def test_cli_invokes_executor_plan_for_specific_package_and_repository(self):
        plan = SimpleNamespace(items=(), repositories=("vendor",), blockers=(), downgrades=(), closure=None)
        executor = SimpleNamespace(plan=lambda packages: plan)
        with patch("apt_pacman_bridge.upgrade_cli.AptUpgradeExecutor", return_value=executor) as factory, \
             patch("builtins.print"):
            self.assertEqual(main(["--plan-only", "demo-app", "--repo", "vendor"]), 0)
        factory.assert_called_once_with(repository_name="vendor")

    def test_repo_upgrade_routes_to_same_plan_only_handler(self):
        with patch("apt_pacman_bridge.repo_cli.upgrade_cli.main", return_value=0) as planner:
            self.assertEqual(repo_main(["upgrade", "--plan-only", "demo-app", "--repo", "vendor"]), 0)
        planner.assert_called_once_with(["--plan-only", "--repo", "vendor", "demo-app"])

    def test_repo_upgrade_requires_explicit_mode(self):
        with self.assertRaises(SystemExit) as raised:
            repo_main(["upgrade", "demo-app"])
        self.assertEqual(raised.exception.code, 2)

    def test_apply_cli_requires_apply_mode_for_yes(self):
        with self.assertRaises(BridgeError):
            main(["--plan-only", "--yes"])

    def test_apply_cli_routes_to_executor_after_rendering_plan(self):
        plan = SimpleNamespace(items=(), repositories=(), blockers=(), downgrades=(), closure=None)
        executor = SimpleNamespace(
            plan=lambda packages: plan,
            apply=lambda selected, assume_yes=False: 0,
        )
        with patch("apt_pacman_bridge.upgrade_cli.AptUpgradeExecutor", return_value=executor), \
             patch("builtins.print"):
            self.assertEqual(main(["--apply", "--yes", "demo-app"]), 0)

    def test_repo_apply_preserves_apply_and_yes_flags(self):
        with patch("apt_pacman_bridge.repo_cli.upgrade_cli.main", return_value=0) as runner:
            self.assertEqual(repo_main(["upgrade", "--apply", "--yes", "demo-app", "--repo", "vendor"]), 0)
        runner.assert_called_once_with(["--apply", "--repo", "vendor", "--yes", "demo-app"])

    def test_render_plan_reports_dependency_impact_and_read_only_guarantee(self):
        package = SimpleNamespace(name="lib-runtime", version="2.0-1", repository=SimpleNamespace(name="vendor"))
        root = SimpleNamespace(
            debian_name="demo-app", pacman_name="demo-app", installed_debian_version="1.0-1",
            candidate=SimpleNamespace(version="2.0-1", repository=SimpleNamespace(name="vendor")),
            priority=990, status="upgrade", reason="newer",
        )
        closure = SimpleNamespace(
            edges=(("demo-app", ("lib-runtime",)),),
            packages=(SimpleNamespace(name="demo-app"), package),
            total_download_bytes=1234,
        )
        plan = SimpleNamespace(
            items=(root,), repositories=("vendor",), blockers=(), downgrades=(),
            closure=closure, upgrades=(root,), dependencies=(package,),
        )
        with patch("builtins.print") as output:
            result = render_plan(plan)
        rendered = "\\n".join(str(call.args[0]) for call in output.call_args_list)
        self.assertEqual(result, 0)
        self.assertIn("UPGRADE demo-app", rendered)
        self.assertIn("demo-app -> lib-runtime", rendered)
        self.assertIn("ADD lib-runtime", rendered)
        self.assertIn("no package archives were downloaded", rendered)

    def test_render_plan_returns_nonzero_for_blocked_closure(self):
        plan = SimpleNamespace(
            items=(), repositories=(), blockers=("dependency conflict",), downgrades=(), closure=None,
        )
        with patch("builtins.print"):
            self.assertEqual(render_plan(plan), 1)


if __name__ == "__main__":
    unittest.main()

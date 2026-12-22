# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
import unittest
from unittest.mock import patch

from apt_pacman_bridge import system_migration_cli


class SystemMigrationCliTests(unittest.TestCase):
    def test_export_routes_destination_and_force(self):
        report = object()
        with patch("apt_pacman_bridge.system_migration_cli.export_system_manifest", return_value=report) as export, \
             patch("apt_pacman_bridge.system_migration_cli.render_system_manifest_report") as render:
            self.assertEqual(system_migration_cli.main(["export", "/tmp/system.json", "--force"]), 0)
        export.assert_called_once_with("/tmp/system.json", force=True)
        render.assert_called_once_with(report)

    def test_export_defaults_to_no_overwrite(self):
        report = object()
        with patch("apt_pacman_bridge.system_migration_cli.export_system_manifest", return_value=report) as export, \
             patch("apt_pacman_bridge.system_migration_cli.render_system_manifest_report"):
            self.assertEqual(system_migration_cli.main(["export", "/tmp/system.json"]), 0)
        export.assert_called_once_with("/tmp/system.json", force=False)

    def test_verify_routes_manifest_and_renders(self):
        report = object()
        with patch("apt_pacman_bridge.system_migration_cli.verify_system_manifest", return_value=report) as verify, \
             patch("apt_pacman_bridge.system_migration_cli.render_system_manifest_verification") as render:
            self.assertEqual(system_migration_cli.main(["verify", "/tmp/system.json"]), 0)
        verify.assert_called_once_with("/tmp/system.json")
        render.assert_called_once_with(report)

    def test_plan_routes_target_architecture(self):
        with patch("apt_pacman_bridge.system_migration_cli.render_system_manifest_plan", return_value=1) as plan:
            self.assertEqual(system_migration_cli.main(["plan", "/tmp/system.json", "--target-architecture", "aarch64"]), 1)
        plan.assert_called_once_with("/tmp/system.json", target_architecture="aarch64")

    def test_plan_defaults_target_architecture(self):
        with patch("apt_pacman_bridge.system_migration_cli.render_system_manifest_plan", return_value=0) as plan:
            self.assertEqual(system_migration_cli.main(["plan", "/tmp/system.json"]), 0)
        plan.assert_called_once_with("/tmp/system.json", target_architecture=None)

    def test_compare_renders_human_report_and_returns_ready_status(self):
        report = type("Report", (), {"ready": True})()
        with patch("apt_pacman_bridge.system_migration_cli.compare_system_manifest", return_value=report) as compare, \
             patch("apt_pacman_bridge.system_migration_cli.render_system_migration_comparison") as render:
            self.assertEqual(system_migration_cli.main(["compare", "/tmp/source.json"]), 0)
        compare.assert_called_once_with("/tmp/source.json")
        render.assert_called_once_with(report)

    def test_compare_json_renders_machine_report(self):
        report = type("Report", (), {"ready": True})()
        with patch("apt_pacman_bridge.system_migration_cli.compare_system_manifest", return_value=report), \
             patch("apt_pacman_bridge.system_migration_cli.render_system_migration_comparison_json") as render_json, \
             patch("apt_pacman_bridge.system_migration_cli.render_system_migration_comparison") as render:
            self.assertEqual(system_migration_cli.main(["compare", "/tmp/source.json", "--json"]), 0)
        render_json.assert_called_once_with(report)
        render.assert_not_called()

    def test_compare_returns_blocked_status(self):
        report = type("Report", (), {"ready": False})()
        with patch("apt_pacman_bridge.system_migration_cli.compare_system_manifest", return_value=report), \
             patch("apt_pacman_bridge.system_migration_cli.render_system_migration_comparison"):
            self.assertEqual(system_migration_cli.main(["compare", "/tmp/source.json"]), 1)

    def test_resolve_routes_human_plan_and_ready_status(self):
        plan = type("Plan", (), {"ready": True})()
        with patch("apt_pacman_bridge.system_migration_cli.resolve_system_manifest_dependencies", return_value=plan) as resolve, \
             patch("apt_pacman_bridge.system_migration_cli.render_system_migration_dependency_plan") as render:
            self.assertEqual(system_migration_cli.main(["resolve", "/tmp/source.json"]), 0)
        resolve.assert_called_once_with("/tmp/source.json")
        render.assert_called_once_with(plan)

    def test_resolve_json_renders_machine_plan(self):
        plan = type("Plan", (), {"ready": True})()
        with patch("apt_pacman_bridge.system_migration_cli.resolve_system_manifest_dependencies", return_value=plan), \
             patch("apt_pacman_bridge.system_migration_cli.render_system_migration_dependency_plan_json") as render_json, \
             patch("apt_pacman_bridge.system_migration_cli.render_system_migration_dependency_plan") as render:
            self.assertEqual(system_migration_cli.main(["resolve", "/tmp/source.json", "--json"]), 0)
        render_json.assert_called_once_with(plan)
        render.assert_not_called()

    def test_resolve_returns_blocked_status(self):
        plan = type("Plan", (), {"ready": False})()
        with patch("apt_pacman_bridge.system_migration_cli.resolve_system_manifest_dependencies", return_value=plan), \
             patch("apt_pacman_bridge.system_migration_cli.render_system_migration_dependency_plan"):
            self.assertEqual(system_migration_cli.main(["resolve", "/tmp/source.json"]), 1)


if __name__ == "__main__":
    unittest.main()

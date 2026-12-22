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


    def test_transaction_create_routes_source_output_and_force(self):
        report = {"status": "READY", "path": "/tmp/tx.json"}
        with patch("apt_pacman_bridge.system_migration_cli.create_system_migration_transaction", return_value=report) as create, \
             patch("apt_pacman_bridge.system_migration_cli.render_transaction_result") as render:
            self.assertEqual(system_migration_cli.main([
                "transaction", "create", "/tmp/source.json",
                "--output", "/tmp/tx.json", "--force",
            ]), 0)
        create.assert_called_once_with("/tmp/source.json", "/tmp/tx.json", force=True)
        render.assert_called_once_with(report)

    def test_transaction_create_returns_blocked_status(self):
        report = {"status": "BLOCKED", "path": "/tmp/tx.json"}
        with patch("apt_pacman_bridge.system_migration_cli.create_system_migration_transaction", return_value=report), \
             patch("apt_pacman_bridge.system_migration_cli.render_transaction_result"):
            self.assertEqual(system_migration_cli.main([
                "transaction", "create", "/tmp/source.json", "--output", "/tmp/tx.json",
            ]), 1)

    def test_transaction_verify_routes_source_override_and_json(self):
        report = {
            "integrity_valid": True,
            "destination_current": True,
            "plan_ready": True,
            "approvable": True,
            "review_state": "pending",
        }
        with patch("apt_pacman_bridge.system_migration_cli.verify_system_migration_transaction", return_value=report) as verify, \
             patch("builtins.print") as output:
            self.assertEqual(system_migration_cli.main([
                "transaction", "verify", "/tmp/tx.json",
                "--source-manifest", "/tmp/copied-source.json", "--json",
            ]), 0)
        verify.assert_called_once_with(
            "/tmp/tx.json",
            source_manifest="/tmp/copied-source.json",
        )
        output.assert_called_once()

    def test_transaction_verify_returns_stale_status(self):
        report = {
            "integrity_valid": True,
            "destination_current": False,
            "plan_ready": True,
            "approvable": False,
            "review_state": "pending",
            "freshness_error": "target changed",
        }
        with patch("apt_pacman_bridge.system_migration_cli.verify_system_migration_transaction", return_value=report), \
             patch("apt_pacman_bridge.system_migration_cli.render_transaction_result"):
            self.assertEqual(system_migration_cli.main(["transaction", "verify", "/tmp/tx.json"]), 1)

    def test_transaction_approve_routes_hash_confirmation_and_note(self):
        report = {"review_state": "approved", "digital_signature": False}
        with patch("apt_pacman_bridge.system_migration_cli.approve_system_migration_transaction", return_value=report) as approve, \
             patch("apt_pacman_bridge.system_migration_cli.render_transaction_result") as render:
            self.assertEqual(system_migration_cli.main([
                "transaction", "approve", "/tmp/tx.json",
                "--approver", "Reviewer",
                "--expected-plan-sha256", "a" * 64,
                "--confirm", "APPROVE",
                "--note", "Reviewed",
            ]), 0)
        approve.assert_called_once_with(
            "/tmp/tx.json",
            source_manifest=None,
            approver="Reviewer",
            expected_plan_sha256="a" * 64,
            confirm="APPROVE",
            note="Reviewed",
        )
        render.assert_called_once_with(report)


    def test_transaction_preflight_routes_source_override_and_json(self):
        report = {"status": "READY", "package_count": 3}
        with patch("apt_pacman_bridge.system_migration_cli.preflight_system_migration_transaction", return_value=report) as preflight, \
             patch("builtins.print") as output:
            self.assertEqual(system_migration_cli.main([
                "transaction", "preflight", "/tmp/tx.json",
                "--source-manifest", "/tmp/source.json", "--json",
            ]), 0)
        preflight.assert_called_once_with(
            "/tmp/tx.json",
            source_manifest="/tmp/source.json",
        )
        output.assert_called_once()

    def test_transaction_apply_routes_full_plan_confirmation(self):
        report = {"status": "SUCCEEDED", "package_count": 3}
        with patch("apt_pacman_bridge.system_migration_cli.execute_system_migration_transaction", return_value=report) as apply, \
             patch("apt_pacman_bridge.system_migration_cli.render_executor_result") as render:
            self.assertEqual(system_migration_cli.main([
                "transaction", "apply", "/tmp/tx.json",
                "--confirm-plan-sha256", "a" * 64,
                "--confirm", "APPLY",
            ]), 0)
        apply.assert_called_once_with(
            "/tmp/tx.json",
            source_manifest=None,
            confirm_plan_sha256="a" * 64,
            confirm="APPLY",
        )
        render.assert_called_once_with(report)

    def test_transaction_recover_routes_execution_id(self):
        report = {"observed_state": "APPLIED", "read_only": True}
        with patch("apt_pacman_bridge.system_migration_cli.recover_system_migration_execution", return_value=report) as recover, \
             patch("builtins.print") as output:
            self.assertEqual(system_migration_cli.main([
                "transaction", "recover", "12345678-1234-1234-1234-123456789abc", "--json",
            ]), 0)
        recover.assert_called_once_with("12345678-1234-1234-1234-123456789abc")
        output.assert_called_once()


    def test_transaction_rollback_routes_execution_and_confirmation(self):
        report = {"status": "ROLLED_BACK", "removed_packages": ["alpha"]}
        with patch("apt_pacman_bridge.system_migration_cli.rollback_system_migration_execution", return_value=report) as rollback, \
             patch("apt_pacman_bridge.system_migration_cli.render_executor_result") as render:
            self.assertEqual(system_migration_cli.main([
                "transaction", "rollback", "12345678-1234-1234-1234-123456789abc",
                "--confirm-plan-sha256", "b" * 64, "--confirm", "ROLLBACK",
            ]), 0)
        rollback.assert_called_once_with(
            "12345678-1234-1234-1234-123456789abc",
            confirm_plan_sha256="b" * 64,
            confirm="ROLLBACK",
        )
        render.assert_called_once_with(report)

if __name__ == "__main__":
    unittest.main()

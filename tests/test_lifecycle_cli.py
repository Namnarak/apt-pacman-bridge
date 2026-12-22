# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
import unittest
from unittest.mock import patch

from apt_pacman_bridge import lifecycle_cli
from apt_pacman_bridge.errors import BridgeError


class LifecycleCliTests(unittest.TestCase):
    @patch("apt_pacman_bridge.lifecycle_cli.load_managed_packages", return_value={})
    def test_list_handles_empty_registry(self, managed):
        self.assertEqual(lifecycle_cli.main(["list"]), 0)

    @patch("apt_pacman_bridge.lifecycle_cli.load_managed_packages", return_value={})
    def test_show_requires_known_managed_package(self, managed):
        with self.assertRaises(BridgeError):
            lifecycle_cli.main(["show", "foreign"])

    @patch("apt_pacman_bridge.lifecycle_cli.load_managed_packages", return_value={
        "demo-app": {"installed_version": "1.0-1", "debian_name": "demo-app", "debian_version": "1.0-1"},
    })
    @patch("apt_pacman_bridge.lifecycle_cli.query_installed_versions", return_value={"demo-app": "2.0-1"})
    def test_show_marks_package_version_drift(self, installed, managed):
        with patch("builtins.print") as output:
            self.assertEqual(lifecycle_cli.main(["show", "demo-app"]), 0)
        self.assertIn("drifted", output.call_args.args[0])

    @patch("apt_pacman_bridge.lifecycle_cli.load_transactions", return_value=[])
    def test_history_handles_empty_journal(self, history):
        self.assertEqual(lifecycle_cli.main(["history"]), 0)

    def test_rollback_requires_explicit_mode(self):
        with self.assertRaises(SystemExit) as raised:
            lifecycle_cli.main(["rollback", "a" * 32])
        self.assertEqual(raised.exception.code, 2)

    def test_rollback_plan_only_renders_verified_plan_without_apply(self):
        plan = object()
        manager = type("Manager", (), {
            "plan_rollback": lambda self, identifier: plan,
            "render_plan": lambda self, value: 0 if value is plan else 1,
            "apply_rollback": lambda *args, **kwargs: self.fail("apply must not run"),
        })()
        with patch("apt_pacman_bridge.lifecycle_cli.LifecycleRecoveryManager", return_value=manager):
            self.assertEqual(lifecycle_cli.main(["rollback", "a" * 32, "--plan-only"]), 0)

    def test_rollback_apply_uses_explicit_confirmation_mode(self):
        plan = object()
        manager = type("Manager", (), {
            "plan_rollback": lambda self, identifier: plan,
            "render_plan": lambda self, value: 0,
            "apply_rollback": lambda self, identifier, assume_yes=False: 0 if assume_yes else 1,
        })()
        with patch("apt_pacman_bridge.lifecycle_cli.LifecycleRecoveryManager", return_value=manager):
            self.assertEqual(lifecycle_cli.main(["rollback", "a" * 32, "--apply", "--yes"]), 0)

    def test_rollback_yes_requires_apply(self):
        with self.assertRaises(BridgeError):
            lifecycle_cli.main(["rollback", "a" * 32, "--plan-only", "--yes"])

    def test_archive_list_runs_inventory_renderer(self):
        report = object()
        with patch("apt_pacman_bridge.lifecycle_cli.inspect_archive_store", return_value=report) as inspect, \
             patch("apt_pacman_bridge.lifecycle_cli.render_archive_report", return_value=0) as render:
            self.assertEqual(lifecycle_cli.main(["archive", "list"]), 0)
        inspect.assert_called_once_with()
        render.assert_called_once_with(report)

    def test_archive_verify_returns_integrity_exit_code(self):
        report = type("Report", (), {"has_errors": True})()
        with patch("apt_pacman_bridge.lifecycle_cli.inspect_archive_store", return_value=report), \
             patch("apt_pacman_bridge.lifecycle_cli.render_archive_report", return_value=1) as render:
            self.assertEqual(lifecycle_cli.main(["archive", "verify"]), 1)
        render.assert_called_once_with(report)

    def test_archive_prune_defaults_to_dry_run(self):
        with patch("apt_pacman_bridge.lifecycle_cli.prune_archive_store") as prune:
            self.assertEqual(lifecycle_cli.main(["archive", "prune"]), 0)
        prune.assert_called_once_with(older_than_days=7, apply=False, assume_yes=False)

    def test_archive_prune_apply_yes_routes_explicit_consent(self):
        with patch("apt_pacman_bridge.lifecycle_cli.prune_archive_store") as prune:
            self.assertEqual(lifecycle_cli.main(["archive", "prune", "--older-than-days", "14", "--apply", "--yes"]), 0)
        prune.assert_called_once_with(older_than_days=14, apply=True, assume_yes=True)

    def test_archive_prune_yes_requires_apply(self):
        with self.assertRaisesRegex(BridgeError, "only valid together"):
            lifecycle_cli.main(["archive", "prune", "--yes"])

    def test_backup_create_routes_destination(self):
        report = type("Report", (), {
            "path": "/tmp/backup.apb", "sha256": "a" * 64,
            "package_count": 1, "transaction_count": 2,
            "archive_count": 3, "archive_bytes": 4096,
            "total_payload_bytes": 8192, "source_architecture": "x86_64",
        })()
        with patch("apt_pacman_bridge.lifecycle_cli.create_lifecycle_backup", return_value=report) as create:
            self.assertEqual(lifecycle_cli.main(["backup", "create", "/tmp/backup.apb"]), 0)
        create.assert_called_once_with("/tmp/backup.apb")

    def test_backup_verify_routes_and_reports(self):
        report = type("Report", (), {
            "path": "/tmp/backup.apb", "sha256": "b" * 64,
            "created_at": "2026-12-22T00:00:00+00:00", "package_count": 1,
            "transaction_count": 2, "archive_count": 3, "archive_bytes": 4096,
            "source_architecture": "x86_64",
        })()
        with patch("apt_pacman_bridge.lifecycle_cli.verify_lifecycle_backup", return_value=report) as verify:
            self.assertEqual(lifecycle_cli.main(["backup", "verify", "/tmp/backup.apb"]), 0)
        verify.assert_called_once_with("/tmp/backup.apb")

    def test_backup_restore_requires_explicit_mode(self):
        with self.assertRaises(SystemExit) as raised:
            lifecycle_cli.main(["backup", "restore", "/tmp/backup.apb"])
        self.assertEqual(raised.exception.code, 2)

    def test_backup_restore_plan_only_does_not_apply(self):
        with patch("apt_pacman_bridge.lifecycle_cli.restore_lifecycle_backup") as restore:
            self.assertEqual(lifecycle_cli.main(["backup", "restore", "/tmp/backup.apb", "--plan-only"]), 0)
        restore.assert_called_once_with("/tmp/backup.apb", apply=False, assume_yes=False)

    def test_backup_restore_apply_yes_is_explicit(self):
        with patch("apt_pacman_bridge.lifecycle_cli.restore_lifecycle_backup") as restore:
            self.assertEqual(lifecycle_cli.main(["backup", "restore", "/tmp/backup.apb", "--apply", "--yes"]), 0)
        restore.assert_called_once_with("/tmp/backup.apb", apply=True, assume_yes=True)

    def test_backup_restore_yes_requires_apply(self):
        with self.assertRaisesRegex(BridgeError, "only valid together"):
            lifecycle_cli.main(["backup", "restore", "/tmp/backup.apb", "--plan-only", "--yes"])

    def test_migration_check_text_routes_to_renderer(self):
        report = object()
        with patch("apt_pacman_bridge.lifecycle_cli.check_migration_readiness", return_value=report) as check, \
             patch("apt_pacman_bridge.lifecycle_cli.render_migration_readiness", return_value=0) as render:
            self.assertEqual(lifecycle_cli.main(["migration-check", "--backup", "/tmp/snapshot.apb"]), 0)
        check.assert_called_once_with("/tmp/snapshot.apb")
        render.assert_called_once_with(report)

    def test_migration_check_json_returns_not_ready_exit_code(self):
        report = type("Report", (), {
            "ready": False,
            "to_dict": lambda self: {"ready": False, "blocker_count": 1},
        })()
        with patch("apt_pacman_bridge.lifecycle_cli.check_migration_readiness", return_value=report), \
             patch("builtins.print") as output:
            self.assertEqual(lifecycle_cli.main(["migration-check", "--json"]), 1)
        self.assertIn('"ready": false', output.call_args.args[0])

    def test_migration_check_json_returns_ready_exit_code(self):
        report = type("Report", (), {
            "ready": True,
            "to_dict": lambda self: {"ready": True, "blocker_count": 0},
        })()
        with patch("apt_pacman_bridge.lifecycle_cli.check_migration_readiness", return_value=report), \
             patch("builtins.print"):
            self.assertEqual(lifecycle_cli.main(["migration-check", "--backup", "/tmp/snapshot.apb", "--json"]), 0)

    def test_audit_text_routes_to_report_renderer(self):
        report = type("Report", (), {"error_count": 0})()
        with patch("apt_pacman_bridge.lifecycle_cli.audit_lifecycle", return_value=report), \
             patch("apt_pacman_bridge.lifecycle_cli.render_audit_report", return_value=0) as render:
            self.assertEqual(lifecycle_cli.main(["audit"]), 0)
        render.assert_called_once_with(report)

    def test_audit_json_emits_machine_readable_summary(self):
        report = type("Report", (), {
            "error_count": 0,
            "to_dict": lambda self: {"managed_count": 2, "findings": []},
        })()
        with patch("apt_pacman_bridge.lifecycle_cli.audit_lifecycle", return_value=report), \
             patch("builtins.print") as output:
            self.assertEqual(lifecycle_cli.main(["audit", "--json"]), 0)
        self.assertIn('"managed_count": 2', output.call_args.args[0])

    def test_audit_json_returns_nonzero_for_integrity_errors(self):
        report = type("Report", (), {
            "error_count": 1,
            "to_dict": lambda self: {"error_count": 1, "findings": []},
        })()
        with patch("apt_pacman_bridge.lifecycle_cli.audit_lifecycle", return_value=report), \
             patch("builtins.print"):
            self.assertEqual(lifecycle_cli.main(["audit", "--json"]), 1)

    def test_reconcile_plan_routes_filtered_package(self):
        findings = (object(),)
        with patch("apt_pacman_bridge.lifecycle_cli.plan_reconciliation", return_value=findings) as plan, \
             patch("apt_pacman_bridge.lifecycle_cli.render_reconciliation_plan", return_value=0) as render:
            self.assertEqual(lifecycle_cli.main(["reconcile", "plan", "demo-app"]), 0)
        plan.assert_called_once_with("demo-app")
        render.assert_called_once_with(findings)

    def test_reconcile_apply_requires_source_transaction_id(self):
        with self.assertRaises(SystemExit) as raised:
            lifecycle_cli.main(["reconcile", "apply", "demo-app"])
        self.assertEqual(raised.exception.code, 2)

    def test_reconcile_apply_routes_exact_source_and_yes(self):
        with patch("apt_pacman_bridge.lifecycle_cli.apply_ownership_reconciliation", return_value="c" * 32) as apply, \
             patch("builtins.print"):
            self.assertEqual(lifecycle_cli.main(["reconcile", "apply", "demo-app", "--from-transaction", "a" * 32, "--yes"]), 0)
        apply.assert_called_once_with("demo-app", "a" * 32, assume_yes=True)

    @patch("apt_pacman_bridge.lifecycle_cli.recovery_candidates", return_value=[])
    def test_recover_is_diagnostic_when_no_pending_work(self, recovery):
        self.assertEqual(lifecycle_cli.main(["recover"]), 0)

    @patch("apt_pacman_bridge.lifecycle_cli.forget_absent_managed_package", return_value="tx-123")
    def test_forget_cli_records_reconciliation(self, forget):
        self.assertEqual(lifecycle_cli.main(["forget", "demo-app"]), 0)
        forget.assert_called_once_with("demo-app")


if __name__ == "__main__":
    unittest.main()

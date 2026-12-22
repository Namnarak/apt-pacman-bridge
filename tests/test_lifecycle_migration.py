# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
from contextlib import contextmanager
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from apt_pacman_bridge import lifecycle
from apt_pacman_bridge.archive_store import ArchiveEntry, ArchiveReport
from apt_pacman_bridge.errors import BridgeError
from apt_pacman_bridge.lifecycle_migration import check_migration_readiness


class LifecycleMigrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.state_home = self.root / "xdg"
        self.env = patch.dict(os.environ, {"XDG_STATE_HOME": str(self.state_home)})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.addCleanup(self.temp.cleanup)
        self.backup = self.root / "snapshot.apb"
        self.backup.write_bytes(b"verified bundle fixture")
        self.empty_state = {"schema_version": 1, "packages": {}, "transactions": []}
        self.empty_archives = ArchiveReport((), (), (), (), (), 7)

    def _set_live_state(self, state):
        with lifecycle._locked():
            lifecycle._atomic_write(lifecycle.state_path(), state)

    @contextmanager
    def _bundle(self, state=None, *, archive_count=0, archive_bytes=0):
        payload = state if state is not None else self.empty_state
        report = SimpleNamespace(
            path=self.backup,
            sha256="a" * 64,
            created_at="2026-12-22T00:00:00+00:00",
            package_count=len(payload["packages"]),
            transaction_count=len(payload["transactions"]),
            archive_count=archive_count,
            archive_bytes=archive_bytes,
            target_state_dir=lifecycle.state_dir(),
            target_ready=False,
            source_architecture=os.uname().machine,
        )
        yield SimpleNamespace(state=payload, report=report)

    def _check(self, installed=None, archive_report=None, *, backup=True, snapshot=None):
        self._set_live_state(self.empty_state)
        with patch("apt_pacman_bridge.lifecycle_migration.query_all_installed_versions",
                   return_value=installed or {}), \
             patch("apt_pacman_bridge.lifecycle_migration._scan_locked",
                   return_value=archive_report or self.empty_archives), \
             patch("apt_pacman_bridge.lifecycle_migration.PACMAN_DB_LOCK_PATH", self.root / "no-pacman-lock"):
            if backup:
                with patch("apt_pacman_bridge.lifecycle_migration._verified_bundle",
                           side_effect=lambda _path: self._bundle(snapshot)):
                    return check_migration_readiness(self.backup)
            return check_migration_readiness()

    def test_no_backup_is_a_blocker_even_when_live_state_is_clean(self):
        report = self._check(backup=False)
        self.assertFalse(report.ready)
        self.assertEqual(report.blockers, 1)
        self.assertEqual(report.findings[0].code, "verified-backup-required")

    def test_empty_verified_backup_and_empty_live_registry_are_ready(self):
        report = self._check()
        self.assertTrue(report.ready)
        self.assertEqual(report.blockers, 0)
        self.assertTrue(report.registry_matches_backup)
        self.assertTrue(report.to_dict()["backup"]["verified"])

    def test_valid_backup_with_managed_package_matches_live_pacman_and_registry(self):
        state = {
            "schema_version": 1,
            "packages": {"demo-app": {"pacman_name": "demo-app", "installed_version": "1.0-1", "source_type": "apt-repository"}},
            "transactions": [],
        }
        self._set_live_state(state)
        with patch("apt_pacman_bridge.lifecycle_migration.query_all_installed_versions", return_value={"demo-app": "1.0-1"}), \
             patch("apt_pacman_bridge.lifecycle_migration._scan_locked", return_value=self.empty_archives), \
             patch("apt_pacman_bridge.lifecycle_migration._verified_bundle", side_effect=lambda _path: self._bundle(state, archive_count=2, archive_bytes=2048)):
            report = check_migration_readiness(self.backup)
        self.assertTrue(report.ready)
        self.assertEqual(report.matched_managed_packages, 1)
        self.assertEqual(report.backup_archives, 2)
        self.assertEqual(report.backup_archive_bytes, 2048)

    def test_backup_package_absent_from_target_is_blocker(self):
        state = {
            "schema_version": 1,
            "packages": {"demo-app": {"pacman_name": "demo-app", "installed_version": "1.0-1"}},
            "transactions": [],
        }
        report = self._check(installed={}, snapshot=state)
        self.assertFalse(report.ready)
        self.assertTrue(any(item.code == "backup-managed-package-absent-on-target" for item in report.findings))

    def test_backup_package_version_mismatch_is_blocker(self):
        state = {
            "schema_version": 1,
            "packages": {"demo-app": {"pacman_name": "demo-app", "installed_version": "1.0-1"}},
            "transactions": [],
        }
        report = self._check(installed={"demo-app": "2.0-1"}, snapshot=state)
        codes = {item.code for item in report.findings}
        self.assertIn("registry-package-missing", codes)
        self.assertIn("backup-managed-package-version-mismatch", codes)
        self.assertFalse(report.ready)

    def test_live_registry_addition_after_backup_is_blocker(self):
        live = {"schema_version": 1, "packages": {"new-app": {"pacman_name": "new-app", "installed_version": "1-1"}}, "transactions": []}
        self._set_live_state(live)
        with patch("apt_pacman_bridge.lifecycle_migration.query_all_installed_versions", return_value={"new-app": "1-1"}), \
             patch("apt_pacman_bridge.lifecycle_migration._scan_locked", return_value=self.empty_archives), \
             patch("apt_pacman_bridge.lifecycle_migration._verified_bundle", side_effect=lambda _path: self._bundle()):
            report = check_migration_readiness(self.backup)
        self.assertFalse(report.ready)
        self.assertTrue(any(item.code == "registry-package-added-after-backup" for item in report.findings))

    def test_transaction_history_difference_is_blocker(self):
        live = {"schema_version": 1, "packages": {}, "transactions": [{
            "id": "a" * 32, "action": "install", "status": "succeeded",
            "packages": [{"pacman_name": "demo-app", "expected_version": "1.0-1"}],
            "metadata": {}, "before": {"demo-app": None}, "after": {"demo-app": "1.0-1"},
        }]}
        self._set_live_state(live)
        with patch("apt_pacman_bridge.lifecycle_migration.query_all_installed_versions", return_value={}), \
             patch("apt_pacman_bridge.lifecycle_migration._scan_locked", return_value=self.empty_archives), \
             patch("apt_pacman_bridge.lifecycle_migration._verified_bundle", side_effect=lambda _path: self._bundle()):
            report = check_migration_readiness(self.backup)
        self.assertTrue(any(item.code == "transaction-history-differs-from-backup" for item in report.findings))

    def test_pending_transaction_is_blocker_even_when_backup_matches(self):
        pending = {
            "schema_version": 1, "packages": {},
            "transactions": [{
                "id": "a" * 32, "action": "install", "status": "pending",
                "packages": [{"pacman_name": "demo-app", "expected_version": "1.0-1"}],
                "before": {"demo-app": None}, "metadata": {},
            }],
        }
        self._set_live_state(pending)
        with patch("apt_pacman_bridge.lifecycle_migration.query_all_installed_versions", return_value={}), \
             patch("apt_pacman_bridge.lifecycle_migration._scan_locked", return_value=self.empty_archives), \
             patch("apt_pacman_bridge.lifecycle_migration._verified_bundle", side_effect=lambda _path: self._bundle(pending)):
            report = check_migration_readiness(self.backup)
        self.assertFalse(report.ready)
        self.assertTrue(any(item.code == "transaction-recovery-required" for item in report.findings))

    def test_referenced_missing_archive_is_blocker(self):
        missing = ArchiveReport((), ("archives/demo.pkg.tar.zst",), (), (), (), 7)
        report = self._check(archive_report=missing)
        self.assertFalse(report.ready)
        self.assertTrue(any(item.code == "archive-reference-missing" for item in report.findings))

    def test_referenced_corrupt_archive_is_blocker(self):
        entry = ArchiveEntry("demo.pkg.tar.zst", self.root / "demo.pkg.tar.zst", 10, 0, 10, None,
                             ("managed package demo-app",), "integrity-error", "bad digest")
        archive_report = ArchiveReport((entry,), (), (), (), (), 7)
        report = self._check(archive_report=archive_report)
        self.assertFalse(report.ready)
        finding = next(item for item in report.findings if item.code == "archive-integrity-failed")
        self.assertEqual(finding.level, "blocker")

    def test_unreferenced_invalid_archive_is_warning_not_blocker(self):
        entry = ArchiveEntry("placeholder.pkg", self.root / "placeholder.pkg", 10, 0, 10, None,
                             (), "integrity-error", "not a Pacman archive")
        archive_report = ArchiveReport((entry,), (), (), (), (), 7)
        report = self._check(archive_report=archive_report)
        self.assertTrue(report.ready)
        self.assertEqual(report.warnings, 1)

    def test_unsafe_unreferenced_file_is_warning(self):
        archive_report = ArchiveReport((), (), (), ("manual.txt: unknown entry",), (), 7)
        report = self._check(archive_report=archive_report)
        self.assertTrue(report.ready)
        self.assertEqual(report.warnings, 1)

    def test_invalid_backup_is_reported_as_blocker_and_live_audit_still_runs(self):
        self._set_live_state(self.empty_state)
        with patch("apt_pacman_bridge.lifecycle_migration.query_all_installed_versions", return_value={}), \
             patch("apt_pacman_bridge.lifecycle_migration._scan_locked", return_value=self.empty_archives), \
             patch("apt_pacman_bridge.lifecycle_migration._verified_bundle", side_effect=BridgeError("bad bundle")):
            report = check_migration_readiness(self.backup)
        self.assertFalse(report.ready)
        self.assertTrue(any(item.code == "backup-verification-failed" for item in report.findings))

    def test_different_backup_architecture_is_blocker(self):
        self._set_live_state(self.empty_state)
        source_arch = "aarch64" if os.uname().machine != "aarch64" else "x86_64"
        with patch("apt_pacman_bridge.lifecycle_migration.query_all_installed_versions", return_value={}), \
             patch("apt_pacman_bridge.lifecycle_migration._scan_locked", return_value=self.empty_archives), \
             patch("apt_pacman_bridge.lifecycle_migration.PACMAN_DB_LOCK_PATH", self.root / "no-pacman-lock"), \
             patch("apt_pacman_bridge.lifecycle_migration._verified_bundle", side_effect=lambda _path: self._bundle_arch(self.empty_state, source_arch)):
            report = check_migration_readiness(self.backup)
        self.assertFalse(report.ready)
        self.assertTrue(any(item.code == "backup-target-architecture-mismatch" for item in report.findings))

    def _bundle_arch(self, state, architecture):
        @contextmanager
        def create():
            payload = SimpleNamespace(
                path=self.backup, sha256="a" * 64, created_at="2026-12-22T00:00:00+00:00",
                package_count=len(state["packages"]), transaction_count=len(state["transactions"]),
                archive_count=0, archive_bytes=0, target_state_dir=lifecycle.state_dir(),
                target_ready=False, source_architecture=architecture,
            )
            yield SimpleNamespace(state=state, report=payload)
        return create()

    def test_pacman_database_lock_is_blocker(self):
        lock = self.root / "db.lck"
        lock.touch()
        self._set_live_state(self.empty_state)
        with patch("apt_pacman_bridge.lifecycle_migration.query_all_installed_versions", return_value={}), \
             patch("apt_pacman_bridge.lifecycle_migration._scan_locked", return_value=self.empty_archives), \
             patch("apt_pacman_bridge.lifecycle_migration.PACMAN_DB_LOCK_PATH", lock), \
             patch("apt_pacman_bridge.lifecycle_migration._verified_bundle", side_effect=lambda _path: self._bundle()):
            report = check_migration_readiness(self.backup)
        self.assertFalse(report.ready)
        self.assertTrue(any(item.code == "pacman-transaction-in-progress" for item in report.findings))

    def test_json_report_is_machine_serializable(self):
        report = self._check()
        payload = report.to_dict()
        self.assertTrue(json.loads(json.dumps(payload))["ready"])

    def test_registry_snapshot_mismatch_in_package_version_is_blocker(self):
        snapshot = {"schema_version": 1, "packages": {"demo-app": {"pacman_name": "demo-app", "installed_version": "1.0-1"}}, "transactions": []}
        live = {"schema_version": 1, "packages": {"demo-app": {"pacman_name": "demo-app", "installed_version": "2.0-1"}}, "transactions": []}
        self._set_live_state(live)
        with patch("apt_pacman_bridge.lifecycle_migration.query_all_installed_versions", return_value={"demo-app": "2.0-1"}), \
             patch("apt_pacman_bridge.lifecycle_migration._scan_locked", return_value=self.empty_archives), \
             patch("apt_pacman_bridge.lifecycle_migration._verified_bundle", side_effect=lambda _path: self._bundle(snapshot)):
            report = check_migration_readiness(self.backup)
        self.assertFalse(report.ready)
        self.assertTrue(any(item.code == "registry-package-changed-after-backup" for item in report.findings))


if __name__ == "__main__":
    unittest.main()

# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
import json
import os
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

from apt_pacman_bridge import lifecycle
from apt_pacman_bridge.errors import BridgeError
from apt_pacman_bridge.lifecycle_audit import (
    apply_ownership_reconciliation,
    audit_lifecycle,
    plan_reconciliation,
    query_all_installed_versions,
)


class LifecycleAuditTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.state_home = self.root / "state"
        self.env = patch.dict(os.environ, {"XDG_STATE_HOME": str(self.state_home)})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.addCleanup(self.temp.cleanup)

    def _install_history(self, name="demo-app", version="1.0-1", *, source_type="apt-repository"):
        entry = {
            "pacman_name": name,
            "expected_version": version,
            "debian_name": name,
            "debian_version": version,
            "source_type": source_type,
            "repository": "vendor",
            "repository_uri": "https://packages.example/",
            "artifact_sha256": "a" * 64,
        }
        tx = lifecycle.begin_transaction("install", [entry], before={name: None})
        lifecycle.finish_transaction(tx, 0, {name: version})
        return tx, entry

    def _remove_managed_without_history_change(self, name="demo-app"):
        with lifecycle._locked():
            state = lifecycle._read_state()
            state["packages"].pop(name, None)
            lifecycle._atomic_write(lifecycle.state_path(), state)

    def _audit(self, installed):
        with patch("apt_pacman_bridge.lifecycle_audit.query_all_installed_versions", return_value=installed):
            return audit_lifecycle()

    def test_consistent_managed_package_has_no_findings(self):
        self._install_history()
        report = self._audit({"demo-app": "1.0-1", "pacman-native": "3.2-1"})
        self.assertEqual(report.managed_count, 1)
        self.assertEqual(report.pacman_installed_count, 2)
        self.assertEqual(report.consistent_count, 1)
        self.assertEqual(report.findings, ())

    def test_missing_managed_package_is_reported_with_forget_hint(self):
        self._install_history()
        report = self._audit({})
        finding = next(item for item in report.findings if item.code == "managed-package-absent")
        self.assertEqual(finding.package, "demo-app")
        self.assertIn("lifecycle forget demo-app", finding.suggested_action)

    def test_version_drift_is_reported_but_not_auto_reconciled(self):
        self._install_history()
        report = self._audit({"demo-app": "2.0-1"})
        finding = next(item for item in report.findings if item.code == "managed-version-drift")
        self.assertIn("2.0-1", finding.detail)
        self.assertEqual(report.reconciliation_candidates, ())
        with self.assertRaisesRegex(BridgeError, "No safe history-based"):
            plan_reconciliation("demo-app")

    def test_missing_ownership_with_matching_successful_history_is_candidate(self):
        tx, _ = self._install_history()
        self._remove_managed_without_history_change()
        report = self._audit({"demo-app": "1.0-1"})
        self.assertEqual(len(report.reconciliation_candidates), 1)
        candidate = report.reconciliation_candidates[0]
        self.assertEqual(candidate.transaction_id, tx)
        self.assertIn("reconcile apply demo-app", candidate.suggested_action)

    def test_plan_can_filter_to_one_package(self):
        self._install_history("demo-app")
        self._install_history("other-app")
        with lifecycle._locked():
            state = lifecycle._read_state()
            state["packages"].clear()
            lifecycle._atomic_write(lifecycle.state_path(), state)
        with patch("apt_pacman_bridge.lifecycle_audit.query_all_installed_versions",
                   return_value={"demo-app": "1.0-1", "other-app": "1.0-1"}):
            findings = plan_reconciliation("demo-app")
        self.assertEqual([item.package for item in findings], ["demo-app"])

    def test_plan_for_unknown_or_unsafe_package_fails_closed(self):
        self._install_history()
        with patch("apt_pacman_bridge.lifecycle_audit.query_all_installed_versions", return_value={"demo-app": "9.0-1"}):
            with self.assertRaisesRegex(BridgeError, "No safe history-based"):
                plan_reconciliation("demo-app")
        with self.assertRaises(BridgeError):
            plan_reconciliation("../demo")

    def test_apply_restores_ownership_from_matching_successful_transaction(self):
        tx, _ = self._install_history()
        self._remove_managed_without_history_change()
        with patch("apt_pacman_bridge.lifecycle_audit.query_all_installed_versions", return_value={"demo-app": "1.0-1"}):
            identifier = apply_ownership_reconciliation("demo-app", tx, assume_yes=True)
        managed = lifecycle.load_managed_packages()["demo-app"]
        self.assertEqual(managed["installed_version"], "1.0-1")
        self.assertEqual(managed["reconciled_from_transaction"], tx)
        self.assertEqual(managed["last_transaction"], identifier)
        record = lifecycle.get_transaction(identifier)
        self.assertEqual(record["action"], "reconcile")
        self.assertEqual(record["status"], "succeeded")
        self.assertEqual(record["metadata"]["source_transaction"], tx)

    def test_apply_requires_confirmation_and_cancel_preserves_registry(self):
        tx, _ = self._install_history()
        self._remove_managed_without_history_change()
        before = lifecycle.state_path().read_bytes()
        with patch("apt_pacman_bridge.lifecycle_audit.query_all_installed_versions", return_value={"demo-app": "1.0-1"}):
            result = apply_ownership_reconciliation("demo-app", tx, confirm=lambda prompt: False)
        self.assertEqual(result, "")
        self.assertEqual(lifecycle.state_path().read_bytes(), before)

    def test_apply_preserves_verified_rollback_archive_reference(self):
        source = self.root / "demo-app.pkg.tar.zst"
        source.write_bytes(b"package archive")
        with patch("apt_pacman_bridge.lifecycle._query_archive_identity", return_value=("demo-app", "1.0-1")):
            archive_metadata = lifecycle.store_package_archive(source, "demo-app", "1.0-1")
        entry = {
            "pacman_name": "demo-app", "expected_version": "1.0-1", "debian_name": "demo-app",
            "debian_version": "1.0-1", "source_type": "apt-repository", **archive_metadata,
        }
        tx = lifecycle.begin_transaction("install", [entry])
        lifecycle.finish_transaction(tx, 0, {"demo-app": "1.0-1"})
        self._remove_managed_without_history_change()
        with patch("apt_pacman_bridge.lifecycle_audit.query_all_installed_versions", return_value={"demo-app": "1.0-1"}), \
             patch("apt_pacman_bridge.lifecycle_audit._query_archive_identity", return_value=("demo-app", "1.0-1")):
            apply_ownership_reconciliation("demo-app", tx, assume_yes=True)
        restored = lifecycle.load_managed_packages()["demo-app"]
        archive = lifecycle.resolve_stored_package_archive(restored)
        self.assertTrue(archive.is_file())

    def test_candidate_requires_historical_archive_to_be_verified(self):
        source = self.root / "demo-app.pkg.tar.zst"
        source.write_bytes(b"package archive")
        with patch("apt_pacman_bridge.lifecycle._query_archive_identity", return_value=("demo-app", "1.0-1")):
            archive_metadata = lifecycle.store_package_archive(source, "demo-app", "1.0-1")
        tx, _ = self._install_history()
        with lifecycle._locked():
            state = lifecycle._read_state()
            state["transactions"][-1]["packages"][0].update(archive_metadata)
            state["packages"].pop("demo-app", None)
            lifecycle._atomic_write(lifecycle.state_path(), state)
        archive = lifecycle.resolve_stored_package_archive(archive_metadata)
        archive.unlink()
        with patch("apt_pacman_bridge.lifecycle_audit.query_all_installed_versions", return_value={"demo-app": "1.0-1"}):
            report = audit_lifecycle()
        self.assertEqual(report.reconciliation_candidates, ())

    def test_apply_rejects_incomplete_historical_archive_metadata(self):
        tx, entry = self._install_history()
        with lifecycle._locked():
            state = lifecycle._read_state()
            state["transactions"][-1]["packages"][0]["package_archive_sha256"] = "a" * 64
            lifecycle._atomic_write(lifecycle.state_path(), state)
            state["packages"].pop("demo-app", None)
            lifecycle._atomic_write(lifecycle.state_path(), state)
        with patch("apt_pacman_bridge.lifecycle_audit.query_all_installed_versions", return_value={"demo-app": "1.0-1"}):
            with self.assertRaisesRegex(BridgeError, "latest safe ownership source"):
                apply_ownership_reconciliation("demo-app", tx, assume_yes=True)
        self.assertNotIn("demo-app", lifecycle.load_managed_packages())

    def test_apply_with_wrong_transaction_id_is_rejected(self):
        self._install_history()
        self._remove_managed_without_history_change()
        with patch("apt_pacman_bridge.lifecycle_audit.query_all_installed_versions", return_value={"demo-app": "1.0-1"}):
            with self.assertRaisesRegex(BridgeError, "latest safe ownership source"):
                apply_ownership_reconciliation("demo-app", "0" * 32, assume_yes=True)

    def test_apply_rejects_package_already_owned(self):
        tx, _ = self._install_history()
        with patch("apt_pacman_bridge.lifecycle_audit.query_all_installed_versions", return_value={"demo-app": "1.0-1"}):
            with self.assertRaisesRegex(BridgeError, "already has Lifecycle ownership"):
                apply_ownership_reconciliation("demo-app", tx, assume_yes=True)

    def test_apply_rejects_changed_pacman_version_after_plan(self):
        tx, _ = self._install_history()
        self._remove_managed_without_history_change()
        answers = iter([{"demo-app": "1.0-1"}, {"demo-app": "2.0-1"}])
        with patch("apt_pacman_bridge.lifecycle_audit.query_all_installed_versions", side_effect=lambda: next(answers)):
            with self.assertRaisesRegex(BridgeError, "changed in Pacman after confirmation"):
                apply_ownership_reconciliation("demo-app", tx, assume_yes=True)
        self.assertNotIn("demo-app", lifecycle.load_managed_packages())

    def test_apply_rejects_history_superseded_after_plan(self):
        tx, _ = self._install_history()
        self._remove_managed_without_history_change()
        def supersede(_prompt):
            # apply_ownership_reconciliation already holds the Lifecycle lock here.
            state = lifecycle._read_state()
            state["transactions"].append({
                    "id": uuid.uuid4().hex, "action": "forget", "status": "succeeded",
                    "started_at": "2026-12-22T00:00:00+00:00", "finished_at": "2026-12-22T00:00:00+00:00",
                    "return_code": 0, "packages": [{"pacman_name": "demo-app", "expected_version": "1.0-1"}],
                    "metadata": {}, "before": {"demo-app": "1.0-1"}, "after": {"demo-app": None}, "note": "superseded during confirmation",
            })
            lifecycle._atomic_write(lifecycle.state_path(), state)
            return True
        with patch("apt_pacman_bridge.lifecycle_audit.query_all_installed_versions", return_value={"demo-app": "1.0-1"}):
            with self.assertRaisesRegex(BridgeError, "history changed"):
                apply_ownership_reconciliation("demo-app", tx, confirm=supersede)
        self.assertNotIn("demo-app", lifecycle.load_managed_packages())

    def test_pending_or_failed_transaction_blocks_adoption(self):
        tx, _ = self._install_history()
        self._remove_managed_without_history_change()
        lifecycle.begin_transaction("upgrade", [{
            "pacman_name": "demo-app", "expected_version": "2.0-1", "source_type": "apt-repository",
        }], before={"demo-app": "1.0-1"})
        report = self._audit({"demo-app": "1.0-1"})
        self.assertEqual(report.reconciliation_candidates, ())
        with self.assertRaisesRegex(BridgeError, "No safe history-based"):
            plan_reconciliation("demo-app")

    def test_latest_successful_forget_event_blocks_adoption(self):
        self._install_history()
        self._remove_managed_without_history_change()
        entry = {"pacman_name": "demo-app", "expected_version": "1.0-1"}
        tx = lifecycle.begin_transaction("forget", [entry], before={"demo-app": "1.0-1"})
        lifecycle.finish_transaction(tx, 0, {"demo-app": None})
        report = self._audit({"demo-app": "1.0-1"})
        self.assertEqual(report.reconciliation_candidates, ())

    def test_latest_successful_rollback_can_restore_previous_ownership(self):
        original = self._install_history(version="2.0-1")
        previous = {
            "pacman_name": "demo-app", "installed_version": "1.0-1",
            "source_type": "apt-repository", "debian_name": "demo-app",
            "debian_version": "1.0-1", "repository": "vendor",
        }
        rollback = uuid.uuid4().hex
        with lifecycle._locked():
            state = lifecycle._read_state()
            state["packages"].pop("demo-app", None)
            state["transactions"].append({
                "id": rollback, "action": "rollback", "status": "succeeded",
                "started_at": "2026-12-22T00:00:00+00:00", "finished_at": "2026-12-22T00:00:01+00:00",
                "return_code": 0,
                "packages": [{"pacman_name": "demo-app", "expected_version": "1.0-1"}],
                "metadata": {"rollback_of": original, "restore_managed": {"demo-app": previous}},
                "before": {"demo-app": "2.0-1"}, "after": {"demo-app": "1.0-1"}, "note": "fixture",
            })
            lifecycle._atomic_write(lifecycle.state_path(), state)
        report = self._audit({"demo-app": "1.0-1"})
        self.assertEqual(report.reconciliation_candidates[0].transaction_id, rollback)

    def test_pending_transaction_is_reported_against_before_expected_and_current(self):
        lifecycle.begin_transaction("install", [{
            "pacman_name": "demo-app", "expected_version": "1.0-1", "source_type": "apt-repository",
            "debian_name": "demo-app", "debian_version": "1.0-1",
        }], before={"demo-app": None})
        report = self._audit({"demo-app": "0.9-1"})
        finding = next(item for item in report.findings if item.code == "transaction-recovery-required")
        self.assertEqual(finding.package, "demo-app")
        self.assertIn("matches neither", finding.detail)

    def test_failed_history_package_without_ownership_is_info_not_adoption(self):
        tx = lifecycle.begin_transaction("install", [{
            "pacman_name": "demo-app", "expected_version": "1.0-1", "source_type": "apt-repository",
            "debian_name": "demo-app", "debian_version": "1.0-1",
        }])
        lifecycle.finish_transaction(tx, 1, {"demo-app": "1.0-1"})
        report = self._audit({"demo-app": "1.0-1"})
        self.assertEqual(report.reconciliation_candidates, ())
        self.assertTrue(any(item.code == "history-only-installed-package" for item in report.findings))

    def test_archive_integrity_problem_is_reported(self):
        archive_dir = lifecycle.state_dir() / "archives"
        archive_dir.mkdir(parents=True)
        (archive_dir / "unsafe.txt").write_text("unknown")
        report = self._audit({})
        self.assertTrue(any(item.code == "archive-entry-unsafe" for item in report.findings))

    def test_unreferenced_old_archive_is_reported_but_not_deleted(self):
        archive_dir = lifecycle.state_dir() / "archives"
        archive_dir.mkdir(parents=True)
        # An unknown file is deliberately not a prune candidate, and audit must not mutate it.
        item = archive_dir / "manual-note.txt"
        item.write_text("keep")
        report = self._audit({})
        self.assertTrue(any(item.code == "archive-entry-unsafe" for item in report.findings))
        self.assertTrue(item.exists())

    def test_pacman_full_database_parser_validates_entries(self):
        with patch("apt_pacman_bridge.lifecycle_audit.subprocess.run", return_value=type("P", (), {
            "returncode": 0, "stdout": "a 1-1\nb 2-3\n", "stderr": "",
        })()):
            self.assertEqual(query_all_installed_versions(), {"a": "1-1", "b": "2-3"})
        with patch("apt_pacman_bridge.lifecycle_audit.subprocess.run", return_value=type("P", (), {
            "returncode": 0, "stdout": "broken-line\n", "stderr": "",
        })()):
            with self.assertRaisesRegex(BridgeError, "malformed"):
                query_all_installed_versions()

    def test_audit_json_summary_is_serializable(self):
        self._install_history()
        report = self._audit({"demo-app": "1.0-1"})
        payload = report.to_dict()
        self.assertEqual(payload["managed_count"], 1)
        self.assertEqual(json.loads(json.dumps(payload))["consistent_count"], 1)


if __name__ == "__main__":
    unittest.main()

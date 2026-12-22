# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from apt_pacman_bridge import lifecycle
from apt_pacman_bridge.errors import BridgeError
from apt_pacman_bridge.recovery import (
    LifecycleRecoveryManager,
    capture_upgrade_rollback_snapshot,
    ensure_previous_package_archive,
)


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.env = patch.dict(os.environ, {
            "XDG_STATE_HOME": str(self.root / "state"),
            "XDG_CACHE_HOME": str(self.root / "cache"),
        })
        self.env.start()
        self.addCleanup(self.env.stop)
        self.old_archive = self.root / "demo-app-1.0-1-x86_64.pkg.tar.zst"
        self.old_archive.write_bytes(b"original pacman package bytes")
        with patch("apt_pacman_bridge.lifecycle._query_archive_identity", return_value=("demo-app", "1.0+deb1-1")):
            self.old_archive_metadata = lifecycle.store_package_archive(
                self.old_archive, "demo-app", "1.0+deb1-1",
            )
        self.previous = {
            "pacman_name": "demo-app", "debian_name": "demo-app",
            "debian_version": "1.0-1", "installed_version": "1.0+deb1-1",
            "source_type": "apt-repository", "repository": "vendor",
            "repository_uri": "https://packages.example/",
            "artifact_sha256": self.old_archive_metadata["package_archive_sha256"],
            **self.old_archive_metadata,
        }
        self.manager = LifecycleRecoveryManager()

    def _upgrade(self, *, include_new_dependency=True, status="succeeded"):
        records = [{
            "pacman_name": "demo-app", "expected_version": "2.0+deb1-1",
            "debian_name": "demo-app", "debian_version": "2.0-1",
            "source_type": "apt-repository", "repository": "vendor",
            "repository_uri": "https://packages.example/", "artifact_sha256": "b" * 64,
        }]
        before = {"demo-app": "1.0+deb1-1"}
        if include_new_dependency:
            records.append({
                "pacman_name": "lib-new", "expected_version": "3.0-1",
                "debian_name": "lib-new", "debian_version": "3.0-1",
                "source_type": "apt-repository", "repository": "vendor",
                "repository_uri": "https://packages.example/", "artifact_sha256": "c" * 64,
            })
            before["lib-new"] = None
        metadata = {
            "rollback_packages": {"demo-app": {
                "version": "1.0+deb1-1", **self.old_archive_metadata,
            }},
            "restore_managed": {"demo-app": self.previous},
            "rollback_policy": "restore-previous-versions; retain-new-dependencies",
        }
        tx = lifecycle.begin_transaction("upgrade", records, before, metadata=metadata)
        if status == "pending":
            return tx
        live_after = {"demo-app": "2.0+deb1-1"}
        if include_new_dependency:
            live_after["lib-new"] = "3.0-1"
        lifecycle.finish_transaction(tx, 0, live_after)
        return tx

    def _mock_live(self, result):
        stack = [
            patch("apt_pacman_bridge.recovery.query_installed_versions", return_value=result),
            patch("apt_pacman_bridge.recovery._query_archive_identity", return_value=("demo-app", "1.0+deb1-1")),
            patch("apt_pacman_bridge.recovery.validate_pacman_package"),
        ]
        entered = [item.start() for item in stack]
        self.addCleanup(lambda: [item.stop() for item in reversed(stack)])
        return entered

    def test_plan_restores_old_versions_and_keeps_new_dependencies(self):
        tx = self._upgrade()
        self._mock_live({"demo-app": "2.0+deb1-1", "lib-new": "3.0-1"})
        plan = self.manager.plan_rollback(tx)
        self.assertTrue(plan.can_apply)
        self.assertEqual([item.package_name for item in plan.packages_to_restore], ["demo-app"])
        self.assertEqual(plan.items[1].status, "retained-new-dependency")
        self.assertEqual(plan.restore_managed["demo-app"]["debian_version"], "1.0-1")

    def test_plan_supports_interrupted_pending_transaction(self):
        tx = self._upgrade(status="pending")
        self._mock_live({"demo-app": "2.0+deb1-1"})
        plan = self.manager.plan_rollback(tx)
        self.assertTrue(plan.can_apply)
        self.assertEqual(plan.transaction_status, "pending")

    def test_plan_restores_package_that_is_now_absent(self):
        tx = self._upgrade(include_new_dependency=False)
        self._mock_live({})
        plan = self.manager.plan_rollback(tx)
        self.assertTrue(plan.can_apply)
        self.assertEqual(plan.packages_to_restore[0].current_version, None)

    def test_plan_includes_already_restored_package_to_reconcile_lifecycle(self):
        tx = self._upgrade(include_new_dependency=False)
        self._mock_live({"demo-app": "1.0+deb1-1"})
        plan = self.manager.plan_rollback(tx)
        self.assertFalse(plan.already_restored)
        self.assertTrue(plan.can_apply)
        self.assertEqual(plan.packages_to_restore[0].status, "already-restored")
        self.assertEqual(plan.packages_to_restore[0].archive_path.read_bytes(), self.old_archive.read_bytes())

    def test_plan_blocks_package_version_drift(self):
        tx = self._upgrade(include_new_dependency=False)
        self._mock_live({"demo-app": "9.9-9"})
        plan = self.manager.plan_rollback(tx)
        self.assertFalse(plan.can_apply)
        self.assertTrue(any("changed after the upgrade" in value for value in plan.blockers))

    def test_plan_blocks_missing_rollback_archive(self):
        tx = self._upgrade(include_new_dependency=False)
        state = lifecycle.get_transaction(tx)
        state["metadata"]["rollback_packages"]["demo-app"]["package_archive"] = "archives/missing.pkg"
        with patch("apt_pacman_bridge.recovery.get_transaction", return_value=state), \
             patch("apt_pacman_bridge.recovery.query_installed_versions", return_value={"demo-app": "2.0+deb1-1"}):
            plan = self.manager.plan_rollback(tx)
        self.assertFalse(plan.can_apply)
        self.assertTrue(plan.blockers)

    def test_plan_blocks_mismatched_previous_ownership_archive_metadata(self):
        tx = self._upgrade(include_new_dependency=False)
        record = lifecycle.get_transaction(tx)
        record["metadata"]["restore_managed"]["demo-app"]["package_archive_sha256"] = "f" * 64
        with patch("apt_pacman_bridge.recovery.get_transaction", return_value=record), \
             patch("apt_pacman_bridge.recovery.query_installed_versions", return_value={"demo-app": "2.0+deb1-1"}), \
             patch("apt_pacman_bridge.recovery._query_archive_identity", return_value=("demo-app", "1.0+deb1-1")), \
             patch("apt_pacman_bridge.recovery.validate_pacman_package"):
            plan = self.manager.plan_rollback(tx)
        self.assertFalse(plan.can_apply)
        self.assertTrue(any("ownership/archive journal metadata is invalid" in item for item in plan.blockers))

    def test_plan_rejects_pre_v011_upgrade_without_snapshot_journal(self):
        tx = lifecycle.begin_transaction("upgrade", [{
            "pacman_name": "demo-app", "expected_version": "2.0-1",
        }], before={"demo-app": "1.0-1"})
        lifecycle.finish_transaction(tx, 0, {"demo-app": "2.0-1"})
        with self.assertRaisesRegex(BridgeError, "no rollback archive journal"):
            self.manager.plan_rollback(tx)

    def test_plan_rejects_non_upgrade_transaction(self):
        tx = lifecycle.begin_transaction("install", [{
            "pacman_name": "demo-app", "expected_version": "1.0-1",
        }])
        lifecycle.finish_transaction(tx, 0, {"demo-app": "1.0-1"})
        with self.assertRaisesRegex(BridgeError, "Only Lifecycle upgrade"):
            self.manager.plan_rollback(tx)

    def test_apply_cancelled_does_not_invoke_pacman_installer(self):
        tx = self._upgrade(include_new_dependency=False)
        self._mock_live({"demo-app": "2.0+deb1-1"})
        with patch("apt_pacman_bridge.recovery.os.geteuid", return_value=1000), \
             patch("apt_pacman_bridge.recovery.preflight_pacman_transaction", return_value=(self.old_archive,)), \
             patch("apt_pacman_bridge.recovery.install_pacman_packages") as install:
            self.assertEqual(self.manager.apply_rollback(tx, confirm=lambda _prompt: False), 1)
        install.assert_not_called()

    def test_apply_runs_one_restore_transaction_with_provenance(self):
        tx = self._upgrade(include_new_dependency=False)
        self._mock_live({"demo-app": "2.0+deb1-1"})
        with patch("apt_pacman_bridge.recovery.os.geteuid", return_value=1000), \
             patch("apt_pacman_bridge.recovery.preflight_pacman_transaction", return_value=(self.old_archive,)) as preflight, \
             patch("apt_pacman_bridge.recovery.install_pacman_packages", return_value=0) as install:
            self.assertEqual(self.manager.apply_rollback(tx, confirm=lambda prompt: prompt.startswith("Type ROLLBACK")), 0)
        self.assertEqual(preflight.call_count, 2)
        args, kwargs = install.call_args
        self.assertEqual(len(args[0]), 1)
        self.assertEqual(args[0][0].read_bytes(), self.old_archive.read_bytes())
        self.assertEqual(kwargs["transaction_action"], "rollback")
        self.assertEqual(kwargs["expected_before"], {"demo-app": "2.0+deb1-1"})
        self.assertEqual(kwargs["transaction_metadata"]["rollback_of"], tx)
        self.assertEqual(kwargs["transaction_metadata"]["restore_managed"]["demo-app"]["debian_version"], "1.0-1")

    def test_apply_reapplies_already_restored_archive_to_reconcile_lifecycle(self):
        tx = self._upgrade(include_new_dependency=False)
        self._mock_live({"demo-app": "1.0+deb1-1"})
        with patch("apt_pacman_bridge.recovery.os.geteuid", return_value=1000), \
             patch("apt_pacman_bridge.recovery.preflight_pacman_transaction", return_value=(self.old_archive,)), \
             patch("apt_pacman_bridge.recovery.install_pacman_packages", return_value=0) as install:
            self.assertEqual(self.manager.apply_rollback(tx, confirm=lambda prompt: prompt.startswith("Type ROLLBACK")), 0)
        args, kwargs = install.call_args
        self.assertEqual(args[0][0].read_bytes(), self.old_archive.read_bytes())
        self.assertEqual(kwargs["expected_before"], {"demo-app": "1.0+deb1-1"})
        self.assertEqual(kwargs["transaction_metadata"]["restore_managed"]["demo-app"]["debian_version"], "1.0-1")

    def test_apply_requires_non_root_execution(self):
        tx = self._upgrade(include_new_dependency=False)
        with patch("apt_pacman_bridge.recovery.os.geteuid", return_value=0):
            with self.assertRaisesRegex(BridgeError, "normal user"):
                self.manager.apply_rollback(tx, assume_yes=True)

    def test_snapshot_requires_previous_artifact_sha_and_exact_cache_digest(self):
        entry = {**self.previous}
        entry.pop("package_archive")
        entry.pop("package_archive_sha256")
        entry.pop("package_archive_size")
        entry["artifact_sha256"] = hashlib.sha256(b"different content").hexdigest()
        with patch("apt_pacman_bridge.recovery._pacman_cache_dirs", return_value=(self.root,)), \
             patch("apt_pacman_bridge.recovery._query_archive_identity", return_value=("demo-app", "1.0+deb1-1")), \
             patch("apt_pacman_bridge.recovery.validate_pacman_package"):
            with self.assertRaisesRegex(BridgeError, "No cached archive exactly matching"):
                ensure_previous_package_archive("demo-app", "1.0+deb1-1", entry)

    def test_legacy_cache_fallback_requires_exact_recorded_digest_and_imports_archive(self):
        entry = {**self.previous}
        entry.pop("package_archive")
        entry.pop("package_archive_sha256")
        entry.pop("package_archive_size")
        cached = self.root / "cache" / "demo-app-1.0-1-x86_64.pkg.tar.zst"
        cached.parent.mkdir()
        cached.write_bytes(self.old_archive.read_bytes())
        with patch("apt_pacman_bridge.recovery._pacman_cache_dirs", return_value=(cached.parent,)), \
             patch("apt_pacman_bridge.recovery._query_archive_identity", return_value=("demo-app", "1.0+deb1-1")), \
             patch("apt_pacman_bridge.lifecycle._query_archive_identity", return_value=("demo-app", "1.0+deb1-1")), \
             patch("apt_pacman_bridge.recovery.validate_pacman_package"):
            metadata = ensure_previous_package_archive("demo-app", "1.0+deb1-1", entry)
        stored = lifecycle.resolve_stored_package_archive(metadata)
        self.assertEqual(stored.read_bytes(), cached.read_bytes())
        self.assertEqual(metadata["package_archive_sha256"], entry["artifact_sha256"])

    def test_legacy_cache_fallback_rejects_wrong_archive_bytes(self):
        entry = {**self.previous}
        entry.pop("package_archive")
        entry.pop("package_archive_sha256")
        entry.pop("package_archive_size")
        cached = self.root / "cache" / "demo-app-1.0-1-x86_64.pkg.tar.zst"
        cached.parent.mkdir()
        cached.write_bytes(b"different original package")
        with patch("apt_pacman_bridge.recovery._pacman_cache_dirs", return_value=(cached.parent,)), \
             patch("apt_pacman_bridge.recovery._query_archive_identity", return_value=("demo-app", "1.0+deb1-1")), \
             patch("apt_pacman_bridge.lifecycle._query_archive_identity", return_value=("demo-app", "1.0+deb1-1")), \
             patch("apt_pacman_bridge.recovery.validate_pacman_package"):
            with self.assertRaisesRegex(BridgeError, "No cached archive exactly matching"):
                ensure_previous_package_archive("demo-app", "1.0+deb1-1", entry)

    def test_capture_snapshot_rejects_version_drift(self):
        wrong = {"demo-app": {**self.previous, "installed_version": "9.9-9"}}
        with self.assertRaisesRegex(BridgeError, "do not match"):
            capture_upgrade_rollback_snapshot(["demo-app"], {"demo-app": "1.0+deb1-1"}, wrong)


if __name__ == "__main__":
    unittest.main()

# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from apt_pacman_bridge import lifecycle
from apt_pacman_bridge.archive_store import (
    inspect_archive_store,
    prune_archive_store,
    render_archive_report,
)
from apt_pacman_bridge.errors import BridgeError


class ArchiveStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.state_home = self.root / "state"
        self.env = patch.dict(os.environ, {"XDG_STATE_HOME": str(self.state_home)})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.addCleanup(self.temp.cleanup)

    @property
    def archive_dir(self):
        return lifecycle.state_dir() / "archives"

    def _create_archive(self, package="demo-app", version="1.0-1", payload=b"archive bytes", *, age_days=0):
        source = self.root / f"{package}.pkg.tar.zst"
        source.write_bytes(payload)
        with patch("apt_pacman_bridge.lifecycle._query_archive_identity", return_value=(package, version)):
            metadata = lifecycle.store_package_archive(source, package, version)
        stored = lifecycle.resolve_stored_package_archive(metadata)
        if age_days:
            old = stored.stat().st_mtime - age_days * 86400 - 10
            os.utime(stored, (old, old))
        return metadata, stored

    def _install_managed(self, package="demo-app", version="1.0-1", archive_metadata=None):
        entry = {
            "pacman_name": package,
            "expected_version": version,
            "debian_name": package,
            "debian_version": version,
            "source_type": "apt-repository",
            "repository": "vendor",
            "repository_uri": "https://packages.example/",
            **(archive_metadata or {}),
        }
        tx = lifecycle.begin_transaction("install", [entry])
        lifecycle.finish_transaction(tx, 0, {package: version})
        return lifecycle.load_managed_packages()[package]

    def _identity_from_archive_name(self, path):
        name = path.name.rsplit("-", 1)[0]
        return name, "1.0-1"

    def _inspect(self, days=7):
        with patch("apt_pacman_bridge.archive_store._query_archive_identity", side_effect=self._identity_from_archive_name):
            return inspect_archive_store(days)

    def test_managed_current_archive_is_referenced_and_never_pruned(self):
        metadata, stored = self._create_archive()
        self._install_managed(archive_metadata=metadata)
        os.utime(stored, (stored.stat().st_mtime - 30 * 86400, ) * 2)
        report = self._inspect()
        self.assertEqual(len(report.entries), 1)
        self.assertEqual(report.entries[0].status, "referenced")
        self.assertTrue(report.entries[0].references)
        self.assertEqual(report.prune_candidates, ())
        with patch("apt_pacman_bridge.archive_store._query_archive_identity", side_effect=self._identity_from_archive_name):
            result = prune_archive_store(7, apply=True, assume_yes=True)
        self.assertEqual(result.removed, ())
        self.assertTrue(stored.exists())

    def test_unrolled_back_upgrade_journal_keeps_previous_archive(self):
        old_meta, old_path = self._create_archive(version="1.0-1", payload=b"old archive")
        previous = self._install_managed(version="1.0-1", archive_metadata=old_meta)
        new_meta, _ = self._create_archive(version="2.0-1", payload=b"new archive")
        tx = lifecycle.begin_transaction("upgrade", [{
            "pacman_name": "demo-app", "expected_version": "2.0-1",
            "debian_name": "demo-app", "debian_version": "2.0-1",
            "source_type": "apt-repository", "repository": "vendor",
            "repository_uri": "https://packages.example/", **new_meta,
        }], before={"demo-app": "1.0-1"}, metadata={
            "rollback_packages": {"demo-app": {"version": "1.0-1", **old_meta}},
            "restore_managed": {"demo-app": previous},
        })
        lifecycle.finish_transaction(tx, 0, {"demo-app": "2.0-1"})
        os.utime(old_path, (old_path.stat().st_mtime - 30 * 86400, ) * 2)
        report = self._inspect()
        old_entry = next(item for item in report.entries if item.name == old_path.name)
        self.assertEqual(old_entry.status, "referenced")
        self.assertTrue(any("rollback archive" in ref for ref in old_entry.references))

    def test_successfully_rolled_back_upgrade_no_longer_pins_new_version_archive(self):
        old_meta, old_path = self._create_archive(version="1.0-1", payload=b"old archive")
        previous = self._install_managed(version="1.0-1", archive_metadata=old_meta)
        new_meta, new_path = self._create_archive(version="2.0-1", payload=b"new archive")
        tx = lifecycle.begin_transaction("upgrade", [{
            "pacman_name": "demo-app", "expected_version": "2.0-1",
            "debian_name": "demo-app", "debian_version": "2.0-1", "source_type": "apt-repository",
            "repository": "vendor", "repository_uri": "https://packages.example/", **new_meta,
        }], before={"demo-app": "1.0-1"}, metadata={
            "rollback_packages": {"demo-app": {"version": "1.0-1", **old_meta}},
            "restore_managed": {"demo-app": previous},
        })
        lifecycle.finish_transaction(tx, 0, {"demo-app": "2.0-1"})
        os.utime(new_path, (new_path.stat().st_mtime - 30 * 86400, ) * 2)
        rollback = lifecycle.begin_transaction("rollback", [{
            "pacman_name": "demo-app", "expected_version": "1.0-1", **old_meta,
        }], before={"demo-app": "2.0-1"}, metadata={
            "rollback_of": tx, "restore_managed": {"demo-app": previous},
        })
        lifecycle.finish_transaction(rollback, 0, {"demo-app": "1.0-1"})
        report = self._inspect()
        by_name = {item.name: item for item in report.entries}
        self.assertEqual(by_name[old_path.name].status, "referenced")
        self.assertEqual(by_name[new_path.name].status, "orphan-eligible")

    def test_newer_upgrade_supersedes_older_rollback_journal_for_archive_retention(self):
        v1_meta, v1_path = self._create_archive(version="1.0-1", payload=b"version one")
        self._install_managed(version="1.0-1", archive_metadata=v1_meta)
        v2_meta, _ = self._create_archive(version="2.0-1", payload=b"version two")
        first = lifecycle.begin_transaction("upgrade", [{
            "pacman_name": "demo-app", "expected_version": "2.0-1", "source_type": "apt-repository",
            "debian_name": "demo-app", "debian_version": "2.0-1",
            "repository": "vendor", "repository_uri": "https://packages.example/", **v2_meta,
        }], before={"demo-app": "1.0-1"}, metadata={
            "rollback_packages": {"demo-app": {"version": "1.0-1", **v1_meta}},
            "restore_managed": {"demo-app": lifecycle.load_managed_packages()["demo-app"]},
        })
        lifecycle.finish_transaction(first, 0, {"demo-app": "2.0-1"})
        v2_entry = lifecycle.load_managed_packages()["demo-app"]
        v3_meta, _ = self._create_archive(version="3.0-1", payload=b"version three")
        second = lifecycle.begin_transaction("upgrade", [{
            "pacman_name": "demo-app", "expected_version": "3.0-1", "source_type": "apt-repository",
            "debian_name": "demo-app", "debian_version": "3.0-1",
            "repository": "vendor", "repository_uri": "https://packages.example/", **v3_meta,
        }], before={"demo-app": "2.0-1"}, metadata={
            "rollback_packages": {"demo-app": {"version": "2.0-1", **v2_meta}},
            "restore_managed": {"demo-app": v2_entry},
        })
        lifecycle.finish_transaction(second, 0, {"demo-app": "3.0-1"})
        os.utime(v1_path, (v1_path.stat().st_mtime - 30 * 86400, ) * 2)
        report = self._inspect()
        by_name = {item.name: item for item in report.entries}
        self.assertEqual(by_name[v1_path.name].status, "orphan-eligible")

    def test_pending_failed_and_incomplete_transactions_keep_their_archives(self):
        for state in ("pending", "failed", "incomplete"):
            metadata, path = self._create_archive(package=f"demo-{state}", version="1.0-1", payload=state.encode())
            tx = lifecycle.begin_transaction("install", [{
                "pacman_name": f"demo-{state}", "expected_version": "1.0-1", **metadata,
            }])
            if state != "pending":
                lifecycle.finish_transaction(tx, 1, {})
                data = lifecycle._read_state()
                data["transactions"][-1]["status"] = state
                lifecycle._atomic_write(lifecycle.state_path(), data)
            os.utime(path, (path.stat().st_mtime - 30 * 86400, ) * 2)
        with patch("apt_pacman_bridge.archive_store._query_archive_identity", side_effect=self._identity_from_archive_name):
            report = inspect_archive_store()
        self.assertEqual({item.status for item in report.entries}, {"referenced"})

    def test_old_unreferenced_archives_are_prune_candidates_after_grace(self):
        _, old_path = self._create_archive(payload=b"old orphan", age_days=14)
        _, young_path = self._create_archive(package="young-app", payload=b"young orphan", age_days=2)
        report = self._inspect(7)
        statuses = {item.name: item.status for item in report.entries}
        self.assertEqual(statuses[old_path.name], "orphan-eligible")
        self.assertEqual(statuses[young_path.name], "orphan-young")
        self.assertEqual(len(report.prune_candidates), 1)
        self.assertGreater(report.orphan_bytes, 0)

    def test_prune_defaults_to_dry_run_and_cancel_does_not_delete(self):
        _, stored = self._create_archive(payload=b"old orphan", age_days=20)
        with patch("apt_pacman_bridge.archive_store._query_archive_identity", side_effect=self._identity_from_archive_name):
            dry = prune_archive_store(7)
            cancelled = prune_archive_store(7, apply=True, confirm=lambda _prompt: False)
        self.assertEqual(dry.planned, 1)
        self.assertEqual(dry.removed, ())
        self.assertEqual(cancelled.removed, ())
        self.assertTrue(stored.exists())

    def test_prune_apply_requires_confirmation_and_removes_only_orphans(self):
        orphan_meta, orphan = self._create_archive(payload=b"old orphan", age_days=20)
        referenced_meta, referenced = self._create_archive(package="keep-app", version="1.0-1", payload=b"keep me")
        self._install_managed("keep-app", "1.0-1", referenced_meta)
        with patch("apt_pacman_bridge.archive_store._query_archive_identity", side_effect=self._identity_from_archive_name):
            result = prune_archive_store(7, apply=True, confirm=lambda prompt: prompt.startswith("Type PRUNE ARCHIVES 1"))
        self.assertEqual(result.removed, (orphan.name,))
        self.assertEqual(result.bytes_reclaimed, len(b"old orphan"))
        self.assertFalse(orphan.exists())
        self.assertTrue(referenced.exists())

    def test_prune_yes_requires_apply_and_yes_skips_prompt(self):
        _, stored = self._create_archive(payload=b"old orphan", age_days=20)
        with self.assertRaisesRegex(BridgeError, "only valid together"):
            prune_archive_store(7, assume_yes=True)
        with patch("apt_pacman_bridge.archive_store._query_archive_identity", side_effect=self._identity_from_archive_name):
            result = prune_archive_store(7, apply=True, assume_yes=True)
        self.assertEqual(len(result.removed), 1)
        self.assertFalse(stored.exists())

    def test_corrupted_archive_blocks_pruning_and_verify_returns_error(self):
        _, stored = self._create_archive(payload=b"original bytes", age_days=20)
        stored.write_bytes(b"tampered bytes")
        report = self._inspect()
        self.assertTrue(report.has_errors)
        self.assertEqual(report.entries[0].status, "integrity-error")
        self.assertEqual(report.orphan_bytes, len(b"tampered bytes"))
        with patch("apt_pacman_bridge.archive_store._query_archive_identity", side_effect=self._identity_from_archive_name):
            with self.assertRaisesRegex(BridgeError, "integrity"):
                prune_archive_store(7, apply=True, assume_yes=True)
        self.assertTrue(stored.exists())

    def test_missing_referenced_archive_is_reported_and_blocks_prune(self):
        metadata, stored = self._create_archive()
        self._install_managed(archive_metadata=metadata)
        stored.unlink()
        report = self._inspect()
        self.assertTrue(report.missing_references)
        with patch("apt_pacman_bridge.archive_store._query_archive_identity", side_effect=self._identity_from_archive_name):
            with self.assertRaisesRegex(BridgeError, "blocked"):
                prune_archive_store(7, apply=True, assume_yes=True)

    def test_symlink_and_unknown_store_entries_are_never_pruned(self):
        self.archive_dir.mkdir(parents=True, exist_ok=True)
        target = self.root / "target"
        target.write_bytes(b"keep")
        (self.archive_dir / "bad-link.pkg.tar.zst").symlink_to(target)
        unknown = self.archive_dir / "unexpected.txt"
        unknown.write_text("unknown")
        report = self._inspect()
        self.assertTrue(report.unsafe_entries)
        self.assertEqual(report.total_bytes, len("unknown"))
        self.assertTrue(any(item.status == "unsafe" and item.name == unknown.name for item in report.entries))
        with patch("apt_pacman_bridge.archive_store._query_archive_identity", side_effect=self._identity_from_archive_name):
            with self.assertRaisesRegex(BridgeError, "blocked"):
                prune_archive_store(7, apply=True, assume_yes=True)
        self.assertTrue((self.archive_dir / "bad-link.pkg.tar.zst").is_symlink())
        self.assertTrue(unknown.exists())

    def test_confirmation_rechecks_candidate_digest_before_delete(self):
        _, stored = self._create_archive(payload=b"old orphan", age_days=20)
        def mutate(_prompt):
            stored.write_bytes(b"changed after preview")
            return True
        with patch("apt_pacman_bridge.archive_store._query_archive_identity", side_effect=self._identity_from_archive_name):
            with self.assertRaisesRegex(BridgeError, "changed after confirmation"):
                prune_archive_store(7, apply=True, confirm=mutate)
        self.assertTrue(stored.exists())

    def test_invalid_grace_period_is_rejected(self):
        for value in (0, -1, 3651, True):
            with self.assertRaises(BridgeError):
                self._inspect(value)

    def test_archive_maintenance_lock_is_private(self):
        with lifecycle.archive_maintenance_lock():
            lock = lifecycle.state_dir() / ".archive-maintenance.lock"
            self.assertTrue(lock.is_file())
            self.assertFalse(lock.is_symlink())
            self.assertEqual(lock.stat().st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()

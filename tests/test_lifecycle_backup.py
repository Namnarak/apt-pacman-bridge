# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
import hashlib
import json
import os
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from apt_pacman_bridge import lifecycle
from apt_pacman_bridge.archive_store import _ARCHIVE_NAME_RE
from apt_pacman_bridge.errors import BridgeError
from apt_pacman_bridge.lifecycle_backup import (
    create_lifecycle_backup,
    restore_lifecycle_backup,
    verify_lifecycle_backup,
)


class LifecycleBackupTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.source_home = self.root / "source-xdg"
        self.env = patch.dict(os.environ, {"XDG_STATE_HOME": str(self.source_home)})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.addCleanup(self.temp.cleanup)
        self.backup_dir = self.root / "backups"
        self.backup_dir.mkdir()
        self.archive_versions = {}

    def _create_archive(self, package="demo-app", version="1.0-1", payload=b"package archive"):
        source = self.root / f"{package}.pkg.tar.zst"
        source.write_bytes(payload)
        with patch("apt_pacman_bridge.lifecycle._query_archive_identity", return_value=(package, version)):
            metadata = lifecycle.store_package_archive(source, package, version)
        stored = lifecycle.resolve_stored_package_archive(metadata)
        self.archive_versions[stored.name] = version
        return metadata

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
        return tx

    def _identity_mock(self, path):
        filename = Path(path).name
        match = _ARCHIVE_NAME_RE.fullmatch(filename)
        if not match:
            raise AssertionError(f"unexpected archive filename: {filename}")
        return match.group("package"), self.archive_versions.get(filename, "1.0-1")

    def _create_bundle(self, name="lifecycle.apb", *, with_archive=True):
        if with_archive:
            metadata = self._create_archive()
            self._install_managed(archive_metadata=metadata)
        destination = self.backup_dir / name
        with patch("apt_pacman_bridge.archive_store._query_archive_identity", side_effect=self._identity_mock), \
             patch("apt_pacman_bridge.lifecycle_backup._query_archive_identity", side_effect=self._identity_mock):
            return create_lifecycle_backup(destination)

    def _verify(self, path):
        with patch("apt_pacman_bridge.lifecycle_backup._query_archive_identity", side_effect=self._identity_mock):
            return verify_lifecycle_backup(path)

    def test_create_backup_captures_registry_and_referenced_archive(self):
        report = self._create_bundle()
        target = self.backup_dir / "lifecycle.apb"
        self.assertTrue(target.is_file())
        self.assertEqual(target.stat().st_mode & 0o777, 0o600)
        self.assertEqual(report.archive_count, 1)
        self.assertEqual(report.package_count, 1)
        self.assertEqual(report.source_architecture, os.uname().machine)
        self.assertEqual(len(report.sha256), 64)
        verified = self._verify(target)
        self.assertEqual(verified.archive_count, 1)
        self.assertEqual(verified.package_count, 1)
        self.assertEqual(verified.sha256, report.sha256)

    def test_create_backup_skips_unreferenced_archive_files(self):
        self._create_archive()
        report = self._create_bundle("only-state.apb", with_archive=False)
        self.assertEqual(report.archive_count, 0)
        verified = self._verify(report.path)
        self.assertEqual(verified.archive_count, 0)

    def test_backup_includes_previous_archive_from_live_upgrade_rollback_journal(self):
        old_metadata = self._create_archive(version="1.0-1", payload=b"old package")
        self._install_managed(version="1.0-1", archive_metadata=old_metadata)
        previous = lifecycle.load_managed_packages()["demo-app"]
        new_metadata = self._create_archive(version="2.0-1", payload=b"new package")
        tx = lifecycle.begin_transaction("upgrade", [{
            "pacman_name": "demo-app", "expected_version": "2.0-1",
            "debian_name": "demo-app", "debian_version": "2.0-1",
            "source_type": "apt-repository", "repository": "vendor",
            "repository_uri": "https://packages.example/", **new_metadata,
        }], before={"demo-app": "1.0-1"}, metadata={
            "rollback_packages": {"demo-app": {"version": "1.0-1", **old_metadata}},
            "restore_managed": {"demo-app": previous},
        })
        lifecycle.finish_transaction(tx, 0, {"demo-app": "2.0-1"})
        destination = self.backup_dir / "with-rollback.apb"
        with patch("apt_pacman_bridge.archive_store._query_archive_identity", side_effect=self._identity_mock), \
             patch("apt_pacman_bridge.lifecycle_backup._query_archive_identity", side_effect=self._identity_mock):
            report = create_lifecycle_backup(destination)
            verified = verify_lifecycle_backup(destination)
        self.assertEqual(report.archive_count, 2)
        self.assertEqual(verified.archive_count, 2)

    def test_create_and_verify_empty_lifecycle_state(self):
        report = self._create_bundle("empty.apb", with_archive=False)
        self.assertEqual(report.package_count, 0)
        self.assertEqual(report.transaction_count, 0)
        verified = self._verify(report.path)
        self.assertEqual(verified.archive_count, 0)

    def test_backup_is_non_overwriting_and_must_live_outside_state_dir(self):
        report = self._create_bundle()
        with patch("apt_pacman_bridge.archive_store._query_archive_identity", side_effect=self._identity_mock):
            with self.assertRaisesRegex(BridgeError, "already exists"):
                create_lifecycle_backup(report.path)
            with self.assertRaisesRegex(BridgeError, "outside"):
                create_lifecycle_backup(lifecycle.state_dir() / "inside.apb")

    def test_create_backup_excludes_unreferenced_corrupt_and_unknown_files(self):
        archive_dir = lifecycle.state_dir() / "archives"
        archive_dir.mkdir(parents=True)
        corrupt = archive_dir / ("demo-app-" + "0" * 24 + ".pkg.tar.zst")
        corrupt.write_text("not a package archive")
        unknown = archive_dir / "manual-note.txt"
        unknown.write_text("keep outside backup")
        destination = self.backup_dir / "ignore-orphans.apb"
        with patch("apt_pacman_bridge.archive_store._query_archive_identity", return_value=("demo-app", "1.0-1")):
            report = create_lifecycle_backup(destination)
        verified = self._verify(destination)
        self.assertEqual(report.archive_count, 0)
        self.assertEqual(verified.archive_count, 0)
        self.assertTrue(corrupt.exists())
        self.assertTrue(unknown.exists())

    def test_create_backup_still_blocks_corrupt_referenced_rollback_archive(self):
        metadata = self._create_archive()
        self._install_managed(archive_metadata=metadata)
        stored = lifecycle.resolve_stored_package_archive(metadata)
        stored.write_bytes(b"tampered archive content")
        destination = self.backup_dir / "broken-reference.apb"
        with patch("apt_pacman_bridge.archive_store._query_archive_identity", return_value=("demo-app", "1.0-1")):
            with self.assertRaisesRegex(BridgeError, "referenced archive verification"):
                create_lifecycle_backup(destination)
        self.assertFalse(destination.exists())

    def test_create_backup_refuses_missing_referenced_archive(self):
        metadata = self._create_archive()
        self._install_managed(archive_metadata=metadata)
        stored = lifecycle.resolve_stored_package_archive(metadata)
        stored.unlink()
        with patch("apt_pacman_bridge.archive_store._query_archive_identity", side_effect=self._identity_mock):
            with self.assertRaisesRegex(BridgeError, "verification has errors"):
                create_lifecycle_backup(self.backup_dir / "broken.apb")

    def test_restore_plan_does_not_write_registry_or_archives(self):
        report = self._create_bundle()
        target_home = self.root / "target-xdg"
        with patch.dict(os.environ, {"XDG_STATE_HOME": str(target_home)}):
            with patch("apt_pacman_bridge.lifecycle_backup._query_archive_identity", side_effect=self._identity_mock):
                plan = restore_lifecycle_backup(report.path, apply=False)
            target = target_home / "apt-pacman-bridge"
            self.assertTrue(plan.target_ready)
            self.assertFalse((target / "lifecycle.json").exists())
            self.assertFalse((target / "archives").exists())

    def test_restore_apply_restores_registry_and_verified_archives(self):
        metadata = self._create_archive()
        self._install_managed(archive_metadata=metadata)
        with patch("apt_pacman_bridge.archive_store._query_archive_identity", side_effect=self._identity_mock), \
             patch("apt_pacman_bridge.lifecycle_backup._query_archive_identity", side_effect=self._identity_mock):
            backup = create_lifecycle_backup(self.backup_dir / "restore.apb")
        target_home = self.root / "restore-target"
        with patch.dict(os.environ, {"XDG_STATE_HOME": str(target_home)}):
            with patch("apt_pacman_bridge.lifecycle_backup._query_archive_identity", side_effect=self._identity_mock), \
                 patch("apt_pacman_bridge.lifecycle.subprocess.run") as pacman_process:
                result = restore_lifecycle_backup(backup.path, apply=True, assume_yes=True)
            pacman_process.assert_not_called()
            self.assertTrue(result.target_ready)
            restored = lifecycle.load_managed_packages()
            self.assertEqual(restored["demo-app"]["installed_version"], "1.0-1")
            self.assertEqual(len(lifecycle.load_transactions()), 1)
            archive = lifecycle.resolve_stored_package_archive(restored["demo-app"])
            self.assertTrue(archive.is_file())
            self.assertEqual(archive.stat().st_mode & 0o777, 0o600)
            self.assertEqual(lifecycle.state_dir().stat().st_mode & 0o777, 0o700)

    def test_restore_requires_exact_confirmation_and_cancel_preserves_empty_target(self):
        report = self._create_bundle()
        target_home = self.root / "cancel-target"
        with patch.dict(os.environ, {"XDG_STATE_HOME": str(target_home)}):
            with patch("apt_pacman_bridge.lifecycle_backup._query_archive_identity", side_effect=self._identity_mock):
                result = restore_lifecycle_backup(report.path, apply=True, confirm=lambda prompt: False)
            self.assertFalse((target_home / "apt-pacman-bridge" / "lifecycle.json").exists())
            self.assertFalse((target_home / "apt-pacman-bridge" / "archives").exists())
            self.assertEqual(result.sha256, report.sha256)

    def test_restore_refuses_existing_lifecycle_registry_without_overwrite(self):
        report = self._create_bundle()
        target_home = self.root / "conflict-target"
        with patch.dict(os.environ, {"XDG_STATE_HOME": str(target_home)}):
            lifecycle.begin_transaction("install", [{
                "pacman_name": "other-app", "expected_version": "1.0-1",
                "source_type": "local-pacman-package",
            }])
            original = lifecycle.state_path().read_bytes()
            with patch("apt_pacman_bridge.lifecycle_backup._query_archive_identity", side_effect=self._identity_mock):
                with self.assertRaisesRegex(BridgeError, "will not overwrite"):
                    restore_lifecycle_backup(report.path, apply=True, assume_yes=True)
            self.assertEqual(lifecycle.state_path().read_bytes(), original)

    def test_restore_refuses_nonempty_archive_directory(self):
        report = self._create_bundle()
        target_home = self.root / "archive-conflict-target"
        target = target_home / "apt-pacman-bridge" / "archives"
        target.mkdir(parents=True)
        (target / "keep.txt").write_text("keep")
        with patch.dict(os.environ, {"XDG_STATE_HOME": str(target_home)}):
            with patch("apt_pacman_bridge.lifecycle_backup._query_archive_identity", side_effect=self._identity_mock):
                with self.assertRaisesRegex(BridgeError, "not empty"):
                    restore_lifecycle_backup(report.path, apply=True, assume_yes=True)
        self.assertEqual((target / "keep.txt").read_text(), "keep")

    def test_restore_yes_requires_apply(self):
        report = self._create_bundle(with_archive=False)
        target_home = self.root / "yes-target"
        with patch.dict(os.environ, {"XDG_STATE_HOME": str(target_home)}):
            with self.assertRaisesRegex(BridgeError, "only valid together"):
                restore_lifecycle_backup(report.path, assume_yes=True)

    def test_verify_rejects_archive_version_mismatch(self):
        report = self._create_bundle()
        with patch("apt_pacman_bridge.lifecycle_backup._query_archive_identity", return_value=("demo-app", "9.9-9")):
            with self.assertRaisesRegex(BridgeError, "does not match Lifecycle references"):
                verify_lifecycle_backup(report.path)

    def test_backup_source_path_must_be_a_regular_non_symlink_file(self):
        report = self._create_bundle(with_archive=False)
        link = self.backup_dir / "link.apb"
        link.symlink_to(report.path)
        with self.assertRaisesRegex(BridgeError, "Cannot safely open backup file"):
            verify_lifecycle_backup(link)

    def test_verify_detects_tampered_archive_member(self):
        report = self._create_bundle()
        rewritten = self.backup_dir / "tampered.apb"
        with zipfile.ZipFile(report.path, "r") as original, zipfile.ZipFile(rewritten, "w", compression=zipfile.ZIP_STORED) as output:
            for info in original.infolist():
                payload = original.read(info.filename)
                if info.filename.startswith("archives/"):
                    payload = b"X" * len(payload)
                output.writestr(info.filename, payload)
        with self.assertRaisesRegex(BridgeError, "SHA-256/size verification failed"):
            self._verify(rewritten)

    def test_verify_rejects_unexpected_path_and_symlink_member(self):
        report = self._create_bundle(with_archive=False)
        rewritten = self.backup_dir / "unsafe.apb"
        with zipfile.ZipFile(report.path, "r") as original, zipfile.ZipFile(rewritten, "w") as output:
            for info in original.infolist():
                output.writestr(info.filename, original.read(info.filename))
            bad = zipfile.ZipInfo("../escape")
            bad.create_system = 3
            bad.external_attr = (0o100600 << 16)
            output.writestr(bad, b"escape")
        with self.assertRaisesRegex(BridgeError, "Unsafe path"):
            self._verify(rewritten)

    def test_verify_rejects_symlink_zip_member(self):
        report = self._create_bundle(with_archive=False)
        rewritten = self.backup_dir / "symlink.apb"
        with zipfile.ZipFile(report.path, "r") as original, zipfile.ZipFile(rewritten, "w") as output:
            for info in original.infolist():
                output.writestr(info.filename, original.read(info.filename))
            link = zipfile.ZipInfo("archives/link.pkg.tar.zst")
            link.create_system = 3
            link.external_attr = (stat_mode_symlink() << 16)
            output.writestr(link, b"/etc/passwd")
        with self.assertRaisesRegex(BridgeError, "Non-regular ZIP member"):
            self._verify(rewritten)

    def test_verify_rejects_duplicate_zip_member(self):
        report = self._create_bundle(with_archive=False)
        rewritten = self.backup_dir / "duplicate.apb"
        with zipfile.ZipFile(report.path, "r") as original, zipfile.ZipFile(rewritten, "w") as output:
            for info in original.infolist():
                output.writestr(info.filename, original.read(info.filename))
            output.writestr("lifecycle.json", b"{}")
        with self.assertRaisesRegex(BridgeError, "Duplicate ZIP member"):
            self._verify(rewritten)

    def test_verify_rejects_duplicate_json_keys_in_lifecycle_state(self):
        report = self._create_bundle(with_archive=False)
        rewritten = self.backup_dir / "duplicate-manifest-key.apb"
        with zipfile.ZipFile(report.path, "r") as original:
            state = original.read("lifecycle.json")
        state_text = state.decode().rstrip()
        duplicate_state = state_text[:-1] + ', "schema_version": 1}'
        manifest = {
            "format": "apt-pacman-bridge-lifecycle-backup", "format_version": 1,
            "created_at": "2026-12-22T00:00:00+00:00", "bridge_version": "0.13.0",
            "lifecycle_schema_version": 1, "package_count": 0, "transaction_count": 0,
            "files": [{"path": "lifecycle.json", "sha256": hashlib.sha256(duplicate_state.encode()).hexdigest(), "size": len(duplicate_state.encode())}],
        }
        with zipfile.ZipFile(rewritten, "w", compression=zipfile.ZIP_STORED) as output:
            output.writestr("lifecycle.json", duplicate_state)
            output.writestr("manifest.json", json.dumps(manifest))
        with self.assertRaisesRegex(BridgeError, "Duplicate JSON key"):
            self._verify(rewritten)

    def test_verify_rejects_duplicate_json_keys_in_manifest(self):
        report = self._create_bundle(with_archive=False)
        rewritten = self.backup_dir / "duplicate-manifest-key.apb"
        with zipfile.ZipFile(report.path, "r") as original:
            state = original.read("lifecycle.json")
        duplicate_manifest = (
            '{"format":"wrong","format":"apt-pacman-bridge-lifecycle-backup",'
            '"format_version":1}'
        )
        with zipfile.ZipFile(rewritten, "w", compression=zipfile.ZIP_STORED) as output:
            output.writestr("lifecycle.json", state)
            output.writestr("manifest.json", duplicate_manifest)
        with self.assertRaisesRegex(BridgeError, "Duplicate JSON key"):
            self._verify(rewritten)

    def test_backup_creation_refuses_symlinked_lifecycle_registry(self):
        lifecycle.state_dir().mkdir(parents=True, exist_ok=True)
        outside = self.root / "outside.json"
        outside.write_text('{"schema_version":1,"packages":{},"transactions":[]}\n')
        lifecycle.state_path().symlink_to(outside)
        with self.assertRaisesRegex(BridgeError, "symlinked lifecycle state file"):
            create_lifecycle_backup(self.backup_dir / "symlink-state.apb")
        self.assertEqual(outside.read_text().count("schema_version"), 1)
        self.assertFalse((self.backup_dir / "symlink-state.apb").exists())

    def test_verify_rejects_invalid_lifecycle_schema(self):
        report = self._create_bundle(with_archive=False)
        rewritten = self.backup_dir / "bad-state.apb"
        state = json.dumps({"schema_version": 999, "packages": {}, "transactions": []}).encode()
        manifest = {
            "format": "apt-pacman-bridge-lifecycle-backup", "format_version": 1,
            "created_at": "2026-12-22T00:00:00+00:00", "bridge_version": "0.13.0",
            "lifecycle_schema_version": 1, "package_count": 0, "transaction_count": 0,
            "files": [{"path": "lifecycle.json", "sha256": hashlib.sha256(state).hexdigest(), "size": len(state)}],
        }
        with zipfile.ZipFile(rewritten, "w", compression=zipfile.ZIP_STORED) as output:
            output.writestr("lifecycle.json", state)
            output.writestr("manifest.json", json.dumps(manifest))
        with self.assertRaisesRegex(BridgeError, "Unsupported or invalid lifecycle state schema"):
            self._verify(rewritten)


def stat_mode_symlink():
    import stat
    return stat.S_IFLNK | 0o777


if __name__ == "__main__":
    unittest.main()

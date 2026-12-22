# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from apt_pacman_bridge.errors import BridgeError
from apt_pacman_bridge import lifecycle


class LifecycleStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.state_home = Path(self.temp.name) / "state"
        self.env = patch.dict(os.environ, {"XDG_STATE_HOME": str(self.state_home)})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.temp.cleanup()

    def _install_record(self, name="demo-app", version="1.2.3-1", **extra):
        return {
            "pacman_name": name,
            "expected_version": version,
            "debian_name": name,
            "debian_version": "1.2.3-1ubuntu1",
            "source_type": "apt-repository",
            "repository": "vendor",
            "artifact_sha256": "a" * 64,
            **extra,
        }

    def test_lifecycle_state_is_private_and_atomic_single_file(self):
        tx = lifecycle.begin_transaction("install", [self._install_record()])
        current = lifecycle.state_path()
        self.assertTrue(current.is_file())
        self.assertEqual(current.stat().st_mode & 0o777, 0o600)
        self.assertEqual(lifecycle.state_dir().stat().st_mode & 0o777, 0o700)
        payload = json.loads(current.read_text())
        self.assertEqual(payload["schema_version"], 1)
        self.assertEqual(payload["transactions"][0]["id"], tx)
        self.assertEqual(payload["transactions"][0]["status"], "pending")
        self.assertEqual(payload["packages"], {})

    def test_lifecycle_state_rejects_duplicate_json_object_keys(self):
        current = lifecycle.state_path()
        current.parent.mkdir(parents=True, exist_ok=True)
        current.write_text(
            '{"schema_version":1,"schema_version":1,"packages":{},"transactions":[]}\n',
            encoding="utf-8",
        )
        with self.assertRaisesRegex(BridgeError, "Duplicate JSON key"):
            lifecycle.load_managed_packages()

    def test_successful_install_registers_managed_package_and_history(self):
        entry = self._install_record()
        tx = lifecycle.begin_transaction("install", [entry], before={})
        result = lifecycle.finish_transaction(tx, 0, {"demo-app": "1.2.3-1"})
        managed = lifecycle.load_managed_packages()
        self.assertEqual(result["status"], "succeeded")
        self.assertEqual(managed["demo-app"]["installed_version"], "1.2.3-1")
        self.assertEqual(managed["demo-app"]["repository"], "vendor")
        self.assertEqual(managed["demo-app"]["last_transaction"], tx)
        self.assertEqual(lifecycle.load_transactions()[-1]["id"], tx)

    def test_successful_upgrade_refreshes_managed_version_and_provenance(self):
        install = lifecycle.begin_transaction("install", [self._install_record()])
        lifecycle.finish_transaction(install, 0, {"demo-app": "1.2.3-1"})
        upgraded = self._install_record(version="2.0+deb1-1", debian_version="2.0-1")
        upgraded["repository"] = "vendor-next"
        tx = lifecycle.begin_transaction("upgrade", [upgraded], before={"demo-app": "1.2.3-1"})
        result = lifecycle.finish_transaction(tx, 0, {"demo-app": "2.0+deb1-1"})
        managed = lifecycle.load_managed_packages()["demo-app"]
        self.assertEqual(result["action"], "upgrade")
        self.assertEqual(result["status"], "succeeded")
        self.assertEqual(managed["installed_version"], "2.0+deb1-1")
        self.assertEqual(managed["debian_version"], "2.0-1")
        self.assertEqual(managed["repository"], "vendor-next")
        self.assertEqual([item["action"] for item in lifecycle.load_transactions()], ["install", "upgrade"])

    def test_rollback_begin_requires_valid_original_upgrade_and_restore_metadata(self):
        with self.assertRaisesRegex(BridgeError, "valid original upgrade transaction ID"):
            lifecycle.begin_transaction("rollback", [{
                "pacman_name": "demo-app", "expected_version": "1.0-1",
            }], metadata={"restore_managed": {"demo-app": self._install_record()}})
        original = lifecycle.begin_transaction("upgrade", [{
            "pacman_name": "demo-app", "expected_version": "2.0+deb1-1",
        }], before={"demo-app": "1.0+deb1-1"}, metadata={
            "rollback_packages": {"demo-app": {"version": "1.0+deb1-1"}},
        })
        lifecycle.finish_transaction(original, 0, {"demo-app": "2.0+deb1-1"})
        with self.assertRaisesRegex(BridgeError, "Rollback restoration metadata is invalid"):
            lifecycle.begin_transaction("rollback", [{
                "pacman_name": "demo-app", "expected_version": "1.0+deb1-1",
            }], before={"demo-app": "2.0+deb1-1"}, metadata={
                "rollback_of": original,
                "restore_managed": {"demo-app": self._install_record()},
            })

    def test_failed_upgrade_preserves_existing_lifecycle_ownership(self):
        install = lifecycle.begin_transaction("install", [self._install_record()])
        lifecycle.finish_transaction(install, 0, {"demo-app": "1.2.3-1"})
        upgraded = self._install_record(version="2.0+deb1-1", debian_version="2.0-1")
        tx = lifecycle.begin_transaction("upgrade", [upgraded], before={"demo-app": "1.2.3-1"})
        result = lifecycle.finish_transaction(tx, 1, {"demo-app": "1.2.3-1"})
        self.assertEqual(result["status"], "failed")
        self.assertEqual(lifecycle.load_managed_packages()["demo-app"]["installed_version"], "1.2.3-1")
        self.assertEqual(lifecycle.recovery_candidates()[-1]["action"], "upgrade")

    def test_successful_rollback_restores_previous_managed_version_and_marks_upgrade(self):
        previous = self._install_record(version="1.0+deb1-1", debian_version="1.0-1")
        previous.update({
            "package_archive": "archives/demo-old.pkg.tar.zst",
            "package_archive_sha256": "a" * 64,
            "package_archive_size": 123,
            "installed_version": "1.0+deb1-1",
        })
        upgrade = lifecycle.begin_transaction("upgrade", [{
            **self._install_record(version="2.0+deb1-1", debian_version="2.0-1"),
        }], before={"demo-app": "1.0+deb1-1"}, metadata={
            "rollback_packages": {"demo-app": {
                "version": "1.0+deb1-1", "package_archive": previous["package_archive"],
                "package_archive_sha256": previous["package_archive_sha256"],
                "package_archive_size": previous["package_archive_size"],
            }},
            "restore_managed": {"demo-app": previous},
        })
        lifecycle.finish_transaction(upgrade, 0, {"demo-app": "2.0+deb1-1"})
        rollback = lifecycle.begin_transaction("rollback", [{
            "pacman_name": "demo-app", "expected_version": "1.0+deb1-1",
            "source_type": "apt-repository", "debian_name": "demo-app",
        }], before={"demo-app": "2.0+deb1-1"}, metadata={
            "rollback_of": upgrade,
            "restore_managed": {"demo-app": previous},
        })
        result = lifecycle.finish_transaction(rollback, 0, {"demo-app": "1.0+deb1-1"})
        managed = lifecycle.load_managed_packages()["demo-app"]
        self.assertEqual(result["action"], "rollback")
        self.assertEqual(result["status"], "succeeded")
        self.assertEqual(managed["debian_version"], "1.0-1")
        self.assertEqual(managed["installed_version"], "1.0+deb1-1")
        self.assertEqual(managed["package_archive_sha256"], "a" * 64)
        self.assertEqual(lifecycle.get_transaction(upgrade)["rolled_back_by"], rollback)
        self.assertEqual(lifecycle.get_transaction(upgrade)["status"], "rolled-back")

    def test_successful_retry_supersedes_an_interrupted_rollback_attempt(self):
        previous = self._install_record(version="1.0+deb1-1", debian_version="1.0-1")
        previous.update({
            "installed_version": "1.0+deb1-1", "package_archive": "archives/demo-old.pkg.tar.zst",
            "package_archive_sha256": "a" * 64, "package_archive_size": 123,
        })
        upgrade = lifecycle.begin_transaction("upgrade", [
            self._install_record(version="2.0+deb1-1", debian_version="2.0-1"),
        ], before={"demo-app": "1.0+deb1-1"}, metadata={
            "rollback_packages": {"demo-app": {
                "version": "1.0+deb1-1", "package_archive": previous["package_archive"],
                "package_archive_sha256": previous["package_archive_sha256"],
                "package_archive_size": previous["package_archive_size"],
            }},
            "restore_managed": {"demo-app": previous},
        })
        lifecycle.finish_transaction(upgrade, 0, {"demo-app": "2.0+deb1-1"})
        first_rollback = lifecycle.begin_transaction("rollback", [{
            "pacman_name": "demo-app", "expected_version": "1.0+deb1-1",
        }], before={"demo-app": "2.0+deb1-1"}, metadata={
            "rollback_of": upgrade, "restore_managed": {"demo-app": previous},
        })
        second_rollback = lifecycle.begin_transaction("rollback", [{
            "pacman_name": "demo-app", "expected_version": "1.0+deb1-1",
        }], before={"demo-app": "2.0+deb1-1"}, metadata={
            "rollback_of": upgrade, "restore_managed": {"demo-app": previous},
        })
        lifecycle.finish_transaction(second_rollback, 0, {"demo-app": "1.0+deb1-1"})
        self.assertEqual(lifecycle.get_transaction(first_rollback)["status"], "superseded")
        self.assertEqual(lifecycle.get_transaction(upgrade)["status"], "rolled-back")
        self.assertNotIn(first_rollback, [item["id"] for item in lifecycle.recovery_candidates()])

    def test_failed_rollback_preserves_current_managed_ownership(self):
        previous = self._install_record(version="1.0+deb1-1", debian_version="1.0-1")
        previous.update({
            "installed_version": "1.0+deb1-1", "package_archive": "archives/demo-old.pkg.tar.zst",
            "package_archive_sha256": "a" * 64, "package_archive_size": 123,
        })
        original = lifecycle.begin_transaction("upgrade", [
            self._install_record(version="2.0+deb1-1", debian_version="2.0-1"),
        ], before={"demo-app": "1.0+deb1-1"}, metadata={
            "rollback_packages": {"demo-app": {
                "version": "1.0+deb1-1", "package_archive": previous["package_archive"],
                "package_archive_sha256": previous["package_archive_sha256"],
                "package_archive_size": previous["package_archive_size"],
            }},
            "restore_managed": {"demo-app": previous},
        })
        lifecycle.finish_transaction(original, 0, {"demo-app": "2.0+deb1-1"})
        rollback = lifecycle.begin_transaction("rollback", [{
            "pacman_name": "demo-app", "expected_version": "1.0+deb1-1",
        }], before={"demo-app": "2.0+deb1-1"}, metadata={
            "rollback_of": original, "restore_managed": {"demo-app": previous},
        })
        result = lifecycle.finish_transaction(rollback, 1, {"demo-app": "2.0+deb1-1"})
        self.assertEqual(result["status"], "failed")
        self.assertEqual(lifecycle.load_managed_packages()["demo-app"]["debian_version"], "2.0-1")
        self.assertNotIn("rolled_back_by", lifecycle.get_transaction(original))

    def test_rollback_operation_lock_is_private_and_created_under_state_dir(self):
        with lifecycle.rollback_operation_lock():
            lock = lifecycle.state_dir() / ".rollback-operation.lock"
            self.assertTrue(lock.is_file())
            self.assertFalse(lock.is_symlink())
            self.assertEqual(lock.stat().st_mode & 0o777, 0o600)
            self.assertEqual(lifecycle.state_dir().stat().st_mode & 0o777, 0o700)

    def test_lifecycle_transaction_metadata_is_private_json_and_retrievable(self):
        metadata = {"rollback_packages": {"demo-app": {"version": "1.0-1"}}}
        tx = lifecycle.begin_transaction("upgrade", [self._install_record()], metadata=metadata)
        self.assertEqual(lifecycle.get_transaction(tx)["metadata"], metadata)
        self.assertEqual(lifecycle.load_transactions()[-1]["metadata"], metadata)

    def test_store_and_resolve_managed_package_archive_with_digest_verification(self):
        import hashlib
        with tempfile.TemporaryDirectory() as directory:
            package = Path(directory) / "demo-app-1.2.3-1-x86_64.pkg.tar.zst"
            package.write_bytes(b"realistic fixture package bytes")
            with patch("apt_pacman_bridge.lifecycle._query_archive_identity", return_value=("demo-app", "1.2.3-1")):
                metadata = lifecycle.store_package_archive(package, "demo-app", "1.2.3-1")
            stored = lifecycle.resolve_stored_package_archive(metadata)
            self.assertTrue(stored.is_file())
            self.assertEqual(stored.read_bytes(), package.read_bytes())
            self.assertEqual(metadata["package_archive_sha256"], hashlib.sha256(package.read_bytes()).hexdigest())
            self.assertEqual(stored.stat().st_mode & 0o777, 0o600)
            self.assertEqual(lifecycle._archive_store_dir().stat().st_mode & 0o777, 0o700)
            with patch("apt_pacman_bridge.lifecycle._query_archive_identity", return_value=("demo-app", "1.2.3-1")):
                self.assertEqual(lifecycle.store_package_archive(package, "demo-app", "1.2.3-1"), metadata)

    def test_resolve_stored_archive_rejects_tampered_bytes_and_unsafe_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            package = Path(directory) / "demo-app.pkg.tar.zst"
            package.write_bytes(b"package data")
            with patch("apt_pacman_bridge.lifecycle._query_archive_identity", return_value=("demo-app", "1.0-1")):
                metadata = lifecycle.store_package_archive(package, "demo-app", "1.0-1")
            stored = lifecycle.resolve_stored_package_archive(metadata)
            stored.write_bytes(b"tampered")
            with self.assertRaisesRegex(BridgeError, "SHA-256/size"):
                lifecycle.resolve_stored_package_archive(metadata)
            with self.assertRaises(BridgeError):
                lifecycle.resolve_stored_package_archive({**metadata, "package_archive": "../escape.pkg"})

    def test_failed_install_does_not_claim_package_ownership(self):
        tx = lifecycle.begin_transaction("install", [self._install_record()], before={})
        result = lifecycle.finish_transaction(tx, 1, {})
        self.assertEqual(result["status"], "failed")
        self.assertNotIn("demo-app", lifecycle.load_managed_packages())
        self.assertEqual(lifecycle.recovery_candidates()[-1]["id"], tx)

    def test_zero_exit_with_unexpected_installed_version_is_incomplete(self):
        tx = lifecycle.begin_transaction("install", [self._install_record()], before={})
        result = lifecycle.finish_transaction(tx, 0, {"demo-app": "9.9-1"})
        self.assertEqual(result["status"], "incomplete")
        self.assertNotIn("demo-app", lifecycle.load_managed_packages())
        self.assertIn("demo-app", result["after"])

    def test_successful_remove_forgets_managed_package_but_keeps_history(self):
        install = lifecycle.begin_transaction("install", [self._install_record()])
        lifecycle.finish_transaction(install, 0, {"demo-app": "1.2.3-1"})
        remove = lifecycle.begin_transaction(
            "remove", [{"pacman_name": "demo-app", "previous_version": "1.2.3-1"}],
            before={"demo-app": "1.2.3-1"},
        )
        result = lifecycle.finish_transaction(remove, 0, {})
        self.assertEqual(result["status"], "succeeded")
        self.assertNotIn("demo-app", lifecycle.load_managed_packages())
        self.assertEqual([item["action"] for item in lifecycle.load_transactions()], ["install", "remove"])

    def test_failed_remove_preserves_managed_ownership(self):
        install = lifecycle.begin_transaction("install", [self._install_record()])
        lifecycle.finish_transaction(install, 0, {"demo-app": "1.2.3-1"})
        remove = lifecycle.begin_transaction(
            "remove", [{"pacman_name": "demo-app", "previous_version": "1.2.3-1"}],
            before={"demo-app": "1.2.3-1"},
        )
        result = lifecycle.finish_transaction(remove, 1, {"demo-app": "1.2.3-1"})
        self.assertEqual(result["status"], "failed")
        self.assertIn("demo-app", lifecycle.load_managed_packages())

    def test_pending_transaction_is_visible_for_recovery_after_interruption(self):
        tx = lifecycle.begin_transaction("install", [self._install_record()])
        pending = lifecycle.recovery_candidates()
        self.assertEqual(pending[-1]["id"], tx)
        self.assertEqual(pending[-1]["status"], "pending")
        self.assertIsNone(pending[-1]["after"])

    def test_transactions_cannot_be_finalized_twice(self):
        tx = lifecycle.begin_transaction("install", [self._install_record()])
        lifecycle.finish_transaction(tx, 0, {"demo-app": "1.2.3-1"})
        with self.assertRaises(BridgeError):
            lifecycle.finish_transaction(tx, 0, {"demo-app": "1.2.3-1"})

    def test_invalid_state_schema_fails_closed(self):
        lifecycle.state_dir().mkdir(parents=True)
        lifecycle.state_path().write_text('{"schema_version":99,"packages":{},"transactions":[]}')
        with self.assertRaises(BridgeError):
            lifecycle.load_managed_packages()

    def test_corrupt_state_fails_closed_without_overwrite(self):
        lifecycle.state_dir().mkdir(parents=True)
        lifecycle.state_path().write_text("not-json")
        with self.assertRaises(BridgeError):
            lifecycle.begin_transaction("install", [self._install_record()])
        self.assertEqual(lifecycle.state_path().read_text(), "not-json")

    def test_symlinked_state_file_is_rejected(self):
        lifecycle.state_dir().mkdir(parents=True)
        target = Path(self.temp.name) / "target.json"
        target.write_text('{"schema_version":1,"packages":{},"transactions":[]}')
        lifecycle.state_path().symlink_to(target)
        with self.assertRaises(BridgeError):
            lifecycle.load_managed_packages()

    def test_duplicate_names_and_invalid_package_names_are_rejected(self):
        with self.assertRaises(BridgeError):
            lifecycle.begin_transaction("install", [self._install_record(), self._install_record()])
        with self.assertRaises(BridgeError):
            lifecycle.begin_transaction("install", [self._install_record("../escape")])

    def test_forget_cleans_metadata_only_after_pacman_confirms_package_absent(self):
        tx = lifecycle.begin_transaction("install", [self._install_record()])
        lifecycle.finish_transaction(tx, 0, {"demo-app": "1.2.3-1"})
        with patch("apt_pacman_bridge.lifecycle.query_installed_versions", return_value={}):
            identifier = lifecycle.forget_absent_managed_package("demo-app")
        self.assertNotIn("demo-app", lifecycle.load_managed_packages())
        record = lifecycle.load_transactions()[-1]
        self.assertEqual(record["id"], identifier)
        self.assertEqual(record["action"], "forget")
        self.assertEqual(record["status"], "succeeded")

    def test_forget_refuses_to_drop_tracking_while_package_is_still_installed(self):
        tx = lifecycle.begin_transaction("install", [self._install_record()])
        lifecycle.finish_transaction(tx, 0, {"demo-app": "1.2.3-1"})
        with patch("apt_pacman_bridge.lifecycle.query_installed_versions", return_value={"demo-app": "1.2.3-1"}):
            with self.assertRaises(BridgeError):
                lifecycle.forget_absent_managed_package("demo-app")
        self.assertIn("demo-app", lifecycle.load_managed_packages())

    def test_history_limit_is_validated(self):
        with self.assertRaises(BridgeError):
            lifecycle.load_transactions(0)

    def test_query_installed_versions_parses_pacman_output(self):
        with patch("apt_pacman_bridge.lifecycle.subprocess.run", return_value=SimpleNamespace(
            returncode=1, stdout="demo-app 1.2.3-1\n", stderr="warning: other-app not found\n",
        )) as process:
            result = lifecycle.query_installed_versions(["demo-app", "other-app"])
        self.assertEqual(result, {"demo-app": "1.2.3-1"})
        self.assertEqual(process.call_args.args[0], ["pacman", "-Q", "--", "demo-app", "other-app"])

    def test_remove_requires_bridge_ownership_and_matching_installed_version(self):
        with patch("apt_pacman_bridge.lifecycle.query_installed_versions", return_value={"foreign": "1.0-1"}):
            with self.assertRaises(BridgeError):
                lifecycle.remove_managed_package("foreign")

        tx = lifecycle.begin_transaction("install", [self._install_record()])
        lifecycle.finish_transaction(tx, 0, {"demo-app": "1.2.3-1"})
        with patch("apt_pacman_bridge.lifecycle.query_installed_versions", return_value={"demo-app": "2.0-1"}):
            with self.assertRaises(BridgeError):
                lifecycle.remove_managed_package("demo-app")
        self.assertIn("demo-app", lifecycle.load_managed_packages())

    def test_remove_calls_pacman_without_recursive_dependency_flags_and_records_success(self):
        tx = lifecycle.begin_transaction("install", [self._install_record()])
        lifecycle.finish_transaction(tx, 0, {"demo-app": "1.2.3-1"})
        with (
            patch("apt_pacman_bridge.lifecycle.query_installed_versions", side_effect=[
                {"demo-app": "1.2.3-1"}, {},
            ]),
            patch("apt_pacman_bridge.lifecycle.os.geteuid", return_value=0),
            patch("apt_pacman_bridge.lifecycle.subprocess.run", return_value=SimpleNamespace(returncode=0)) as process,
        ):
            self.assertEqual(lifecycle.remove_managed_package("demo-app", assume_yes=True), 0)
        command = process.call_args.args[0]
        self.assertEqual(command, ["pacman", "-R", "--noconfirm", "--", "demo-app"])
        self.assertNotIn("-Rns", command)
        self.assertNotIn("--cascade", command)
        self.assertNotIn("--nosave", command)
        self.assertNotIn("demo-app", lifecycle.load_managed_packages())
        self.assertEqual(lifecycle.load_transactions()[-1]["status"], "succeeded")


if __name__ == "__main__":
    unittest.main()

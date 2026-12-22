# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from apt_pacman_bridge.closure import DependencyClosure, RepositoryPackage
from apt_pacman_bridge.dependencies import PacmanDatabase
from apt_pacman_bridge.errors import BridgeError
from apt_pacman_bridge.preferences import AptPreferences
from apt_pacman_bridge.repository import RepositoryConfig
from apt_pacman_bridge.upgrade import AptUpgradeExecutor, UpgradeItem, UpgradePlan


class UpgradeExecutorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.key = self.root / "vendor.asc"
        self.key.write_text("test key")
        self.repo = RepositoryConfig(
            "vendor", "https://packages.example/", "stable", ("main",),
            self.key, "A" * 40, ("amd64",), True,
        )
        self.candidate = RepositoryPackage(self.repo, {
            "Package": "demo-app", "Version": "2.0-1", "Architecture": "amd64",
            "Filename": "pool/main/d/demo-app.deb", "SHA256": "a" * 64, "Size": "100",
        })
        self.database = PacmanDatabase(
            installed={"demo-app": "1.0+deb1-1"}, sync_candidates={}, owners={},
        )
        self.managed = {
            "demo-app": {
                "pacman_name": "demo-app", "debian_name": "demo-app",
                "debian_version": "1.0-1", "installed_version": "1.0+deb1-1",
                "source_type": "apt-repository", "repository": "vendor",
                "repository_uri": "https://packages.example/",
            }
        }
        self.executor = AptUpgradeExecutor.__new__(AptUpgradeExecutor)
        self.executor.database = self.database
        self.executor.managed = self.managed
        self.executor.preferences = AptPreferences()
        self.executor.planner = None
        self.closure = DependencyClosure(
            roots=("demo-app",), packages=(self.candidate,), edges=(), repositories=("vendor",),
        )
        self.item = UpgradeItem(
            "demo-app", "demo-app", "1.0-1", "1.0+deb1-1", self.candidate,
            "upgrade", "new version", 500,
        )
        self.plan = UpgradePlan((self.item,), self.closure, (), ("vendor",))
        self.archive = self.root / "demo-app_2.0.deb"
        self.package_object = SimpleNamespace(name="demo-app", version="2.0-1", architecture="amd64")
        self.pacman_artifact = self.root / "demo-app-2.0.pkg.tar.zst"
        self.artifact = SimpleNamespace(
            debian_name="demo-app", debian_version="2.0-1", debian_sha256="a" * 64,
            repository="vendor", repository_uri="https://packages.example/",
            pacman_path=self.pacman_artifact,
            provenance=lambda: {
                "debian_name": "demo-app", "debian_version": "2.0-1",
                "debian_sha256": "b" * 64, "source_type": "apt-repository",
                "repository": "vendor", "repository_uri": "https://packages.example/",
            },
        )
        self.built = SimpleNamespace(
            artifacts=(self.artifact,), package_paths=(self.pacman_artifact,),
        )

    def _patch_execution(self, *, live_installed=None):
        build_db = SimpleNamespace(installed={}, sync_candidates={}, owners={})
        fresh_db = SimpleNamespace(
            installed=live_installed if live_installed is not None else dict(self.database.installed),
            sync_candidates={}, owners={},
        )
        stack = [
            patch("apt_pacman_bridge.upgrade.os.geteuid", return_value=1000),
            patch("apt_pacman_bridge.upgrade._download_candidate_package", return_value=(self.archive, self.package_object)),
            patch("apt_pacman_bridge.upgrade.build_deb_transaction", return_value=self.built),
            patch("apt_pacman_bridge.upgrade._query_archive_identity", return_value=("demo-app", "2.0+deb1-1")),
            patch("apt_pacman_bridge.upgrade.preflight_pacman_transaction", side_effect=lambda paths: tuple(paths)),
            patch("apt_pacman_bridge.upgrade.install_pacman_packages", return_value=0),
            patch("apt_pacman_bridge.upgrade.capture_upgrade_rollback_snapshot", return_value=SimpleNamespace(
                metadata={"rollback_packages": {"demo-app": {"version": "1.0+deb1-1"}}, "restore_managed": {"demo-app": self.managed["demo-app"]}},
                snapshot_count=1,
            )),
            patch("apt_pacman_bridge.upgrade.PacmanDatabase", side_effect=[build_db, fresh_db]),
            patch("apt_pacman_bridge.upgrade.load_managed_packages", return_value=self.managed),
            patch.object(AptUpgradeExecutor, "_build_root", return_value=self.root),
        ]
        entered = [item.start() for item in stack]
        self.addCleanup(lambda: [item.stop() for item in reversed(stack)])
        return {
            "download": entered[1], "build": entered[2], "query_identity": entered[3],
            "preflight": entered[4], "install": entered[5], "snapshot": entered[6], "database": entered[7],
        }

    def test_apply_cancelled_after_preflight_never_invokes_pacman_install(self):
        mocks = self._patch_execution()
        self.assertEqual(self.executor.apply(self.plan, confirm=lambda _prompt: False), 1)
        mocks["download"].assert_called_once()
        mocks["build"].assert_called_once()
        self.assertEqual(mocks["preflight"].call_count, 1)
        mocks["install"].assert_not_called()

    def test_apply_requires_exact_root_identity_before_download(self):
        item = UpgradeItem(
            "demo-app", "renamed-pacman-app", "1.0-1", "1.0+deb1-1",
            self.candidate, "upgrade",
        )
        plan = UpgradePlan((item,), self.closure, (), ("vendor",))
        mocks = self._patch_execution()
        with self.assertRaisesRegex(BridgeError, "converted DEBs keep the Debian package name"):
            self.executor.apply(plan, confirm=lambda _prompt: True)
        mocks["download"].assert_not_called()
        mocks["install"].assert_not_called()

    def test_apply_refuses_to_replace_untracked_native_pacman_dependency(self):
        native_candidate = RepositoryPackage(self.repo, {
            "Package": "native-lib", "Version": "2.0-1", "Architecture": "amd64",
            "Filename": "pool/main/n/native-lib.deb", "SHA256": "c" * 64, "Size": "100",
        })
        closure = DependencyClosure(
            roots=("demo-app",), packages=(self.candidate, native_candidate),
            edges=(("demo-app", ("native-lib",)),), repositories=("vendor",),
        )
        plan = UpgradePlan((self.item,), closure, (), ("vendor",))
        self.executor.database = PacmanDatabase(
            installed={"demo-app": "1.0+deb1-1", "native-lib": "1.0-1"},
            sync_candidates={}, owners={},
        )
        mocks = self._patch_execution()
        with self.assertRaisesRegex(BridgeError, "not tracked as the same Bridge-managed Debian identity"):
            self.executor.apply(plan, confirm=lambda _prompt: self.fail("must not prompt"))
        mocks["download"].assert_not_called()
        mocks["install"].assert_not_called()

    def test_apply_refuses_to_downgrade_managed_dependency_in_closure(self):
        native_candidate = RepositoryPackage(self.repo, {
            "Package": "lib-runtime", "Version": "1.5-1", "Architecture": "amd64",
            "Filename": "pool/main/l/lib-runtime.deb", "SHA256": "c" * 64, "Size": "100",
        })
        closure = DependencyClosure(
            roots=("demo-app",), packages=(self.candidate, native_candidate),
            edges=(("demo-app", ("lib-runtime",)),), repositories=("vendor",),
        )
        plan = UpgradePlan((self.item,), closure, (), ("vendor",))
        self.executor.database = PacmanDatabase(
            installed={"demo-app": "1.0+deb1-1", "lib-runtime": "2.0+deb1-1"},
            sync_candidates={}, owners={},
        )
        self.executor.managed["lib-runtime"] = {
            "pacman_name": "lib-runtime", "debian_name": "lib-runtime",
            "debian_version": "2.0-1", "installed_version": "2.0+deb1-1",
            "source_type": "apt-repository", "repository": "vendor",
            "repository_uri": "https://packages.example/",
        }
        mocks = self._patch_execution()
        with self.assertRaisesRegex(BridgeError, "would downgrade the tracked Debian version"):
            self.executor.apply(plan, confirm=lambda _prompt: self.fail("must not prompt"))
        mocks["download"].assert_not_called()
        mocks["install"].assert_not_called()

    def test_apply_refuses_to_replace_managed_dependency_with_drifted_pacman_version(self):
        native_candidate = RepositoryPackage(self.repo, {
            "Package": "lib-runtime", "Version": "3.0-1", "Architecture": "amd64",
            "Filename": "pool/main/l/lib-runtime.deb", "SHA256": "c" * 64, "Size": "100",
        })
        closure = DependencyClosure(
            roots=("demo-app",), packages=(self.candidate, native_candidate),
            edges=(("demo-app", ("lib-runtime",)),), repositories=("vendor",),
        )
        plan = UpgradePlan((self.item,), closure, (), ("vendor",))
        self.executor.database = PacmanDatabase(
            installed={"demo-app": "1.0+deb1-1", "lib-runtime": "9.0-9"},
            sync_candidates={}, owners={},
        )
        self.executor.managed["lib-runtime"] = {
            "pacman_name": "lib-runtime", "debian_name": "lib-runtime",
            "debian_version": "2.0-1", "installed_version": "2.0+deb1-1",
            "source_type": "apt-repository", "repository": "vendor",
            "repository_uri": "https://packages.example/",
        }
        mocks = self._patch_execution()
        with self.assertRaisesRegex(BridgeError, "version has drifted"):
            self.executor.apply(plan, confirm=lambda _prompt: self.fail("must not prompt"))
        mocks["download"].assert_not_called()
        mocks["install"].assert_not_called()

    def test_apply_aborts_if_plan_has_blockers_before_download(self):
        plan = UpgradePlan((self.item,), self.closure, ("held dependency",), ("vendor",))
        mocks = self._patch_execution()
        with self.assertRaisesRegex(BridgeError, "dependency blockers"):
            self.executor.apply(plan, confirm=lambda _prompt: True)
        mocks["download"].assert_not_called()
        mocks["install"].assert_not_called()

    def test_apply_aborts_when_downloaded_deb_identity_differs(self):
        mocks = self._patch_execution()
        mocks["download"].return_value = (
            self.archive, SimpleNamespace(name="other-package", version="2.0-1", architecture="amd64"),
        )
        with self.assertRaisesRegex(BridgeError, "Downloaded DEB identity changed"):
            self.executor.apply(self.plan, confirm=lambda _prompt: True)
        mocks["build"].assert_not_called()
        mocks["install"].assert_not_called()

    def test_apply_rejects_artifact_with_wrong_debian_digest_before_confirmation(self):
        mocks = self._patch_execution()
        self.artifact.debian_sha256 = "c" * 64
        with self.assertRaisesRegex(BridgeError, "provenance does not match"):
            self.executor.apply(self.plan, confirm=lambda _prompt: self.fail("must not prompt"))
        mocks["install"].assert_not_called()

    def test_apply_rejects_artifact_with_wrong_pacman_version_mapping(self):
        mocks = self._patch_execution()
        mocks["query_identity"].return_value = ("demo-app", "9.9-9")
        with self.assertRaisesRegex(BridgeError, "version mapping"):
            self.executor.apply(self.plan, confirm=lambda _prompt: self.fail("must not prompt"))
        mocks["install"].assert_not_called()

    def test_apply_requires_confirmation_then_installs_one_transaction_with_provenance(self):
        mocks = self._patch_execution()
        confirmation = []

        def confirm(prompt):
            confirmation.append(prompt)
            return True

        self.assertEqual(self.executor.apply(self.plan, confirm=confirm), 0)
        self.assertEqual(len(confirmation), 1)
        self.assertIn("UPGRADE", confirmation[0])
        mocks["build"].assert_called_once()
        self.assertEqual(mocks["preflight"].call_count, 2)
        args, kwargs = mocks["install"].call_args
        self.assertEqual(args[0], (self.pacman_artifact,))
        self.assertTrue(kwargs["assume_yes"])
        self.assertEqual(kwargs["provenance"], [self.artifact.provenance()])
        self.assertEqual(kwargs["transaction_action"], "upgrade")
        self.assertEqual(kwargs["expected_before"], {"demo-app": "1.0+deb1-1"})
        self.assertEqual(kwargs["transaction_metadata"]["rollback_packages"]["demo-app"]["version"], "1.0+deb1-1")

    def test_apply_yes_skips_interactive_confirmation(self):
        mocks = self._patch_execution()
        def should_not_prompt(_prompt):
            self.fail("confirmation callback must not run with --yes")
        self.assertEqual(self.executor.apply(self.plan, assume_yes=True, confirm=should_not_prompt), 0)
        mocks["install"].assert_called_once()

    def test_apply_rechecks_live_pacman_database_after_confirmation(self):
        mocks = self._patch_execution(live_installed={"demo-app": "1.5+deb1-1"})
        with self.assertRaisesRegex(BridgeError, "database changed"):
            self.executor.apply(self.plan, confirm=lambda _prompt: True)
        mocks["install"].assert_not_called()

    def test_apply_refuses_to_run_as_root(self):
        with patch("apt_pacman_bridge.upgrade.os.geteuid", return_value=0), \
             patch("apt_pacman_bridge.upgrade._download_candidate_package") as download:
            with self.assertRaisesRegex(BridgeError, "normal user"):
                self.executor.apply(self.plan, assume_yes=True)
        download.assert_not_called()

    def test_apply_validates_staged_root_exact_candidate_and_repository(self):
        wrong_candidate = RepositoryPackage(self.repo, {
            **self.candidate.record, "Version": "2.1-1", "SHA256": "c" * 64,
        })
        closure = DependencyClosure(
            roots=("demo-app",), packages=(wrong_candidate,), edges=(), repositories=("vendor",),
        )
        plan = UpgradePlan((self.item,), closure, (), ("vendor",))
        mocks = self._patch_execution()
        with self.assertRaisesRegex(BridgeError, "changed candidate identity"):
            self.executor.apply(plan, assume_yes=True)
        mocks["download"].assert_not_called()


if __name__ == "__main__":
    unittest.main()

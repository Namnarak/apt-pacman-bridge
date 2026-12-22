# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from apt_pacman_bridge.dependencies import PacmanDatabase
from apt_pacman_bridge.errors import BridgeError
from apt_pacman_bridge.preferences import AptPreferences, PinRule
from apt_pacman_bridge.repository import RepositoryConfig
from apt_pacman_bridge.upgrade import AptUpgradePlanner, plan_upgrades


class AptUpgradePlannerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.key = root / "repo.asc"
        self.key.write_text("fixture key")
        self.vendor = RepositoryConfig(
            "vendor", "https://packages.example/", "stable", ("main",),
            self.key, "A" * 40, ("amd64",), True,
        )
        self.testing = RepositoryConfig(
            "testing", "https://testing.example/", "testing", ("main",),
            self.key, "B" * 40, ("amd64",), True,
        )
        self.records = []

    def record(self, name, version, *, depends="", conflicts="", breaks="", arch="amd64", repo=None):
        data = {
            "Package": name,
            "Version": version,
            "Architecture": arch,
            "Filename": f"pool/main/{name[0]}/{name}.deb",
            "SHA256": hashlib.sha256(f"{name}:{version}".encode()).hexdigest(),
            "Size": "100",
        }
        if depends:
            data["Depends"] = depends
        if conflicts:
            data["Conflicts"] = conflicts
        if breaks:
            data["Breaks"] = breaks
        if repo:
            data["_repo"] = repo
        return data

    def managed(self, pacman_name, debian_name, debian_version, pacman_version=None, *, source="apt-repository"):
        return {
            pacman_name: {
                "pacman_name": pacman_name,
                "debian_name": debian_name,
                "debian_version": debian_version,
                "installed_version": pacman_version or debian_version.replace("-", "+deb") + "-1",
                "source_type": source,
                "repository": "vendor",
                "repository_uri": "https://packages.example/",
            }
        }

    def planner(self, records, managed, installed, *, preferences=None, repositories=None, selected_repo=None):
        repos = repositories or [self.vendor]
        def get_records(repo):
            return [item for item in records if item.get("_repo", repo.name) == repo.name]
        database = PacmanDatabase(installed=installed, sync_candidates={}, owners={})
        with patch("apt_pacman_bridge.closure.package_records", side_effect=get_records), \
             patch("apt_pacman_bridge.closure.native_architecture", return_value="amd64"):
            return AptUpgradePlanner(
                repositories=repos,
                database=database,
                managed_packages=managed,
                preferences=preferences or AptPreferences(),
                repository_name=selected_repo,
            ).plan()

    def test_newer_candidate_is_reported_with_version_and_origin(self):
        managed = self.managed("demo-app", "demo-app", "1.0-1")
        installed = {"demo-app": managed["demo-app"]["installed_version"]}
        plan = self.planner([self.record("demo-app", "2.0-1")], managed, installed)
        self.assertEqual(len(plan.upgrades), 1)
        item = plan.upgrades[0]
        self.assertEqual(item.installed_debian_version, "1.0-1")
        self.assertEqual(item.candidate_version, "2.0-1")
        self.assertEqual(item.repository_name, "vendor")
        self.assertTrue(plan.can_proceed)

    def test_dependency_impact_includes_new_transitive_apt_packages(self):
        managed = self.managed("demo-app", "demo-app", "1.0-1")
        installed = {"demo-app": managed["demo-app"]["installed_version"]}
        records = [
            self.record("demo-app", "2.0-1", depends="lib-runtime (>= 2.0-1)"),
            self.record("lib-runtime", "2.1-1", depends="lib-core"),
            self.record("lib-core", "1.0-1"),
        ]
        plan = self.planner(records, managed, installed)
        self.assertEqual([item.name for item in plan.dependencies], ["lib-runtime", "lib-core"])
        self.assertEqual(dict(plan.closure.edges)["demo-app"], ("lib-runtime",))
        self.assertGreater(plan.closure.total_download_bytes, 0)

    def test_dependency_already_available_from_pacman_is_not_added(self):
        managed = self.managed("demo-app", "demo-app", "1.0-1")
        installed = {
            "demo-app": managed["demo-app"]["installed_version"],
            "pacman-runtime": "3.0-1",
        }
        with patch("apt_pacman_bridge.closure.load_package_map", return_value={"lib-runtime": "pacman-runtime"}):
            plan = self.planner([
                self.record("demo-app", "2.0-1", depends="lib-runtime"),
            ], managed, installed)
        self.assertEqual(plan.dependencies, ())
        self.assertIn("pacman:pacman-runtime", dict(plan.closure.edges)["demo-app"])

    def test_package_filter_still_protects_unselected_drifted_dependencies(self):
        app = self.managed("demo-app", "demo-app", "1.0-1")
        runtime = self.managed("lib-runtime", "lib-runtime", "1.0-1")
        managed = {**app, **runtime}
        installed = {
            "demo-app": app["demo-app"]["installed_version"],
            "lib-runtime": "9.0-9",  # differs from the Lifecycle Registry
        }
        # Only demo-app appears in the output filter; lib-runtime must remain
        # protected while resolving demo-app's transitive requirements.
        planner = AptUpgradePlanner(
            repositories=[self.vendor],
            database=PacmanDatabase(installed=installed, sync_candidates={}, owners={}),
            managed_packages=managed,
            preferences=AptPreferences(),
        )
        with patch("apt_pacman_bridge.closure.package_records", return_value=[
            self.record("demo-app", "2.0-1", depends="lib-runtime (>= 10.0-1)"),
            self.record("lib-runtime", "10.0-1"),
        ]), patch("apt_pacman_bridge.closure.native_architecture", return_value="amd64"):
            plan = planner.plan(["demo-app"])
        self.assertEqual([item.debian_name for item in plan.items], ["demo-app"])
        self.assertTrue(plan.blockers)
        self.assertIn("blocked by upgrade policy", " ".join(plan.blockers))

    def test_equal_version_is_reported_current(self):
        managed = self.managed("demo-app", "demo-app", "2.0-1")
        plan = self.planner([self.record("demo-app", "2.0-1")], managed,
                            {"demo-app": managed["demo-app"]["installed_version"]})
        self.assertEqual(plan.items[0].status, "current")
        self.assertEqual(plan.upgrades, ())
        self.assertIsNone(plan.closure)

    def test_missing_candidate_is_reported_unavailable(self):
        managed = self.managed("demo-app", "demo-app", "1.0-1")
        plan = self.planner([], managed, {"demo-app": managed["demo-app"]["installed_version"]})
        self.assertEqual(plan.items[0].status, "unavailable")

    def test_negative_pin_excludes_all_upgrade_candidates(self):
        managed = self.managed("demo-app", "demo-app", "1.0-1")
        prefs = AptPreferences(pins=(PinRule(package="demo-app", priority=-1),))
        plan = self.planner([self.record("demo-app", "2.0-1")], managed,
                            {"demo-app": managed["demo-app"]["installed_version"]}, preferences=prefs)
        self.assertEqual(plan.items[0].status, "pinned")
        self.assertEqual(plan.upgrades, ())

    def test_held_package_is_not_added_to_upgrade_closure(self):
        managed = self.managed("demo-app", "demo-app", "1.0-1")
        prefs = AptPreferences(held_packages=("demo-app",))
        plan = self.planner([self.record("demo-app", "2.0-1")], managed,
                            {"demo-app": managed["demo-app"]["installed_version"]}, preferences=prefs)
        self.assertEqual(plan.items[0].status, "held")
        self.assertEqual(plan.upgrades, ())

    def test_pin_preference_that_selects_older_version_is_blocked(self):
        managed = self.managed("demo-app", "demo-app", "2.0-1")
        prefs = AptPreferences(pins=(PinRule(package="demo-app", repository="vendor", version="1.*", priority=990),))
        plan = self.planner([
            self.record("demo-app", "1.5-1"),
            self.record("demo-app", "3.0-1"),
        ], managed, {"demo-app": managed["demo-app"]["installed_version"]}, preferences=prefs)
        self.assertEqual(plan.items[0].status, "downgrade-blocked")
        self.assertEqual(plan.downgrades[0].candidate_version, "1.5-1")
        self.assertFalse(plan.can_proceed)

    def test_held_transitive_dependency_blocks_the_whole_upgrade_closure(self):
        app = self.managed("demo-app", "demo-app", "1.0-1")
        runtime = self.managed("lib-runtime", "lib-runtime", "1.0-1")
        managed = {**app, **runtime}
        installed = {name: entry["installed_version"] for name, entry in managed.items()}
        prefs = AptPreferences(held_packages=("lib-runtime",))
        plan = self.planner([
            self.record("demo-app", "2.0-1", depends="lib-runtime (>= 2.0-1)"),
            self.record("lib-runtime", "2.0-1"),
        ], managed, installed, preferences=prefs)
        self.assertEqual({item.debian_name for item in plan.upgrades}, {"demo-app"})
        self.assertEqual(next(item for item in plan.items if item.debian_name == "lib-runtime").status, "held")
        self.assertTrue(plan.blockers)
        self.assertIn("blocked by upgrade policy", " ".join(plan.blockers))

    def test_drifted_transitive_dependency_is_not_silently_replaced(self):
        app = self.managed("demo-app", "demo-app", "1.0-1")
        runtime = self.managed("lib-runtime", "lib-runtime", "1.0-1")
        managed = {**app, **runtime}
        installed = {
            "demo-app": app["demo-app"]["installed_version"],
            "lib-runtime": "9.0-9",
        }
        plan = self.planner([
            self.record("demo-app", "2.0-1", depends="lib-runtime (>= 2.0-1)"),
            self.record("lib-runtime", "2.0-1"),
        ], managed, installed)
        self.assertTrue(plan.blockers)
        self.assertIn("blocked by upgrade policy", " ".join(plan.blockers))

    def test_pacman_version_drift_blocks_upgrade(self):
        managed = self.managed("demo-app", "demo-app", "1.0-1", pacman_version="9.9-9")
        plan = self.planner([self.record("demo-app", "2.0-1")], managed,
                            {"demo-app": "1.0+deb1-1"})
        self.assertEqual(plan.items[0].status, "drifted")
        self.assertEqual(plan.upgrades, ())

    def test_absent_pacman_package_is_not_reinstalled_as_an_upgrade(self):
        managed = self.managed("demo-app", "demo-app", "1.0-1")
        plan = self.planner([self.record("demo-app", "2.0-1")], managed, {})
        self.assertEqual(plan.items[0].status, "absent")
        self.assertEqual(plan.upgrades, ())

    def test_unknown_debian_baseline_is_not_compared(self):
        managed = self.managed("demo-app", "demo-app", "1.0-1")
        managed["demo-app"]["debian_version"] = None
        plan = self.planner([self.record("demo-app", "2.0-1")], managed,
                            {"demo-app": managed["demo-app"]["installed_version"]})
        self.assertEqual(plan.items[0].status, "unknown-version")

    def test_native_pacman_and_non_debian_managed_packages_are_not_guessed(self):
        managed = {
            "native-tool": {"pacman_name": "native-tool", "source_type": "local-pacman-package"},
            "unknown": {"pacman_name": "unknown", "source_type": "apt-repository"},
        }
        plan = self.planner([self.record("native-tool", "9.0-1")], managed,
                            {"native-tool": "1.0-1", "unknown": "1.0-1"})
        self.assertEqual(plan.items, ())

    def test_local_deb_identity_can_be_checked_against_configured_sources(self):
        managed = self.managed("demo-app", "demo-app", "1.0-1", source="local-deb")
        plan = self.planner([self.record("demo-app", "2.0-1")], managed,
                            {"demo-app": managed["demo-app"]["installed_version"]})
        self.assertEqual(plan.items[0].status, "upgrade")

    def test_invalid_signed_candidate_is_not_selected(self):
        managed = self.managed("demo-app", "demo-app", "1.0-1")
        bad = self.record("demo-app", "2.0-1")
        bad["SHA256"] = "not-a-digest"
        plan = self.planner([bad], managed,
                            {"demo-app": managed["demo-app"]["installed_version"]})
        self.assertEqual(plan.items[0].status, "invalid-candidate")

    def test_selected_roots_are_checked_against_each_other_for_conflicts(self):
        managed = {
            **self.managed("app-a", "app-a", "1.0-1"),
            **self.managed("app-b", "app-b", "1.0-1"),
        }
        installed = {name: entry["installed_version"] for name, entry in managed.items()}
        records = [
            self.record("app-a", "2.0-1", conflicts="app-b (>= 2.0-1)"),
            self.record("app-b", "2.0-1"),
        ]
        plan = self.planner(records, managed, installed)
        self.assertTrue(plan.blockers)
        self.assertIn("conflicts", " ".join(plan.blockers))

    def test_replacement_ignores_old_installed_version_when_new_candidate_is_compatible(self):
        managed = {
            **self.managed("app-a", "app-a", "1.0-1"),
            **self.managed("app-b", "app-b", "1.0-1"),
        }
        installed = {name: entry["installed_version"] for name, entry in managed.items()}
        records = [
            self.record("app-a", "2.0-1", conflicts="app-b (>= 2.0-1)"),
            self.record("app-b", "1.5-1"),
        ]
        plan = self.planner(records, managed, installed)
        # app-b is also upgraded; the old installed version must not block the
        # transaction when the selected replacement version is outside the range.
        self.assertEqual(plan.blockers, ())
        self.assertEqual({item.debian_name for item in plan.upgrades}, {"app-a", "app-b"})

    def test_explicit_filter_rejects_unmanaged_package(self):
        planner = AptUpgradePlanner(
            repositories=[self.vendor],
            database=PacmanDatabase(installed={}, sync_candidates={}, owners={}),
            managed_packages={},
            preferences=AptPreferences(),
        )
        with patch("apt_pacman_bridge.closure.package_records", return_value=[]), \
             patch("apt_pacman_bridge.closure.native_architecture", return_value="amd64"):
            with self.assertRaisesRegex(BridgeError, "No bridge-managed Debian identity"):
                planner.plan(["not-managed"])

    def test_empty_or_invalid_package_filters_are_rejected(self):
        planner = AptUpgradePlanner(
            repositories=[self.vendor],
            database=PacmanDatabase(installed={}, sync_candidates={}, owners={}),
            managed_packages={}, preferences=AptPreferences(),
        )
        with patch("apt_pacman_bridge.closure.package_records", return_value=[]), \
             patch("apt_pacman_bridge.closure.native_architecture", return_value="amd64"):
            with self.assertRaises(BridgeError):
                planner.plan([])
            with self.assertRaises(BridgeError):
                planner.plan(["../unsafe"])

    def test_repository_scope_only_uses_selected_repository(self):
        other = self.record("demo-app", "9.0-1", repo="testing")
        managed = self.managed("demo-app", "demo-app", "1.0-1")
        plan = self.planner(
            [self.record("demo-app", "2.0-1", repo="vendor"), other],
            managed,
            {"demo-app": managed["demo-app"]["installed_version"]},
            repositories=[self.vendor, self.testing], selected_repo="vendor",
        )
        self.assertEqual(plan.items[0].candidate_version, "2.0-1")
        self.assertEqual(plan.items[0].repository_name, "vendor")

    def test_duplicate_debian_identity_tracked_by_two_pacman_packages_is_blocked(self):
        first = self.managed("demo-app", "demo-app", "1.0-1")
        second = self.managed("demo-app-alt", "demo-app", "1.0-1")
        managed = {**first, **second}
        installed = {name: entry["installed_version"] for name, entry in managed.items()}
        plan = self.planner([self.record("demo-app", "2.0-1")], managed, installed)
        self.assertEqual({item.status for item in plan.items}, {"identity-conflict"})
        self.assertEqual(plan.upgrades, ())
        self.assertIsNone(plan.closure)

    def test_duplicate_and_string_package_filters_are_rejected(self):
        planner = AptUpgradePlanner(
            repositories=[self.vendor],
            database=PacmanDatabase(installed={}, sync_candidates={}, owners={}),
            managed_packages={}, preferences=AptPreferences(),
        )
        with patch("apt_pacman_bridge.closure.package_records", return_value=[]), \
             patch("apt_pacman_bridge.closure.native_architecture", return_value="amd64"):
            with self.assertRaisesRegex(BridgeError, "duplicate"):
                planner.plan(["demo-app", "demo-app"])
            with self.assertRaisesRegex(BridgeError, "sequence"):
                planner.plan("demo-app")

    def test_no_enabled_repository_is_an_error(self):
        disabled = RepositoryConfig(
            "vendor", "https://packages.example/", "stable", ("main",),
            self.key, "A" * 40, ("amd64",), False,
        )
        with self.assertRaisesRegex(BridgeError, "No enabled"):
            AptUpgradePlanner(
                repositories=[disabled],
                database=PacmanDatabase(installed={}, sync_candidates={}, owners={}),
                managed_packages={}, preferences=AptPreferences(),
            )


if __name__ == "__main__":
    unittest.main()

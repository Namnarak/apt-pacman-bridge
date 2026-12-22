# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
import unittest
from pathlib import Path
from unittest.mock import patch

from apt_pacman_bridge.closure import (
    DependencyClosureResolver,
    _MAX_CLOSURE_PACKAGES,
    resolve_repository_closure,
)
from apt_pacman_bridge.dependencies import PacmanDatabase
from apt_pacman_bridge.errors import BridgeError
from apt_pacman_bridge.repository import RepositoryConfig
from apt_pacman_bridge.preferences import AptPreferences, PinRule


class DependencyClosureTests(unittest.TestCase):
    def setUp(self):
        self.root = RepositoryConfig(
            "vendor", "https://packages.example/", "stable", ("main",),
            Path("/tmp/vendor.asc"), "A" * 40, ("amd64",), True,
        )
        self.other = RepositoryConfig(
            "vendor-extra", "https://extra.example/", "stable", ("main",),
            Path("/tmp/extra.asc"), "B" * 40, ("amd64",), True,
        )

    def record(self, name, version="1.0-1", *, arch="amd64", depends="", pre_depends="",
               conflicts="", breaks="", provides="", filename=None, size=100, digest=None):
        import hashlib
        record = {
            "Package": name,
            "Version": version,
            "Architecture": arch,
            "Filename": filename or f"pool/main/{name[0]}/{name}.deb",
            "Size": str(size),
            "SHA256": digest or hashlib.sha256(f"{name}:{version}".encode()).hexdigest(),
        }
        for field, value in (
            ("Depends", depends), ("Pre-Depends", pre_depends),
            ("Conflicts", conflicts), ("Breaks", breaks), ("Provides", provides),
        ):
            if value:
                record[field] = value
        return record

    def resolver(self, records, *, installed=None, sync=None, repositories=None,
                 package_map=None, version_compatible=None, preferences=None):
        repos = repositories or [self.root]
        by_repo = {repo.name: records.get(repo.name, []) for repo in repos}
        sync_values = {record["Package"]: None for package_records in records.values() for record in package_records}
        sync_values.update(sync or {})
        with patch("apt_pacman_bridge.closure.package_records", side_effect=lambda repo: by_repo[repo.name]), \
             patch("apt_pacman_bridge.closure.native_architecture", return_value="amd64"):
            return DependencyClosureResolver(
                repos,
                database=PacmanDatabase(installed=installed or {}, sync_candidates=sync_values, owners={}),
                package_map=package_map if package_map is not None else {},
                version_compatible=version_compatible if version_compatible is not None else set(),
                preferences=preferences or AptPreferences(),
            )

    def test_resolves_transitive_dependency_chain(self):
        resolver = self.resolver({"vendor": [
            self.record("demo-app", depends="lib-alpha (>= 1.0-1)"),
            self.record("lib-alpha", "2.0-1", depends="lib-beta"),
            self.record("lib-beta", "3.0-1"),
        ]})
        closure = resolver.resolve(["demo-app"])
        self.assertEqual([item.name for item in closure.packages], ["demo-app", "lib-alpha", "lib-beta"])
        self.assertEqual(dict(closure.edges)["demo-app"], ("lib-alpha",))
        self.assertEqual(dict(closure.edges)["lib-alpha"], ("lib-beta",))
        self.assertEqual(closure.total_download_bytes, 300)

    def test_already_installed_dependency_is_not_added_to_apt_closure(self):
        resolver = self.resolver({"vendor": [
            self.record("demo-app", depends="lib-ready (>= 1.0-1)"),
            self.record("lib-ready", "2.0-1"),
        ]}, installed={"lib-ready": "1.5-1"})
        closure = resolver.resolve(["demo-app"])
        self.assertEqual([item.name for item in closure.packages], ["demo-app"])
        self.assertEqual(dict(closure.edges)["demo-app"], ("pacman:lib-ready",))

    def test_sync_repository_dependency_is_delegated_to_pacman(self):
        resolver = self.resolver({"vendor": [self.record("demo-app", depends="lib-sync (>= 2.0)")]},
                                 sync={"lib-sync": "2.1-1"})
        closure = resolver.resolve(["demo-app"])
        self.assertEqual([item.name for item in closure.packages], ["demo-app"])
        self.assertEqual(dict(closure.edges)["demo-app"], ("pacman:lib-sync",))

    def test_version_constraint_selects_highest_satisfying_apt_candidate(self):
        resolver = self.resolver({"vendor": [
            self.record("demo-app", depends="lib-foo (>= 2.0-1)"),
            self.record("lib-foo", "1.9-1"),
            self.record("lib-foo", "2.1-1"),
            self.record("lib-foo", "2.0-1"),
        ]})
        closure = resolver.resolve(["demo-app"])
        self.assertEqual([(item.name, item.version) for item in closure.packages], [
            ("demo-app", "1.0-1"), ("lib-foo", "2.1-1"),
        ])

    def test_root_candidate_backtracks_to_older_version_when_newest_closure_fails(self):
        resolver = self.resolver({"vendor": [
            self.record("demo-app", "2.0-1", depends="missing-runtime"),
            self.record("demo-app", "1.0-1"),
        ]})
        closure = resolver.resolve(["demo-app"])
        self.assertEqual([(item.name, item.version) for item in closure.packages], [("demo-app", "1.0-1")])

    def test_root_candidate_backtracking_is_disabled_for_exact_version_pin(self):
        resolver = self.resolver({"vendor": [
            self.record("demo-app", "2.0-1", depends="missing-runtime"),
            self.record("demo-app", "1.0-1"),
        ]})
        with self.assertRaises(BridgeError):
            resolver.resolve(["demo-app"], {"demo-app": "2.0-1"})

    def test_multiple_root_versions_backtrack_to_a_compatible_shared_package_version(self):
        resolver = self.resolver({"vendor": [
            self.record("demo-app", "1.0-1", depends="shared-lib (<< 2.0-1)"),
            self.record("demo-theme", "1.0-1", depends="shared-lib"),
            self.record("shared-lib", "2.1-1"),
            self.record("shared-lib", "1.9-1"),
        ]})
        closure = resolver.resolve(["demo-app", "demo-theme"])
        shared = next(item for item in closure.packages if item.name == "shared-lib")
        self.assertEqual(shared.version, "1.9-1")

    def test_newest_candidate_with_unresolvable_dependencies_falls_back_to_older(self):
        resolver = self.resolver({"vendor": [
            self.record("demo-app", depends="lib-foo (>= 1.0-1)"),
            self.record("lib-foo", "2.0-1", depends="missing-v2-only"),
            self.record("lib-foo", "1.0-1"),
        ]})
        closure = resolver.resolve(["demo-app"])
        self.assertEqual(closure.packages[-1].version, "1.0-1")

    def test_or_alternative_uses_later_apt_candidate_when_first_is_missing(self):
        resolver = self.resolver({"vendor": [
            self.record("demo-app", depends="missing-option | lib-fallback"),
            self.record("lib-fallback"),
        ]})
        closure = resolver.resolve(["demo-app"])
        self.assertEqual([item.name for item in closure.packages], ["demo-app", "lib-fallback"])

    def test_or_alternative_prefers_installed_pacman_provider(self):
        resolver = self.resolver({"vendor": [
            self.record("demo-app", depends="apt-choice | pacman-choice"),
            self.record("apt-choice"),
        ]}, installed={"pacman-choice": "4.0-1"})
        closure = resolver.resolve(["demo-app"])
        self.assertEqual([item.name for item in closure.packages], ["demo-app"])
        self.assertEqual(dict(closure.edges)["demo-app"], ("pacman:pacman-choice",))

    def test_circular_dependencies_terminate_and_keep_both_packages(self):
        resolver = self.resolver({"vendor": [
            self.record("demo-app", depends="lib-cycle"),
            self.record("lib-cycle", depends="demo-app"),
        ]})
        closure = resolver.resolve(["demo-app"])
        self.assertEqual({item.name for item in closure.packages}, {"demo-app", "lib-cycle"})

    def test_multiple_roots_are_resolved_as_one_closure(self):
        resolver = self.resolver({"vendor": [
            self.record("demo-app", depends="shared-lib"),
            self.record("demo-theme", depends="shared-lib"),
            self.record("shared-lib"),
        ]})
        closure = resolver.resolve(["demo-app", "demo-theme"])
        self.assertEqual([item.name for item in closure.packages], ["demo-app", "demo-theme", "shared-lib"])

    def test_pre_depends_are_resolved_recursively(self):
        resolver = self.resolver({"vendor": [
            self.record("demo-app", pre_depends="bootstrap-lib"),
            self.record("bootstrap-lib", depends="runtime-lib"),
            self.record("runtime-lib"),
        ]})
        closure = resolver.resolve(["demo-app"])
        self.assertEqual({item.name for item in closure.packages}, {"demo-app", "bootstrap-lib", "runtime-lib"})

    def test_versioned_alias_needs_compatibility_opt_in_before_using_pacman(self):
        records = {"vendor": [
            self.record("demo-app", depends="libgtk-3-0 (>= 3.22)"),
        ]}
        with self.assertRaises(BridgeError):
            self.resolver(records, sync={"gtk3": "3.24-1"},
                          package_map={"libgtk-3-0": "gtk3"}).resolve(["demo-app"])

    def test_version_compatible_alias_can_use_installed_pacman_package(self):
        resolver = self.resolver({"vendor": [self.record("demo-app", depends="libgtk-3-0 (>= 3.22)")]},
                                 installed={"gtk3": "3.24-1"},
                                 package_map={"libgtk-3-0": "gtk3"},
                                 version_compatible={"libgtk-3-0"})
        closure = resolver.resolve(["demo-app"])
        self.assertEqual([item.name for item in closure.packages], ["demo-app"])
        self.assertEqual(dict(closure.edges)["demo-app"], ("pacman:gtk3",))

    def test_versioned_alias_falls_back_to_debian_archive_when_mapping_is_unverified(self):
        resolver = self.resolver({"vendor": [
            self.record("demo-app", depends="libgtk-3-0 (>= 3.22)"),
            self.record("libgtk-3-0", "3.24-1"),
        ]}, sync={"gtk3": "3.24-1"}, package_map={"libgtk-3-0": "gtk3"})
        closure = resolver.resolve(["demo-app"])
        self.assertEqual([item.name for item in closure.packages], ["demo-app", "libgtk-3-0"])

    def test_dependency_architecture_all_is_accepted(self):
        resolver = self.resolver({"vendor": [
            self.record("demo-app", depends="data-common"),
            self.record("data-common", arch="all"),
        ]})
        closure = resolver.resolve(["demo-app"])
        self.assertEqual(closure.packages[-1].architecture, "all")

    def test_wrong_architecture_candidates_are_ignored(self):
        resolver = self.resolver({"vendor": [
            self.record("demo-app", depends="lib-foo"),
            self.record("lib-foo", arch="arm64"),
        ]})
        with self.assertRaises(BridgeError):
            resolver.resolve(["demo-app"])

    def test_root_package_exact_version_pin_is_respected(self):
        resolver = self.resolver({"vendor": [
            self.record("demo-app", "2.0-1"),
            self.record("demo-app", "1.0-1"),
        ]})
        closure = resolver.resolve(["demo-app"], {"demo-app": "1.0-1"})
        self.assertEqual(closure.packages[0].version, "1.0-1")

    def test_unknown_root_returns_none_for_provider_fallback(self):
        resolver = self.resolver({"vendor": [self.record("known-app")]})
        self.assertIsNone(resolver.resolve(["unknown-app"]))

    def test_missing_transitive_dependency_reports_dependency_chain(self):
        resolver = self.resolver({"vendor": [
            self.record("demo-app", depends="lib-alpha"),
            self.record("lib-alpha", depends="missing-runtime"),
        ]})
        with self.assertRaisesRegex(BridgeError, "demo-app.*lib-alpha"):
            resolver.resolve(["demo-app"])

    def test_staged_package_cannot_be_bypassed_by_installed_version_that_will_be_replaced(self):
        resolver = self.resolver({"vendor": [
            self.record("demo-app", depends="lib-runtime (>= 2.0-1)"),
            self.record("lib-runtime", "1.0-1"),
        ]}, installed={"lib-runtime": "3.0-1"})
        with self.assertRaisesRegex(BridgeError, "staged lib-runtime 1.0-1"):
            resolver.resolve(["demo-app", "lib-runtime"])

    def test_conflicting_required_versions_of_same_deb_fail(self):
        resolver = self.resolver({"vendor": [
            self.record("demo-app", depends="lib-shared (>= 2.0-1)"),
            self.record("demo-theme", depends="lib-shared (<< 2.0-1)"),
            self.record("lib-shared", "2.1-1"),
            self.record("lib-shared", "1.9-1"),
        ]})
        with self.assertRaises(BridgeError):
            resolver.resolve(["demo-app", "demo-theme"])

    def test_duplicate_roots_rejected(self):
        resolver = self.resolver({"vendor": [self.record("demo-app")]})
        with self.assertRaises(BridgeError):
            resolver.resolve(["demo-app", "demo-app"])

    def test_invalid_signed_package_record_rejected_before_download(self):
        resolver = self.resolver({"vendor": [
            self.record("demo-app", digest="not-a-sha256"),
        ]})
        with self.assertRaises(BridgeError):
            resolver.resolve(["demo-app"])

    def test_excessive_package_size_rejected(self):
        resolver = self.resolver({"vendor": [self.record("demo-app", size=2 * 1024**3 + 1)]})
        with self.assertRaises(BridgeError):
            resolver.resolve(["demo-app"])

    def test_more_than_64_packages_rejected(self):
        records = [self.record(f"pkg-{i:02d}", depends=f"dep-{i:02d}") for i in range(33)]
        records += [self.record(f"dep-{i:02d}") for i in range(33)]
        resolver = self.resolver({"vendor": records})
        with self.assertRaises(BridgeError):
            resolver.resolve([f"pkg-{i:02d}" for i in range(33)])

    def test_total_closure_download_size_is_bounded(self):
        records = [self.record("demo-app", depends="dep-a, dep-b, dep-c, dep-d, dep-e", size=100)]
        records.extend(self.record(name, size=1_900_000_000) for name in ("dep-a", "dep-b", "dep-c", "dep-d", "dep-e"))
        resolver = self.resolver({"vendor": records})
        with self.assertRaisesRegex(BridgeError, "download size"):
            resolver.resolve(["demo-app"])

    def test_unsafe_filename_is_rejected_during_catalog_selection(self):
        resolver = self.resolver({"vendor": [self.record("demo-app", filename="../evil.deb")]})
        with self.assertRaises(BridgeError):
            resolver.resolve(["demo-app"])

    def test_root_names_and_version_constraints_are_validated(self):
        resolver = self.resolver({"vendor": [self.record("demo-app")]})
        with self.assertRaises(BridgeError):
            resolver.resolve(["../escape"])
        with self.assertRaises(BridgeError):
            resolver.resolve(["demo-app"], {"not-a-root": "1.0-1"})

    def test_no_configured_enabled_repositories_returns_none_for_provider_fallback(self):
        with patch("apt_pacman_bridge.closure.list_repositories", return_value=[]):
            self.assertIsNone(resolve_repository_closure(["demo-app"]))

    def test_disabled_repository_is_not_used_without_explicit_scope(self):
        disabled = RepositoryConfig(
            "disabled", "https://disabled.example/", "stable", ("main",),
            Path("/tmp/disabled.asc"), "C" * 40, ("amd64",), False,
        )
        with patch("apt_pacman_bridge.closure.list_repositories", return_value=[disabled]):
            self.assertIsNone(resolve_repository_closure(["demo-app"]))

    def test_explicit_disabled_repository_is_an_error(self):
        disabled = RepositoryConfig(
            "disabled", "https://disabled.example/", "stable", ("main",),
            Path("/tmp/disabled.asc"), "C" * 40, ("amd64",), False,
        )
        with patch("apt_pacman_bridge.closure.get_repository", return_value=disabled):
            with self.assertRaisesRegex(BridgeError, "is disabled"):
                resolve_repository_closure(["demo-app"], repository_name="disabled")

    def test_apt_pin_priority_beats_newer_debian_version(self):
        trusted = RepositoryConfig(
            "trusted", "https://trusted.example/", "stable", ("main",),
            Path("/tmp/trusted.asc"), "D" * 40, ("amd64",), True,
        )
        testing = RepositoryConfig(
            "testing", "https://testing.example/", "testing", ("main",),
            Path("/tmp/testing.asc"), "E" * 40, ("amd64",), True,
        )
        preferences = AptPreferences(pins=(PinRule(package="demo-app", repository="trusted", priority=990),))
        resolver = self.resolver({
            "trusted": [self.record("demo-app", "1.0-1")],
            "testing": [self.record("demo-app", "9.0-1")],
        }, repositories=[trusted, testing], preferences=preferences)
        closure = resolver.resolve(["demo-app"])
        self.assertEqual(closure.packages[0].repository.name, "trusted")
        self.assertEqual(closure.packages[0].version, "1.0-1")

    def test_negative_pin_excludes_repository_candidate_and_falls_back(self):
        trusted = RepositoryConfig(
            "trusted", "https://trusted.example/", "stable", ("main",),
            Path("/tmp/trusted.asc"), "D" * 40, ("amd64",), True,
        )
        blocked = RepositoryConfig(
            "blocked", "https://blocked.example/", "stable", ("main",),
            Path("/tmp/blocked.asc"), "E" * 40, ("amd64",), True,
        )
        preferences = AptPreferences(pins=(PinRule(package="demo-app", repository="blocked", priority=-1),))
        resolver = self.resolver({
            "trusted": [self.record("demo-app", "1.0-1")],
            "blocked": [self.record("demo-app", "9.0-1")],
        }, repositories=[blocked, trusted], preferences=preferences)
        closure = resolver.resolve(["demo-app"])
        self.assertEqual(closure.packages[0].repository.name, "trusted")

    def test_all_negative_pins_make_root_unavailable(self):
        preferences = AptPreferences(pins=(PinRule(package="demo-app", priority=-10),))
        resolver = self.resolver({"vendor": [self.record("demo-app")]}, preferences=preferences)
        self.assertIsNone(resolver.resolve(["demo-app"]))

    def test_virtual_dependency_resolves_unversioned_provides(self):
        resolver = self.resolver({"vendor": [
            self.record("demo-app", depends="mail-transport-agent"),
            self.record("exim-lite", provides="mail-transport-agent"),
        ]})
        closure = resolver.resolve(["demo-app"])
        self.assertEqual([item.name for item in closure.packages], ["demo-app", "exim-lite"])
        self.assertEqual(dict(closure.edges)["demo-app"], ("exim-lite",))

    def test_versioned_virtual_provides_satisfies_matching_version_constraint(self):
        resolver = self.resolver({"vendor": [
            self.record("demo-app", depends="virtual-runtime (>= 2.0-1)"),
            self.record("runtime-impl", "1.5-1", provides="virtual-runtime (= 2.1-1)"),
        ]})
        closure = resolver.resolve(["demo-app"])
        self.assertEqual(closure.packages[-1].name, "runtime-impl")

    def test_unversioned_virtual_provides_does_not_satisfy_versioned_dependency(self):
        resolver = self.resolver({"vendor": [
            self.record("demo-app", depends="virtual-runtime (>= 2.0-1)"),
            self.record("runtime-impl", provides="virtual-runtime"),
        ]})
        with self.assertRaises(BridgeError):
            resolver.resolve(["demo-app"])

    def test_insufficient_versioned_virtual_provides_is_rejected(self):
        resolver = self.resolver({"vendor": [
            self.record("demo-app", depends="virtual-runtime (>= 2.0-1)"),
            self.record("runtime-impl", provides="virtual-runtime (= 1.9-1)"),
        ]})
        with self.assertRaises(BridgeError):
            resolver.resolve(["demo-app"])

    def test_virtual_package_can_be_an_explicit_root(self):
        resolver = self.resolver({"vendor": [
            self.record("provider-a", "1.0-1", provides="virtual-editor"),
            self.record("provider-b", "2.0-1", provides="virtual-editor"),
        ]})
        closure = resolver.resolve(["virtual-editor"])
        self.assertEqual([item.name for item in closure.packages], ["provider-b"])
        self.assertEqual(closure.roots, ("virtual-editor",))

    def test_exact_version_pin_on_virtual_root_is_not_reinterpreted(self):
        resolver = self.resolver({
            "vendor": [self.record("provider-a", "1.0-1", provides="virtual-editor (= 2.0-1)")],
        })
        self.assertIsNone(resolver.resolve(["virtual-editor"], {"virtual-editor": "2.0-1"}))

    def test_versioned_provides_is_not_accepted_with_non_equal_operator(self):
        with self.assertRaisesRegex(BridgeError, "Unsupported version/architecture syntax in Provides"):
            self.resolver({"vendor": [
                self.record("demo-app", depends="runtime"),
                self.record("runtime-impl", provides="runtime (>= 1.0-1)"),
            ]})

    def test_provides_alternatives_are_rejected(self):
        with self.assertRaisesRegex(BridgeError, "Unsupported alternative syntax in Provides"):
            self.resolver({"vendor": [
                self.record("demo-app"),
                self.record("runtime-impl", provides="runtime-a | runtime-b"),
            ]})

    def test_conflicting_candidate_is_skipped_and_older_non_conflicting_version_used(self):
        resolver = self.resolver({"vendor": [
            self.record("demo-app", depends="lib-runtime"),
            self.record("lib-runtime", "2.0-1", conflicts="demo-app"),
            self.record("lib-runtime", "1.0-1"),
        ]})
        closure = resolver.resolve(["demo-app"])
        runtime = next(item for item in closure.packages if item.name == "lib-runtime")
        self.assertEqual(runtime.version, "1.0-1")

    def test_reverse_breaks_relationship_is_checked_against_staged_packages(self):
        resolver = self.resolver({"vendor": [
            self.record("demo-app", depends="lib-runtime"),
            self.record("lib-runtime", breaks="demo-app (>= 1.0-1)"),
        ]})
        with self.assertRaisesRegex(BridgeError, "conflicts"):
            resolver.resolve(["demo-app"])

    def test_virtual_provides_conflicts_are_checked_between_staged_packages(self):
        resolver = self.resolver({"vendor": [
            self.record("demo-app", depends="mail-transport-agent"),
            self.record("exim-lite", provides="mail-transport-agent", conflicts="demo-app"),
        ]})
        with self.assertRaisesRegex(BridgeError, "conflicts"):
            resolver.resolve(["demo-app"])

    def test_installed_package_conflict_is_considered_before_selecting_candidate(self):
        resolver = self.resolver({"vendor": [
            self.record("demo-app", conflicts="lib-bad (>= 2.0-1)"),
        ]}, installed={"lib-bad": "2.1-1"})
        with self.assertRaisesRegex(BridgeError, "lib-bad 2.1-1"):
            resolver.resolve(["demo-app"])

    def test_unavailable_enabled_repository_index_fails_closed(self):
        with patch("apt_pacman_bridge.closure.package_records", side_effect=[[], BridgeError("not updated")]), \
             patch("apt_pacman_bridge.closure.native_architecture", return_value="amd64"):
            with self.assertRaisesRegex(BridgeError, "vendor-extra"):
                DependencyClosureResolver([self.root, self.other],
                    database=PacmanDatabase(installed={}, sync_candidates={}, owners={}),
                    package_map={}, version_compatible=set())

    def test_candidate_prefers_parent_repository_for_equal_versions(self):
        resolver = self.resolver({
            "vendor": [self.record("demo-app"), self.record("shared-lib", "1.0-1")],
            "vendor-extra": [self.record("shared-lib", "1.0-1")],
        }, repositories=[self.root, self.other])
        closure = resolver.resolve(["demo-app"])
        self.assertEqual(closure.packages[-1].repository.name, "vendor")


if __name__ == "__main__":
    unittest.main()

# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
import unittest

from apt_pacman_bridge.dependencies import (
    PacmanDatabase,
    deb_version_compare,
    parse_relations,
    resolve_dependencies,
    check_package_conflicts,
    load_package_map,
    load_version_compatible,
)
from apt_pacman_bridge.errors import BridgeError


class DependencyTests(unittest.TestCase):
    def test_debian_version_ordering(self):
        self.assertLess(deb_version_compare("1.0~rc1", "1.0"), 0)
        self.assertGreater(deb_version_compare("1:1.0-1", "9.9-99"), 0)
        self.assertGreater(deb_version_compare("1.0-2", "1.0-1"), 0)
        self.assertEqual(deb_version_compare("1.0", "1.0-0"), 0)
        self.assertLess(deb_version_compare("1.0+git1", "1.0+git2"), 0)

    def test_parse_dependency_groups_and_alternatives(self):
        groups = parse_relations("libc6 (>= 2.38), foo | bar (>= 1.0)", "amd64")
        self.assertEqual(len(groups), 2)
        self.assertEqual([item.name for item in groups[1]], ["foo", "bar"])
        self.assertEqual(groups[1][1].operator, ">=")

    def test_architecture_restrictions_are_applied(self):
        groups = parse_relations("libfoo [amd64] , libbar [!amd64]", "amd64")
        self.assertEqual([[item.name for item in group] for group in groups], [["libfoo"]])

    def test_build_profile_restrictions_fail_closed(self):
        with self.assertRaises(BridgeError):
            parse_relations("libfoo <stage1>", "amd64")

    def test_resolve_installed_and_sync_dependencies(self):
        database = PacmanDatabase(
            installed={"glibc": "2.39-1"},
            sync_candidates={"gtk3": "3.24.49-1", "qt6-base": "6.9.0-1"},
            owners={},
        )
        result = resolve_dependencies(
            {"Depends": "libc6 (>= 2.38), libgtk-3-0 (>= 3.22), qt6-base | qt6-base-lts"},
            "amd64", database,
            {"libc6": "glibc", "libgtk-3-0": "gtk3"},
            version_compatible={"libc6", "libgtk-3-0"},
        )
        self.assertEqual(result.missing, ())
        self.assertEqual(result.pacman_depends[0], "glibc>=2.38")
        self.assertEqual(result.pacman_depends[1], "gtk3>=3.22")
        self.assertIn("qt6-base", result.pacman_depends[2])

    def test_versioned_alias_requires_explicit_compatibility_opt_in(self):
        database = PacmanDatabase(installed={}, sync_candidates={"gtk3": "3.24.49-1"}, owners={})
        result = resolve_dependencies(
            {"Depends": "libgtk-3-0 (>= 3.22)"}, "amd64", database,
            {"libgtk-3-0": "gtk3"},
        )
        self.assertEqual(result.pacman_depends, ())
        self.assertTrue(any("version constraint is not declared compatible" in item for item in result.missing))


    def test_safe_alternative_suppresses_unresolved_alias_alternative(self):
        database = PacmanDatabase(installed={"bar": "2.0-1"}, sync_candidates={}, owners={})
        result = resolve_dependencies(
            {"Depends": "libfoo (>= 1.0) | bar"}, "amd64", database,
            {"libfoo": "foo"}, version_compatible=set(),
        )
        self.assertEqual(result.missing, ())
        self.assertEqual(result.selected, ("bar",))


    def test_loads_package_alias_and_version_compatibility_opt_in(self):
        import os
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / "apt-pacman-bridge"
            config.mkdir()
            (config / "package-map.toml").write_text(
                "[packages]\nlibgtk-3-0 = \"gtk3\"\n\n"
                "[version_compatible]\nlibgtk-3-0 = true\n"
            )
            with unittest.mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": directory}):
                self.assertEqual(load_package_map(), {"libgtk-3-0": "gtk3"})
                self.assertEqual(load_version_compatible(), {"libgtk-3-0"})


    def test_compatibility_database_alias_is_used_by_dependency_resolver(self):
        import os
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        from apt_pacman_bridge.compatibility import add_mapping
        with tempfile.TemporaryDirectory() as directory:
            with patch.dict(os.environ, {"XDG_CONFIG_HOME": directory}):
                add_mapping("libgtk-3-0", "gtk3", evidence="Upstream docs identify gtk3 as the GTK 3 runtime package.")
                database = PacmanDatabase(installed={"gtk3": "3.24.49-1"}, sync_candidates={}, owners={})
                result = resolve_dependencies({"Depends": "libgtk-3-0"}, "amd64", database)
                self.assertEqual(result.missing, ())
                self.assertEqual(result.pacman_depends, ("gtk3",))

    def test_compatibility_database_keeps_version_comparison_disabled_by_default(self):
        import os
        import tempfile
        from unittest.mock import patch
        from apt_pacman_bridge.compatibility import add_mapping
        with tempfile.TemporaryDirectory() as directory:
            with patch.dict(os.environ, {"XDG_CONFIG_HOME": directory}):
                add_mapping("libgtk-3-0", "gtk3", evidence="Upstream docs identify gtk3 as the GTK 3 runtime package.")
                database = PacmanDatabase(installed={}, sync_candidates={"gtk3": "3.24.49-1"}, owners={})
                result = resolve_dependencies(
                    {"Depends": "libgtk-3-0 (>= 3.22)"}, "amd64", database,
                )
                self.assertTrue(result.missing)


    def test_staged_transaction_dependency_uses_original_debian_version(self):
        database = PacmanDatabase(installed={}, sync_candidates={}, owners={})
        result = resolve_dependencies(
            {"Depends": "fixture-base (>= 1.0-1)"}, "amd64", database,
            staged_packages={"fixture-base": "1.2-1"},
        )
        self.assertEqual(result.missing, ())
        self.assertEqual(result.selected, ("fixture-base",))
        self.assertEqual(result.pacman_depends, ("fixture-base",))

    def test_staged_transaction_dependency_rejects_insufficient_debian_version(self):
        database = PacmanDatabase(installed={}, sync_candidates={}, owners={})
        result = resolve_dependencies(
            {"Depends": "fixture-base (>= 2.0-1)"}, "amd64", database,
            staged_packages={"fixture-base": "1.2-1"},
        )
        self.assertTrue(result.missing)
        self.assertIn("fixture-base", result.missing[0])

    def test_staged_package_version_cannot_be_bypassed_by_older_installed_version(self):
        result = resolve_dependencies(
            {"Package": "demo-app", "Depends": "fixture-base (>= 2.0-1)"},
            "amd64",
            PacmanDatabase(installed={"fixture-base": "3.0-1"}, sync_candidates={}, owners={}),
            package_map={},
            version_compatible=set(),
            staged_packages={"fixture-base": "1.0-1"},
        )
        self.assertTrue(result.missing)
        self.assertEqual(result.pacman_depends, ())

    def test_staged_versioned_virtual_provider_satisfies_dependency(self):
        result = resolve_dependencies(
            {"Package": "demo-app", "Depends": "virtual-runtime (>= 2.0-1)"},
            "amd64",
            PacmanDatabase(installed={}, sync_candidates={}, owners={}),
            package_map={},
            version_compatible=set(),
            staged_packages={"runtime-impl": "1.5-1"},
            staged_provides={"virtual-runtime": [("runtime-impl", "2.1-1")]},
        )
        self.assertEqual(result.missing, ())
        self.assertEqual(result.pacman_depends, ("runtime-impl",))

    def test_staged_unversioned_virtual_provider_does_not_satisfy_versioned_dependency(self):
        result = resolve_dependencies(
            {"Package": "demo-app", "Depends": "virtual-runtime (>= 2.0-1)"},
            "amd64",
            PacmanDatabase(installed={}, sync_candidates={}, owners={}),
            package_map={},
            version_compatible=set(),
            staged_packages={"runtime-impl": "1.5-1"},
            staged_provides={"virtual-runtime": [("runtime-impl", None)]},
        )
        self.assertTrue(result.missing)

    def test_unmapped_dependency_is_reported_not_guessed(self):
        database = PacmanDatabase(installed={}, sync_candidates={}, owners={})
        result = resolve_dependencies({"Depends": "debian-only-lib"}, "amd64", database, {})
        self.assertEqual(result.pacman_depends, ())
        self.assertEqual(result.missing, ("debian-only-lib",))

    def test_version_constraint_mismatch_is_reported(self):
        database = PacmanDatabase(installed={}, sync_candidates={"libfoo": "1.0-1"}, owners={})
        result = resolve_dependencies({"Depends": "libfoo (>= 2.0)"}, "amd64", database, {})
        self.assertTrue(result.missing)

    def test_conflict_checker_detects_installed_debian_conflicts_and_breaks(self):
        database = PacmanDatabase(installed={"lib-bad": "2.0-1", "lib-old": "1.0-1"}, sync_candidates={}, owners={})
        conflicts = check_package_conflicts(
            {"Package": "demo-app", "Conflicts": "lib-bad (>= 2.0-1)", "Breaks": "lib-old"},
            database, package_map={}, architecture="amd64",
        )
        self.assertEqual(len(conflicts), 2)
        self.assertTrue(any("lib-bad 2.0-1" in item for item in conflicts))
        self.assertTrue(any("lib-old 1.0-1" in item for item in conflicts))

    def test_conflict_checker_does_not_guess_unverified_alias_versions(self):
        database = PacmanDatabase(installed={"gtk3": "3.24-1"}, sync_candidates={}, owners={})
        conflicts = check_package_conflicts(
            {"Package": "demo-app", "Conflicts": "libgtk-3-0 (>= 3.22)"},
            database, package_map={"libgtk-3-0": "gtk3"}, architecture="amd64",
            version_compatible=set(),
        )
        self.assertTrue(any("cannot safely compare mapped version constraint" in item for item in conflicts))


if __name__ == "__main__":
    unittest.main()

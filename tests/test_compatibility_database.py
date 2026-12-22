# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from apt_pacman_bridge.compatibility import (
    PackageMapping,
    add_mapping,
    database_path,
    get_mapping,
    load_mappings,
    load_package_map,
    load_version_compatible,
    remove_mapping,
    suggest_candidates,
    validate_mappings,
)
from apt_pacman_bridge.errors import BridgeError
from apt_pacman_bridge import compat_cli


class CompatibilityDatabaseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.config_home = Path(self.temp.name)
        self.base = self.config_home / "apt-pacman-bridge"
        self.base.mkdir()
        self.env = patch.dict(os.environ, {"XDG_CONFIG_HOME": str(self.config_home)})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.temp.cleanup()

    def test_add_mapping_writes_versioned_database_with_private_permissions(self):
        mapping = add_mapping(
            "libgtk-3-0", "gtk3",
            evidence="Upstream project identifies gtk3 as the GTK 3 runtime package.",
        )
        path = database_path()
        self.assertEqual(mapping.pacman, "gtk3")
        self.assertTrue(path.exists())
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(load_package_map(), {"libgtk-3-0": "gtk3"})
        self.assertEqual(load_version_compatible(), set())

    def test_version_comparison_is_separate_explicit_opt_in(self):
        add_mapping(
            "libfoo1", "foo",
            evidence="Package vendor documents identical version scheme for this pair.",
            version_compatible=True,
        )
        self.assertEqual(load_version_compatible(), {"libfoo1"})
        self.assertTrue(get_mapping("libfoo1").version_compatible)

    def test_version_opt_in_requires_specific_evidence(self):
        with self.assertRaises(BridgeError):
            add_mapping("libfoo1", "foo", evidence="same", version_compatible=True)

    def test_duplicate_mapping_requires_replace(self):
        add_mapping("libfoo1", "foo", evidence="Documented package equivalence.")
        with self.assertRaises(BridgeError):
            add_mapping("libfoo1", "foo2", evidence="Corrected package equivalence.")
        add_mapping("libfoo1", "foo2", evidence="Corrected package equivalence.", replace=True)
        self.assertEqual(get_mapping("libfoo1").pacman, "foo2")

    def test_new_database_overrides_legacy_and_legacy_still_loads(self):
        (self.base / "package-map.toml").write_text(
            "[packages]\nlibfoo1 = \"foo-old\"\nlibbar1 = \"bar\"\n\n"
            "[version_compatible]\nlibfoo1 = true\n"
        )
        self.assertEqual(load_package_map(), {"libfoo1": "foo-old", "libbar1": "bar"})
        add_mapping("libfoo1", "foo-new", evidence="Newer upstream package documentation.", replace=True)
        self.assertEqual(load_package_map(), {"libfoo1": "foo-new", "libbar1": "bar"})
        self.assertEqual(load_version_compatible(), set())
        self.assertEqual(get_mapping("libbar1").origin, "legacy")

    def test_legacy_duplicate_requires_replace(self):
        (self.base / "package-map.toml").write_text("[packages]\nlibfoo1 = \"foo\"\n")
        with self.assertRaises(BridgeError):
            add_mapping("libfoo1", "foo2", evidence="Reviewed and corrected mapping.")
        add_mapping("libfoo1", "foo2", evidence="Reviewed and corrected mapping.", replace=True)
        self.assertEqual(get_mapping("libfoo1").pacman, "foo2")

    def test_remove_new_database_entry_exposes_legacy_mapping(self):
        (self.base / "package-map.toml").write_text("[packages]\nlibfoo1 = \"foo-legacy\"\n")
        add_mapping("libfoo1", "foo-current", evidence="Current vendor compatibility documentation.", replace=True)
        self.assertTrue(remove_mapping("libfoo1"))
        self.assertEqual(get_mapping("libfoo1").pacman, "foo-legacy")
        self.assertFalse(remove_mapping("libfoo1"))

    def test_invalid_schema_and_invalid_mapping_names_fail_closed(self):
        path = database_path()
        path.write_text("schema_version = 99\n[packages]\n")
        with self.assertRaises(BridgeError):
            load_mappings()
        path.write_text('schema_version = 1\n[packages]\n"../../evil" = { pacman = "foo" }\n')
        with self.assertRaises(BridgeError):
            load_mappings()

    def test_boolean_schema_version_is_rejected(self):
        path = database_path()
        path.write_text("schema_version = true\n")
        with self.assertRaises(BridgeError):
            load_mappings()

    def test_evidence_rejects_invalid_control_characters(self):
        with self.assertRaises(BridgeError):
            add_mapping("libfoo1", "foo", evidence="Reviewed\x00evidence")

    def test_candidate_discovery_marks_exact_and_fuzzy_without_auto_mapping(self):
        self.assertEqual(
            suggest_candidates("gtk3", ["gtk3", "gtk4"])[0].match,
            "exact-name",
        )
        candidates = suggest_candidates("libgtk-3-0", ["gtk3", "gtk4", "vlc"])
        self.assertTrue(candidates)
        self.assertIn(candidates[0].match, {"normalized-name", "similar-name"})
        self.assertIsNone(get_mapping("libgtk-3-0"))

    def test_candidate_limit_is_validated(self):
        with self.assertRaises(BridgeError):
            suggest_candidates("gtk3", ["gtk3"], limit=0)

    def test_validate_mapping_reports_available_and_missing_targets(self):
        available = PackageMapping("liba", "a", evidence="reviewed")
        missing = PackageMapping("libb", "b", evidence="reviewed")
        results = validate_mappings([available, missing], lookup=lambda name: "1.2-1" if name == "a" else None)
        self.assertTrue(results[0].available)
        self.assertEqual(results[0].version, "1.2-1")
        self.assertFalse(results[1].available)

    def test_evidence_and_source_are_required(self):
        with self.assertRaises(BridgeError):
            add_mapping("libfoo1", "foo", evidence=" ")
        with self.assertRaises(BridgeError):
            add_mapping("libfoo1", "foo", evidence="reviewed evidence", source="\ninvalid")

    def test_cli_add_checks_target_against_pacman_sync_db(self):
        with patch("apt_pacman_bridge.compat_cli.PacmanDatabase.sync_version", return_value="3.24.49-1") as lookup:
            result = compat_cli.main([
                "add", "libgtk-3-0", "gtk3", "--evidence",
                "Upstream GTK 3 package documentation confirms the runtime mapping.",
            ])
        self.assertEqual(result, 0)
        lookup.assert_called_once_with("gtk3")
        self.assertEqual(get_mapping("libgtk-3-0").pacman, "gtk3")

    def test_cli_add_refuses_unknown_pacman_target(self):
        with patch("apt_pacman_bridge.compat_cli.PacmanDatabase.sync_version", return_value=None):
            with self.assertRaises(BridgeError):
                compat_cli.main([
                    "add", "libgtk-3-0", "not-in-repos", "--evidence",
                    "Upstream documentation confirms package equivalence.",
                ])
        self.assertIsNone(get_mapping("libgtk-3-0"))

    def test_cli_suggest_labels_candidates_as_unverified(self):
        with patch("apt_pacman_bridge.compat_cli.suggest_candidates", return_value=[]):
            result = compat_cli.main(["suggest", "libgtk-3-0"])
        self.assertEqual(result, 1)

    def test_cli_validate_reports_unavailable_mappings(self):
        with patch("apt_pacman_bridge.compat_cli.validate_mappings", return_value=[]):
            self.assertEqual(compat_cli.main(["validate"]), 0)


if __name__ == "__main__":
    unittest.main()

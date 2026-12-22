# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from apt_pacman_bridge.errors import BridgeError
from apt_pacman_bridge.system_migration import (
    _collect_inventory,
    _parse_info,
    _run,
    _sanitize_server,
    export_system_manifest,
    render_system_manifest_plan,
    verify_system_manifest,
)


class PacmanFixtureRunner:
    def __init__(self):
        self.calls = []
        self.responses = {
            ("pacman", "-Q"): "alpha 1.0-1\nbeta 2.0-1\ngamma 3.0-1\ndelta 4.0-1\n",
            ("pacman", "-Qqe"): "alpha\ngamma\n",
            ("pacman", "-Qqd"): "beta\ndelta\n",
            ("pacman", "-Qqn"): "alpha\nbeta\n",
            ("pacman", "-Qqm"): "gamma\ndelta\n",
            ("pacman", "-Qdtq"): "delta\n",
            ("pacman", "-Qg"): "base alpha\nlibraries beta\n",
            ("pacman-conf", "--repo-list"): "core\nextra\n",
            ("pacman-conf", "--repo", "core", "Server"): "https://user:secret@example.test/core?token=hidden#fragment\nhttps://mirror.example.test/core\n",
            ("pacman-conf", "--repo", "extra", "Server"): "https://mirror.example.test/extra\n",
            ("pacman", "--version"): "\n .--. Pacman v7.1.0 - libalpm v16.0.1\n",
        }
        self.responses[("pacman", "-Qi")] = self._info()

    @staticmethod
    def _info():
        template = '''Installed From  : {repo}
Name            : {name}
Version         : {version}
Architecture    : x86_64
Groups          : {groups}
Depends On      : {depends}
Optional Deps   : {optional}
Required By     : {required}
Optional For     : {optional_for}
Install Reason  : {reason}

'''
        return "".join([
            template.format(repo="core", name="alpha", version="1.0-1", groups="base", depends="beta>=2.0", optional="gamma: optional feature [installed]\n  delta: another feature", required="None", optional_for="None", reason="Explicitly installed"),
            template.format(repo="core", name="beta", version="2.0-1", groups="libraries", depends="glibc", optional="None", required="alpha", optional_for="None", reason="Installed as a dependency for another package"),
            template.format(repo="None", name="gamma", version="3.0-1", groups="None", depends="glibc", optional="None", required="None", optional_for="alpha", reason="Explicitly installed"),
            template.format(repo="None", name="delta", version="4.0-1", groups="None", depends="glibc", optional="None", required="None", optional_for="None", reason="Installed as a dependency for another package"),
        ])

    def __call__(self, command, **kwargs):
        self.calls.append(tuple(command))
        if tuple(command) not in self.responses:
            return SimpleNamespace(returncode=1, stdout="", stderr="unexpected command")
        return SimpleNamespace(returncode=0, stdout=self.responses[tuple(command)], stderr="")


class SystemMigrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.runner = PacmanFixtureRunner()
        self.lock = self.root / "db.lck"
        self.manifest = self.root / "system.apm.json"

    def test_inventory_partitions_all_packages_and_captures_groups(self):
        inventory = _collect_inventory(runner=self.runner, lock_path=self.lock)
        self.assertEqual(inventory["summary"]["installed"], 4)
        self.assertEqual(inventory["summary"]["explicit"], 2)
        self.assertEqual(inventory["summary"]["dependencies"], 2)
        self.assertEqual(inventory["summary"]["native"], 2)
        self.assertEqual(inventory["summary"]["foreign"], 2)
        self.assertEqual(inventory["dependency_groups"]["explicit_repository"], ["alpha"])
        self.assertEqual(inventory["dependency_groups"]["orphan_dependencies"], ["delta"])
        self.assertEqual(inventory["packages"][3]["optional_for"], ["alpha"])
        self.assertEqual(inventory["package_groups"], {"base": ["alpha"], "libraries": ["beta"]})
        self.assertEqual(inventory["source"]["pacman_version"], "Pacman v7.1.0 - libalpm v16.0.1")
        self.assertEqual(inventory["packages"][0]["optional_dependencies"], ["delta", "gamma"])
        self.assertIn(("pacman", "-Qqe"), self.runner.calls)
        self.assertIn(("pacman", "-Qqm"), self.runner.calls)
        self.assertIn(("pacman", "-Qdtq"), self.runner.calls)

    def test_repository_credentials_query_and_fragment_are_removed(self):
        value = _sanitize_server("https://alice:secret@example.test/repo?token=abc#frag")
        self.assertEqual(value, "https://example.test/repo")
        self.assertNotIn("alice", value)
        self.assertNotIn("secret", value)
        self.assertNotIn("token", value)

    def test_inventory_repo_sources_are_sanitized(self):
        inventory = _collect_inventory(runner=self.runner, lock_path=self.lock)
        rendered = json.dumps(inventory)
        self.assertNotIn("user", rendered)
        self.assertNotIn("secret", rendered)
        self.assertNotIn("hidden", rendered)
        self.assertEqual(inventory["repositories"][0]["servers"], [
            "https://example.test/core", "https://mirror.example.test/core",
        ])

    def test_pacman_lock_blocks_before_any_command(self):
        self.lock.touch()
        with self.assertRaisesRegex(BridgeError, "database lock"):
            _collect_inventory(runner=self.runner, lock_path=self.lock)
        self.assertEqual(self.runner.calls, [])

    def test_lock_appearing_during_collection_aborts(self):
        class LockingRunner(PacmanFixtureRunner):
            def __call__(inner, command, **kwargs):
                result = super().__call__(command, **kwargs)
                if tuple(command) == ("pacman", "-Qi"):
                    self.lock.touch()
                return result
        runner = LockingRunner()
        with self.assertRaisesRegex(BridgeError, "appeared during inventory"):
            _collect_inventory(runner=runner, lock_path=self.lock)

    def test_pacman_no_orphan_result_code_one_is_accepted_only_without_stderr(self):
        class NoOrphansRunner(PacmanFixtureRunner):
            def __call__(inner, command, **kwargs):
                if tuple(command) == ("pacman", "-Qdtq"):
                    inner.calls.append(tuple(command))
                    return SimpleNamespace(returncode=1, stdout="", stderr="")
                return super().__call__(command, **kwargs)
        runner = NoOrphansRunner()
        output = _run(["pacman", "-Qdtq"], runner=runner, allow_no_result=True)
        self.assertEqual(output, "")

    def test_pacman_no_result_with_stderr_is_not_mistaken_for_empty_orphans(self):
        class BrokenRunner(PacmanFixtureRunner):
            def __call__(inner, command, **kwargs):
                if tuple(command) == ("pacman", "-Qdtq"):
                    return SimpleNamespace(returncode=1, stdout="", stderr="database read failed")
                return super().__call__(command, **kwargs)
        with self.assertRaisesRegex(BridgeError, "database read failed"):
            _run(["pacman", "-Qdtq"], runner=BrokenRunner(), allow_no_result=True)

    def test_package_database_change_during_collection_aborts_snapshot(self):
        class ChangingRunner(PacmanFixtureRunner):
            def __init__(inner):
                super().__init__()
                inner.q_count = 0
            def __call__(inner, command, **kwargs):
                if tuple(command) == ("pacman", "-Q"):
                    inner.q_count += 1
                    if inner.q_count == 2:
                        return SimpleNamespace(returncode=0, stdout="alpha 1.0-1\nbeta 2.0-1\ngamma 3.0-1\ndelta 9.9-9\n", stderr="")
                return super().__call__(command, **kwargs)
        with self.assertRaisesRegex(BridgeError, "state changed during inventory"):
            _collect_inventory(runner=ChangingRunner(), lock_path=self.lock)

    def test_invalid_pacman_command_fails_closed(self):
        class FailingRunner(PacmanFixtureRunner):
            def __call__(inner, command, **kwargs):
                if tuple(command) == ("pacman", "-Q"):
                    return SimpleNamespace(returncode=1, stdout="", stderr="database error")
                return super().__call__(command, **kwargs)
        with self.assertRaisesRegex(BridgeError, "database error"):
            _collect_inventory(runner=FailingRunner(), lock_path=self.lock)

    def test_explicit_dependency_sets_must_partition_inventory(self):
        runner = PacmanFixtureRunner()
        runner.responses[("pacman", "-Qqd")] = "beta\n"
        with self.assertRaisesRegex(BridgeError, "do not partition"):
            _collect_inventory(runner=runner, lock_path=self.lock)

    def test_duplicate_or_invalid_package_name_is_rejected(self):
        runner = PacmanFixtureRunner()
        runner.responses[("pacman", "-Q")] = "alpha 1.0-1\nalpha 1.1-1\n"
        with self.assertRaisesRegex(BridgeError, "Duplicate installed package"):
            _collect_inventory(runner=runner, lock_path=self.lock)

    def test_parser_supports_pacman_records_starting_with_name(self):
        parsed = _parse_info("Name            : alpha\nVersion         : 1\nArchitecture    : x86_64\n\nName            : beta\nVersion         : 2\n")
        self.assertEqual(set(parsed), {"alpha", "beta"})

    def test_package_dependency_tokens_are_deduplicated_without_reordering(self):
        parsed = _parse_info("Name            : demo\nDepends On      : glibc  openssl  glibc\n")
        from apt_pacman_bridge.system_migration import _split_package_values
        self.assertEqual(_split_package_values(parsed["demo"]["Depends On"]), ["glibc", "openssl"])

    def test_parser_supports_multiple_pacman_sync_info_records(self):
        from apt_pacman_bridge.system_migration import _parse_info

        parsed = _parse_info(
            "Repository      : core\n"
            "Name            : alpha\n"
            "Version         : 1.0-1\n"
            "Architecture    : x86_64\n"
            "Depends On      : beta\n"
            "Repository      : extra\n"
            "Name            : beta\n"
            "Version         : 2.0-1\n"
            "Architecture    : any\n"
            "Depends On      : None\n"
        )
        self.assertEqual(set(parsed), {"alpha", "beta"})
        self.assertEqual(parsed["alpha"]["Repository"], "core")
        self.assertEqual(parsed["beta"]["Repository"], "extra")
        self.assertEqual(parsed["beta"]["Architecture"], "any")

    def test_parser_supports_installed_from_before_name(self):
        parsed = _parse_info("Installed From  : core\nName            : alpha\nVersion         : 1\n\nInstalled From  : None\nName            : beta\nVersion         : 2\n")
        self.assertEqual(parsed["alpha"]["Installed From"], "core")
        self.assertEqual(parsed["beta"]["Installed From"], "None")

    def test_export_creates_private_manifest_and_verify_checks_inventory(self):
        report = export_system_manifest(self.manifest, runner=self.runner, lock_path=self.lock)
        self.assertTrue(self.manifest.exists())
        self.assertEqual(stat.S_IMODE(self.manifest.stat().st_mode), 0o600)
        self.assertEqual(report.package_count, 4)
        verified = verify_system_manifest(self.manifest)
        self.assertEqual(verified.package_count, 4)
        self.assertEqual(verified.native_count, 2)
        self.assertEqual(verified.foreign_count, 2)
        self.assertEqual(verified.sha256, report.sha256)

    def test_export_refuses_overwrite_without_force(self):
        self.manifest.write_text("keep me")
        with self.assertRaisesRegex(BridgeError, "use --force"):
            export_system_manifest(self.manifest, runner=self.runner, lock_path=self.lock)
        self.assertEqual(self.manifest.read_text(), "keep me")

    def test_export_force_replaces_existing_manifest_atomically(self):
        self.manifest.write_text("old")
        export_system_manifest(self.manifest, force=True, runner=self.runner, lock_path=self.lock)
        self.assertTrue(verify_system_manifest(self.manifest).package_count == 4)

    def test_manifest_tampering_is_detected(self):
        export_system_manifest(self.manifest, runner=self.runner, lock_path=self.lock)
        payload = json.loads(self.manifest.read_text())
        payload["packages"][0]["version"] = "9.9-9"
        self.manifest.write_text(json.dumps(payload))
        with self.assertRaisesRegex(BridgeError, "SHA-256 does not match"):
            verify_system_manifest(self.manifest)

    def test_manifest_duplicate_json_keys_are_rejected(self):
        self.manifest.write_text('{"format":"one","format":"two"}')
        with self.assertRaisesRegex(BridgeError, "Duplicate JSON key"):
            verify_system_manifest(self.manifest)

    def test_manifest_symlink_is_rejected(self):
        actual = self.root / "actual.json"
        actual.write_text("{}")
        link = self.root / "link.json"
        link.symlink_to(actual)
        with self.assertRaisesRegex(BridgeError, "Cannot safely open"):
            verify_system_manifest(link)

    def test_plan_separates_repository_roots_and_foreign_rebuilds(self):
        export_system_manifest(self.manifest, runner=self.runner, lock_path=self.lock)
        from io import StringIO
        import contextlib
        output = StringIO()
        with contextlib.redirect_stdout(output):
            result = render_system_manifest_plan(self.manifest, target_architecture="x86_64")
        self.assertEqual(result, 0)
        rendered = output.getvalue()
        self.assertIn("pacman -S --needed -- alpha", rendered)
        self.assertIn("gamma 3.0-1 (foreign; repository source not recorded)", rendered)
        self.assertIn("Plan only", rendered)
        self.assertNotIn("pacman -S --needed -- alpha gamma", rendered)

    def test_plan_blocks_architecture_mismatch(self):
        export_system_manifest(self.manifest, runner=self.runner, lock_path=self.lock)
        from io import StringIO
        import contextlib
        with contextlib.redirect_stdout(StringIO()):
            result = render_system_manifest_plan(self.manifest, target_architecture="aarch64")
        self.assertEqual(result, 1)

    def test_unknown_repository_labels_are_recorded_not_guessed(self):
        runner = PacmanFixtureRunner()
        runner.responses[("pacman", "-Qi")] = runner.responses[("pacman", "-Qi")].replace("Installed From  : core", "Installed From  : vanished-repo", 1)
        inventory = _collect_inventory(runner=runner, lock_path=self.lock)
        self.assertEqual(inventory["unknown_repository_labels"], ["vanished-repo"])
        self.assertEqual(inventory["summary"]["unknown_repository_labels"], 1)


if __name__ == "__main__":
    unittest.main()

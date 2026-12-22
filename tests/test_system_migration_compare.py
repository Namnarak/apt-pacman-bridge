# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
import copy
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from apt_pacman_bridge.errors import BridgeError
from apt_pacman_bridge.system_migration import (
    _read_cpu_flags,
    _supported_target_architectures,
    compare_system_manifest,
    export_system_manifest,
)


class SourceFixtureRunner:
    def __init__(self):
        self.responses = {
            ("pacman", "-Q"): "alpha 1.0-1\nbeta 2.0-1\ngamma 3.0-1\ndelta 4.0-1\n",
            ("pacman", "-Qqe"): "alpha\ngamma\n",
            ("pacman", "-Qqd"): "beta\ndelta\n",
            ("pacman", "-Qqn"): "alpha\nbeta\n",
            ("pacman", "-Qqm"): "gamma\ndelta\n",
            ("pacman", "-Qdtq"): "delta\n",
            ("pacman", "-Qg"): "base alpha\nlibraries beta\n",
            ("pacman", "-Qi"): self._info(),
            ("pacman", "--version"): "\n .--. Pacman v7.1.0 - libalpm v16.0.1\n",
            ("pacman-conf", "--repo-list"): "core\nextra\n",
            ("pacman-conf", "--repo", "core", "Server"): "https://core.example/repo\n",
            ("pacman-conf", "--repo", "extra", "Server"): "https://extra.example/repo\n",
        }

    @staticmethod
    def _info():
        template = """Installed From  : {repo}
Name            : {name}
Version         : {version}
Architecture    : {architecture}
Groups          : {groups}
Depends On      : {depends}
Optional Deps   : None
Required By     : {required}
Optional For     : {optional_for}
Install Reason  : {reason}

"""
        return "".join([
            template.format(repo="core", name="alpha", version="1.0-1", architecture="x86_64", groups="base", depends="beta", required="None", optional_for="None", reason="Explicitly installed"),
            template.format(repo="core", name="beta", version="2.0-1", architecture="x86_64", groups="libraries", depends="glibc", required="alpha", optional_for="None", reason="Installed as a dependency for another package"),
            template.format(repo="None", name="gamma", version="3.0-1", architecture="x86_64", groups="None", depends="glibc", required="None", optional_for="alpha", reason="Explicitly installed"),
            template.format(repo="None", name="delta", version="4.0-1", architecture="x86_64", groups="None", depends="glibc", required="None", optional_for="None", reason="Installed as a dependency for another package"),
        ])

    def __call__(self, command, **kwargs):
        result = self.responses.get(tuple(command))
        if result is None:
            return SimpleNamespace(returncode=1, stdout="", stderr="unexpected source fixture command")
        return SimpleNamespace(returncode=0, stdout=result, stderr="")


class TargetComparisonRunner:
    def __init__(self, target, sync_output="", architectures="x86_64\n", final_installed=None,
                 sync_returncode=0, sync_stderr=""):
        self.target = target
        self.sync_output = sync_output
        self.architectures = architectures
        self.final_installed = final_installed
        self.sync_returncode = sync_returncode
        self.sync_stderr = sync_stderr
        self.calls = []

    def __call__(self, command, **kwargs):
        key = tuple(command)
        self.calls.append(key)
        if key == ("pacman", "-Sl"):
            return SimpleNamespace(
                returncode=self.sync_returncode,
                stdout=self.sync_output,
                stderr=self.sync_stderr,
            )
        if key == ("pacman-conf", "Architecture"):
            return SimpleNamespace(returncode=0, stdout=self.architectures, stderr="")
        if key == ("pacman", "-Q"):
            packages = self.final_installed
            if packages is None:
                packages = self.target["packages"]
            output = "".join(f"{item['name']} {item['version']}\n" for item in packages)
            return SimpleNamespace(returncode=0, stdout=output, stderr="")
        return SimpleNamespace(returncode=1, stdout="", stderr=f"unexpected command: {key}")


class SystemMigrationComparisonTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.manifest = self.root / "source.json"
        export_system_manifest(
            self.manifest,
            runner=SourceFixtureRunner(),
            lock_path=self.root / "source-db.lck",
        )
        self.source_packages = {
            item["name"]: item
            for item in __import__("json").loads(self.manifest.read_text())["packages"]
        }
        # Use the verified source schema as the baseline destination; tests alter only
        # the target-side package database and repository catalog.
        from apt_pacman_bridge.system_migration import _read_manifest
        self.source, _ = _read_manifest(self.manifest)
        self.target = copy.deepcopy(self.source)

    def _run_compare(self, *, target=None, sync=None, architectures="x86_64\n",
                     final_installed=None, sync_returncode=0, sync_stderr=""):
        target = copy.deepcopy(target if target is not None else self.target)
        sync = sync if sync is not None else (
            "core alpha 1.0-1 [installed]\n"
            "core beta 2.0-1 [installed]\n"
        )
        runner = TargetComparisonRunner(
            target,
            sync_output=sync,
            architectures=architectures,
            final_installed=final_installed,
            sync_returncode=sync_returncode,
            sync_stderr=sync_stderr,
        )
        with patch("apt_pacman_bridge.system_migration._collect_inventory", return_value=target):
            report = compare_system_manifest(
                self.manifest,
                runner=runner,
                lock_path=self.root / "target-db.lck",
            )
        return report, runner

    def test_exact_same_target_is_ready_and_reports_exact_count(self):
        report, runner = self._run_compare()
        self.assertTrue(report.ready)
        self.assertEqual(report.source_package_count, 4)
        self.assertEqual(report.target_package_count, 4)
        self.assertEqual(report.exact_installed_count, 4)
        self.assertEqual(report.target_sync_package_count, 2)
        self.assertEqual(report.compatible_package_architectures, ["x86_64"])
        self.assertIn("x86_64", report.target_supported_architectures)
        self.assertEqual(report.blockers, [])
        self.assertIn(("pacman", "-Sl"), runner.calls)
        self.assertIn(("pacman-conf", "Architecture"), runner.calls)
        self.assertNotIn(("pacman", "-Sy"), runner.calls)

    def test_missing_explicit_repository_package_available_in_sync_db(self):
        target = copy.deepcopy(self.target)
        target["packages"] = [item for item in target["packages"] if item["name"] != "alpha"]
        target["summary"]["installed"] = 3
        report, _ = self._run_compare(
            target=target,
            sync="core alpha 1.0-1\ncore beta 2.0-1\n",
        )
        self.assertTrue(report.ready)
        self.assertEqual(len(report.missing_repository_available), 1)
        self.assertEqual(report.missing_repository_available[0]["name"], "alpha")
        self.assertEqual(report.missing_repository_available[0]["sync_candidates"][0]["repository"], "core")

    def test_missing_explicit_repository_package_unavailable_is_blocker(self):
        target = copy.deepcopy(self.target)
        target["packages"] = [item for item in target["packages"] if item["name"] != "alpha"]
        target["summary"]["installed"] = 3
        report, _ = self._run_compare(target=target, sync="core beta 2.0-1\n")
        self.assertFalse(report.ready)
        self.assertTrue(any("missing explicit repository" in item for item in report.blockers))
        self.assertEqual(report.missing_repository_unavailable[0]["name"], "alpha")

    def test_missing_dependency_available_is_not_a_blocker(self):
        target = copy.deepcopy(self.target)
        target["packages"] = [item for item in target["packages"] if item["name"] != "beta"]
        target["summary"]["installed"] = 3
        report, _ = self._run_compare(target=target, sync="core beta 2.0-1\n")
        self.assertTrue(report.ready)
        self.assertEqual(report.missing_dependency_available[0]["name"], "beta")

    def test_missing_dependency_unavailable_is_blocker(self):
        target = copy.deepcopy(self.target)
        target["packages"] = [item for item in target["packages"] if item["name"] != "beta"]
        target["summary"]["installed"] = 3
        report, _ = self._run_compare(target=target, sync="")
        self.assertFalse(report.ready)
        self.assertEqual(report.missing_dependency_unavailable[0]["name"], "beta")

    def test_missing_foreign_packages_always_require_manual_recovery(self):
        target = copy.deepcopy(self.target)
        target["packages"] = [item for item in target["packages"] if item["name"] != "gamma"]
        target["summary"]["installed"] = 3
        report, _ = self._run_compare(target=target, sync="core gamma 3.0-1\n")
        self.assertFalse(report.ready)
        self.assertEqual(report.missing_foreign_packages[0]["name"], "gamma")
        # A same-name sync package is only a review candidate; the tool does not
        # silently treat it as an equivalent replacement for a foreign build.
        self.assertEqual(report.missing_foreign_packages[0]["sync_candidates"][0]["repository"], "core")

    def test_version_reason_and_origin_drift_are_separate(self):
        target = copy.deepcopy(self.target)
        packages = {item["name"]: item for item in target["packages"]}
        packages["alpha"]["version"] = "1.1-1"
        packages["beta"]["install_reason"] = "explicit"
        packages["gamma"]["origin"] = "repository"
        target["summary"]["native"] = 3
        target["summary"]["foreign"] = 1
        report, _ = self._run_compare(target=target)
        self.assertTrue(report.ready)
        self.assertEqual(report.installed_version_drift[0]["name"], "alpha")
        self.assertEqual(report.install_reason_drift[0]["name"], "beta")
        self.assertEqual(report.origin_drift[0]["name"], "gamma")
        self.assertEqual(report.installed_version_drift[0]["source_version_available_in_sync"], True)
        self.assertEqual(report.exact_installed_count, 3)

    def test_extra_target_packages_are_reported(self):
        target = copy.deepcopy(self.target)
        extra = copy.deepcopy(target["packages"][0])
        extra.update(name="extra-target", version="9.0-1")
        target["packages"].append(extra)
        target["summary"]["installed"] = 5
        report, _ = self._run_compare(target=target)
        self.assertEqual(report.extra_target_packages, ["extra-target"])

    def test_repository_missing_added_and_url_changed_are_detected(self):
        target = copy.deepcopy(self.target)
        target["repositories"] = [
            {"name": "core", "servers": ["https://different.example/repo"]},
            {"name": "testing", "servers": ["https://testing.example/repo"]},
        ]
        target["summary"]["repositories"] = 2
        report, _ = self._run_compare(target=target)
        self.assertEqual(report.missing_repositories, ["extra"])
        self.assertEqual(report.added_repositories, ["testing"])
        self.assertEqual(report.changed_repositories[0]["name"], "core")
        self.assertTrue(any("Source repositories" in item for item in report.warnings))

    def test_cpu_feature_detection_uses_intersection_of_all_processors(self):
        cpuinfo = self.root / "cpuinfo"
        cpuinfo.write_text(
            "processor : 0\nflags : cx16 lahf_lm popcnt pni sse4_1 sse4_2 ssse3 avx avx2 bmi1 bmi2 f16c fma lzcnt movbe xsave\n\n"
            "processor : 1\nflags : cx16 lahf_lm popcnt pni sse4_1 sse4_2 ssse3 avx\n"
        )
        flags = _read_cpu_flags(cpuinfo)
        self.assertIn("sse4_2", flags)
        self.assertIn("avx", flags)
        self.assertNotIn("avx2", flags)

    def test_x86_64_v3_requires_both_pacman_config_and_cpu_features(self):
        v3_flags = {
            "cx16", "lahf_lm", "popcnt", "pni", "sse4_1", "sse4_2", "ssse3",
            "avx", "avx2", "bmi1", "bmi2", "f16c", "fma", "abm", "movbe", "xsave",
        }
        self.assertEqual(
            _supported_target_architectures(
                ["x86_64", "x86_64_v2", "x86_64_v3"],
                machine="x86_64",
                cpu_flags=v3_flags,
            ),
            ["x86_64", "x86_64_v2", "x86_64_v3"],
        )
        self.assertEqual(
            _supported_target_architectures(
                ["x86_64", "x86_64_v2", "x86_64_v3"],
                machine="x86_64",
                cpu_flags=v3_flags - {"avx2"},
            ),
            ["x86_64", "x86_64_v2"],
        )

    def test_pacman_auto_architecture_does_not_assume_microarchitecture_levels(self):
        v3_flags = {
            "cx16", "lahf_lm", "popcnt", "pni", "sse4_1", "sse4_2", "ssse3",
            "avx", "avx2", "bmi1", "bmi2", "f16c", "fma", "abm", "movbe", "xsave",
        }
        self.assertEqual(
            _supported_target_architectures(["auto"], machine="x86_64", cpu_flags=v3_flags),
            ["x86_64"],
        )

    def test_cpu_architecture_mismatch_blocks_comparison(self):
        target = copy.deepcopy(self.target)
        target["source"]["architecture"] = "aarch64"
        report, _ = self._run_compare(target=target, architectures="aarch64\n")
        self.assertFalse(report.ready)
        self.assertTrue(any("CPU architecture mismatch" in item for item in report.blockers))

    def test_package_architecture_not_in_target_pacman_config_blocks(self):
        target = copy.deepcopy(self.target)
        target["packages"][0]["architecture"] = "x86_64_v3"
        # Source manifest contains x86_64, x86_64_v3 would need to be reflected
        # in its source architecture distribution; recalculate a valid source
        # manifest in-place and re-sign it for this targeted compatibility case.
        from apt_pacman_bridge.system_migration import _canonical_digest
        import json
        payload = json.loads(self.manifest.read_text())
        payload["packages"][0]["architecture"] = "x86_64_v3"
        payload["package_architectures"] = {"x86_64": 3, "x86_64_v3": 1}
        payload["summary"]["package_architecture_variants"] = 2
        payload.pop("inventory_sha256")
        payload["inventory_sha256"] = _canonical_digest(payload)
        self.manifest.write_text(json.dumps(payload))
        target = copy.deepcopy(self.target)
        report, _ = self._run_compare(target=target, architectures="x86_64\n")
        self.assertFalse(report.ready)
        self.assertEqual(report.incompatible_package_architectures, ["x86_64_v3"])

    def test_sync_catalog_duplicates_and_malformed_rows_fail_closed(self):
        with self.assertRaisesRegex(BridgeError, "Duplicate sync package"):
            self._run_compare(sync="core alpha 1.0-1\ncore alpha 1.1-1\n")
        with self.assertRaisesRegex(BridgeError, "Unexpected pacman -Sl"):
            self._run_compare(sync="not-a-valid-row\n")

    def test_sync_package_count_is_unique_names_across_repositories(self):
        report, _ = self._run_compare(
            sync=(
                "core alpha 1.0-1 [installed]\n"
                "extra alpha 1.0-1\n"
                "core beta 2.0-1 [installed]\n"
            )
        )
        self.assertEqual(report.target_sync_package_count, 2)

    def test_pacman_lock_appearing_during_sync_scan_aborts_comparison(self):
        lock = self.root / "target-db.lck"
        target = copy.deepcopy(self.target)
        runner = TargetComparisonRunner(target, sync_output="core alpha 1.0-1\n")

        def locking_runner(command, **kwargs):
            result = runner(command, **kwargs)
            if tuple(command) == ("pacman", "-Sl"):
                lock.touch()
            return result

        with patch("apt_pacman_bridge.system_migration._collect_inventory", return_value=target):
            with self.assertRaisesRegex(BridgeError, "database lock appeared during destination comparison"):
                compare_system_manifest(self.manifest, runner=locking_runner, lock_path=lock)

    def test_sync_catalog_accepts_pacman_installed_version_annotation(self):
        report, _ = self._run_compare(
            sync="core alpha 1.0-1 [installed: 0.9-1]\ncore beta 2.0-1\n"
        )
        self.assertTrue(report.ready)
        self.assertEqual(report.target_sync_package_count, 2)

    def test_sync_catalog_change_during_comparison_aborts(self):
        target = copy.deepcopy(self.target)
        calls = {"count": 0}

        class ChangingSyncRunner(TargetComparisonRunner):
            def __call__(inner, command, **kwargs):
                if tuple(command) == ("pacman", "-Sl"):
                    calls["count"] += 1
                    output = "core alpha 1.0-1\n" if calls["count"] == 1 else "core alpha 1.1-1\n"
                    return SimpleNamespace(returncode=0, stdout=output, stderr="")
                return super().__call__(command, **kwargs)

        runner = ChangingSyncRunner(target)
        with patch("apt_pacman_bridge.system_migration._collect_inventory", return_value=target):
            with self.assertRaisesRegex(BridgeError, "package/repository/sync state changed"):
                compare_system_manifest(
                    self.manifest,
                    runner=runner,
                    lock_path=self.root / "target-db.lck",
                )

    def test_sync_catalog_command_failure_fails_closed(self):
        with self.assertRaisesRegex(BridgeError, "sync database unavailable"):
            self._run_compare(sync_returncode=1, sync_stderr="sync database unavailable")

    def test_target_state_change_during_compare_aborts(self):
        target = copy.deepcopy(self.target)
        changed = [{"name": "alpha", "version": "9.9-9"}] + [
            {"name": item["name"], "version": item["version"]}
            for item in target["packages"] if item["name"] != "alpha"
        ]
        runner = TargetComparisonRunner(target)
        with patch(
            "apt_pacman_bridge.system_migration._collect_inventory",
            side_effect=[target, {**target, "packages": changed}],
        ):
            with self.assertRaisesRegex(BridgeError, "package/repository/sync state changed"):
                compare_system_manifest(
                    self.manifest,
                    runner=runner,
                    lock_path=self.root / "target-db.lck",
                )

    def test_os_and_pacman_version_differences_are_warnings_not_false_package_gaps(self):
        target = copy.deepcopy(self.target)
        target["source"]["os_version"] = "2027.01"
        target["source"]["pacman_version"] = "Pacman v8.0.0"
        report, _ = self._run_compare(target=target)
        self.assertTrue(report.ready)
        self.assertTrue(any("Operating-system version differs" in item for item in report.warnings))
        self.assertTrue(any("Pacman version differs" in item for item in report.warnings))

    def test_report_json_has_status_and_summary(self):
        report, _ = self._run_compare()
        payload = report.to_dict()
        self.assertEqual(payload["status"], "READY")
        self.assertTrue(payload["ready"])
        self.assertEqual(payload["summary"]["exact_installed"], 4)
        self.assertEqual(payload["summary"]["blockers"], 0)


if __name__ == "__main__":
    unittest.main()

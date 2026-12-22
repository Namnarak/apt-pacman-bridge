# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
import copy
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from apt_pacman_bridge.errors import BridgeError
from apt_pacman_bridge.system_migration import export_system_manifest, _read_manifest
from apt_pacman_bridge.system_migration_resolution import (
    _component_order,
    _pacman_dependency_order,
    resolve_system_manifest_dependencies,
)


class SourceFixtureRunner:
    @staticmethod
    def _info():
        template = """Installed From  : {repo}
Name            : {name}
Version         : {version}
Architecture    : x86_64
Groups          : None
Depends On      : {depends}
Optional Deps   : None
Required By     : {required}
Optional For    : None
Install Reason  : {reason}

"""
        return "".join([
            template.format(repo="core", name="alpha", version="1.0-1", depends="beta", required="None", reason="Explicitly installed"),
            template.format(repo="core", name="beta", version="2.0-1", depends="glibc", required="alpha", reason="Installed as a dependency for another package"),
            template.format(repo="None", name="gamma", version="3.0-1", depends="glibc", required="None", reason="Explicitly installed"),
            template.format(repo="core", name="delta", version="4.0-1", depends="glibc", required="None", reason="Installed as a dependency for another package"),
        ])

    def __call__(self, command, **kwargs):
        key = tuple(command)
        responses = {
            ("pacman", "-Q"): "alpha 1.0-1\nbeta 2.0-1\ngamma 3.0-1\ndelta 4.0-1\n",
            ("pacman", "-Qqe"): "alpha\ngamma\n",
            ("pacman", "-Qqd"): "beta\ndelta\n",
            ("pacman", "-Qqn"): "alpha\nbeta\ndelta\n",
            ("pacman", "-Qqm"): "gamma\n",
            ("pacman", "-Qdtq"): "delta\n",
            ("pacman", "-Qi"): self._info(),
            ("pacman", "-Qg"): "",
            ("pacman", "--version"): " .--. Pacman v7.1.0 - libalpm v16.0.1\n",
            ("pacman-conf", "--repo-list"): "core\n",
            ("pacman-conf", "--repo", "core", "Server"): "https://core.example/repo\n",
        }
        result = responses.get(key)
        if result is None:
            return SimpleNamespace(returncode=1, stdout="", stderr=f"unexpected source command: {key}")
        return SimpleNamespace(returncode=0, stdout=result, stderr="")


class TargetResolverRunner:
    def __init__(self, target, *, solver_output=None, solver_returncode=0, solver_stderr="",
                 sync_output=None, info_overrides=None):
        self.target = target
        self.solver_output = solver_output if solver_output is not None else (
            "libdep|1.0-1|core|10|x86_64\n"
            "beta|2.1-1|core|20|x86_64\n"
            "alpha|1.1-1|core|30|x86_64\n"
            "delta|4.1-1|core|15|any\n"
        )
        self.solver_returncode = solver_returncode
        self.solver_stderr = solver_stderr
        self.sync_output = sync_output if sync_output is not None else (
            "core alpha 1.1-1\n"
            "core beta 2.1-1\n"
            "core delta 4.1-1\n"
            "core libdep 1.0-1\n"
        )
        self.info_overrides = info_overrides or {}
        self.calls = []

    @staticmethod
    def _info(name, version, arch, depends="None", provides="None"):
        return (
            f"Repository      : core\n"
            f"Name            : {name}\n"
            f"Version         : {version}\n"
            f"Architecture    : {arch}\n"
            f"Provides        : {provides}\n"
            f"Depends On      : {depends}\n"
            "Optional Deps   : None\n"
        )

    def __call__(self, command, **kwargs):
        key = tuple(command)
        self.calls.append(key)
        if key == ("pacman", "-Sl"):
            return SimpleNamespace(returncode=0, stdout=self.sync_output, stderr="")
        if key == ("pacman-conf", "Architecture"):
            return SimpleNamespace(returncode=0, stdout="x86_64\n", stderr="")
        if key[:2] == ("pacman", "-Sp"):
            return SimpleNamespace(
                returncode=self.solver_returncode,
                stdout=self.solver_output,
                stderr=self.solver_stderr,
            )
        if len(key) >= 3 and key[:2] == ("pacman", "-Si"):
            details = {
                "libdep": self._info("libdep", "1.0-1", "x86_64"),
                "beta": self._info("beta", "2.1-1", "x86_64", depends="libdep"),
                "alpha": self._info("alpha", "1.1-1", "x86_64", depends="beta"),
                "delta": self._info("delta", "4.1-1", "any"),
            }
            records = []
            for repo_name in key[2:]:
                repo, name = repo_name.split("/", 1)
                value = self.info_overrides.get(name, details.get(name))
                if value is None:
                    return SimpleNamespace(returncode=1, stdout="", stderr=f"unknown sync package {repo_name}")
                records.append(value)
            return SimpleNamespace(returncode=0, stdout="\n".join(records), stderr="")
        return SimpleNamespace(returncode=1, stdout="", stderr=f"unexpected target command: {key}")


class SystemMigrationDependencyResolutionTests(unittest.TestCase):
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
        self.source, _ = _read_manifest(self.manifest)
        self.target = copy.deepcopy(self.source)
        self.target["packages"] = [
            item for item in self.target["packages"] if item["name"] == "gamma"
        ]
        self.target["summary"]["installed"] = 1
        self.target["summary"]["explicit"] = 1
        self.target["summary"]["dependencies"] = 0
        self.target["summary"]["native"] = 0
        self.target["summary"]["foreign"] = 1
        self.target["summary"]["orphan_dependencies"] = 0
        self.target["dependency_groups"] = {
            "explicit": ["gamma"],
            "explicit_repository": [],
            "explicit_foreign": ["gamma"],
            "dependencies": [],
            "orphan_dependencies": [],
            "foreign_packages": ["gamma"],
        }
        self.target["repository_unknown_packages"] = []
        self.target["summary"]["repository_unknown_packages"] = 0
        self.target["package_architectures"] = {"x86_64": 1}

    def _resolve(self, *, target=None, runner=None, lock_path=None, side_effect=None):
        target = copy.deepcopy(target if target is not None else self.target)
        runner = runner or TargetResolverRunner(target)
        kwargs = {
            "runner": runner,
            "lock_path": lock_path or self.root / "target-db.lck",
            "cpuinfo_path": self.root / "cpuinfo",
        }
        (self.root / "cpuinfo").write_text("processor : 0\nflags : sse2\n")
        with patch(
            "apt_pacman_bridge.system_migration_resolution._collect_inventory",
            side_effect=side_effect if side_effect is not None else [target, target],
        ):
            plan = resolve_system_manifest_dependencies(self.manifest, **kwargs)
        return plan, runner

    def test_resolves_target_closure_and_orders_dependencies_before_dependents(self):
        plan, runner = self._resolve()
        self.assertTrue(plan.ready)
        self.assertEqual(plan.requested_roots, ["alpha", "beta", "delta"])
        self.assertEqual(
            {item["name"] for item in plan.pacman_packages},
            {"alpha", "beta", "delta", "libdep"},
        )
        self.assertEqual(plan.additional_dependencies, ["libdep"])
        self.assertRegex(plan.target_inventory_sha256, r"^[0-9a-f]{64}$")
        self.assertRegex(plan.sync_catalog_sha256, r"^[0-9a-f]{64}$")
        self.assertEqual(plan.pacman_architectures, ["x86_64"])
        self.assertIn("x86_64", plan.supported_target_architectures)
        desired_reasons = {item["name"]: item["desired_install_reason"] for item in plan.pacman_packages}
        self.assertEqual(desired_reasons, {
            "alpha": "explicit",
            "beta": "dependency",
            "delta": "dependency",
            "libdep": "dependency",
        })
        self.assertEqual(plan.total_download_size_bytes, 75)
        position = {
            name: index
            for index, group in enumerate(plan.pacman_install_groups)
            for name in group["packages"]
        }
        self.assertLess(position["libdep"], position["beta"])
        self.assertLess(position["beta"], position["alpha"])
        self.assertIn(("pacman", "-Sp", "--needed", "--print-format", "%n|%v|%r|%s|%a", "--", "alpha", "beta", "delta"), runner.calls)
        self.assertFalse(any(command[:2] == ("pacman", "-Sy") for command in runner.calls))
        self.assertFalse(any(command[:2] in {("pacman", "-S"), ("pacman", "-U"), ("pacman", "-R")} for command in runner.calls))

    def test_missing_foreign_package_is_manual_blocker_not_a_pacman_root(self):
        target = copy.deepcopy(self.target)
        target["packages"] = []
        target["summary"].update(installed=0, explicit=0, dependencies=0, native=0, foreign=0, orphan_dependencies=0)
        target["dependency_groups"] = {
            "explicit": [], "explicit_repository": [], "explicit_foreign": [],
            "dependencies": [], "orphan_dependencies": [], "foreign_packages": [],
        }
        target["repository_unknown_packages"] = []
        target["summary"]["repository_unknown_packages"] = 0
        target["package_architectures"] = {}
        runner = TargetResolverRunner(target)
        plan, runner = self._resolve(target=target, runner=runner)
        self.assertFalse(plan.ready)
        self.assertEqual([item["name"] for item in plan.missing_foreign_packages], ["gamma"])
        self.assertNotIn("gamma", plan.requested_roots)
        self.assertTrue(any("foreign package" in item for item in plan.blockers))

    def test_missing_exact_name_package_is_blocked(self):
        runner = TargetResolverRunner(
            self.target,
            sync_output="core beta 2.1-1\ncore delta 4.1-1\ncore libdep 1.0-1\n",
            solver_output=(
                "libdep|1.0-1|core|10|x86_64\n"
                "beta|2.1-1|core|20|x86_64\n"
                "delta|4.1-1|core|15|any\n"
            ),
        )
        plan, _ = self._resolve(runner=runner)
        self.assertFalse(plan.ready)
        self.assertEqual([item["name"] for item in plan.missing_explicit_unavailable], ["alpha"])
        self.assertTrue(any("explicit repository package" in item for item in plan.blockers))

    def test_pacman_solver_failure_blocks_plan(self):
        runner = TargetResolverRunner(
            self.target,
            solver_returncode=1,
            solver_stderr="unresolvable dependency 'missing-capability'",
        )
        plan, _ = self._resolve(runner=runner)
        self.assertFalse(plan.ready)
        self.assertEqual(plan.pacman_packages, [])
        self.assertTrue(any("could not resolve" in item for item in plan.blockers))
        self.assertTrue(any("missing-capability" in item for item in plan.blockers))

    def test_malformed_print_format_fails_closed(self):
        runner = TargetResolverRunner(self.target, solver_output="alpha|1.0|core|not-a-size|x86_64\n")
        with self.assertRaisesRegex(BridgeError, "Invalid package data"):
            self._resolve(runner=runner)

    def test_selected_metadata_mismatch_fails_closed(self):
        runner = TargetResolverRunner(
            self.target,
            info_overrides={
                "alpha": TargetResolverRunner._info("alpha", "9.9-9", "x86_64", depends="beta")
            },
        )
        with self.assertRaisesRegex(BridgeError, "sync metadata changed"):
            self._resolve(runner=runner)

    def test_database_lock_appearing_during_resolution_aborts(self):
        lock = self.root / "target-db.lck"
        target = copy.deepcopy(self.target)
        class LockRunner(TargetResolverRunner):
            def __call__(self, command, **kwargs):
                result = super().__call__(command, **kwargs)
                if tuple(command)[:2] == ("pacman", "-Sp"):
                    lock.write_text("locked")
                return result
        runner = LockRunner(target)
        with self.assertRaisesRegex(BridgeError, "lock appeared"):
            self._resolve(runner=runner, lock_path=lock)

    def test_target_change_between_first_and_final_inventory_aborts(self):
        changed = copy.deepcopy(self.target)
        changed["source"]["pacman_version"] = "Pacman v9.9"
        with self.assertRaisesRegex(BridgeError, "state.*changed"):
            self._resolve(side_effect=[self.target, changed])

    def test_dependency_cycles_are_reported_as_one_group(self):
        groups = _component_order(
            {"a", "b", "c", "d"},
            {"a": {"b"}, "b": {"a"}, "c": {"b"}, "d": set()},
        )
        self.assertEqual(groups[0], {"packages": ["a", "b"], "cyclic": True})
        self.assertEqual(groups[1:], [
            {"packages": ["c"], "cyclic": False},
            {"packages": ["d"], "cyclic": False},
        ])

    def test_virtual_provider_metadata_orders_provider_before_consumer(self):
        packages = [
            {"name": "runtime-provider"},
            {"name": "consumer"},
        ]
        metadata = {
            "runtime-provider": {"Provides": "virtual-runtime=1.2", "Depends On": "None"},
            "consumer": {"Provides": "None", "Depends On": "virtual-runtime>=1.0"},
        }
        groups, warnings = _pacman_dependency_order(packages, metadata)
        self.assertEqual(groups, [
            {"packages": ["runtime-provider"], "cyclic": False},
            {"packages": ["consumer"], "cyclic": False},
        ])
        self.assertEqual(warnings, [])

    def test_ambiguous_virtual_providers_warn_without_guessing_order(self):
        packages = [
            {"name": "provider-a"},
            {"name": "provider-b"},
            {"name": "consumer"},
        ]
        metadata = {
            "provider-a": {"Provides": "virtual-runtime", "Depends On": "None"},
            "provider-b": {"Provides": "virtual-runtime", "Depends On": "None"},
            "consumer": {"Provides": "None", "Depends On": "virtual-runtime"},
        }
        groups, warnings = _pacman_dependency_order(packages, metadata)
        self.assertTrue(any("ambiguous" in warning for warning in warnings))
        positions = {
            name: index
            for index, group in enumerate(groups)
            for name in group["packages"]
        }
        self.assertNotEqual(positions["consumer"], positions["provider-a"])
        self.assertNotEqual(positions["consumer"], positions["provider-b"])
        self.assertEqual(sum(len(group["packages"]) for group in groups), 3)

    def test_all_missing_repository_roots_are_not_installed_or_downloaded(self):
        plan, runner = self._resolve()
        self.assertTrue(plan.ready)
        self.assertTrue(any(command[:2] == ("pacman", "-Sp") for command in runner.calls))
        self.assertFalse(any(command[:2] == ("pacman", "-Sw") for command in runner.calls))
        self.assertFalse(any(command[:2] == ("pacman", "-S") for command in runner.calls))
        metadata_calls = [command for command in runner.calls if command[:2] == ("pacman", "-Si")]
        self.assertEqual(len(metadata_calls), 2)  # initial metadata pass and consistency recheck
        self.assertEqual(len(metadata_calls[0]) - 2, 4)  # one bounded batch for all candidates


if __name__ == "__main__":
    unittest.main()

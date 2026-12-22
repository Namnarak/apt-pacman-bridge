# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
import hashlib
import json
import os
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from apt_pacman_bridge.errors import BridgeError
from apt_pacman_bridge.system_migration import export_system_manifest
from apt_pacman_bridge.system_migration_executor import (
    execute_system_migration_transaction,
    preflight_system_migration_transaction,
    recover_system_migration_execution,
    rollback_system_migration_execution,
    list_migration_snapshots,
    audit_migration_snapshots,
    prune_migration_snapshots,
    _remove_orphan_snapshot_directory,
    _journal_digest,
)
from apt_pacman_bridge.system_migration_transaction import (
    approve_system_migration_transaction,
    create_system_migration_transaction,
)
from test_system_migration import PacmanFixtureRunner


class MigrationPlan:
    def __init__(self, source: Path, *, ready=True, desired_reason="explicit", empty=False):
        self.data = {
            "source_manifest": str(source.resolve()),
            "source_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
            "target_architecture": "x86_64",
            "target_os": "FixtureOS",
            "source_package_count": 1,
            "target_package_count": 1,
            "target_sync_package_count": 1,
            "target_inventory_sha256": "1" * 64,
            "sync_catalog_sha256": "2" * 64,
            "pacman_architectures": ["x86_64"],
            "supported_target_architectures": ["x86_64"],
            "requested_roots": ["alpha"] if ready and not empty else [],
            "pacman_packages": ([{
                "name": "alpha",
                "version": "1.2-1",
                "repository": "core",
                "download_size_bytes": 2048,
                "architecture": "x86_64",
                "desired_install_reason": desired_reason,
            }] if ready and not empty else []),
            "pacman_install_groups": ([{"packages": ["alpha"], "cyclic": False}] if ready and not empty else []),
            "source_dependency_groups": [],
            "additional_dependencies": [],
            "missing_explicit_unavailable": [],
            "missing_dependency_unavailable": [],
            "missing_foreign_packages": [],
            "incompatible_package_architectures": [],
            "total_download_size_bytes": 2048 if ready and not empty else 0,
            "blockers": [] if ready else ["blocked"],
            "warnings": [],
            "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "ready": ready,
            "status": "READY" if ready else "BLOCKED",
            "summary": {
                "source_packages": 1,
                "target_packages": 1,
                "sync_packages": 1,
                "requested_roots": 1 if ready and not empty else 0,
                "pacman_packages": 1 if ready and not empty else 0,
                "desired_explicit": 1 if ready and not empty and desired_reason == "explicit" else 0,
                "desired_dependency": 1 if ready and not empty and desired_reason == "dependency" else 0,
                "additional_dependencies": 0,
                "manual_foreign_packages": 0,
                "missing_explicit_unavailable": 0,
                "missing_dependency_unavailable": 0,
                "incompatible_architectures": 0,
                "download_size_bytes": 2048 if ready and not empty else 0,
                "blockers": 0 if ready else 1,
                "warnings": 0,
            },
        }

    def to_dict(self):
        return dict(self.data)


class FixtureResolver:
    def __init__(self, source: Path, *, ready=True, desired_reason="explicit", empty=False):
        self.source = source
        self.ready = ready
        self.desired_reason = desired_reason
        self.empty = empty
        self.calls = 0

    def __call__(self, source_manifest):
        self.calls += 1
        return MigrationPlan(
            Path(source_manifest),
            ready=self.ready,
            desired_reason=self.desired_reason,
            empty=self.empty,
        )


class PacmanExecutorRunner:
    def __init__(self, *, selected_version="1.2-1", download_version="1.2-1",
                 download_architecture="x86_64", fail_install=False,
                 partial_install=False, mutate_on_download=False,
                 tamper_archive_on_preflight=False,
                 cache_dir=None,
                 fail_restore=False,
                 fail_removal=False,
                 partial_removal=False,
                 local_preflight_output="alpha|1.2-1|2048|local\n"):
        self.calls = []
        self.selected_version = selected_version
        self.download_version = download_version
        self.download_architecture = download_architecture
        self.fail_install = fail_install
        self.partial_install = partial_install
        self.mutate_on_download = mutate_on_download
        self.tamper_archive_on_preflight = tamper_archive_on_preflight
        self.cache_dir = Path(cache_dir) if cache_dir is not None else None
        self.fail_restore = fail_restore
        self.fail_removal = fail_removal
        self.partial_removal = partial_removal
        self.required_by = {}
        self.installed_architecture = {}
        self.local_preflight_output = local_preflight_output
        self.installed = {"base": "1.0-1"}
        self.explicit = {"base"}
        self.dependencies = set()

    @staticmethod
    def _result(code=0, stdout="", stderr=""):
        return SimpleNamespace(returncode=code, stdout=stdout, stderr=stderr)

    def _archive_identity(self, path):
        path = Path(path)
        try:
            fields = path.read_text(encoding="utf-8").strip().split()
        except (OSError, UnicodeError):
            fields = []
        if len(fields) == 2 and fields[0].isidentifier():
            return fields[0], fields[1]
        name = path.name.split("-", 1)[0]
        if name and name.replace("_", "").isalnum():
            return name, self.download_version
        return "alpha", self.download_version

    def __call__(self, command, **kwargs):
        command = [str(item) for item in command]
        self.calls.append(command)
        args = command[1:] if command and command[0] == "pacman" else command
        if command[:1] == ["pacman-conf"] and command[1:2] == ["CacheDir"]:
            if self.cache_dir is None:
                return self._result(1, stderr="no fixture cache configured")
            return self._result(stdout=str(self.cache_dir) + "\n")
        if args[:1] == ["-Sl"]:
            return self._result(stdout=f"core alpha {self.selected_version}\n")
        if args[:1] == ["-Sp"]:
            return self._result(stdout=(
                f"alpha|{self.selected_version}|core|2048|x86_64\n"
            ))
        if command[:1] == ["vercmp"]:
            current, target = command[1], command[2]
            def parts(value):
                return tuple(int(part) if part.isdigit() else part for part in value.replace("-", ".").split("."))
            try:
                left, right = parts(current), parts(target)
                comparison = "1" if left > right else "-1" if left < right else "0"
            except TypeError:
                comparison = "0"
            return self._result(stdout=comparison + "\n")
        if args[:1] == ["-Q"]:
            return self._result(stdout="".join(
                f"{name} {version}\n" for name, version in sorted(self.installed.items())
            ))
        if args[:1] == ["-Qqe"]:
            return self._result(stdout="".join(f"{name}\n" for name in sorted(self.explicit)))
        if args[:1] == ["-Qqd"]:
            return self._result(stdout="".join(f"{name}\n" for name in sorted(self.dependencies)))
        if args[:1] == ["-Qp"]:
            name, version = self._archive_identity(args[-1])
            return self._result(stdout=f"{name} {version}\n")
        if args[:1] == ["-Qip"]:
            name, version = self._archive_identity(args[-1])
            return self._result(stdout=(
                f"Name            : {name}\n"
                f"Version         : {version}\n"
                f"Architecture    : {self.download_architecture}\n"
                f"Description     : fixture\n"
            ))
        if args[:1] == ["-Qi"]:
            name = args[-1]
            dependents = sorted(self.required_by.get(name, set()))
            required_by = " ".join(dependents) if dependents else "None"
            return self._result(stdout=(
                f"Name            : {name}\n"
                f"Version         : {self.installed.get(name, self.download_version)}\n"
                f"Architecture    : {self.installed_architecture.get(name, self.download_architecture)}\n"
                f"Required By     : {required_by}\n"
                f"Description     : fixture\n"
            ))
        if args[:1] == ["-Sw"]:
            cachedir = Path(args[args.index("--cachedir") + 1])
            cachedir.mkdir(parents=True, exist_ok=True)
            (cachedir / f"alpha-{self.download_version}-{self.download_architecture}.pkg.tar.zst").write_bytes(b"fixture package bytes")
            if self.mutate_on_download:
                self.installed["unrelated"] = "2.0-1"
            return self._result()
        if args[:1] == ["-Qip"]:
            name, version = self._archive_identity(args[-1])
            return self._result(stdout=(
                f"Name            : {name}\n"
                f"Version         : {version}\n"
                f"Architecture    : {self.download_architecture}\n"
                f"Description     : fixture\n"
            ))
        if args[:1] == ["-Up"]:
            if self.tamper_archive_on_preflight:
                Path(args[-1]).write_bytes(b"tampered after archive verification")
            if self.local_preflight_output != "alpha|1.2-1|2048|local\n" and any(
                "/apt-pacman-migration-" in path for path in args
            ):
                return self._result(stdout=self.local_preflight_output)
            paths = args[args.index("--") + 1:] if "--" in args else args[1:]
            lines = []
            for path in paths:
                name, version = self._archive_identity(path)
                lines.append(f"{name}|{version}|2048|local")
            return self._result(stdout="\n".join(lines) + ("\n" if lines else ""))
        if args[:1] == ["-Rp"]:
            names = args[args.index("--") + 1:] if "--" in args else args[1:]
            for name in names:
                external = self.required_by.get(name, set()) - set(names)
                if external:
                    return self._result(1, stderr=f"{name} is required by {', '.join(sorted(external))}")
            return self._result(stdout="".join(f"{name}\n" for name in names))
        if args[:1] == ["-R"]:
            names = args[args.index("--") + 1:] if "--" in args else args[1:]
            if self.fail_removal:
                return self._result(1, stderr="fixture removal rejected")
            for name in names:
                self.installed.pop(name, None)
                self.explicit.discard(name)
                self.dependencies.discard(name)
                if self.partial_removal:
                    return self._result(1, stderr="fixture removal interrupted after first package")
            return self._result()
        if args[:1] == ["-U"]:
            paths = args[args.index("--") + 1:] if "--" in args else args[1:]
            is_restore = any("/snapshots/" in path for path in paths)
            if is_restore and self.fail_restore:
                return self._result(1, stderr="fixture rollback restore rejected")
            if self.partial_install and not is_restore:
                self.installed["alpha"] = "1.2-1"
                self.explicit.add("alpha")
                return self._result(1, stderr="fixture partial transaction")
            if self.fail_install and not is_restore:
                return self._result(1, stderr="fixture install rejected")
            for path in paths:
                name, version = self._archive_identity(path)
                self.installed[name] = version
                self.explicit.add(name)
                self.dependencies.discard(name)
            return self._result()
        if args[:2] == ["-D", "--asexplicit"]:
            names = args[args.index("--") + 1:] if "--" in args else args[2:]
            self.explicit.update(names)
            self.dependencies.difference_update(names)
            return self._result()
        if args[:2] == ["-D", "--asdeps"]:
            names = args[args.index("--") + 1:] if "--" in args else args[2:]
            self.dependencies.update(names)
            self.explicit.difference_update(names)
            return self._result()
        return self._result(1, stderr=f"unexpected command: {command!r}")



class SystemMigrationExecutorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / "source.json"
        export_system_manifest(
            self.source,
            runner=PacmanFixtureRunner(),
            lock_path=self.root / "source-db.lck",
        )
        self.transaction = self.root / "approved.apmtx"
        self.resolver = FixtureResolver(self.source)
        self.create_report = create_system_migration_transaction(
            self.source,
            self.transaction,
            resolver=self.resolver,
        )
        self.approve_report = approve_system_migration_transaction(
            self.transaction,
            approver="Phase 20 Test Reviewer",
            expected_plan_sha256=self.create_report["plan_sha256"],
            confirm="APPROVE",
            resolver=self.resolver,
        )
        self.lock = self.root / "db.lck"
        self.state_env = patch.dict(os.environ, {"XDG_STATE_HOME": str(self.root / "state")})
        self.state_env.start()
        self.addCleanup(self.state_env.stop)

    def _cached_archive(self, runner, name="alpha", version="1.1-1", *, signature=True):
        runner.cache_dir = self.root / "pacman-cache"
        runner.cache_dir.mkdir(parents=True, exist_ok=True)
        path = runner.cache_dir / f"{name}-{version}-x86_64.pkg.tar.zst"
        path.write_text(f"{name} {version}\n", encoding="utf-8")
        if signature:
            Path(str(path) + ".sig").write_text("fixture signature\n", encoding="utf-8")
        return path

    def _rollback_fixture(self, runner, applied):
        with patch("apt_pacman_bridge.system_migration_executor.os.geteuid", return_value=0):
            return rollback_system_migration_execution(
                applied["execution_id"],
                confirm_plan_sha256=applied["plan_sha256"],
                confirm="ROLLBACK",
                runner=runner,
                lock_path=self.lock,
            )

    def _execute_fixture_apply(self, runner):
        with patch("apt_pacman_bridge.system_migration_executor.os.geteuid", return_value=0):
            return execute_system_migration_transaction(
                self.transaction,
                confirm_plan_sha256=self.create_report["plan_sha256"],
                confirm="APPLY",
                resolver=self.resolver,
                runner=runner,
                lock_path=self.lock,
            )

    def _create_approved_transaction(self, name, resolver):
        transaction = self.root / name
        created = create_system_migration_transaction(
            self.source,
            transaction,
            resolver=resolver,
        )
        approve_system_migration_transaction(
            transaction,
            approver="Phase 20 Test Reviewer",
            expected_plan_sha256=created["plan_sha256"],
            confirm="APPROVE",
            resolver=resolver,
        )
        return transaction, created

    def test_preflight_revalidates_approved_plan_and_solver_selection(self):
        runner = PacmanExecutorRunner()
        report = preflight_system_migration_transaction(
            self.transaction,
            resolver=self.resolver,
            runner=runner,
            lock_path=self.lock,
        )
        self.assertEqual(report["status"], "READY")
        self.assertTrue(report["approval_valid"])
        self.assertTrue(report["destination_current"])
        self.assertEqual(report["package_count"], 1)
        self.assertTrue(any("alpha>=1.2-1" in token for token in report["targets"]))
        self.assertFalse(report["downloads_started"])
        self.assertFalse(report["package_changes_started"])
        self.assertFalse(any(cmd[1:2] in (["-Sw"], ["-U"], ["-S"]) for cmd in runner.calls))

    def test_preflight_rejects_pending_transaction(self):
        pending = self.root / "pending.apmtx"
        create_system_migration_transaction(
            self.source,
            pending,
            resolver=self.resolver,
        )
        with self.assertRaisesRegex(BridgeError, "must be explicitly approved"):
            preflight_system_migration_transaction(
                pending,
                resolver=self.resolver,
                runner=PacmanExecutorRunner(),
                lock_path=self.lock,
            )

    def test_preflight_rejects_solver_version_or_package_set_drift(self):
        runner = PacmanExecutorRunner(selected_version="1.3-1")
        with self.assertRaisesRegex(BridgeError, "no longer selects"):
            preflight_system_migration_transaction(
                self.transaction,
                resolver=self.resolver,
                runner=runner,
                lock_path=self.lock,
            )
        self.assertFalse(any(cmd[1:2] in (["-Sw"], ["-U"]) for cmd in runner.calls))

    def test_preflight_rejects_a_downgrade_of_an_already_installed_package(self):
        runner = PacmanExecutorRunner()
        runner.installed["alpha"] = "1.3-1"
        runner.explicit.add("alpha")
        with self.assertRaisesRegex(BridgeError, "would downgrade"):
            preflight_system_migration_transaction(
                self.transaction,
                resolver=self.resolver,
                runner=runner,
                lock_path=self.lock,
            )
        self.assertFalse(any(cmd[1:2] == ["-Sw"] for cmd in runner.calls))

    def test_preflight_refuses_pacman_lock(self):
        self.lock.touch()
        with self.assertRaisesRegex(BridgeError, "database lock"):
            preflight_system_migration_transaction(
                self.transaction,
                resolver=self.resolver,
                runner=PacmanExecutorRunner(),
                lock_path=self.lock,
            )

    def test_apply_requires_exact_confirmation_and_plan_hash(self):
        runner = PacmanExecutorRunner()
        with self.assertRaisesRegex(BridgeError, "full 64-character"):
            execute_system_migration_transaction(
                self.transaction,
                confirm_plan_sha256="bad",
                confirm="APPLY",
                resolver=self.resolver,
                runner=runner,
                lock_path=self.lock,
            )
        with self.assertRaisesRegex(BridgeError, "exact confirmation"):
            execute_system_migration_transaction(
                self.transaction,
                confirm_plan_sha256=self.create_report["plan_sha256"],
                confirm="YES",
                resolver=self.resolver,
                runner=runner,
                lock_path=self.lock,
            )
        self.assertFalse(any(cmd[1:2] == ["-Sw"] for cmd in runner.calls))

    def test_apply_rejects_wrong_plan_hash_before_download(self):
        runner = PacmanExecutorRunner()
        with self.assertRaisesRegex(BridgeError, "does not match"):
            execute_system_migration_transaction(
                self.transaction,
                confirm_plan_sha256="0" * 64,
                confirm="APPLY",
                resolver=self.resolver,
                runner=runner,
                lock_path=self.lock,
            )
        self.assertFalse(any(cmd[1:2] == ["-Sw"] for cmd in runner.calls))

    def test_apply_downloads_verifies_archives_and_runs_one_local_transaction(self):
        runner = PacmanExecutorRunner()
        with patch("apt_pacman_bridge.system_migration_executor.os.geteuid", return_value=0):
            report = execute_system_migration_transaction(
                self.transaction,
                confirm_plan_sha256=self.create_report["plan_sha256"],
                confirm="APPLY",
                resolver=self.resolver,
                runner=runner,
                lock_path=self.lock,
            )
        self.assertEqual(report["status"], "SUCCEEDED")
        self.assertEqual(report["package_count"], 1)
        self.assertTrue(report["installed_reasons_applied"])
        self.assertTrue(any(cmd[1:2] == ["-Sw"] for cmd in runner.calls))
        self.assertTrue(any(cmd[1:2] == ["-Up"] for cmd in runner.calls))
        install_commands = [cmd for cmd in runner.calls if cmd[1:2] == ["-U"]]
        self.assertEqual(len(install_commands), 1)
        self.assertTrue(any(cmd[1:2] == ["-D"] and "--asexplicit" in cmd for cmd in runner.calls))
        self.assertFalse(any(cmd[1:2] == ["-S"] for cmd in runner.calls))
        self.assertEqual(runner.installed["alpha"], "1.2-1")
        recovery = recover_system_migration_execution(report["execution_id"], runner=runner, lock_path=self.lock)
        self.assertEqual(recovery["observed_state"], "APPLIED")
        self.assertTrue(recovery["read_only"])
        self.assertFalse(recovery["journal_updated"])

    def test_apply_rejects_downloaded_archive_version_drift_before_install(self):
        runner = PacmanExecutorRunner(download_version="1.3-1")
        with patch("apt_pacman_bridge.system_migration_executor.os.geteuid", return_value=0):
            with self.assertRaisesRegex(BridgeError, "does not match approved"):
                execute_system_migration_transaction(
                    self.transaction,
                    confirm_plan_sha256=self.create_report["plan_sha256"],
                    confirm="APPLY",
                    resolver=self.resolver,
                    runner=runner,
                    lock_path=self.lock,
                )
        self.assertFalse(any(cmd[1:2] == ["-U"] for cmd in runner.calls))

    def test_apply_records_failed_journal_when_pacman_returns_failure(self):
        runner = PacmanExecutorRunner(fail_install=True)
        with patch("apt_pacman_bridge.system_migration_executor.os.geteuid", return_value=0):
            with self.assertRaisesRegex(BridgeError, "is failed"):
                execute_system_migration_transaction(
                    self.transaction,
                    confirm_plan_sha256=self.create_report["plan_sha256"],
                    confirm="APPLY",
                    resolver=self.resolver,
                    runner=runner,
                    lock_path=self.lock,
                )
        state_root = self.root / "state" / "apt-pacman-bridge" / "system-migrations"
        journals = list(state_root.glob("*.json"))
        self.assertEqual(len(journals), 1)
        journal = json.loads(journals[0].read_text())
        self.assertEqual(journal["status"], "failed")
        recovery = recover_system_migration_execution(journal["transaction_id"], runner=runner, lock_path=self.lock)
        self.assertEqual(recovery["observed_state"], "NOT_APPLIED")

    def test_partial_pacman_result_is_journaled_as_incomplete(self):
        runner = PacmanExecutorRunner(partial_install=True)
        with patch("apt_pacman_bridge.system_migration_executor.os.geteuid", return_value=0):
            with self.assertRaisesRegex(BridgeError, "is incomplete"):
                execute_system_migration_transaction(
                    self.transaction,
                    confirm_plan_sha256=self.create_report["plan_sha256"],
                    confirm="APPLY",
                    resolver=self.resolver,
                    runner=runner,
                    lock_path=self.lock,
                )
        state_root = self.root / "state" / "apt-pacman-bridge" / "system-migrations"
        journal = json.loads(next(state_root.glob("*.json")).read_text())
        self.assertEqual(journal["status"], "incomplete")

    def test_apply_rejects_downloaded_architecture_drift_before_install(self):
        runner = PacmanExecutorRunner(download_architecture="aarch64")
        with patch("apt_pacman_bridge.system_migration_executor.os.geteuid", return_value=0):
            with self.assertRaisesRegex(BridgeError, "does not match approved"):
                execute_system_migration_transaction(
                    self.transaction,
                    confirm_plan_sha256=self.create_report["plan_sha256"],
                    confirm="APPLY",
                    resolver=self.resolver,
                    runner=runner,
                    lock_path=self.lock,
                )
        self.assertFalse(any(cmd[1:2] == ["-U"] for cmd in runner.calls))

    def test_apply_rejects_local_transaction_package_set_drift(self):
        runner = PacmanExecutorRunner(local_preflight_output="alpha|9.9-9|2048|local\n")
        with patch("apt_pacman_bridge.system_migration_executor.os.geteuid", return_value=0):
            with self.assertRaisesRegex(BridgeError, "did not select exactly"):
                execute_system_migration_transaction(
                    self.transaction,
                    confirm_plan_sha256=self.create_report["plan_sha256"],
                    confirm="APPLY",
                    resolver=self.resolver,
                    runner=runner,
                    lock_path=self.lock,
                )
        self.assertFalse(any(cmd[1:2] == ["-U"] for cmd in runner.calls))

    def test_apply_rechecks_archive_digest_after_local_preflight(self):
        runner = PacmanExecutorRunner(tamper_archive_on_preflight=True)
        with patch("apt_pacman_bridge.system_migration_executor.os.geteuid", return_value=0):
            with self.assertRaisesRegex(BridgeError, "SHA-256 changed before apply"):
                execute_system_migration_transaction(
                    self.transaction,
                    confirm_plan_sha256=self.create_report["plan_sha256"],
                    confirm="APPLY",
                    resolver=self.resolver,
                    runner=runner,
                    lock_path=self.lock,
                )
        self.assertFalse(any(cmd[1:2] == ["-U"] for cmd in runner.calls))

    def test_apply_detects_installed_inventory_drift_after_download(self):
        runner = PacmanExecutorRunner(mutate_on_download=True)
        with patch("apt_pacman_bridge.system_migration_executor.os.geteuid", return_value=0):
            with self.assertRaisesRegex(BridgeError, "inventory changed during download"):
                execute_system_migration_transaction(
                    self.transaction,
                    confirm_plan_sha256=self.create_report["plan_sha256"],
                    confirm="APPLY",
                    resolver=self.resolver,
                    runner=runner,
                    lock_path=self.lock,
                )
        self.assertFalse(any(cmd[1:2] == ["-U"] for cmd in runner.calls))

    def test_execution_journal_tampering_is_detected(self):
        runner = PacmanExecutorRunner()
        with patch("apt_pacman_bridge.system_migration_executor.os.geteuid", return_value=0):
            report = execute_system_migration_transaction(
                self.transaction,
                confirm_plan_sha256=self.create_report["plan_sha256"],
                confirm="APPLY",
                resolver=self.resolver,
                runner=runner,
                lock_path=self.lock,
            )
        journal_path = Path(report["journal"])
        journal = json.loads(journal_path.read_text())
        journal["packages"][0]["expected_version"] = "9.9-9"
        journal_path.write_text(json.dumps(journal))
        with self.assertRaisesRegex(BridgeError, "integrity hash"):
            recover_system_migration_execution(report["execution_id"], runner=runner, lock_path=self.lock)

    def test_dependency_reason_is_restored_after_install(self):
        resolver = FixtureResolver(self.source, desired_reason="dependency")
        transaction, created = self._create_approved_transaction("dependency.apmtx", resolver)
        runner = PacmanExecutorRunner()
        with patch("apt_pacman_bridge.system_migration_executor.os.geteuid", return_value=0):
            report = execute_system_migration_transaction(
                transaction,
                confirm_plan_sha256=created["plan_sha256"],
                confirm="APPLY",
                resolver=resolver,
                runner=runner,
                lock_path=self.lock,
            )
        self.assertEqual(report["status"], "SUCCEEDED")
        self.assertIn("alpha", runner.dependencies)
        self.assertNotIn("alpha", runner.explicit)
        self.assertTrue(any(cmd[1:2] == ["-D"] and "--asdeps" in cmd for cmd in runner.calls))

    def test_empty_approved_transaction_is_noop_without_pacman_apply_or_journal(self):
        resolver = FixtureResolver(self.source, empty=True)
        transaction, created = self._create_approved_transaction("empty.apmtx", resolver)
        runner = PacmanExecutorRunner()
        report = preflight_system_migration_transaction(
            transaction,
            resolver=resolver,
            runner=runner,
            lock_path=self.lock,
        )
        self.assertEqual(report["status"], "NOOP")
        applied = execute_system_migration_transaction(
            transaction,
            confirm_plan_sha256=created["plan_sha256"],
            confirm="APPLY",
            resolver=resolver,
            runner=runner,
            lock_path=self.lock,
        )
        self.assertEqual(applied["status"], "NOOP")
        self.assertFalse(any(cmd[1:2] in (["-Sw"], ["-U"], ["-S"]) for cmd in runner.calls))
        state_root = self.root / "state" / "apt-pacman-bridge" / "system-migrations"
        self.assertFalse(list(state_root.glob("*.json")))

    def test_cache_archive_lookup_ignores_detached_signature_sidecar(self):
        from apt_pacman_bridge.system_migration_executor import _find_cached_archive

        runner = PacmanExecutorRunner()
        archive = self._cached_archive(runner, name="alpha", version="1.1-1", signature=True)
        selected = _find_cached_archive(
            "alpha",
            "1.1-1",
            [runner.cache_dir],
            runner=runner,
        )
        self.assertEqual(selected, archive)
        self.assertFalse(selected.name.endswith(".sig"))

    def test_cached_archive_must_match_original_installed_architecture(self):
        runner = PacmanExecutorRunner()
        self._cached_archive(runner, name="alpha", version="1.1-1", signature=True)
        runner.installed["alpha"] = "1.1-1"
        runner.installed_architecture["alpha"] = "x86_64_v3"
        runner.explicit.discard("alpha")
        runner.dependencies.add("alpha")
        report = preflight_system_migration_transaction(
            self.transaction,
            resolver=self.resolver,
            runner=runner,
            lock_path=self.lock,
        )
        self.assertFalse(report["rollback_archives_ready"])
        self.assertFalse(report["can_apply"])

    def test_update_preflight_requires_exact_old_archive_for_rollback(self):
        runner = PacmanExecutorRunner(cache_dir=self.root / "empty-cache")
        runner.cache_dir.mkdir()
        runner.installed["alpha"] = "1.1-1"
        runner.explicit.discard("alpha")
        runner.dependencies.add("alpha")
        report = preflight_system_migration_transaction(
            self.transaction,
            resolver=self.resolver,
            runner=runner,
            lock_path=self.lock,
        )
        self.assertFalse(report["rollback_archives_ready"])
        self.assertFalse(report["can_apply"])
        self.assertTrue(report["rollback_archive_blockers"])
        with patch("apt_pacman_bridge.system_migration_executor.os.geteuid", return_value=0):
            with self.assertRaisesRegex(BridgeError, "exact pre-migration package archives"):
                self._execute_fixture_apply(runner)
        self.assertFalse(any(cmd[1:2] == ["-Sw"] for cmd in runner.calls))
        self.assertFalse(any(cmd[1:2] == ["-U"] for cmd in runner.calls))

    def test_apply_retains_old_package_archive_and_signature(self):
        runner = PacmanExecutorRunner()
        self._cached_archive(runner, signature=True)
        runner.installed["alpha"] = "1.1-1"
        runner.explicit.discard("alpha")
        runner.dependencies.add("alpha")
        report = self._execute_fixture_apply(runner)
        self.assertEqual(report["status"], "SUCCEEDED")
        state_root = self.root / "state" / "apt-pacman-bridge" / "system-migrations"
        journal = json.loads(Path(report["journal"]).read_text())
        snapshot = journal["packages"][0]["rollback_snapshot"]
        self.assertEqual(snapshot["version"], "1.1-1")
        self.assertEqual(snapshot["architecture"], "x86_64")
        snapshot_file = state_root / snapshot["path"]
        self.assertTrue(snapshot_file.is_file())
        self.assertTrue(Path(str(snapshot_file) + ".sig").is_file())
        self.assertEqual(hashlib.sha256(snapshot_file.read_bytes()).hexdigest(), snapshot["sha256"])
        self.assertEqual(journal["format_version"], 2)

    def test_rollback_restores_old_version_reason_and_reports_recovered(self):
        runner = PacmanExecutorRunner()
        self._cached_archive(runner, signature=True)
        runner.installed["alpha"] = "1.1-1"
        runner.explicit.discard("alpha")
        runner.dependencies.add("alpha")
        applied = self._execute_fixture_apply(runner)
        self.assertEqual(runner.installed["alpha"], "1.2-1")
        self.assertIn("alpha", runner.explicit)
        rollback = self._rollback_fixture(runner, applied)
        self.assertEqual(rollback["status"], "ROLLED_BACK")
        self.assertEqual(runner.installed["alpha"], "1.1-1")
        self.assertIn("alpha", runner.dependencies)
        self.assertNotIn("alpha", runner.explicit)
        self.assertTrue(any(cmd[1:2] == ["-U"] and any("/snapshots/" in value for value in cmd) for cmd in runner.calls))
        self.assertTrue(any(cmd[1:2] == ["-D"] and "--asdeps" in cmd for cmd in runner.calls))
        recovered = recover_system_migration_execution(applied["execution_id"], runner=runner, lock_path=self.lock)
        self.assertEqual(recovered["observed_state"], "ROLLED_BACK")
        self.assertEqual(recovered["rollback_status"], "succeeded")

    def test_rollback_removes_newly_installed_packages(self):
        runner = PacmanExecutorRunner()
        applied = self._execute_fixture_apply(runner)
        self.assertIn("alpha", runner.installed)
        rollback = self._rollback_fixture(runner, applied)
        self.assertEqual(rollback["status"], "ROLLED_BACK")
        self.assertNotIn("alpha", runner.installed)
        self.assertTrue(any(cmd[1:2] == ["-R"] and "alpha" in cmd for cmd in runner.calls))
        recovered = recover_system_migration_execution(applied["execution_id"], runner=runner, lock_path=self.lock)
        self.assertEqual(recovered["observed_state"], "ROLLED_BACK")

    def test_rollback_requires_exact_confirmation_hash(self):
        runner = PacmanExecutorRunner()
        applied = self._execute_fixture_apply(runner)
        with self.assertRaisesRegex(BridgeError, "full 64-character"):
            rollback_system_migration_execution(
                applied["execution_id"],
                confirm_plan_sha256="bad",
                confirm="ROLLBACK",
                runner=runner,
                lock_path=self.lock,
            )
        with self.assertRaisesRegex(BridgeError, "exact confirmation"):
            rollback_system_migration_execution(
                applied["execution_id"],
                confirm_plan_sha256=applied["plan_sha256"],
                confirm="YES",
                runner=runner,
                lock_path=self.lock,
            )
        self.assertFalse(any(cmd[1:2] == ["-R"] for cmd in runner.calls))

    def test_rollback_refuses_external_reverse_dependencies_before_restore(self):
        runner = PacmanExecutorRunner()
        applied = self._execute_fixture_apply(runner)
        runner.required_by["alpha"] = {"external-package"}
        with self.assertRaisesRegex(BridgeError, "required by external-package"):
            self._rollback_fixture(runner, applied)
        self.assertFalse(any(cmd[1:2] == ["-R"] for cmd in runner.calls))
        self.assertFalse(any(cmd[1:2] == ["-U"] and any("/snapshots/" in value for value in cmd) for cmd in runner.calls))

    def test_rollback_refuses_live_package_state_drift(self):
        runner = PacmanExecutorRunner()
        applied = self._execute_fixture_apply(runner)
        runner.installed["alpha"] = "1.3-1"
        with self.assertRaisesRegex(BridgeError, "has drifted"):
            self._rollback_fixture(runner, applied)
        self.assertFalse(any(cmd[1:2] == ["-R"] for cmd in runner.calls))

    def test_rollback_refuses_tampered_old_archive_snapshot(self):
        runner = PacmanExecutorRunner()
        self._cached_archive(runner)
        runner.installed["alpha"] = "1.1-1"
        runner.explicit.discard("alpha")
        runner.dependencies.add("alpha")
        applied = self._execute_fixture_apply(runner)
        journal = json.loads(Path(applied["journal"]).read_text())
        root = self.root / "state" / "apt-pacman-bridge" / "system-migrations"
        snapshot = root / journal["packages"][0]["rollback_snapshot"]["path"]
        snapshot.write_bytes(b"tampered old package archive")
        with self.assertRaisesRegex(BridgeError, "SHA-256/size changed"):
            self._rollback_fixture(runner, applied)
        self.assertEqual(runner.installed["alpha"], "1.2-1")

    def test_rollback_can_resume_after_old_archive_restore_failure(self):
        runner = PacmanExecutorRunner(fail_restore=True)
        self._cached_archive(runner)
        runner.installed["alpha"] = "1.1-1"
        runner.explicit.discard("alpha")
        runner.dependencies.add("alpha")
        applied = self._execute_fixture_apply(runner)
        with self.assertRaisesRegex(BridgeError, "restoration returned"):
            self._rollback_fixture(runner, applied)
        recovery = recover_system_migration_execution(applied["execution_id"], runner=runner, lock_path=self.lock)
        self.assertEqual(recovery["rollback_status"], "incomplete")
        runner.fail_restore = False
        resumed = self._rollback_fixture(runner, applied)
        self.assertEqual(resumed["status"], "ROLLED_BACK")
        self.assertEqual(runner.installed["alpha"], "1.1-1")

    def test_rollback_can_resume_after_new_package_removal_failure(self):
        runner = PacmanExecutorRunner(fail_removal=True)
        applied = self._execute_fixture_apply(runner)
        with self.assertRaisesRegex(BridgeError, "package removal returned"):
            self._rollback_fixture(runner, applied)
        recovery = recover_system_migration_execution(applied["execution_id"], runner=runner, lock_path=self.lock)
        self.assertEqual(recovery["rollback_status"], "incomplete")
        self.assertIn("alpha", runner.installed)
        runner.fail_removal = False
        resumed = self._rollback_fixture(runner, applied)
        self.assertEqual(resumed["status"], "ROLLED_BACK")
        self.assertNotIn("alpha", runner.installed)

    def test_rollback_resume_after_partial_remove_reports_all_removed_packages(self):
        runner = PacmanExecutorRunner(partial_removal=True)
        applied = self._execute_fixture_apply(runner)
        with self.assertRaisesRegex(BridgeError, "package removal returned"):
            self._rollback_fixture(runner, applied)
        self.assertNotIn("alpha", runner.installed)
        runner.partial_removal = False
        resumed = self._rollback_fixture(runner, applied)
        self.assertEqual(resumed["status"], "ROLLED_BACK")
        self.assertEqual(resumed["removed_packages"], ["alpha"])
        recovered = recover_system_migration_execution(applied["execution_id"], runner=runner, lock_path=self.lock)
        self.assertEqual(recovered["observed_state"], "ROLLED_BACK")

    def test_rollback_refuses_live_pacman_lock(self):
        runner = PacmanExecutorRunner()
        applied = self._execute_fixture_apply(runner)
        self.lock.touch()
        with self.assertRaisesRegex(BridgeError, "database lock"):
            self._rollback_fixture(runner, applied)
        self.assertFalse(any(cmd[1:2] in (["-R"], ["-U"]) and any("/snapshots/" in value for value in cmd) for cmd in runner.calls))

    def test_rollback_refuses_tampered_package_signature(self):
        runner = PacmanExecutorRunner()
        self._cached_archive(runner, signature=True)
        runner.installed["alpha"] = "1.1-1"
        runner.explicit.discard("alpha")
        runner.dependencies.add("alpha")
        applied = self._execute_fixture_apply(runner)
        journal = json.loads(Path(applied["journal"]).read_text())
        state_root = self.root / "state" / "apt-pacman-bridge" / "system-migrations"
        signature = state_root / journal["packages"][0]["rollback_snapshot"]["signature_path"]
        signature.write_bytes(b"tampered signature")
        with self.assertRaisesRegex(BridgeError, "signature is missing, exposed or changed"):
            self._rollback_fixture(runner, applied)
        self.assertEqual(runner.installed["alpha"], "1.2-1")

    def test_v1_journal_remains_recoverable_but_has_no_update_rollback_archive(self):
        runner = PacmanExecutorRunner()
        self._cached_archive(runner)
        runner.installed["alpha"] = "1.1-1"
        runner.explicit.discard("alpha")
        runner.dependencies.add("alpha")
        applied = self._execute_fixture_apply(runner)

        journal_path = Path(applied["journal"])
        journal = json.loads(journal_path.read_text())
        journal["format_version"] = 1
        journal.pop("rollback", None)
        for item in journal["packages"]:
            item.pop("rollback_snapshot", None)
        journal["journal_sha256"] = _journal_digest(journal)
        journal_path.write_text(json.dumps(journal, sort_keys=True, indent=2) + "\n")

        recovered = recover_system_migration_execution(applied["execution_id"], runner=runner, lock_path=self.lock)
        self.assertEqual(recovered["observed_state"], "APPLIED")
        with self.assertRaisesRegex(BridgeError, "[Nn]o retained pre-migration archive"):
            self._rollback_fixture(runner, applied)
        self.assertEqual(runner.installed["alpha"], "1.2-1")

    def _create_applied_snapshot(self):
        runner = PacmanExecutorRunner()
        self._cached_archive(runner, signature=True)
        runner.installed["alpha"] = "1.1-1"
        runner.explicit.discard("alpha")
        runner.dependencies.add("alpha")
        applied = self._execute_fixture_apply(runner)
        state_root = self.root / "state" / "apt-pacman-bridge" / "system-migrations"
        journal = json.loads(Path(applied["journal"]).read_text())
        snapshot = journal["packages"][0]["rollback_snapshot"]
        return runner, applied, journal, state_root, snapshot

    def _create_orphan_snapshot(self, *, age_days=10, symlink_file=False):
        snapshots_root = self.root / "state" / "apt-pacman-bridge" / "system-migrations" / "snapshots"
        snapshots_root.mkdir(parents=True, exist_ok=True, mode=0o700)
        execution_id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
        directory = snapshots_root / execution_id
        directory.mkdir(mode=0o700, exist_ok=True)
        payload = directory / "orphan.pkg.tar.zst"
        if symlink_file:
            external = self.root / "outside-orphan-data"
            external.write_bytes(b"must remain untouched")
            payload.symlink_to(external)
        else:
            payload.write_bytes(b"orphan snapshot payload")
            os.chmod(payload, 0o600)
        old = datetime.now(timezone.utc).timestamp() - age_days * 86400
        os.utime(directory, (old, old))
        return execution_id, directory, payload

    def test_snapshot_list_marks_journal_referenced_archive(self):
        _, applied, _, _, snapshot = self._create_applied_snapshot()
        report = list_migration_snapshots()
        self.assertEqual(report["status"], "OK")
        self.assertEqual(report["journal_count"], 1)
        self.assertEqual(report["referenced_directory_count"], 1)
        self.assertEqual(report["orphan_directory_count"], 0)
        entry = report["snapshots"][0]
        self.assertEqual(entry["execution_id"], applied["execution_id"])
        self.assertEqual(entry["state"], "referenced")
        self.assertEqual(entry["references"][0]["path"], snapshot["path"])
        self.assertTrue(report["read_only"])

    def test_snapshot_audit_verifies_archive_signature_and_architecture(self):
        runner, applied, _, _, snapshot = self._create_applied_snapshot()
        report = audit_migration_snapshots(applied["execution_id"], runner=runner)
        self.assertEqual(report["status"], "PASS")
        self.assertEqual(report["snapshot_count"], 1)
        self.assertEqual(report["passed"], 1)
        self.assertEqual(report["failed"], 0)
        self.assertTrue(report["snapshots"][0]["signature_present"])
        self.assertEqual(report["snapshots"][0]["architecture"], "x86_64")
        self.assertTrue(report["read_only"])

    def test_snapshot_audit_detects_archive_hash_tampering(self):
        runner, applied, _, state_root, snapshot = self._create_applied_snapshot()
        archive = state_root / snapshot["path"]
        archive.write_bytes(b"tampered archive")
        report = audit_migration_snapshots(applied["execution_id"], runner=runner)
        self.assertEqual(report["status"], "ISSUES")
        self.assertEqual(report["failed"], 1)
        self.assertIn("SHA-256/size changed", report["snapshots"][0]["error"])

    def test_snapshot_audit_detects_signature_tampering(self):
        runner, applied, _, state_root, snapshot = self._create_applied_snapshot()
        signature = state_root / snapshot["signature_path"]
        signature.write_bytes(b"tampered signature")
        report = audit_migration_snapshots(applied["execution_id"], runner=runner)
        self.assertEqual(report["status"], "ISSUES")
        self.assertIn("signature is missing, exposed or changed", report["snapshots"][0]["error"])

    def test_snapshot_audit_all_journals_and_legacy_no_snapshot_journal(self):
        report = audit_migration_snapshots(runner=PacmanExecutorRunner())
        self.assertEqual(report["status"], "PASS")
        self.assertEqual(report["journal_count"], 0)
        self.assertEqual(report["snapshot_count"], 0)

    def test_snapshot_audit_all_discovers_referenced_archives(self):
        runner, applied, _, _, _ = self._create_applied_snapshot()
        report = audit_migration_snapshots(runner=runner)
        self.assertEqual(report["status"], "PASS")
        self.assertEqual(report["journal_count"], 1)
        self.assertEqual(report["snapshot_count"], 1)
        self.assertEqual(report["snapshots"][0]["execution_id"], applied["execution_id"])

    def test_snapshot_audit_rejects_unknown_execution_id(self):
        with self.assertRaisesRegex(BridgeError, "not found or invalid"):
            audit_migration_snapshots("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")

    def test_snapshot_prune_defaults_to_dry_run_for_old_orphan(self):
        execution_id, directory, payload = self._create_orphan_snapshot(age_days=15)
        report = prune_migration_snapshots(older_than_days=7)
        self.assertEqual(report["status"], "DRY_RUN")
        self.assertEqual(report["candidate_count"], 1)
        self.assertEqual(report["candidates"][0]["execution_id"], execution_id)
        self.assertTrue(directory.is_dir())
        self.assertTrue(payload.is_file())
        self.assertFalse(report["referenced_snapshots_deleted"])

    def test_snapshot_prune_requires_explicit_confirmation(self):
        self._create_orphan_snapshot()
        with self.assertRaisesRegex(BridgeError, "exact confirmation PRUNE"):
            prune_migration_snapshots(older_than_days=7, apply=True)
        with self.assertRaisesRegex(BridgeError, "Do not provide --confirm"):
            prune_migration_snapshots(older_than_days=7, confirm="PRUNE")

    def test_snapshot_prune_deletes_only_old_unreferenced_directory(self):
        execution_id, directory, payload = self._create_orphan_snapshot(age_days=15)
        report = prune_migration_snapshots(
            older_than_days=7,
            apply=True,
            confirm="PRUNE",
        )
        self.assertEqual(report["status"], "PRUNED")
        self.assertEqual(report["candidate_count"], 1)
        self.assertEqual(report["removed"][0]["execution_id"], execution_id)
        self.assertGreater(report["bytes_removed"], 0)
        self.assertFalse(directory.exists())
        self.assertFalse(payload.exists())

    def test_snapshot_prune_never_deletes_journal_referenced_directory(self):
        _, applied, _, state_root, snapshot = self._create_applied_snapshot()
        directory = state_root / "snapshots" / applied["execution_id"]
        old = datetime.now(timezone.utc).timestamp() - 365 * 86400
        os.utime(directory, (old, old))
        report = prune_migration_snapshots(
            older_than_days=1,
            apply=True,
            confirm="PRUNE",
        )
        self.assertEqual(report["status"], "NOOP")
        self.assertEqual(report["candidate_count"], 0)
        self.assertTrue(directory.is_dir())
        self.assertTrue((state_root / snapshot["path"]).is_file())
        self.assertTrue(any(item["execution_id"] == applied["execution_id"] for item in report["skipped"]))
        self.assertFalse(report["referenced_snapshots_deleted"])

    def test_snapshot_prune_retains_recent_orphan(self):
        execution_id, directory, payload = self._create_orphan_snapshot(age_days=2)
        report = prune_migration_snapshots(older_than_days=7, apply=True, confirm="PRUNE")
        self.assertEqual(report["status"], "NOOP")
        self.assertEqual(report["candidate_count"], 0)
        self.assertTrue(directory.is_dir())
        self.assertTrue(payload.is_file())
        self.assertTrue(any(item["execution_id"] == execution_id for item in report["skipped"]))

    def test_snapshot_prune_blocks_when_any_journal_is_unreadable(self):
        self._create_orphan_snapshot(age_days=20)
        journals_root = self.root / "state" / "apt-pacman-bridge" / "system-migrations"
        (journals_root / "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb.json").write_text("{broken")
        with self.assertRaisesRegex(BridgeError, "journals are unreadable"):
            prune_migration_snapshots(older_than_days=7, apply=True, confirm="PRUNE")
        self.assertTrue((journals_root / "snapshots" / "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa").is_dir())

    def test_snapshot_prune_skips_symlinked_orphan_entries(self):
        execution_id, directory, payload = self._create_orphan_snapshot(age_days=20, symlink_file=True)
        report = prune_migration_snapshots(older_than_days=7, apply=True, confirm="PRUNE")
        self.assertEqual(report["candidate_count"], 0)
        self.assertTrue(directory.is_dir())
        self.assertTrue(payload.is_symlink())
        self.assertEqual((self.root / "outside-orphan-data").read_bytes(), b"must remain untouched")
        self.assertTrue(any(item["execution_id"] == execution_id for item in report["skipped"]))

    def test_snapshot_audit_detects_archive_permission_change(self):
        runner, applied, _, state_root, snapshot = self._create_applied_snapshot()
        archive = state_root / snapshot["path"]
        archive.chmod(0o644)
        report = audit_migration_snapshots(applied["execution_id"], runner=runner)
        self.assertEqual(report["status"], "ISSUES")
        self.assertEqual(report["failed"], 1)
        self.assertIn("permissions changed", report["snapshots"][0]["error"])

    def test_snapshot_audit_detects_missing_archive_directory(self):
        runner, applied, _, state_root, _ = self._create_applied_snapshot()
        import shutil
        shutil.rmtree(state_root / "snapshots" / applied["execution_id"])
        report = audit_migration_snapshots(applied["execution_id"], runner=runner)
        self.assertEqual(report["status"], "ISSUES")
        self.assertEqual(report["failed"], 1)

    def test_snapshot_audit_detects_unreferenced_file_inside_referenced_directory(self):
        runner, applied, _, state_root, _ = self._create_applied_snapshot()
        directory = state_root / "snapshots" / applied["execution_id"]
        extra = directory / "unknown.tmp"
        extra.write_bytes(b"unexpected")
        extra.chmod(0o600)
        report = audit_migration_snapshots(applied["execution_id"], runner=runner)
        self.assertEqual(report["status"], "ISSUES")
        self.assertTrue(any("unreferenced file" in item["error"] for item in report["issues"]))

    def test_snapshot_prune_blocks_when_journal_permissions_are_not_private(self):
        _, applied, _, state_root, _ = self._create_applied_snapshot()
        execution_dir = self._create_orphan_snapshot(age_days=15)[1]
        journal_path = Path(state_root / f"{applied['execution_id']}.json")
        journal_path.chmod(0o644)
        with self.assertRaisesRegex(BridgeError, "unreadable"):
            prune_migration_snapshots(older_than_days=7, apply=True, confirm="PRUNE")
        self.assertTrue(execution_dir.is_dir())

    def test_snapshot_prune_refuses_directory_mtime_change_after_inventory(self):
        execution_id, directory, payload = self._create_orphan_snapshot(age_days=15)
        snapshots_root = directory.parent
        root_stat = snapshots_root.stat()
        directory_stat = directory.stat()
        changed_mtime = directory_stat.st_mtime_ns + 1_000_000_000
        os.utime(directory, ns=(directory_stat.st_atime_ns, changed_mtime))
        with self.assertRaisesRegex(BridgeError, "changed after prune preflight"):
            _remove_orphan_snapshot_directory(
                snapshots_root,
                execution_id,
                older_than_timestamp=datetime.now(timezone.utc).timestamp(),
                expected_root_identity=(root_stat.st_dev, root_stat.st_ino),
                expected_directory_identity=(directory_stat.st_dev, directory_stat.st_ino),
                expected_directory_mtime_ns=directory_stat.st_mtime_ns,
            )
        self.assertTrue(directory.is_dir())
        self.assertTrue(payload.is_file())

    def test_snapshot_prune_refuses_directory_replacement_after_inventory(self):
        execution_id, directory, payload = self._create_orphan_snapshot(age_days=15)
        snapshots_root = directory.parent
        root_stat = snapshots_root.stat()
        directory_stat = directory.stat()
        with self.assertRaisesRegex(BridgeError, "changed after prune preflight"):
            _remove_orphan_snapshot_directory(
                snapshots_root,
                execution_id,
                older_than_timestamp=datetime.now(timezone.utc).timestamp(),
                expected_root_identity=(root_stat.st_dev, root_stat.st_ino),
                expected_directory_identity=(directory_stat.st_dev, directory_stat.st_ino + 1),
                expected_directory_mtime_ns=directory_stat.st_mtime_ns,
            )
        self.assertTrue(directory.is_dir())
        self.assertTrue(payload.is_file())

    def test_snapshot_prune_rejects_invalid_retention(self):
        for value in (0, -1, True, 36501, "7"):
            with self.subTest(value=value), self.assertRaises(BridgeError):
                prune_migration_snapshots(older_than_days=value)

    def test_rollback_cannot_run_twice(self):
        runner = PacmanExecutorRunner()
        applied = self._execute_fixture_apply(runner)
        self._rollback_fixture(runner, applied)
        with self.assertRaisesRegex(BridgeError, "already been rolled back"):
            self._rollback_fixture(runner, applied)

    def test_recovery_rejects_invalid_execution_id(self):
        with self.assertRaisesRegex(BridgeError, "canonical UUID"):
            recover_system_migration_execution("../escape", runner=PacmanExecutorRunner(), lock_path=self.lock)


if __name__ == "__main__":
    unittest.main()

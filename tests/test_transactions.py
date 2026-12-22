# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from apt_pacman_bridge.deb import DebPackage
from apt_pacman_bridge.dependencies import PacmanDatabase
from apt_pacman_bridge.errors import BridgeError
from apt_pacman_bridge.package_builder import install_pacman_packages, preflight_pacman_transaction
from apt_pacman_bridge.transactions import (
    _check_payload_overlaps,
    _check_transaction_relationships,
    build_deb_transaction,
    inspect_transaction,
)


class TransactionTests(unittest.TestCase):
    def _deb(self, root: Path, name: str, *, version: str = "1.0-1", depends: str = "", conflicts: str = "", provides: str = "") -> DebPackage:
        path = root / f"{name}.deb"
        path.write_bytes(b"fixture")
        control = {
            "Package": name,
            "Version": version,
            "Architecture": "amd64",
            "Description": f"{name} fixture",
        }
        if depends:
            control["Depends"] = depends
        if conflicts:
            control["Conflicts"] = conflicts
        if provides:
            control["Provides"] = provides
        return DebPackage(path, control, "control.tar.gz", "data.tar.gz", ("control",))

    def test_inspect_transaction_rejects_empty_and_too_many_inputs(self):
        with self.assertRaises(BridgeError):
            inspect_transaction([])
        with self.assertRaises(BridgeError):
            inspect_transaction(["pkg.deb"] * 65)

    def test_inspect_transaction_rejects_duplicate_package_names(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            first = self._deb(root, "same")
            second_path = root / "same-second.deb"
            second_path.write_bytes(b"fixture")
            second = DebPackage(second_path, first.control, "control.tar.gz", "data.tar.gz", ("control",))
            with patch("apt_pacman_bridge.transactions.inspect_deb", side_effect=[first, second]):
                with self.assertRaises(BridgeError):
                    inspect_transaction([first.path, second.path])

    def test_transaction_conflicts_are_detected_using_debian_versions(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            first = self._deb(root, "app", conflicts="base (>= 2.0-1)")
            second = self._deb(root, "base", version="2.1-1")
            with self.assertRaises(BridgeError):
                _check_transaction_relationships([first, second])

    def test_transaction_conflicts_detect_virtual_package_providers(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            consumer = self._deb(root, "demo-app", conflicts="mail-transport-agent")
            provider = self._deb(root, "exim-lite")
            provider.control["Provides"] = "mail-transport-agent"
            with self.assertRaisesRegex(BridgeError, "provider exim-lite"):
                _check_transaction_relationships([consumer, provider])

    def test_transaction_versioned_virtual_conflict_checks_provided_version(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            consumer = self._deb(root, "demo-app", conflicts="virtual-runtime (>= 2.0-1)")
            provider = self._deb(root, "runtime-impl", version="1.0-1")
            provider.control["Provides"] = "virtual-runtime (= 2.1-1)"
            with self.assertRaisesRegex(BridgeError, "matched virtual-runtime"):
                _check_transaction_relationships([consumer, provider])

    def test_unversioned_virtual_provider_does_not_match_versioned_conflict(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            consumer = self._deb(root, "demo-app", conflicts="virtual-runtime (>= 2.0-1)")
            provider = self._deb(root, "runtime-impl", version="3.0-1")
            provider.control["Provides"] = "virtual-runtime"
            _check_transaction_relationships([consumer, provider])

    def test_conflict_version_that_does_not_match_is_allowed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            first = self._deb(root, "app", conflicts="base (>= 2.0-1)")
            second = self._deb(root, "base", version="1.9-1")
            _check_transaction_relationships([first, second])

    def test_payload_overlap_rejects_file_and_symlink_collisions_but_allows_shared_dirs(self):
        _check_payload_overlaps({
            "a": [("usr", "dir"), ("usr/share", "dir"), ("usr/share/a", "file")],
            "b": [("usr", "dir"), ("usr/share", "dir"), ("usr/share/b", "file")],
        })
        with self.assertRaises(BridgeError):
            _check_payload_overlaps({
                "a": [("usr", "dir"), ("usr/share/data", "file")],
                "b": [("usr", "dir"), ("usr/share/data", "symlink")],
            })

    def test_build_transaction_passes_staged_versions_and_defers_per_package_preflight(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            first = self._deb(root, "base", version="1.2-1")
            second = self._deb(root, "app", depends="base (>= 1.0-1)")
            packages = [first, second]

            def build(deb_path, output_dir, **kwargs):
                output = Path(output_dir) / f"{Path(deb_path).stem}-1.0-1-any.pkg.tar.zst"
                output.write_bytes(b"package")
                self.assertEqual(kwargs["staged_packages"], {"base": "1.2-1", "app": "1.0-1"})
                self.assertTrue(kwargs["defer_transaction_preflight"])
                return output

            with (
                patch("apt_pacman_bridge.transactions.os.geteuid", return_value=1000),
                patch("apt_pacman_bridge.transactions.inspect_deb", side_effect=packages),
                patch("apt_pacman_bridge.transactions.extract_deb_payload", side_effect=[[("usr", "dir")], [("opt", "dir")]]),
                patch("apt_pacman_bridge.transactions.build_deb_package", side_effect=build) as builder,
                patch("apt_pacman_bridge.transactions.preflight_pacman_transaction") as preflight,
            ):
                plan = build_deb_transaction([first.path, second.path], root / "published",
                                             PacmanDatabase(installed={}, sync_candidates={}, owners={}))

            self.assertEqual(len(plan.artifacts), 2)
            self.assertEqual(builder.call_count, 2)
            preflight.assert_called_once()
            self.assertTrue(all(path.is_file() for path in plan.package_paths))

    def test_build_transaction_passes_versioned_staged_provides_to_each_package(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            provider = self._deb(
                root, "runtime-impl", version="1.5-1",
                provides="virtual-runtime (= 2.1-1)",
            )
            consumer = self._deb(
                root, "demo-app", depends="virtual-runtime (>= 2.0-1)",
            )
            packages = [provider, consumer]

            def build(deb_path, output_dir, **kwargs):
                self.assertEqual(kwargs["staged_packages"], {
                    "runtime-impl": "1.5-1", "demo-app": "1.0-1",
                })
                self.assertEqual(kwargs["staged_provides"], {
                    "virtual-runtime": [("runtime-impl", "2.1-1")],
                })
                output = Path(output_dir) / f"{Path(deb_path).stem}.pkg.tar.zst"
                output.write_bytes(b"package")
                return output

            with (
                patch("apt_pacman_bridge.transactions.os.geteuid", return_value=1000),
                patch("apt_pacman_bridge.transactions.inspect_deb", side_effect=packages),
                patch("apt_pacman_bridge.transactions.extract_deb_payload", side_effect=[[("usr", "dir")], [("opt", "dir")]]),
                patch("apt_pacman_bridge.transactions.build_deb_package", side_effect=build) as builder,
                patch("apt_pacman_bridge.transactions.preflight_pacman_transaction") as preflight,
            ):
                plan = build_deb_transaction(
                    [provider.path, consumer.path], root / "published",
                    PacmanDatabase(installed={}, sync_candidates={}, owners={}),
                )
            self.assertEqual(builder.call_count, 2)
            preflight.assert_called_once()
            self.assertEqual(len(plan.artifacts), 2)

    def test_preflight_pacman_transaction_runs_one_combined_dry_run(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            paths = [root / "a.pkg.tar.zst", root / "b.pkg.tar.zst"]
            for path in paths:
                path.write_bytes(b"fixture")
            def run(command, **kwargs):
                if command[1:3] == ["-Qp", str(paths[0])] or command[1:3] == ["-Qp", str(paths[1])]:
                    name = "a" if str(paths[0]) in command else "b"
                    return SimpleNamespace(returncode=0, stdout=f"{name} 1.0-1\n", stderr="")
                return SimpleNamespace(returncode=0, stdout="a|1.0|local|0\nb|1.0|local|0\n", stderr="")
            with (
                patch("apt_pacman_bridge.package_builder.validate_pacman_package"),
                patch("apt_pacman_bridge.package_builder.subprocess.run", side_effect=run) as process,
            ):
                result = preflight_pacman_transaction(paths)
            self.assertEqual(result, tuple(paths))
            dry_runs = [call.args[0] for call in process.call_args_list if call.args[0][1] == "-Up"]
            self.assertEqual(len(dry_runs), 1)
            self.assertEqual(dry_runs[0][-2:], [str(paths[0]), str(paths[1])])

    def test_preflight_rejects_duplicate_pacman_package_names(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            paths = [root / "a.pkg", root / "b.pkg"]
            for path in paths:
                path.write_bytes(b"fixture")
            with (
                patch("apt_pacman_bridge.package_builder.validate_pacman_package"),
                patch("apt_pacman_bridge.package_builder.subprocess.run", return_value=SimpleNamespace(
                    returncode=0, stdout="same 1.0-1\n", stderr="",
                )),
            ):
                with self.assertRaises(BridgeError):
                    preflight_pacman_transaction(paths)

    def test_install_pacman_packages_uses_one_multi_file_command(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            paths = [root / "a.pkg", root / "b.pkg"]
            for path in paths:
                path.write_bytes(b"fixture")
            with (
                patch("apt_pacman_bridge.package_builder.preflight_pacman_transaction", return_value=tuple(paths)),
                patch("apt_pacman_bridge.package_builder.os.geteuid", return_value=0),
                patch("apt_pacman_bridge.package_builder.subprocess.run", return_value=SimpleNamespace(returncode=0)) as process,
                patch("apt_pacman_bridge.lifecycle._query_archive_identity", side_effect=[("a", "1.0-1"), ("b", "1.0-1")]),
                patch("apt_pacman_bridge.lifecycle.store_package_archive", return_value={
                    "package_archive": "archives/a.pkg", "package_archive_sha256": "a" * 64, "package_archive_size": 7,
                }),
                patch("apt_pacman_bridge.lifecycle.query_installed_versions", side_effect=[{}, {"a": "1.0-1", "b": "1.0-1"}]),
                patch("apt_pacman_bridge.lifecycle.begin_transaction", return_value="tx-123") as begin,
                patch("apt_pacman_bridge.lifecycle.finish_transaction", return_value={"status": "succeeded"}) as finish,
            ):
                result = install_pacman_packages(paths, assume_yes=True)
            self.assertEqual(result, 0)
            command = process.call_args.args[0]
            self.assertEqual(command[:3], ["pacman", "-U", "--noconfirm"])
            self.assertEqual(command[-2:], [str(paths[0]), str(paths[1])])
            self.assertEqual(begin.call_args.args[0], "install")
            self.assertEqual([item["pacman_name"] for item in begin.call_args.args[1]], ["a", "b"])
            self.assertEqual([item["source_type"] for item in begin.call_args.args[1]], ["local-pacman-package", "local-pacman-package"])
            finish.assert_called_once_with("tx-123", 0, {"a": "1.0-1", "b": "1.0-1"})

    def test_upgrade_transaction_records_upgrade_action_and_checks_expected_before(self):
        with tempfile.TemporaryDirectory() as directory:
            package = Path(directory) / "demo.pkg.tar.zst"
            package.write_bytes(b"built package bytes")
            provenance = {
                "debian_name": "demo-app", "debian_version": "2.0-1",
                "debian_sha256": "b" * 64, "source_type": "apt-repository",
                "repository": "vendor", "repository_uri": "https://packages.example/",
            }
            with (
                patch("apt_pacman_bridge.package_builder.preflight_pacman_transaction", return_value=(package,)),
                patch("apt_pacman_bridge.package_builder.os.geteuid", return_value=0),
                patch("apt_pacman_bridge.package_builder.subprocess.run", return_value=SimpleNamespace(returncode=0)),
                patch("apt_pacman_bridge.lifecycle._query_archive_identity", return_value=("demo-app", "2.0+deb1-1")),
                patch("apt_pacman_bridge.lifecycle.store_package_archive", return_value={
                    "package_archive": "archives/demo.pkg", "package_archive_sha256": "b" * 64, "package_archive_size": 7,
                }),
                patch("apt_pacman_bridge.lifecycle.query_installed_versions", side_effect=[{"demo-app": "1.0+deb1-1"}, {"demo-app": "2.0+deb1-1"}]),
                patch("apt_pacman_bridge.lifecycle.begin_transaction", return_value="tx-upgrade") as begin,
                patch("apt_pacman_bridge.lifecycle.finish_transaction", return_value={"status": "succeeded"}),
            ):
                self.assertEqual(install_pacman_packages(
                    [package], provenance=[provenance], transaction_action="upgrade",
                    expected_before={"demo-app": "1.0+deb1-1"},
                ), 0)
            self.assertEqual(begin.call_args.args[0], "upgrade")
            self.assertEqual(begin.call_args.args[2], {"demo-app": "1.0+deb1-1"})

    def test_upgrade_returns_failure_when_lifecycle_verification_is_incomplete(self):
        with tempfile.TemporaryDirectory() as directory:
            package = Path(directory) / "demo.pkg.tar.zst"
            package.write_bytes(b"built package bytes")
            provenance = {
                "debian_name": "demo-app", "debian_version": "2.0-1",
                "debian_sha256": "b" * 64, "source_type": "apt-repository",
                "repository": "vendor", "repository_uri": "https://packages.example/",
            }
            with (
                patch("apt_pacman_bridge.package_builder.preflight_pacman_transaction", return_value=(package,)),
                patch("apt_pacman_bridge.package_builder.os.geteuid", return_value=0),
                patch("apt_pacman_bridge.package_builder.subprocess.run", return_value=SimpleNamespace(returncode=0)),
                patch("apt_pacman_bridge.lifecycle._query_archive_identity", return_value=("demo-app", "2.0+deb1-1")),
                patch("apt_pacman_bridge.lifecycle.store_package_archive", return_value={
                    "package_archive": "archives/demo.pkg", "package_archive_sha256": "b" * 64, "package_archive_size": 7,
                }),
                patch("apt_pacman_bridge.lifecycle.query_installed_versions", side_effect=[{"demo-app": "1.0+deb1-1"}, {"demo-app": "1.0+deb1-1"}]),
                patch("apt_pacman_bridge.lifecycle.begin_transaction", return_value="tx-incomplete"),
                patch("apt_pacman_bridge.lifecycle.finish_transaction", return_value={"status": "incomplete"}),
            ):
                result = install_pacman_packages(
                    [package], provenance=[provenance], transaction_action="upgrade",
                    expected_before={"demo-app": "1.0+deb1-1"},
                )
            self.assertEqual(result, 1)

    def test_rollback_installer_rejects_archive_digest_mismatch_before_pacman(self):
        with tempfile.TemporaryDirectory() as directory:
            package = Path(directory) / "demo.pkg.tar.zst"
            package.write_bytes(b"old package bytes")
            digest = __import__("hashlib").sha256(package.read_bytes()).hexdigest()
            with (
                patch("apt_pacman_bridge.package_builder.preflight_pacman_transaction", return_value=(package,)),
                patch("apt_pacman_bridge.lifecycle._query_archive_identity", return_value=("demo-app", "1.0+deb1-1")),
                patch("apt_pacman_bridge.lifecycle.store_package_archive", return_value={
                    "package_archive": "archives/demo.pkg", "package_archive_sha256": digest, "package_archive_size": package.stat().st_size,
                }),
                patch("apt_pacman_bridge.lifecycle.query_installed_versions", return_value={"demo-app": "2.0+deb1-1"}),
                patch("apt_pacman_bridge.lifecycle.begin_transaction") as begin,
                patch("apt_pacman_bridge.package_builder.subprocess.run") as install,
            ):
                with self.assertRaisesRegex(BridgeError, "archive SHA-256 changed"):
                    install_pacman_packages(
                        [package], transaction_action="rollback",
                        expected_before={"demo-app": "2.0+deb1-1"},
                        transaction_metadata={"rollback_of": "a" * 32, "restore_managed": {"demo-app": {"pacman_name": "demo-app", "installed_version": "1.0+deb1-1"}}},
                        expected_archive_digests={"demo-app": "f" * 64},
                    )
            begin.assert_not_called()
            install.assert_not_called()

    def test_upgrade_transaction_refuses_stale_expected_before_snapshot(self):
        with tempfile.TemporaryDirectory() as directory:
            package = Path(directory) / "demo.pkg.tar.zst"
            package.write_bytes(b"built package bytes")
            with (
                patch("apt_pacman_bridge.package_builder.preflight_pacman_transaction", return_value=(package,)),
                patch("apt_pacman_bridge.lifecycle._query_archive_identity", return_value=("demo-app", "2.0+deb1-1")),
                patch("apt_pacman_bridge.lifecycle.store_package_archive", return_value={
                    "package_archive": "archives/demo.pkg", "package_archive_sha256": "b" * 64, "package_archive_size": 7,
                }),
                patch("apt_pacman_bridge.lifecycle.query_installed_versions", return_value={"demo-app": "1.5+deb1-1"}),
                patch("apt_pacman_bridge.lifecycle.begin_transaction") as begin,
                patch("apt_pacman_bridge.package_builder.subprocess.run") as install,
            ):
                with self.assertRaisesRegex(BridgeError, "changed after upgrade confirmation"):
                    install_pacman_packages(
                        [package], transaction_action="upgrade",
                        expected_before={"demo-app": "1.0+deb1-1"},
                    )
            begin.assert_not_called()
            install.assert_not_called()

    def test_install_records_provenance_and_artifact_digest(self):
        import hashlib
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            package = root / "demo.pkg.tar.zst"
            package.write_bytes(b"built package bytes")
            provenance = {
                "debian_name": "demo-app",
                "debian_version": "1.2.3-1ubuntu1",
                "debian_sha256": "a" * 64,
                "source_type": "apt-repository",
                "repository": "vendor",
                "repository_uri": "https://packages.example/",
            }
            with (
                patch("apt_pacman_bridge.package_builder.preflight_pacman_transaction", return_value=(package,)),
                patch("apt_pacman_bridge.package_builder.os.geteuid", return_value=0),
                patch("apt_pacman_bridge.package_builder.subprocess.run", return_value=SimpleNamespace(returncode=0)),
                patch("apt_pacman_bridge.lifecycle._query_archive_identity", return_value=("demo-app", "1.2.3+deb1ubuntu1-1")),
                patch("apt_pacman_bridge.lifecycle.store_package_archive", return_value={
                    "package_archive": "archives/demo.pkg", "package_archive_sha256": "a" * 64, "package_archive_size": 7,
                }),
                patch("apt_pacman_bridge.lifecycle.query_installed_versions", side_effect=[{}, {"demo-app": "1.2.3+deb1ubuntu1-1"}]),
                patch("apt_pacman_bridge.lifecycle.begin_transaction", return_value="tx-provenance") as begin,
                patch("apt_pacman_bridge.lifecycle.finish_transaction", return_value={"status": "succeeded"}),
            ):
                self.assertEqual(install_pacman_packages([package], provenance=[provenance]), 0)
            item = begin.call_args.args[1][0]
            self.assertEqual(item["debian_name"], "demo-app")
            self.assertEqual(item["source_type"], "apt-repository")
            self.assertEqual(item["repository"], "vendor")
            self.assertEqual(item["artifact_sha256"], hashlib.sha256(package.read_bytes()).hexdigest())

    def test_install_rejects_unknown_provenance_source(self):
        with tempfile.TemporaryDirectory() as directory:
            package = Path(directory) / "demo.pkg"
            package.write_bytes(b"built package bytes")
            with (
                patch("apt_pacman_bridge.package_builder.preflight_pacman_transaction", return_value=(package,)),
                patch("apt_pacman_bridge.lifecycle._query_archive_identity", return_value=("demo-app", "1.0-1")),
                patch("apt_pacman_bridge.lifecycle.query_installed_versions") as installed,
            ):
                with self.assertRaises(BridgeError):
                    install_pacman_packages([package], provenance=[{"source_type": "untrusted-origin"}])
            installed.assert_not_called()


if __name__ == "__main__":
    unittest.main()

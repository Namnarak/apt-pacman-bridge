# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
import hashlib
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from apt_pacman_bridge.errors import BridgeError
from apt_pacman_bridge.repository import RepositoryConfig
from apt_pacman_bridge.repository_install import (
    _find_candidate,
    install_from_repositories,
    install_many_from_repositories,
)


class RepositoryInstallTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.key = self.root / "repo.asc"
        self.key.write_text("placeholder")
        self.repo = RepositoryConfig(
            "vendor", "https://packages.example/", "stable", ("main",),
            self.key, "A" * 40, ("amd64",),
        )
        self.package_bytes = b"fixture deb archive bytes"
        self.digest = hashlib.sha256(self.package_bytes).hexdigest()
        self.record = {
            "Package": "demo-app", "Version": "1.2.3-1ubuntu1",
            "Architecture": "amd64", "Filename": "pool/main/d/demo-app.deb",
            "SHA256": self.digest, "Size": str(len(self.package_bytes)),
        }

    def tearDown(self):
        self.temp.cleanup()

    @patch("apt_pacman_bridge.repository_install.native_architecture", return_value="amd64")
    @patch("apt_pacman_bridge.repository_install.package_records")
    @patch("apt_pacman_bridge.repository_install.list_repositories")
    def test_candidate_uses_debian_version_ordering(self, repos, records, _arch):
        second = RepositoryConfig(
            "vendor2", "https://packages2.example/", "stable", ("main",),
            self.key, "B" * 40, ("amd64",),
        )
        repos.return_value = [self.repo, second]
        records.side_effect = [
            [{"Package": "demo-app", "Version": "1.9.0-1", "Architecture": "amd64"}],
            [{"Package": "demo-app", "Version": "1.10.0-1", "Architecture": "amd64"}],
        ]
        selected = _find_candidate("demo-app")
        self.assertEqual(selected[0].name, "vendor2")
        self.assertEqual(selected[1]["Version"], "1.10.0-1")

    def _candidate(self, name, version, repo=None, **fields):
        from apt_pacman_bridge.closure import RepositoryPackage
        base = {
            "Package": name,
            "Version": version,
            "Architecture": "amd64",
            "Filename": f"pool/main/{name[0]}/{name}.deb",
            "SHA256": self.digest,
            "Size": str(len(self.package_bytes)),
            **fields,
        }
        return RepositoryPackage(repo or self.repo, base)

    def _closure(self, candidates):
        from apt_pacman_bridge.closure import DependencyClosure
        return DependencyClosure(
            roots=tuple(candidate.name for candidate in candidates[:1]),
            packages=tuple(candidates),
            edges=((candidates[0].name, tuple(item.name for item in candidates[1:])),) if len(candidates) > 1 else (),
            repositories=tuple(sorted({candidate.repository.name for candidate in candidates})),
        )

    @patch("apt_pacman_bridge.repository_install.PacmanDatabase")
    @patch("apt_pacman_bridge.repository_install.resolve_repository_closure")
    @patch("apt_pacman_bridge.repository_install._download_candidate_package")
    @patch("apt_pacman_bridge.repository_install.build_deb_transaction")
    @patch("apt_pacman_bridge.repository_install.install_pacman_packages", return_value=0)
    def test_single_repository_install_resolves_recursive_closure_and_records_provenance(
        self, install, build, download, resolve, database
    ):
        root = self._candidate("demo-app", "1.2.3-1ubuntu1", depends="lib-alpha")
        dep = self._candidate("lib-alpha", "2.0-1", depends="lib-beta")
        leaf = self._candidate("lib-beta", "3.0-1")
        closure = self._closure([root, dep, leaf])
        resolve.return_value = closure
        database.return_value = object()
        archives = [self.root / f"{item.name}.deb" for item in (root, dep, leaf)]
        packages = [SimpleNamespace(name=item.name, version=item.version) for item in (root, dep, leaf)]
        download.side_effect = list(zip(archives, packages))
        artifacts = tuple(
            SimpleNamespace(provenance=lambda name=item.name: {"debian_name": name, "source_type": "apt-repository"})
            for item in (root, dep, leaf)
        )
        plan = SimpleNamespace(
            package_paths=tuple(self.root / f"{item.name}.pkg.tar.zst" for item in (root, dep, leaf)),
            artifacts=artifacts,
        )
        build.return_value = plan

        self.assertEqual(install_from_repositories("demo-app", assume_yes=True), 0)

        resolve.assert_called_once_with(
            ["demo-app"], repository_name=None, versions=None, database=database.return_value,
        )
        self.assertEqual(download.call_count, 3)
        build.assert_called_once()
        self.assertEqual(build.call_args.args[0], archives)
        self.assertIs(build.call_args.kwargs["database"], database.return_value)
        self.assertEqual(set(build.call_args.kwargs["source_metadata"]), {"demo-app", "lib-alpha", "lib-beta"})
        install.assert_called_once_with(
            plan.package_paths,
            assume_yes=True,
            provenance=[item.provenance() for item in artifacts],
        )

    @patch("apt_pacman_bridge.repository_install.PacmanDatabase")
    @patch("apt_pacman_bridge.repository_install.resolve_repository_closure", return_value=None)
    @patch("apt_pacman_bridge.repository_install._download_candidate_package")
    def test_missing_root_falls_through_without_downloading(self, download, resolve, database):
        self.assertIsNone(install_from_repositories("missing-app"))
        download.assert_not_called()

    @patch("apt_pacman_bridge.repository_install.PacmanDatabase")
    @patch("apt_pacman_bridge.repository_install.resolve_repository_closure")
    @patch("apt_pacman_bridge.repository_install._download_candidate_package")
    @patch("apt_pacman_bridge.repository_install.build_deb_transaction")
    @patch("apt_pacman_bridge.repository_install.install_pacman_packages")
    def test_multi_root_install_builds_all_roots_and_recursive_dependencies_once(
        self, install, build, download, resolve, database
    ):
        first = self._candidate("demo-app", "1.0-1", depends="shared-lib")
        second = self._candidate("demo-theme", "1.0-1", depends="shared-lib")
        shared = self._candidate("shared-lib", "2.0-1")
        resolve.return_value = self._closure([first, second, shared])
        database.return_value = object()
        archives = [self.root / f"{item.name}.deb" for item in (first, second, shared)]
        download.side_effect = [
            (archive, SimpleNamespace(name=item.name, version=item.version))
            for archive, item in zip(archives, (first, second, shared))
        ]
        artifacts = tuple(SimpleNamespace(provenance=lambda name=item.name: {"debian_name": name})
                          for item in (first, second, shared))
        plan = SimpleNamespace(package_paths=tuple(self.root / f"{item.name}.pkg" for item in (first, second, shared)), artifacts=artifacts)
        build.return_value = plan
        install.return_value = 0

        self.assertEqual(install_many_from_repositories(["demo-app", "demo-theme"], assume_yes=True), 0)
        resolve.assert_called_once_with(
            ["demo-app", "demo-theme"], repository_name=None, versions=None, database=database.return_value,
        )
        self.assertEqual(download.call_count, 3)
        self.assertEqual(build.call_args.args[0], archives)
        install.assert_called_once_with(
            plan.package_paths, assume_yes=True,
            provenance=[item.provenance() for item in artifacts],
        )

    @patch("apt_pacman_bridge.repository_install.PacmanDatabase")
    @patch("apt_pacman_bridge.repository_install.resolve_repository_closure")
    @patch("apt_pacman_bridge.repository_install._download_candidate_package")
    @patch("apt_pacman_bridge.repository_install.build_deb_transaction")
    @patch("apt_pacman_bridge.repository_install.install_pacman_packages")
    def test_build_only_downloads_complete_closure_but_never_installs(
        self, install, build, download, resolve, database
    ):
        root = self._candidate("demo-app", "1.0-1", depends="lib-dep")
        dep = self._candidate("lib-dep", "1.0-1")
        resolve.return_value = self._closure([root, dep])
        database.return_value = object()
        download.side_effect = [
            (self.root / "demo-app.deb", SimpleNamespace(name="demo-app", version="1.0-1")),
            (self.root / "lib-dep.deb", SimpleNamespace(name="lib-dep", version="1.0-1")),
        ]
        build.return_value = SimpleNamespace(
            package_paths=(self.root / "demo-app.pkg", self.root / "lib-dep.pkg"),
            artifacts=(),
        )
        self.assertEqual(install_many_from_repositories(["demo-app"], build_only=True), 0)
        self.assertEqual(download.call_count, 2)
        install.assert_not_called()

    @patch("apt_pacman_bridge.repository_install.PacmanDatabase")
    @patch("apt_pacman_bridge.repository_install.resolve_repository_closure")
    def test_single_root_version_is_passed_as_exact_version_constraint(self, resolve, database):
        resolve.return_value = None
        database.return_value = object()
        self.assertIsNone(install_from_repositories("demo-app", version="1.2.3-1ubuntu1"))
        self.assertEqual(resolve.call_args.kwargs["versions"], {"demo-app": "1.2.3-1ubuntu1"})

    @patch("apt_pacman_bridge.repository_install.PacmanDatabase")
    @patch("apt_pacman_bridge.repository_install.resolve_repository_closure")
    def test_repository_scope_is_forwarded_to_closure_resolver(self, resolve, database):
        resolve.return_value = None
        database.return_value = object()
        self.assertIsNone(install_many_from_repositories(["demo-app"], repository_name="vendor"))
        self.assertEqual(resolve.call_args.kwargs["repository_name"], "vendor")

    def test_control_metadata_mismatch_is_rejected(self):
        from apt_pacman_bridge.repository_install import _download_candidate_package
        package = SimpleNamespace(
            name="demo-app", version="1.2.3-1ubuntu1", architecture="amd64",
            control={"Depends": "different-lib"},
            installable_by_policy=lambda: None,
        )
        with (
            patch("apt_pacman_bridge.repository_install.cache_root", return_value=self.root / "cache"),
            patch("apt_pacman_bridge.repository_install.fetch_https") as fetch,
            patch("apt_pacman_bridge.repository_install._check_digest"),
            patch("apt_pacman_bridge.repository_install.inspect_deb", return_value=package),
        ):
            fetch.side_effect = lambda _url, destination, **_kwargs: (destination.parent.mkdir(parents=True, exist_ok=True), destination.write_bytes(self.package_bytes))
            record = {**self.record, "Depends": "indexed-lib"}
            with self.assertRaisesRegex(BridgeError, "Depends metadata does not match"):
                _download_candidate_package("demo-app", self.repo, record)

    def test_control_metadata_matching_index_is_accepted(self):
        from apt_pacman_bridge.repository_install import _download_candidate_package
        package = SimpleNamespace(
            name="demo-app", version="1.2.3-1ubuntu1", architecture="amd64",
            control={"Depends": "lib-alpha (>= 1.0-1)"},
            installable_by_policy=lambda: None,
        )
        with (
            patch("apt_pacman_bridge.repository_install.cache_root", return_value=self.root / "cache"),
            patch("apt_pacman_bridge.repository_install.fetch_https") as fetch,
            patch("apt_pacman_bridge.repository_install._check_digest"),
            patch("apt_pacman_bridge.repository_install.inspect_deb", return_value=package),
        ):
            fetch.side_effect = lambda _url, destination, **_kwargs: (destination.parent.mkdir(parents=True, exist_ok=True), destination.write_bytes(self.package_bytes))
            record = {**self.record, "Depends": "lib-alpha (>= 1.0-1)"}
            archive, inspected = _download_candidate_package("demo-app", self.repo, record)
        self.assertTrue(archive.is_file())
        self.assertIs(inspected, package)

    def test_invalid_multi_root_input_is_rejected_by_resolver(self):
        # Duplicate/size limits are owned by DependencyClosureResolver rather than
        # the old direct-root downloader, so no download can start before resolution.
        with patch("apt_pacman_bridge.repository_install.PacmanDatabase") as database, \
             patch("apt_pacman_bridge.repository_install.resolve_repository_closure", side_effect=BridgeError("duplicate root")):
            database.return_value = object()
            with self.assertRaises(BridgeError):
                install_many_from_repositories(["demo-app", "demo-app"])



if __name__ == "__main__":
    unittest.main()

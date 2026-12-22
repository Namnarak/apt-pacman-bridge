# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
import hashlib
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from apt_pacman_bridge.closure import DependencyClosureResolver
from apt_pacman_bridge.dependencies import PacmanDatabase
from apt_pacman_bridge.repository import RepositoryConfig
from apt_pacman_bridge.transactions import build_deb_transaction


_TOOLS = ("dpkg-deb", "makepkg", "fakeroot", "pacman", "bsdtar", "zstd")


@unittest.skipUnless(all(shutil.which(tool) for tool in _TOOLS), "DEB-to-pacman integration tools are required")
@unittest.skipIf(os.geteuid() == 0, "makepkg must run as a normal user")
class DependencyClosureIntegrationTests(unittest.TestCase):
    def _build_deb(self, root: Path, name: str, version: str, *, depends: str = "", provides: str = "") -> Path:
        package_root = root / name
        control_dir = package_root / "DEBIAN"
        payload_dir = package_root / "usr" / "share" / name
        control_dir.mkdir(parents=True)
        payload_dir.mkdir(parents=True)
        metadata = (
            f"Package: {name}\n"
            f"Version: {version}\n"
            "Architecture: amd64\n"
            "Maintainer: Cytech Team <dev@cytech.invalid>\n"
            + (f"Depends: {depends}\n" if depends else "")
            + (f"Provides: {provides}\n" if provides else "")
            + f"Description: Safe dependency closure fixture for {name}\n"
        )
        (control_dir / "control").write_text(metadata, encoding="utf-8")
        (payload_dir / "payload.txt").write_text(name, encoding="utf-8")
        output = root / f"{name}_{version}_amd64.deb"
        subprocess.run(["dpkg-deb", "--build", str(package_root), str(output)],
                       check=True, capture_output=True, text=True)
        return output

    def _record(self, deb_path: Path, name: str, version: str, *, depends: str = "", provides: str = "") -> dict[str, str]:
        raw = deb_path.read_bytes()
        record = {
            "Package": name,
            "Version": version,
            "Architecture": "amd64",
            "Filename": f"pool/main/{name[0]}/{deb_path.name}",
            "Size": str(len(raw)),
            "SHA256": hashlib.sha256(raw).hexdigest(),
        }
        if depends:
            record["Depends"] = depends
        if provides:
            record["Provides"] = provides
        return record

    def test_resolves_repository_index_virtual_provides_then_builds_one_pacman_transaction(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            dependency_deb = self._build_deb(
                root, "fixture-runtime", "1.2-1",
                provides="virtual-runtime (= 1.2-1)",
            )
            root_deb = self._build_deb(
                root, "fixture-application", "2.0-1", depends="virtual-runtime (>= 1.0-1)",
            )
            records = [
                self._record(root_deb, "fixture-application", "2.0-1", depends="virtual-runtime (>= 1.0-1)"),
                self._record(dependency_deb, "fixture-runtime", "1.2-1", provides="virtual-runtime (= 1.2-1)"),
            ]
            repo = RepositoryConfig(
                "fixture-repo", "https://packages.example/", "stable", ("main",),
                root / "fixture.asc", "A" * 40, ("amd64",), True,
            )
            database = PacmanDatabase(installed={}, sync_candidates={}, owners={})
            with (
                patch("apt_pacman_bridge.closure.package_records", return_value=records),
                patch("apt_pacman_bridge.closure.native_architecture", return_value="amd64"),
            ):
                closure = DependencyClosureResolver(
                    [repo], database=database, package_map={}, version_compatible=set(),
                ).resolve(["fixture-application"])

            self.assertEqual([item.name for item in closure.packages], [
                "fixture-application", "fixture-runtime",
            ])
            self.assertEqual(dict(closure.edges)["fixture-application"], ("fixture-runtime",))

            plan = build_deb_transaction(
                [dependency_deb, root_deb],
                root / "pacman-output",
                database=database,
                source_metadata={
                    name: {
                        "source_type": "apt-repository",
                        "repository": repo.name,
                        "repository_uri": repo.uri,
                    }
                    for name in ("fixture-application", "fixture-runtime")
                },
            )

            self.assertEqual({item.debian_name for item in plan.artifacts}, {
                "fixture-application", "fixture-runtime",
            })
            self.assertTrue(all(item.pacman_path.is_file() for item in plan.artifacts))
            for artifact in plan.artifacts:
                query = subprocess.run(
                    ["pacman", "-Qp", str(artifact.pacman_path)],
                    check=True, capture_output=True, text=True,
                )
                self.assertTrue(query.stdout.startswith(artifact.debian_name + " "))
            installed = subprocess.run(
                ["pacman", "-Q", "fixture-application", "fixture-runtime"],
                capture_output=True, text=True,
            )
            self.assertNotEqual(installed.returncode, 0)


if __name__ == "__main__":
    unittest.main()

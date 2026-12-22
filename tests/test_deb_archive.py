# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
import io
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

from apt_pacman_bridge.deb import extract_deb_payload, inspect_deb
from apt_pacman_bridge.errors import BridgeError


@unittest.skipUnless(shutil.which("ar"), "binutils ar is required")
class DebArchiveTests(unittest.TestCase):
    def _make_deb(self, root: Path, *, package_name="bridge-fixture", version="1.2.3-1",
                  architecture="all", depends="", conflicts="", scripts=(),
                  conffiles=False, data_entries=None) -> Path:
        control_dir = root / "control-src"
        data_dir = root / "data-src"
        control_dir.mkdir()
        data_dir.mkdir()
        control = (
            f"Package: {package_name}\n"
            f"Version: {version}\n"
            f"Architecture: {architecture}\n"
            + (f"Depends: {depends}\n" if depends else "")
            + (f"Conflicts: {conflicts}\n" if conflicts else "")
            + "Description: A safe fixture package\n"
        )
        (control_dir / "control").write_text(control)
        for script in scripts:
            (control_dir / script).write_text("#!/bin/sh\necho should-not-run\n")
        if conffiles:
            (control_dir / "conffiles").write_text("/etc/bridge-fixture.conf\n")
        if data_entries is None:
            data_entries = [(f"./usr/share/{package_name}/hello.txt", "file", b"hello")]
        control_tar = root / "control.tar.gz"
        data_tar = root / "data.tar.gz"
        with tarfile.open(control_tar, "w:gz") as archive:
            for path in sorted(control_dir.iterdir()):
                archive.add(path, arcname=path.name)
        with tarfile.open(data_tar, "w:gz") as archive:
            for name, kind, value in data_entries:
                info = tarfile.TarInfo(name)
                if kind == "file":
                    info.size = len(value)
                    archive.addfile(info, io.BytesIO(value))
                elif kind == "symlink":
                    info.type = tarfile.SYMTYPE
                    info.linkname = value.decode()
                    archive.addfile(info)
        (root / "debian-binary").write_text("2.0\n")
        package = root / "bridge-fixture.deb"
        subprocess.run(
            ["ar", "cr", str(package), "debian-binary", str(control_tar), str(data_tar)],
            cwd=root, check=True, capture_output=True,
        )
        return package

    def test_debian_version_to_pacman_preserves_epoch_and_vendor_revision(self):
        from apt_pacman_bridge.package_builder import _makepkg_version
        self.assertEqual(_makepkg_version("2:1.2.3-1ubuntu1"), (2, "1.2.3+deb1ubuntu1", "1"))
        self.assertEqual(_makepkg_version("1.2.3~rc1-2"), (0, "1.2.3~rc1+deb2", "1"))

    def test_inspect_and_extract_simple_deb(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            deb = self._make_deb(root)
            package = inspect_deb(deb)
            self.assertEqual(package.name, "bridge-fixture")
            self.assertEqual(package.architecture, "all")
            stage = root / "payload"
            records = extract_deb_payload(package, stage)
            self.assertIn(("usr/share/bridge-fixture/hello.txt", "file"), records)
            self.assertIn(("usr/share/bridge-fixture", "dir"), records)
            self.assertIn(("usr/share", "dir"), records)
            self.assertEqual((stage / "usr/share/bridge-fixture/hello.txt").read_text(), "hello")

    def test_rejects_invalid_debian_binary_marker(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            package = self._make_deb(root)
            control_tar = root / "control.tar.gz"
            data_tar = root / "data.tar.gz"
            (root / "debian-binary").write_text("1.0\n")
            invalid = root / "invalid-version.deb"
            subprocess.run(
                ["ar", "cr", str(invalid), "debian-binary", str(control_tar), str(data_tar)],
                cwd=root, check=True, capture_output=True,
            )
            with self.assertRaises(BridgeError):
                inspect_deb(invalid)

    def test_rejects_unknown_ar_member(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self._make_deb(root)
            (root / "unexpected-member").write_text("not a deb member")
            invalid = root / "unexpected.deb"
            subprocess.run(
                ["ar", "cr", str(invalid), "debian-binary", "control.tar.gz", "data.tar.gz", "unexpected-member"],
                cwd=root, check=True, capture_output=True,
            )
            with self.assertRaises(BridgeError):
                inspect_deb(invalid)

    def test_maintainer_scripts_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            package = inspect_deb(self._make_deb(Path(directory), scripts=("postinst",)))
            with self.assertRaises(BridgeError):
                package.installable_by_policy()

    def test_multiarch_deb_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            debroot = root / "debroot"
            (debroot / "DEBIAN").mkdir(parents=True)
            (debroot / "DEBIAN/control").write_text(
                "Package: bridge-multiarch-fixture\nVersion: 1.0-1\nArchitecture: amd64\n"
                "Multi-Arch: same\nDescription: multiarch fixture\n"
            )
            deb = root / "multiarch.deb"
            subprocess.run(["dpkg-deb", "--build", str(debroot), str(deb)],
                           check=True, capture_output=True)
            with self.assertRaises(BridgeError):
                inspect_deb(deb).installable_by_policy()

    def test_conffiles_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            package = inspect_deb(self._make_deb(Path(directory), conffiles=True))
            with self.assertRaises(BridgeError):
                package.installable_by_policy()

    def test_payload_path_traversal_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            deb = self._make_deb(root, data_entries=[("../../escape", "file", b"bad")])
            package = inspect_deb(deb)
            with self.assertRaises(BridgeError):
                extract_deb_payload(package, root / "payload")
            self.assertFalse((root.parent / "escape").exists())

    @unittest.skipUnless(shutil.which("bsdtar") and shutil.which("zstd"), "bsdtar/zstd are required")
    def test_built_package_validator_rejects_pacman_install_scriptlet(self):
        from apt_pacman_bridge.package_builder import validate_pacman_package
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / ".PKGINFO").write_text("pkgname = fixture\npkgver = 1.0-1\narch = any\n")
            (root / ".INSTALL").write_text("post_install() { echo unsafe; }\n")
            package = root / "unsafe.pkg.tar.zst"
            subprocess.run(["bsdtar", "-caf", str(package), ".PKGINFO", ".INSTALL"],
                           cwd=root, check=True, capture_output=True)
            with self.assertRaises(BridgeError):
                validate_pacman_package(package)


    def test_pacman_scriptlet_payload_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            deb = self._make_deb(root, data_entries=[(".INSTALL", "file", b"post_install() { echo pwn; }\n")])
            package = inspect_deb(deb)
            with self.assertRaises(BridgeError):
                extract_deb_payload(package, root / "payload")

    def test_pacman_hook_payload_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            deb = self._make_deb(root, data_entries=[(
                "./usr/share/libalpm/hooks/99-bridge.hook", "file", b"[Trigger]\nType = Package\n"
            )])
            package = inspect_deb(deb)
            with self.assertRaises(BridgeError):
                extract_deb_payload(package, root / "payload")

    def test_symlink_parent_escape_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            deb = self._make_deb(root, data_entries=[
                ("./outside", "symlink", b"/tmp"),
                ("./outside/escape", "file", b"bad"),
            ])
            package = inspect_deb(deb)
            with self.assertRaises(BridgeError):
                extract_deb_payload(package, root / "payload")

    @unittest.skipUnless(
        all(shutil.which(tool) for tool in ("ar", "makepkg", "fakeroot", "pacman", "bsdtar", "zstd")),
        "DEB-to-pacman integration tools are required",
    )
    def test_builds_and_preflights_two_debs_as_one_pacman_transaction(self):
        from apt_pacman_bridge.dependencies import PacmanDatabase
        from apt_pacman_bridge.transactions import build_deb_transaction

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            base_root = root / "base"
            base_root.mkdir()
            base = self._make_deb(
                base_root, package_name="fixture-base", version="1.2-1",
                data_entries=[("./usr/share/fixture-base/base.txt", "file", b"base")],
            )
            app_root = root / "app"
            app_root.mkdir()
            app = self._make_deb(
                app_root, package_name="fixture-app", version="1.0-1",
                depends="fixture-base (>= 1.0-1)",
                data_entries=[("./usr/share/fixture-app/app.txt", "file", b"app")],
            )
            output = root / "output"
            plan = build_deb_transaction(
                [base, app], output,
                database=PacmanDatabase(installed={}, sync_candidates={}, owners={}),
            )
            self.assertEqual(len(plan.artifacts), 2)
            self.assertEqual({item.debian_name for item in plan.artifacts}, {"fixture-base", "fixture-app"})
            for artifact in plan.artifacts:
                self.assertTrue(artifact.pacman_path.is_file())
                query = subprocess.run(
                    ["pacman", "-Qp", str(artifact.pacman_path)],
                    text=True, capture_output=True, check=True,
                )
                self.assertIn(artifact.debian_name, query.stdout)
            installed = subprocess.run(["pacman", "-Q", "fixture-app"], text=True, capture_output=True)
            self.assertNotEqual(installed.returncode, 0)


    @unittest.skipUnless(
        all(shutil.which(tool) for tool in ("dpkg-deb", "makepkg", "fakeroot", "pacman", "bsdtar", "zstd")),
        "DEB-to-pacman integration tools are required",
    )
    def test_builds_valid_pacman_package_without_installing_it(self):
        from apt_pacman_bridge.dependencies import PacmanDatabase
        from apt_pacman_bridge.package_builder import build_deb_package

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            debroot = root / "debroot"
            (debroot / "DEBIAN").mkdir(parents=True)
            payload = debroot / "usr/share/bridge-fixture-smoke"
            payload.mkdir(parents=True)
            (debroot / "DEBIAN/control").write_text(
                "Package: bridge-fixture-smoke\n"
                "Version: 2:1.2.3~rc1-1ubuntu1\n"
                "Architecture: all\n"
                "Maintainer: Cytech Team <dev@cytech.invalid>\n"
                "Description: Safe bridge fixture\n"
            )
            (payload / "hello.txt").write_text("not installed\n")
            deb = root / "bridge-fixture-smoke.deb"
            subprocess.run(["dpkg-deb", "--build", str(debroot), str(deb)],
                           check=True, capture_output=True)
            output = root / "output"
            built = build_deb_package(
                deb, output,
                database=PacmanDatabase(installed={}, sync_candidates={}, owners={}),
            )
            query = subprocess.run(["pacman", "-Qp", str(built)],
                                   text=True, capture_output=True, check=True)
            self.assertIn("bridge-fixture-smoke 2:1.2.3~rc1+deb1ubuntu1-1", query.stdout)
            metadata = subprocess.run(["bsdtar", "-xOf", str(built), ".PKGINFO"],
                                      text=True, capture_output=True, check=True)
            self.assertIn("arch = any", metadata.stdout)
            self.assertIn("pkgver = 2:1.2.3~rc1+deb1ubuntu1-1", metadata.stdout)
            self.assertTrue(built.name.endswith(".pkg.tar.zst"))
            self.assertFalse(Path("/usr/share/bridge-fixture-smoke/hello.txt").exists())


if __name__ == "__main__":
    unittest.main()

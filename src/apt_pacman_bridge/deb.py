# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
"""Restricted Debian archive reader and safe payload extractor."""
from __future__ import annotations

import bz2
import gzip
import lzma
import os
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import BinaryIO

from .apt import parse_control_stanzas
from .errors import BridgeError

MAX_DEB_BYTES = 2 * 1024 * 1024 * 1024
MAX_CONTROL_BYTES = 64 * 1024 * 1024
MAX_DATA_TAR_BYTES = 4 * 1024 * 1024 * 1024
MAX_EXPANDED_BYTES = 4 * 1024 * 1024 * 1024
PACKAGE_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]{0,127}$")
MAINTAINER_SCRIPTS = {"preinst", "postinst", "prerm", "postrm", "config"}
PACMAN_RESERVED_FILES = {".INSTALL", ".PKGINFO", ".MTREE", ".BUILDINFO"}
PACMAN_HOOK_DIRS = (
    "usr/share/libalpm/hooks",
    "usr/lib/pacman/hooks",
    "etc/pacman.d/hooks",
)
_AR_CONTROL_RE = re.compile(r"^control\.tar(?:\.(?:gz|xz|bz2|lzma|zst))?$")
_AR_DATA_RE = re.compile(r"^data\.tar(?:\.(?:gz|xz|bz2|lzma|zst))?$")


@dataclass(frozen=True)
class DebPackage:
    path: Path
    control: dict[str, str]
    control_member: str
    data_member: str
    control_members: tuple[str, ...]

    @property
    def name(self) -> str:
        return self.control["Package"]

    @property
    def version(self) -> str:
        return self.control["Version"]

    @property
    def architecture(self) -> str:
        return self.control["Architecture"]

    @property
    def scripts(self) -> tuple[str, ...]:
        return tuple(sorted(set(self.control_members) & MAINTAINER_SCRIPTS))

    @property
    def conffiles(self) -> bool:
        return "conffiles" in self.control_members

    @property
    def triggers(self) -> bool:
        return "triggers" in self.control_members

    def installable_by_policy(self) -> None:
        if self.scripts:
            raise BridgeError(
                "Refusing this .deb: it contains maintainer script(s): " + ", ".join(self.scripts)
                + ". The bridge never executes Debian maintainer scripts."
            )
        if self.conffiles:
            raise BridgeError(
                "Refusing this .deb: it declares Debian conffiles. Conffile migration/backup semantics are not implemented."
            )
        if self.triggers:
            raise BridgeError("Refusing this .deb: Debian triggers are not supported.")
        multi_arch = self.control.get("Multi-Arch", "no").strip().lower()
        if multi_arch not in ("", "no"):
            raise BridgeError(f"Refusing this .deb: Multi-Arch: {multi_arch} semantics are not supported.")
        if self.control.get("Essential", "").lower() == "yes":
            raise BridgeError("Refusing Essential Debian packages; replacing base-system components is unsupported.")


def _ar_members(path: Path) -> list[str]:
    if not path.is_file():
        raise BridgeError(f"DEB file not found: {path}")
    if path.stat().st_size <= 8 or path.stat().st_size > MAX_DEB_BYTES:
        raise BridgeError("DEB archive size is invalid or exceeds the 2 GiB safety limit.")
    proc = subprocess.run(["ar", "t", str(path)], text=True, capture_output=True, check=False)
    if proc.returncode:
        raise BridgeError("Cannot read Debian ar archive: " + (proc.stderr or proc.stdout).strip())
    names = [line.strip().rstrip("/") for line in proc.stdout.splitlines() if line.strip()]
    if names.count("debian-binary") != 1:
        raise BridgeError("File is not a valid Debian binary package (exactly one debian-binary member is required).")
    for name in names:
        if name not in {"debian-binary", "_gpgorigin"} and not (_AR_CONTROL_RE.fullmatch(name) or _AR_DATA_RE.fullmatch(name)):
            raise BridgeError(f"DEB contains an unsupported or unsafe ar member name: {name!r}")
    return names


def _copy_process_output(command: list[str], destination: Path, max_bytes: int,
                         error_label: str) -> None:
    import tempfile as _tempfile
    destination.parent.mkdir(parents=True, exist_ok=True)
    with _tempfile.TemporaryFile() as error_stream, destination.open("wb") as output:
        proc = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=error_stream)
        total = 0
        try:
            assert proc.stdout is not None
            with proc.stdout:
                while True:
                    chunk = proc.stdout.read(1024 * 1024)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_bytes:
                        proc.terminate()
                        proc.wait()
                        raise BridgeError(f"{error_label} exceeds its size limit.")
                    output.write(chunk)
            return_code = proc.wait()
        except Exception:
            if proc.poll() is None:
                proc.terminate()
                proc.wait()
            destination.unlink(missing_ok=True)
            raise
        if return_code:
            error_stream.seek(0)
            detail = error_stream.read().decode(errors="replace").strip()
            destination.unlink(missing_ok=True)
            raise BridgeError(f"{error_label}: {detail or 'command failed'}")


def _member_to_file(deb_path: Path, member: str, destination: Path, max_bytes: int) -> None:
    _copy_process_output(["ar", "p", str(deb_path), member], destination,
                         max_bytes, f"Cannot read {member} from DEB archive")


def _unpack_tar(source: Path, destination: Path, *, max_bytes: int) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    suffixes = source.name
    try:
        if suffixes.endswith(".gz"):
            opener = gzip.open
        elif suffixes.endswith(".xz"):
            opener = lzma.open
        elif suffixes.endswith(".bz2"):
            opener = bz2.open
        elif suffixes.endswith(".lzma"):
            opener = lzma.open
        elif suffixes.endswith(".zst"):
            _copy_process_output(["zstd", "-q", "-d", "-c", str(source)], destination,
                                 max_bytes, "Cannot decompress zstd Debian archive")
            return
        else:
            opener = None
        total = 0
        with (opener(source, "rb") if opener else source.open("rb")) as input_stream, destination.open("wb") as output:
            while True:
                chunk = input_stream.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise BridgeError("Expanded Debian tar archive exceeds its safety limit.")
                output.write(chunk)
    except (OSError, EOFError, lzma.LZMAError) as exc:
        destination.unlink(missing_ok=True)
        raise BridgeError(f"Cannot decompress Debian archive {source.name}: {exc}") from exc
    except BridgeError:
        destination.unlink(missing_ok=True)
        raise


def _archive_relative_name(name: str) -> str:
    if not name or "\x00" in name or "\\" in name:
        raise BridgeError("DEB payload contains an unsafe archive path.")
    name = name.rstrip("/")
    while name.startswith("./"):
        name = name[2:]
    if name in ("", "."):
        return ""
    path = PurePosixPath(name)
    if path.is_absolute() or any(part in ("", ".", "..") for part in path.parts):
        raise BridgeError(f"DEB payload path escapes package root: {name!r}")
    return path.as_posix()


def _safe_parent(root: Path, relative: str, symlinks: set[str]) -> Path:
    current = root
    prefix_parts: list[str] = []
    for part in PurePosixPath(relative).parts[:-1]:
        prefix_parts.append(part)
        prefix = "/".join(prefix_parts)
        if prefix in symlinks:
            raise BridgeError(f"DEB payload writes through an earlier symlink: {relative!r}")
        current = current / part
        try:
            info = current.lstat()
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                raise BridgeError(f"DEB payload parent is not a real directory: {current}")
        except FileNotFoundError:
            current.mkdir(mode=0o755)
    return current


def inspect_deb(path: str | Path) -> DebPackage:
    deb_path = Path(path).expanduser().resolve()
    members = _ar_members(deb_path)
    with tempfile.TemporaryDirectory(prefix="apt-pacman-bridge-ar-header-") as header_dir:
        debian_binary = Path(header_dir) / "debian-binary"
        _member_to_file(deb_path, "debian-binary", debian_binary, 64)
        if debian_binary.read_bytes() not in (b"2.0\n", b"2.0\r\n"):
            raise BridgeError("Unsupported Debian binary package format version (expected 2.0).")
    control_members = [name for name in members if _AR_CONTROL_RE.fullmatch(name)]
    data_members = [name for name in members if _AR_DATA_RE.fullmatch(name)]
    if len(control_members) != 1 or len(data_members) != 1:
        raise BridgeError("DEB must contain exactly one control.tar.* and one data.tar.* member.")
    with tempfile.TemporaryDirectory(prefix="apt-pacman-bridge-control-") as directory:
        root = Path(directory)
        compressed = root / control_members[0]
        unpacked = root / "control.tar"
        _member_to_file(deb_path, control_members[0], compressed, MAX_CONTROL_BYTES)
        _unpack_tar(compressed, unpacked, max_bytes=MAX_CONTROL_BYTES)
        found: dict[str, bytes] = {}
        names: list[str] = []
        try:
            archive_context = tarfile.open(unpacked, mode="r:")
        except (tarfile.TarError, OSError) as exc:
            raise BridgeError(f"Invalid DEB control tar archive: {exc}") from exc
        with archive_context as archive:
            for entry in archive:
                relative = _archive_relative_name(entry.name)
                if not relative:
                    continue
                names.append(relative)
                if relative == "control":
                    if not entry.isreg() or "control" in found:
                        raise BridgeError("DEB control member must be one regular file.")
                    stream = archive.extractfile(entry)
                    if stream is None:
                        raise BridgeError("DEB control member is not a regular file.")
                    found["control"] = stream.read(MAX_CONTROL_BYTES + 1)
        if "control" not in found or len(found["control"]) > MAX_CONTROL_BYTES:
            raise BridgeError("DEB control metadata is missing or too large.")
        stanzas = parse_control_stanzas(found["control"].decode("utf-8", errors="strict"))
        if len(stanzas) != 1:
            raise BridgeError("DEB control archive must contain exactly one control stanza.")
        control = stanzas[0]
        name = control.get("Package", "")
        if not PACKAGE_RE.fullmatch(name):
            raise BridgeError(f"Invalid Debian package name: {name!r}")
        if not control.get("Version") or any(ord(char) < 0x20 for char in control["Version"]):
            raise BridgeError("DEB is missing a valid Version field.")
        if not control.get("Architecture"):
            raise BridgeError("DEB is missing Architecture metadata.")
        return DebPackage(deb_path, control, control_members[0], data_members[0], tuple(names))


def extract_deb_payload(package: DebPackage, destination: Path) -> list[tuple[str, str]]:
    destination.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="apt-pacman-bridge-data-") as directory:
        root = Path(directory)
        compressed = root / package.data_member
        unpacked = root / "data.tar"
        _member_to_file(package.path, package.data_member, compressed, MAX_DEB_BYTES)
        _unpack_tar(compressed, unpacked, max_bytes=MAX_DATA_TAR_BYTES)
        expanded = 0
        records: list[tuple[str, str]] = []
        symlinks: set[str] = set()
        hardlinks: list[tuple[str, str, int]] = []
        directories: list[tuple[Path, int]] = []
        seen: dict[str, str] = {}
        try:
            archive_context = tarfile.open(unpacked, mode="r:")
        except (tarfile.TarError, OSError) as exc:
            raise BridgeError(f"Invalid DEB data tar archive: {exc}") from exc
        with archive_context as archive:
            for entry in archive:
                relative = _archive_relative_name(entry.name)
                if not relative:
                    continue
                if relative in PACMAN_RESERVED_FILES:
                    raise BridgeError(f"DEB payload attempts to supply reserved Pacman metadata: {relative}")
                if any(relative == hook_dir or relative.startswith(hook_dir + "/")
                       for hook_dir in PACMAN_HOOK_DIRS):
                    raise BridgeError(f"DEB payload attempts to install a Pacman hook: {relative}")
                if relative in seen:
                    if entry.isdir() and seen[relative] == "dir":
                        continue
                    raise BridgeError(f"DEB payload repeats path {relative!r}.")
                if any(relative == link or relative.startswith(link + "/") for link in symlinks):
                    raise BridgeError(f"DEB payload writes through a symlink: {relative!r}")
                parent = _safe_parent(destination, relative, symlinks)
                target = parent / PurePosixPath(relative).name
                mode = stat.S_IMODE(entry.mode) & ~(stat.S_ISUID | stat.S_ISGID)
                expanded += max(0, entry.size)
                if expanded > MAX_EXPANDED_BYTES:
                    raise BridgeError("DEB payload expands beyond the 4 GiB safety limit.")
                if entry.isdir():
                    target.mkdir(mode=0o755, exist_ok=True)
                    if target.is_symlink() or not target.is_dir():
                        raise BridgeError(f"DEB directory conflicts with a non-directory: {relative}")
                    directories.append((target, mode or 0o755))
                    seen[relative] = "dir"
                    records.append((relative, "dir"))
                elif entry.isreg():
                    stream = archive.extractfile(entry)
                    if stream is None:
                        raise BridgeError(f"Cannot read DEB payload file {relative!r}.")
                    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
                    fd = os.open(target, flags, mode or 0o644)
                    with os.fdopen(fd, "wb") as output, stream:
                        shutil.copyfileobj(stream, output, length=1024 * 1024)
                    os.chmod(target, mode or 0o644, follow_symlinks=False)
                    seen[relative] = "file"
                    records.append((relative, "file"))
                elif entry.issym():
                    if not entry.linkname or "\x00" in entry.linkname:
                        raise BridgeError(f"Invalid symlink in DEB payload: {relative!r}")
                    os.symlink(entry.linkname, target)
                    symlinks.add(relative)
                    seen[relative] = "symlink"
                    records.append((relative, "symlink"))
                elif entry.islnk():
                    link = _archive_relative_name(entry.linkname)
                    if not link:
                        raise BridgeError(f"Invalid hard link in DEB payload: {relative!r}")
                    hardlinks.append((relative, link, mode))
                    seen[relative] = "hardlink"
                    records.append((relative, "hardlink"))
                else:
                    raise BridgeError(f"DEB payload contains unsupported special file type: {relative!r}")
        for relative, link, mode in hardlinks:
            if any(link == symlink or link.startswith(symlink + "/") for symlink in symlinks):
                raise BridgeError(f"DEB hard link targets a symlink: {link!r}")
            source = destination / link
            target = destination / relative
            if not source.is_file() or source.is_symlink():
                raise BridgeError(f"DEB hard link target is missing or unsafe: {link!r}")
            target.parent.mkdir(parents=True, exist_ok=True)
            os.link(source, target, follow_symlinks=False)
        for path, mode in reversed(directories):
            os.chmod(path, mode, follow_symlinks=False)
        # Include implicit parent directories as package paths so the host
        # collision preflight can reject an existing symlink/non-directory
        # before Pacman writes any descendant beneath it.
        recorded = {relative: kind for relative, kind in records}
        for relative, _kind in list(records):
            parent = PurePosixPath(relative).parent
            while str(parent) not in ("", "."):
                parent_name = parent.as_posix()
                if parent_name not in recorded:
                    recorded[parent_name] = "dir"
                    records.append((parent_name, "dir"))
                parent = parent.parent
        return records

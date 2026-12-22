# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
"""Portable, integrity-checked Lifecycle registry and rollback archive backups."""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import tempfile
import zipfile
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Callable, Iterator

from . import __version__
from .archive_store import (
    _ARCHIVE_NAME_RE,
    _collect_references,
    _scan_locked,
)
from .errors import BridgeError
from .lifecycle import (
    _SCHEMA_VERSION,
    _locked,
    _read_state,
    _sha256_file,
    archive_maintenance_lock,
    state_dir,
    state_path,
    validate_lifecycle_state_data,
    _unique_json_object,
    _query_archive_identity,
)

_FORMAT = "apt-pacman-bridge-lifecycle-backup"
_FORMAT_VERSION = 1
_MAX_MEMBERS = 10002
_MAX_MANIFEST_BYTES = 8 * 1024 * 1024
_MAX_STATE_BYTES = 32 * 1024 * 1024
_MAX_ARCHIVE_BYTES = 2 * 1024 * 1024 * 1024
_MAX_TOTAL_BYTES = 8 * 1024 * 1024 * 1024
_SHA_RE = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class BackupReport:
    path: Path
    sha256: str
    created_at: str
    package_count: int
    transaction_count: int
    archive_count: int
    archive_bytes: int
    total_payload_bytes: int
    source_architecture: str | None = None


@dataclass(frozen=True)
class BackupRestoreReport:
    path: Path
    sha256: str
    created_at: str
    package_count: int
    transaction_count: int
    archive_count: int
    archive_bytes: int
    target_state_dir: Path
    target_ready: bool
    target_blocker: str = ""
    source_architecture: str | None = None


@dataclass
class _VerifiedBundle:
    report: BackupRestoreReport
    state: dict
    state_bytes: bytes
    archive_paths: dict[str, Path]
    temporary_directory: tempfile.TemporaryDirectory[str]

    def close(self) -> None:
        self.temporary_directory.cleanup()


@contextmanager
def _open_regular_file(path: Path) -> Iterator[object]:
    try:
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError as exc:
        raise BridgeError(f"Cannot safely open backup file {path}: {exc}") from exc
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise BridgeError(f"Backup path is not a regular file: {path}")
        with os.fdopen(descriptor, "rb") as stream:
            descriptor = -1
            yield stream
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def _sha256_stream(stream: object, *, limit: int) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    while True:
        chunk = stream.read(1024 * 1024)
        if not chunk:
            break
        size += len(chunk)
        if size > limit:
            raise BridgeError("Backup payload exceeds the configured size limit.")
        digest.update(chunk)
    return digest.hexdigest(), size


def _safe_backup_destination(destination: str | Path) -> Path:
    path = Path(destination).expanduser()
    if not path.name or path.name in {".", ".."}:
        raise BridgeError("A backup destination filename is required.")
    parent = path.parent
    if parent.is_symlink() or not parent.exists() or not parent.is_dir():
        raise BridgeError(f"Backup destination parent must be an existing, non-symlink directory: {parent}")
    parent = parent.resolve(strict=True)
    target = parent / path.name
    if target.exists() or target.is_symlink():
        raise BridgeError(f"Backup destination already exists; refusing to overwrite: {target}")
    try:
        target.relative_to(state_dir().resolve(strict=False))
    except ValueError:
        pass
    else:
        raise BridgeError("Store Lifecycle backups outside the active Lifecycle state directory.")
    return target


def _expected_archive_versions(state: dict) -> dict[str, set[str]]:
    """Collect package versions associated with every retained archive reference."""
    expected: dict[str, set[str]] = {}

    def add(entry: object, version_key: str) -> None:
        if not isinstance(entry, dict):
            return
        relative = entry.get("package_archive")
        version = entry.get(version_key)
        if isinstance(relative, str) and isinstance(version, str) and version:
            expected.setdefault(relative, set()).add(version)

    for entry in state.get("packages", {}).values():
        add(entry, "installed_version")
    for record in state.get("transactions", []):
        action = record.get("action")
        status = record.get("status")
        metadata = record.get("metadata", {})
        if status in {"pending", "failed", "incomplete"}:
            for item in record.get("packages", []):
                add(item, "expected_version")
            if action == "rollback" and isinstance(metadata, dict):
                restore = metadata.get("restore_managed", {})
                if isinstance(restore, dict):
                    for entry in restore.values():
                        add(entry, "installed_version")
        if (action == "upgrade" and status in {"succeeded", "pending", "failed", "incomplete"}
                and not record.get("rolled_back_by")) and isinstance(metadata, dict):
            snapshots = metadata.get("rollback_packages", {})
            restore = metadata.get("restore_managed", {})
            if isinstance(snapshots, dict):
                for entry in snapshots.values():
                    add(entry, "version")
            if isinstance(restore, dict):
                for entry in restore.values():
                    add(entry, "installed_version")
    return expected


def _zip_info(name: str) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo(name)
    info.compress_type = zipfile.ZIP_STORED
    info.create_system = 3
    info.external_attr = (stat.S_IFREG | 0o600) << 16
    return info


def _write_zip_member_from_path(archive: zipfile.ZipFile, member: str, source: Path,
                                expected_digest: str, expected_size: int) -> None:
    digest = hashlib.sha256()
    size = 0
    with _open_regular_file(source) as input_stream:
        source_info = os.fstat(input_stream.fileno())
        if source_info.st_size != expected_size:
            raise BridgeError(f"Source changed size while creating backup: {source}")
        with archive.open(_zip_info(member), "w", force_zip64=True) as output_stream:
            while True:
                chunk = input_stream.read(1024 * 1024)
                if not chunk:
                    break
                size += len(chunk)
                if size > expected_size:
                    raise BridgeError(f"Source grew while creating backup: {source}")
                digest.update(chunk)
                output_stream.write(chunk)
    if size != expected_size or digest.hexdigest() != expected_digest:
        raise BridgeError(f"Source failed SHA-256/size verification while creating backup: {source}")


def create_lifecycle_backup(destination: str | Path) -> BackupReport:
    """Create a private, non-overwriting ZIP backup of Lifecycle state and referenced archives."""
    target = _safe_backup_destination(destination)
    temporary_path: Path | None = None
    with archive_maintenance_lock():
        with _locked():
            state = _read_state()
            scan = _scan_locked(7, verify_identity=True)
            # Only referenced archive failures can make the backup incomplete.
            # Unreferenced placeholders/corrupt leftovers are excluded from the
            # bundle and surfaced separately by archive audit/migration warnings.
            referenced_integrity_errors = [item for item in scan.integrity_errors if item.references]
            if (scan.missing_references or scan.invalid_references
                    or scan.reference_conflicts or referenced_integrity_errors):
                raise BridgeError(
                    "Cannot create a complete Lifecycle backup while referenced archive verification has errors; "
                    "restore/fix referenced rollback material and run lifecycle archive verify first."
                )
            state_file = state_path()
            if state_file.exists():
                with _open_regular_file(state_file) as state_stream:
                    state_bytes = state_stream.read(_MAX_STATE_BYTES + 1)
                if len(state_bytes) > _MAX_STATE_BYTES:
                    raise BridgeError("Lifecycle state exceeds the 32 MiB backup limit.")
                try:
                    snapshot_state = json.loads(
                        state_bytes.decode("utf-8"), object_pairs_hook=_unique_json_object,
                    )
                except (UnicodeError, json.JSONDecodeError) as exc:
                    raise BridgeError(f"Lifecycle state changed or became invalid during backup: {exc}") from exc
                validate_lifecycle_state_data(snapshot_state, "Lifecycle backup source")
                if snapshot_state != state:
                    raise BridgeError("Lifecycle state changed while the backup snapshot was being prepared.")
            else:
                state_bytes = (json.dumps(
                    state, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                ) + "\n").encode("utf-8")
            state_digest = hashlib.sha256(state_bytes).hexdigest()
            referenced = [item for item in scan.entries if item.references]
            expected_versions = _expected_archive_versions(state)
            for item in referenced:
                relative = f"archives/{item.name}"
                versions = expected_versions.get(relative, set())
                actual_name, actual_version = _query_archive_identity(item.path)
                if (actual_name != _ARCHIVE_NAME_RE.fullmatch(item.name).group("package")
                        or len(versions) != 1 or actual_version not in versions):
                    raise BridgeError(
                        f"Pacman archive identity {actual_name} {actual_version} does not match Lifecycle references "
                        f"for {relative}: {sorted(versions)}"
                    )
            files: list[dict] = [{
                "path": "lifecycle.json", "sha256": state_digest, "size": len(state_bytes),
            }]
            archive_bytes = 0
            for item in referenced:
                if item.sha256 is None:
                    raise BridgeError(f"Cannot back up archive without a verified digest: {item.name}")
                files.append({
                    "path": f"archives/{item.name}", "sha256": item.sha256, "size": item.size,
                })
                archive_bytes += item.size
            total_payload = len(state_bytes) + archive_bytes
            if len(referenced) + 1 > _MAX_MEMBERS - 1:
                raise BridgeError("Lifecycle backup contains too many retained archives (limit 10,000).")
            if any(item.size <= 0 or item.size > _MAX_ARCHIVE_BYTES for item in referenced):
                raise BridgeError("A retained archive exceeds the 2 GiB per-file backup limit.")
            if len(state_bytes) > _MAX_STATE_BYTES or archive_bytes > _MAX_TOTAL_BYTES:
                raise BridgeError("Lifecycle backup exceeds configured state/archive size limits.")
            if total_payload > _MAX_TOTAL_BYTES:
                raise BridgeError("Lifecycle backup exceeds the 8 GiB total payload limit.")

            manifest = {
                "format": _FORMAT,
                "format_version": _FORMAT_VERSION,
                "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "bridge_version": __version__,
                "source_architecture": os.uname().machine,
                "lifecycle_schema_version": _SCHEMA_VERSION,
                "package_count": len(state["packages"]),
                "transaction_count": len(state["transactions"]),
                "files": files,
            }

            descriptor, temporary_name = tempfile.mkstemp(
                prefix=f".{target.name}.", suffix=".tmp", dir=target.parent,
            )
            temporary_path = Path(temporary_name)
            try:
                os.fchmod(descriptor, 0o600)
                with os.fdopen(descriptor, "w+b") as output:
                    with zipfile.ZipFile(output, mode="w", allowZip64=True) as bundle:
                        bundle.writestr(_zip_info("lifecycle.json"), state_bytes)
                        for item in referenced:
                            _write_zip_member_from_path(
                                bundle, f"archives/{item.name}", item.path,
                                item.sha256 or "", item.size,
                            )
                        bundle.writestr(
                            _zip_info("manifest.json"),
                            json.dumps(manifest, ensure_ascii=False, sort_keys=True,
                                       separators=(",", ":")).encode("utf-8"),
                        )
                    output.flush()
                    os.fsync(output.fileno())
                # Hard-link publication is atomic and fails rather than overwriting
                # an existing destination, even if another process won the race.
                os.link(temporary_path, target, follow_symlinks=False)
                temporary_path.unlink()
                temporary_path = None
                os.chmod(target, 0o600)
                directory_fd = os.open(target.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
            except Exception:
                try:
                    os.close(descriptor)
                except OSError:
                    pass
                if temporary_path is not None:
                    temporary_path.unlink(missing_ok=True)
                raise

            backup_digest, backup_size = _sha256_file(target)
            return BackupReport(
                target, backup_digest, manifest["created_at"], len(state["packages"]),
                len(state["transactions"]), len(referenced), archive_bytes, backup_size,
                os.uname().machine,
            )


def _validate_zip_entry(info: zipfile.ZipInfo) -> None:
    name = info.filename
    pure = PurePosixPath(name)
    if (not name or "\\" in name or pure.is_absolute()
            or any(part in {"", ".", ".."} for part in pure.parts)
            or name.endswith("/") or info.is_dir()):
        raise BridgeError(f"Unsafe path in Lifecycle backup: {name!r}")
    mode = (info.external_attr >> 16) & 0xFFFF
    file_type = stat.S_IFMT(mode)
    if file_type not in {0, stat.S_IFREG}:
        raise BridgeError(f"Non-regular ZIP member in Lifecycle backup: {name!r}")
    if info.flag_bits & 0x1:
        raise BridgeError("Encrypted Lifecycle backup members are not supported.")
    if info.compress_type not in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}:
        raise BridgeError(f"Unsupported compression method for backup member {name!r}.")
    if info.file_size < 0 or info.compress_size < 0:
        raise BridgeError(f"Invalid ZIP member sizes for {name!r}.")
    if (info.file_size > 1024 * 1024
            and (info.compress_size == 0 or info.file_size / info.compress_size > 200)):
        raise BridgeError(f"Suspicious compression ratio in Lifecycle backup member {name!r}.")


def _read_member_to_path(bundle: zipfile.ZipFile, info: zipfile.ZipInfo,
                         destination: Path, expected_size: int,
                         expected_digest: str, limit: int) -> None:
    digest = hashlib.sha256()
    size = 0
    descriptor = os.open(
        destination, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0), 0o600,
    )
    try:
        with os.fdopen(descriptor, "wb") as output, bundle.open(info, "r") as source:
            while True:
                chunk = source.read(1024 * 1024)
                if not chunk:
                    break
                size += len(chunk)
                if size > limit or size > expected_size:
                    raise BridgeError(f"Backup member exceeded its declared size: {info.filename}")
                digest.update(chunk)
                output.write(chunk)
            output.flush()
            os.fsync(output.fileno())
    except Exception:
        destination.unlink(missing_ok=True)
        raise
    if size != expected_size or digest.hexdigest() != expected_digest:
        destination.unlink(missing_ok=True)
        raise BridgeError(f"SHA-256/size verification failed for backup member {info.filename!r}.")


@contextmanager
def _verified_bundle(path: str | Path) -> Iterator[_VerifiedBundle]:
    backup_path = Path(path).expanduser()
    temporary = tempfile.TemporaryDirectory(prefix="apt-pacman-bridge-restore-")
    root = Path(temporary.name)
    try:
        with _open_regular_file(backup_path) as stream:
            backup_digest, _ = _sha256_stream(stream, limit=_MAX_TOTAL_BYTES + 64 * 1024 * 1024)
            stream.seek(0)
            try:
                with zipfile.ZipFile(stream, "r") as bundle:
                    infos = bundle.infolist()
                    if not infos or len(infos) > _MAX_MEMBERS:
                        raise BridgeError("Lifecycle backup contains an invalid number of ZIP members.")
                    by_name: dict[str, zipfile.ZipInfo] = {}
                    for info in infos:
                        _validate_zip_entry(info)
                        if info.filename in by_name:
                            raise BridgeError(f"Duplicate ZIP member in Lifecycle backup: {info.filename!r}")
                        by_name[info.filename] = info
                    manifest_info = by_name.get("manifest.json")
                    state_info = by_name.get("lifecycle.json")
                    if manifest_info is None or state_info is None:
                        raise BridgeError("Lifecycle backup is missing manifest.json or lifecycle.json.")
                    if manifest_info.file_size > _MAX_MANIFEST_BYTES or state_info.file_size > _MAX_STATE_BYTES:
                        raise BridgeError("Lifecycle backup manifest or state exceeds its size limit.")
                    if manifest_info.compress_type != zipfile.ZIP_STORED:
                        raise BridgeError("Lifecycle backup manifest must be stored without compression.")
                    try:
                        manifest = json.loads(
                            bundle.read(manifest_info).decode("utf-8"),
                            object_pairs_hook=_unique_json_object,
                        )
                    except (UnicodeError, json.JSONDecodeError) as exc:
                        raise BridgeError(f"Lifecycle backup manifest is malformed: {exc}") from exc
                    if (not isinstance(manifest, dict) or manifest.get("format") != _FORMAT
                            or type(manifest.get("format_version")) is not int
                            or manifest.get("format_version") != _FORMAT_VERSION
                            or type(manifest.get("lifecycle_schema_version")) is not int
                            or manifest["lifecycle_schema_version"] != _SCHEMA_VERSION
                            or not isinstance(manifest.get("created_at"), str)
                            or not isinstance(manifest.get("bridge_version"), str)
                            or ("source_architecture" in manifest and (
                                not isinstance(manifest.get("source_architecture"), str)
                                or not manifest["source_architecture"]
                                or len(manifest["source_architecture"]) > 128
                            ))
                            or type(manifest.get("package_count")) is not int or manifest["package_count"] < 0
                            or type(manifest.get("transaction_count")) is not int or manifest["transaction_count"] < 0
                            or not isinstance(manifest.get("files"), list)
                            or len(manifest["files"]) > _MAX_MEMBERS - 1):
                        raise BridgeError("Unsupported or invalid Lifecycle backup manifest.")
                    try:
                        datetime.fromisoformat(manifest["created_at"])
                    except ValueError as exc:
                        raise BridgeError("Lifecycle backup creation timestamp is invalid.") from exc

                    declared: dict[str, dict] = {}
                    total_declared = 0
                    for item in manifest["files"]:
                        if (not isinstance(item, dict) or set(item) != {"path", "sha256", "size"}
                                or not isinstance(item.get("path"), str)
                                or not isinstance(item.get("sha256"), str)
                                or not _SHA_RE.fullmatch(item["sha256"])
                                or type(item.get("size")) is not int or item["size"] < 0):
                            raise BridgeError("Lifecycle backup file manifest contains invalid metadata.")
                        member = item["path"]
                        if member in declared or member in {"manifest.json"}:
                            raise BridgeError(f"Duplicate or reserved path in Lifecycle backup manifest: {member!r}")
                        if member == "lifecycle.json":
                            if item["size"] > _MAX_STATE_BYTES:
                                raise BridgeError("Lifecycle state member exceeds 32 MiB.")
                        elif (member.startswith("archives/")
                              and _ARCHIVE_NAME_RE.fullmatch(member.removeprefix("archives/"))):
                            if item["size"] <= 0 or item["size"] > _MAX_ARCHIVE_BYTES:
                                raise BridgeError(f"Lifecycle archive member has invalid size: {member}")
                        else:
                            raise BridgeError(f"Unexpected path in Lifecycle backup manifest: {member!r}")
                        total_declared += item["size"]
                        if total_declared > _MAX_TOTAL_BYTES:
                            raise BridgeError("Lifecycle backup exceeds the 8 GiB uncompressed payload limit.")
                        declared[member] = item
                    if set(by_name) != set(declared) | {"manifest.json"}:
                        raise BridgeError("ZIP members do not match the Lifecycle backup manifest.")
                    if set(declared) - {"lifecycle.json"} != {
                        name for name in declared if name.startswith("archives/")
                    } or "lifecycle.json" not in declared:
                        raise BridgeError("Lifecycle backup file set is incomplete.")

                    state_member = declared["lifecycle.json"]
                    state_path_tmp = root / "lifecycle.json"
                    _read_member_to_path(
                        bundle, state_info, state_path_tmp, state_member["size"],
                        state_member["sha256"], _MAX_STATE_BYTES,
                    )
                    state_bytes = state_path_tmp.read_bytes()
                    try:
                        state = json.loads(
                            state_bytes.decode("utf-8"), object_pairs_hook=_unique_json_object,
                        )
                    except (UnicodeError, json.JSONDecodeError) as exc:
                        raise BridgeError(f"Lifecycle backup state JSON is malformed: {exc}") from exc
                    validate_lifecycle_state_data(state, "Lifecycle backup")
                    refs, invalid, conflicts = _collect_references(state)
                    expected_versions = _expected_archive_versions(state)
                    if invalid or conflicts:
                        raise BridgeError("Lifecycle backup has malformed/conflicting archive references: "
                                          + "; ".join((invalid + conflicts)[:5]))
                    expected_paths = {"lifecycle.json", *refs.keys()}
                    if set(declared) != expected_paths:
                        missing = sorted(expected_paths - set(declared))
                        extra = sorted(set(declared) - expected_paths)
                        raise BridgeError(
                            f"Lifecycle backup archive set does not match registry references (missing={missing[:3]}, extra={extra[:3]})."
                        )

                    archive_root = root / "archives"
                    archive_root.mkdir(mode=0o700)
                    archive_paths: dict[str, Path] = {}
                    archive_bytes = 0
                    for member in sorted(expected_paths - {"lifecycle.json"}):
                        item = declared[member]
                        info = by_name.get(member)
                        if info is None:
                            raise BridgeError(f"Missing archive ZIP member: {member}")
                        if info.file_size != item["size"]:
                            raise BridgeError(f"ZIP size disagrees with manifest for {member}.")
                        output = archive_root / PurePosixPath(member).name
                        _read_member_to_path(
                            bundle, info, output, item["size"], item["sha256"], _MAX_ARCHIVE_BYTES,
                        )
                        actual_name, actual_version = _query_archive_identity(output)
                        name_match = _ARCHIVE_NAME_RE.fullmatch(output.name)
                        if not name_match or actual_name != name_match.group("package"):
                            raise BridgeError(f"Pacman identity does not match backup archive filename: {member}")
                        versions = expected_versions.get(member, set())
                        if len(versions) != 1 or actual_version not in versions:
                            raise BridgeError(
                                f"Pacman archive version {actual_version!r} does not match Lifecycle references "
                                f"for {member}: {sorted(versions)}"
                            )
                        archive_metadata = refs[member]
                        if item["sha256"] not in archive_metadata["digests"] or item["size"] not in archive_metadata["sizes"]:
                            raise BridgeError(f"Archive digest/size disagrees with Lifecycle references: {member}")
                        archive_paths[member] = output
                        archive_bytes += item["size"]

                    if (manifest.get("package_count") != len(state["packages"])
                            or manifest.get("transaction_count") != len(state["transactions"])):
                        raise BridgeError("Lifecycle backup package/transaction counts do not match its registry.")
                    report = BackupRestoreReport(
                        backup_path, backup_digest, manifest["created_at"],
                        len(state["packages"]), len(state["transactions"]),
                        len(archive_paths), archive_bytes, state_dir(), False,
                        source_architecture=manifest.get("source_architecture"),
                    )
                    yield _VerifiedBundle(report, state, state_bytes, archive_paths, temporary)
            except (zipfile.BadZipFile, zipfile.LargeZipFile, RuntimeError, EOFError) as exc:
                raise BridgeError(f"Cannot read Lifecycle backup ZIP: {exc}") from exc
    finally:
        temporary.cleanup()


def verify_lifecycle_backup(path: str | Path) -> BackupRestoreReport:
    with _verified_bundle(path) as bundle:
        return bundle.report


def _restore_target_blocker() -> str:
    destination = state_dir()
    if destination.is_symlink() or not destination.is_dir():
        if destination.exists() or destination.is_symlink():
            return "Lifecycle state directory is unsafe or not a directory."
    registry = state_path()
    if registry.exists() or registry.is_symlink():
        return f"Lifecycle state already exists at {registry}; restore will not overwrite it."
    archives = destination / "archives"
    if archives.is_symlink() or (archives.exists() and not archives.is_dir()):
        return f"Lifecycle archive store path is unsafe: {archives}"
    if archives.exists() and any(archives.iterdir()):
        return f"Lifecycle archive store is not empty: {archives}; restore will not merge or overwrite archives."
    return ""


def restore_lifecycle_backup(path: str | Path, *, apply: bool = False,
                             assume_yes: bool = False,
                             confirm: Callable[[str], bool] | None = None) -> BackupRestoreReport:
    """Preview or restore into an empty Lifecycle target without touching Pacman."""
    if assume_yes and not apply:
        raise BridgeError("--yes is only valid together with lifecycle backup restore --apply.")
    with _verified_bundle(path) as bundle:
        with archive_maintenance_lock():
            with _locked():
                blocker = _restore_target_blocker()
                if blocker:
                    raise BridgeError(blocker)
                report = BackupRestoreReport(
                    bundle.report.path, bundle.report.sha256, bundle.report.created_at,
                    bundle.report.package_count, bundle.report.transaction_count,
                    bundle.report.archive_count, bundle.report.archive_bytes,
                    bundle.report.target_state_dir, True,
                    source_architecture=bundle.report.source_architecture,
                )
                print(f"Lifecycle backup: {report.path}")
                print(f"SHA-256: {report.sha256}")
                print(f"Created: {report.created_at}")
                print(f"Packages: {report.package_count} | Transactions: {report.transaction_count}")
                print(f"Rollback archives: {report.archive_count} | {report.archive_bytes:,} bytes")
                print(f"Restore target: {report.target_state_dir}")
                if not apply:
                    print("Restore plan only. No Lifecycle files were written; Pacman was not modified.")
                    return report

                if not assume_yes:
                    token = f"RESTORE BACKUP {report.sha256[:8]}"
                    confirmer = confirm or (lambda prompt: input(prompt).strip() == token)
                    try:
                        accepted = confirmer(f"Type {token} to restore this Lifecycle backup: ")
                    except (EOFError, KeyboardInterrupt):
                        accepted = False
                    if not accepted:
                        print("Lifecycle restore cancelled. No files were written.")
                        return report

                # Revalidate destination after consent while both locks remain held.
                blocker = _restore_target_blocker()
                if blocker:
                    raise BridgeError("Restore target changed after confirmation: " + blocker)

                destination = state_dir()
                stage = Path(tempfile.mkdtemp(prefix=".lifecycle-restore-", dir=destination))
                os.chmod(stage, 0o700)
                stage_archives = stage / "archives"
                stage_archives.mkdir(mode=0o700)
                installed_archive_dir = False
                had_empty_archive_dir = (destination / "archives").exists()
                installed_state = False
                try:
                    for member, source in bundle.archive_paths.items():
                        name = PurePosixPath(member).name
                        target = stage_archives / name
                        shutil.copyfile(source, target, follow_symlinks=False)
                        os.chmod(target, 0o600)
                        expected_digest, expected_size = _sha256_file(source)
                        actual_digest, actual_size = _sha256_file(target)
                        if (actual_digest, actual_size) != (expected_digest, expected_size):
                            raise BridgeError(f"Staged archive failed verification: {name}")
                    staged_state = stage / "lifecycle.json"
                    descriptor = os.open(
                        staged_state, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0), 0o600,
                    )
                    with os.fdopen(descriptor, "wb") as output:
                        output.write(bundle.state_bytes)
                        output.flush()
                        os.fsync(output.fileno())

                    live_archives = destination / "archives"
                    if had_empty_archive_dir:
                        live_archives.rmdir()
                    os.replace(stage_archives, live_archives)
                    installed_archive_dir = True
                    # Atomic no-overwrite publication of the registry, last.
                    os.link(staged_state, state_path(), follow_symlinks=False)
                    installed_state = True
                    staged_state.unlink()
                    directory_fd = os.open(destination, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
                    try:
                        os.fsync(directory_fd)
                    finally:
                        os.close(directory_fd)
                    print("Lifecycle backup restored successfully. No Pacman packages were installed, removed or upgraded.")
                    return report
                except Exception:
                    if installed_state:
                        state_path().unlink(missing_ok=True)
                    if installed_archive_dir:
                        shutil.rmtree(destination / "archives", ignore_errors=True)
                    if had_empty_archive_dir:
                        (destination / "archives").mkdir(mode=0o700, exist_ok=True)
                    raise
                finally:
                    shutil.rmtree(stage, ignore_errors=True)

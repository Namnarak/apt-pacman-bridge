# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
"""Confirmed execution and recovery inspection for approved system migrations."""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterator

from .errors import BridgeError
from .lifecycle import state_dir
from .system_migration import (
    _PACKAGE_NAME_RE,
    _canonical_digest,
    _parse_info,
    _query_sync_package_catalog,
    _unique_object,
)
from .system_migration_resolution import _parse_print_plan
from .system_migration_transaction import (
    _read_transaction,
    verify_system_migration_transaction,
)

_JOURNAL_FORMAT = "apt-pacman-bridge-migration-execution"
_JOURNAL_VERSION = 2
_TRANSACTION_LIMIT = 64
_ID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:+~\-]{0,255}$")
_PRINT_FORMAT = "%n|%v|%r|%s|%a"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _executor_root() -> Path:
    root = state_dir() / "system-migrations"
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    if root.is_symlink() or not root.is_dir():
        raise BridgeError(f"Refusing unsafe migration execution state directory: {root}")
    os.chmod(root, 0o700)
    return root


@contextmanager
def _executor_lock() -> Iterator[None]:
    root = _executor_root()
    path = root / ".executor.lock"
    descriptor = os.open(
        path,
        os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise BridgeError("Refusing non-regular migration executor lock file.")
        os.fchmod(descriptor, 0o600)
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(descriptor, fcntl.LOCK_UN)
        os.close(descriptor)


def _check_pacman_lock(lock_path: str | Path) -> None:
    lock = Path(lock_path)
    if lock.exists():
        raise BridgeError(f"Pacman database lock exists at {lock}; wait for package operations to finish.")


def _run_capture(
    command: list[str],
    *,
    runner: Callable,
    purpose: str,
) -> str:
    try:
        result = runner(command, text=True, capture_output=True, check=False)
    except OSError as exc:
        raise BridgeError(f"Could not run {purpose}: {exc}") from exc
    if result.returncode:
        detail = (getattr(result, "stderr", "") or getattr(result, "stdout", "") or "").strip()
        raise BridgeError(f"{purpose} failed: {detail[:2000]}")
    return result.stdout


def _run_apply(command: list[str], *, runner: Callable, purpose: str):
    try:
        result = runner(command, check=False)
    except OSError as exc:
        raise BridgeError(f"Could not start {purpose}: {exc}") from exc
    return result


def _privileged(command: list[str]) -> list[str]:
    if os.geteuid() == 0:
        return command
    sudo = shutil.which("sudo")
    if not sudo:
        raise BridgeError(
            "Applying a migration requires root privileges; install sudo or run the bridge "
            "from an authorized root shell."
        )
    return [sudo, *command]


def _expected_packages(document: dict) -> list[dict]:
    packages = document["resolution"]["pacman_packages"]
    if len(packages) > _TRANSACTION_LIMIT:
        raise BridgeError(
            f"Migration transaction contains {len(packages)} packages; execution limit is "
            f"{_TRANSACTION_LIMIT} to bound review, journaling and recovery."
        )
    for item in packages:
        version = item["version"]
        if not _VERSION_RE.fullmatch(version) or any(char in version for char in "<>=|/"):
            raise BridgeError(f"Pacman package version cannot be safely used as a target constraint: {version!r}")
    return packages


def _pacman_targets(packages: list[dict]) -> list[str]:
    return [
        f"{item['repository']}/{item['name']}>={item['version']}"
        for item in packages
    ]


def _package_key(item: dict) -> tuple:
    return (
        item["name"],
        item["version"],
        item["repository"],
        item["download_size_bytes"],
        item["architecture"],
    )


def _query_installed_state(
    package_names: list[str],
    *,
    runner: Callable,
) -> tuple[dict[str, str], dict[str, str]]:
    output = _run_capture(["pacman", "-Q"], runner=runner, purpose="Pacman installed-package inventory")
    installed: dict[str, str] = {}
    for line in output.splitlines():
        fields = line.split()
        if len(fields) != 2 or not _PACKAGE_NAME_RE.fullmatch(fields[0]) or not fields[1]:
            raise BridgeError(f"Unexpected pacman -Q output line: {line!r}")
        if fields[0] in installed:
            raise BridgeError(f"Duplicate package in pacman -Q output: {fields[0]}")
        installed[fields[0]] = fields[1]

    explicit_output = _run_capture(["pacman", "-Qqe"], runner=runner, purpose="Pacman explicit install reasons")
    dependency_output = _run_capture(["pacman", "-Qqd"], runner=runner, purpose="Pacman dependency install reasons")
    explicit = {line.strip() for line in explicit_output.splitlines() if line.strip()}
    dependencies = {line.strip() for line in dependency_output.splitlines() if line.strip()}
    for name in explicit | dependencies:
        if not _PACKAGE_NAME_RE.fullmatch(name):
            raise BridgeError(f"Unexpected package name in Pacman install-reason query: {name!r}")
    if explicit & dependencies:
        raise BridgeError("Pacman reported packages as both explicitly installed and dependencies.")

    reasons: dict[str, str] = {}
    for name in package_names:
        if name in explicit:
            reasons[name] = "explicit"
        elif name in dependencies:
            reasons[name] = "dependency"
    return installed, reasons


def _reject_package_downgrades(
    packages: list[dict],
    installed: dict[str, str],
    *,
    runner: Callable,
) -> None:
    for item in packages:
        current = installed.get(item["name"])
        if current is None:
            continue
        comparison = _run_capture(
            ["vercmp", current, item["version"]],
            runner=runner,
            purpose=f"Pacman downgrade check for {item['name']}",
        ).strip()
        if comparison not in {"-1", "0", "1"}:
            raise BridgeError(
                f"Pacman vercmp returned an invalid result for {item['name']}: {comparison!r}"
            )
        if comparison == "1":
            raise BridgeError(
                f"Approved migration would downgrade {item['name']} from installed {current} "
                f"to {item['version']}; create a new plan with a non-downgrade candidate."
            )


def _pacman_cache_dirs(*, runner: Callable) -> list[Path]:
    output = _run_capture(
        ["pacman-conf", "CacheDir"],
        runner=runner,
        purpose="Pacman cache-directory configuration",
    )
    values = [line.strip().strip('"') for line in output.splitlines() if line.strip()]
    if not values:
        raise BridgeError("Pacman did not report a package CacheDir; rollback snapshots cannot be prepared.")
    directories: list[Path] = []
    for value in values:
        candidate = Path(value).expanduser()
        if not candidate.is_absolute():
            raise BridgeError(f"Pacman CacheDir must be absolute for rollback snapshots: {value!r}")
        if candidate.is_symlink() or not candidate.is_dir():
            continue
        resolved = candidate.resolve(strict=True)
        if resolved not in directories:
            directories.append(resolved)
    if not directories:
        raise BridgeError("No readable, non-symlink Pacman cache directory is available for rollback snapshots.")
    return directories


def _archive_details(path: Path, *, runner: Callable) -> tuple[str, str, str]:
    output = _run_capture(
        ["pacman", "-Qip", "--", str(path)],
        runner=runner,
        purpose=f"Pacman cached archive metadata check for {path.name}",
    )
    info = _parse_info(output)
    if len(info) != 1:
        raise BridgeError(f"Pacman returned malformed cached archive metadata for {path.name}.")
    name, fields = next(iter(info.items()))
    version = fields.get("Version", "")
    architecture = fields.get("Architecture", "")
    if not _PACKAGE_NAME_RE.fullmatch(name) or not _VERSION_RE.fullmatch(version) or not architecture:
        raise BridgeError(f"Pacman returned malformed package name/version/architecture for {path.name}.")
    return name, version, architecture



def _find_cached_archive(
    name: str,
    version: str,
    cache_dirs: list[Path],
    *,
    runner: Callable,
    architecture: str | None = None,
) -> Path:
    matches: list[Path] = []
    for directory in cache_dirs:
        for candidate in sorted(directory.glob(f"{name}-*.pkg.tar.*")):
            # Detached Pacman signatures share the archive filename plus
            # ".sig"; they are sidecars, never package archive candidates.
            if candidate.name.endswith(".sig"):
                continue
            if candidate.is_symlink() or not candidate.is_file():
                continue
            actual_name, actual_version, actual_architecture = _archive_details(candidate, runner=runner)
            if (
                actual_name == name
                and actual_version == version
                and (architecture is None or actual_architecture == architecture)
            ):
                matches.append(candidate)
    if not matches:
        raise BridgeError(
            f"Exact pre-migration archive {name} {version} is not present in Pacman's configured cache. "
            "Preserve/download that exact trusted archive before applying this migration."
        )
    digests = {_sha256_file(item) for item in matches}
    if len(digests) != 1:
        raise BridgeError(
            f"Multiple different cached archives match {name} {version}; refusing ambiguous rollback snapshot."
        )
    return matches[0]


def _copy_snapshot_file(source: Path, destination: Path) -> tuple[str, int]:
    if source.is_symlink():
        raise BridgeError(f"Refusing symlinked rollback snapshot source: {source}")
    try:
        source_fd = os.open(source, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError as exc:
        raise BridgeError(f"Cannot safely open rollback snapshot source {source}: {exc}") from exc
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{destination.name}.", suffix=".tmp", dir=destination.parent
    )
    temporary = Path(temporary_name)
    digest = hashlib.sha256()
    size = 0
    try:
        with os.fdopen(source_fd, "rb") as input_stream:
            source_stat = os.fstat(input_stream.fileno())
            if (
                not stat.S_ISREG(source_stat.st_mode)
                or source_stat.st_size <= 0
                or source_stat.st_size > 2 * 1024 * 1024 * 1024
            ):
                raise BridgeError(
                    f"Rollback snapshot source must be a non-empty regular file no larger than 2 GiB: {source}"
                )
            os.fchmod(descriptor, 0o600)
            with os.fdopen(descriptor, "wb") as output_stream:
                for chunk in iter(lambda: input_stream.read(1024 * 1024), b""):
                    output_stream.write(chunk)
                    digest.update(chunk)
                    size += len(chunk)
                output_stream.flush()
                os.fsync(output_stream.fileno())
        if size != source_stat.st_size:
            raise BridgeError(f"Rollback snapshot source changed while copying: {source}")
        if destination.exists():
            if destination.is_symlink() or not destination.is_file():
                raise BridgeError(f"Refusing unsafe existing rollback snapshot: {destination}")
            existing_digest = _sha256_file(destination)
            if existing_digest != digest.hexdigest() or destination.stat().st_size != size:
                raise BridgeError(f"Existing rollback snapshot content differs: {destination}")
            temporary.unlink(missing_ok=True)
        else:
            os.replace(temporary, destination)
            os.chmod(destination, 0o600)
            directory_fd = os.open(destination.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
    except Exception:
        try:
            os.close(descriptor)
        except OSError:
            pass
        temporary.unlink(missing_ok=True)
        raise
    return digest.hexdigest(), size


def _snapshot_cached_archive(
    source: Path,
    name: str,
    version: str,
    architecture: str,
    execution_id: str,
    *,
    runner: Callable,
) -> dict:
    root = _executor_root()
    snapshots_root = root / "snapshots"
    snapshots_root.mkdir(mode=0o700, exist_ok=True)
    if snapshots_root.is_symlink() or not snapshots_root.is_dir():
        raise BridgeError("Refusing unsafe migration rollback snapshot directory.")
    os.chmod(snapshots_root, 0o700)
    snapshot_dir = snapshots_root / execution_id
    snapshot_dir.mkdir(mode=0o700, exist_ok=True)
    if snapshot_dir.is_symlink() or not snapshot_dir.is_dir():
        raise BridgeError("Refusing unsafe per-execution rollback snapshot directory.")
    os.chmod(snapshot_dir, 0o700)

    actual_name, actual_version, actual_architecture = _archive_details(source, runner=runner)
    if actual_name != name or actual_version != version or actual_architecture != architecture:
        raise BridgeError(f"Cached rollback archive identity/architecture changed for {name} {version}.")
    suffix = next((
        value for value in (".pkg.tar.zst", ".pkg.tar.xz", ".pkg.tar.gz", ".pkg.tar.bz2", ".pkg.tar")
        if source.name.endswith(value)
    ), None)
    if suffix is None:
        raise BridgeError(f"Unsupported cached Pacman archive suffix: {source.name}")
    filename = f"{name}-{_sha256_file(source)[:24]}{suffix}"
    destination = snapshot_dir / filename
    digest, size = _copy_snapshot_file(source, destination)
    copied_name, copied_version, copied_architecture = _archive_details(destination, runner=runner)
    if copied_name != name or copied_version != version or copied_architecture != architecture:
        raise BridgeError(f"Copied rollback snapshot identity/architecture changed for {name} {version}.")

    relative = destination.relative_to(root).as_posix()
    result = {
        "path": relative,
        "filename": filename,
        "version": version,
        "architecture": architecture,
        "sha256": digest,
        "size": size,
        "signature_path": None,
        "signature_sha256": None,
    }
    signature_source = Path(str(source) + ".sig")
    if signature_source.exists():
        signature_filename = filename + ".sig"
        signature_destination = snapshot_dir / signature_filename
        signature_digest, _ = _copy_snapshot_file(signature_source, signature_destination)
        result["signature_path"] = signature_destination.relative_to(root).as_posix()
        result["signature_sha256"] = signature_digest
    elif signature_source.is_symlink():
        raise BridgeError(f"Refusing symlinked cached package signature: {signature_source}")
    return result


def _resolve_snapshot_archive(
    execution_id: str,
    name: str,
    snapshot: dict,
    *,
    runner: Callable,
) -> Path:
    root = _executor_root()
    relative = snapshot.get("path")
    expected_prefix = f"snapshots/{execution_id}/"
    if (
        not isinstance(relative, str)
        or not relative.startswith(expected_prefix)
        or "/" in relative[len(expected_prefix):]
        or relative[len(expected_prefix):] in {"", ".", ".."}
        or not isinstance(snapshot.get("sha256"), str)
        or not re.fullmatch(r"[0-9a-f]{64}", snapshot["sha256"])
        or type(snapshot.get("size")) is not int
        or snapshot["size"] <= 0
        or snapshot["size"] > 2 * 1024 * 1024 * 1024
        or not isinstance(snapshot.get("architecture"), str)
        or not snapshot["architecture"]
    ):
        raise BridgeError("Migration rollback snapshot reference is malformed.")
    snapshots_root = root / "snapshots"
    snapshot_dir = root / relative.split("/", 2)[0] / relative.split("/", 2)[1]
    if snapshots_root.is_symlink() or snapshot_dir.is_symlink():
        raise BridgeError("Refusing symlinked migration rollback snapshot directory.")
    if (
        stat.S_IMODE(snapshots_root.stat().st_mode) & 0o077
        or stat.S_IMODE(snapshot_dir.stat().st_mode) & 0o077
    ):
        raise BridgeError("Migration rollback snapshot directories must remain private (mode 0700).")
    path = root / relative
    if path.is_symlink() or not path.is_file():
        raise BridgeError(f"Migration rollback snapshot is missing or unsafe: {path}")
    if stat.S_IMODE(path.stat().st_mode) != 0o600:
        raise BridgeError(f"Migration rollback snapshot permissions changed: {path.name}")
    digest = _sha256_file(path)
    if digest != snapshot["sha256"] or path.stat().st_size != snapshot["size"]:
        raise BridgeError(f"Migration rollback snapshot SHA-256/size changed: {path.name}")
    actual_name, actual_version, actual_architecture = _archive_details(path, runner=runner)
    if (
        actual_name != name
        or actual_version != snapshot.get("version")
        or actual_architecture != snapshot.get("architecture")
    ):
        raise BridgeError(f"Migration rollback snapshot package identity/architecture changed: {path.name}")
    signature_path = snapshot.get("signature_path")
    signature_digest = snapshot.get("signature_sha256")
    if signature_path is not None:
        if (
            not isinstance(signature_path, str)
            or signature_path != relative + ".sig"
            or not isinstance(signature_digest, str)
            or not re.fullmatch(r"[0-9a-f]{64}", signature_digest)
        ):
            raise BridgeError("Migration rollback package signature reference is malformed.")
        signature = root / signature_path
        if (
            signature.is_symlink()
            or not signature.is_file()
            or stat.S_IMODE(signature.stat().st_mode) != 0o600
            or _sha256_file(signature) != signature_digest
        ):
            raise BridgeError(f"Migration rollback package signature is missing, exposed or changed: {signature.name}")
    return path


def _snapshot_pre_migration_packages(
    packages: list[dict],
    before_installed: dict[str, str],
    execution_id: str,
    *,
    runner: Callable,
) -> dict[str, dict]:
    required = [
        item for item in packages
        if item["name"] in before_installed and before_installed[item["name"]] != item["version"]
    ]
    if not required:
        return {}
    cache_dirs = _pacman_cache_dirs(runner=runner)
    snapshots: dict[str, dict] = {}
    for item in required:
        name = item["name"]
        old_version = before_installed[name]
        installed_info = _parse_info(_run_capture(
            ["pacman", "-Qi", name],
            runner=runner,
            purpose=f"Pacman pre-migration metadata check for {name}",
        ))
        fields = installed_info.get(name)
        if fields is None or fields.get("Version") != old_version or not fields.get("Architecture"):
            raise BridgeError(f"Cannot determine exact installed version/architecture for {name}; refusing migration.")
        old_architecture = fields["Architecture"]
        source = _find_cached_archive(
            name,
            old_version,
            cache_dirs,
            runner=runner,
            architecture=old_architecture,
        )
        snapshots[name] = _snapshot_cached_archive(
            source,
            name,
            old_version,
            old_architecture,
            execution_id,
            runner=runner,
        )
    return snapshots


def _rollback_archive_paths(
    journal: dict,
    packages: list[dict],
    *,
    runner: Callable,
) -> dict[str, Path]:
    paths: dict[str, Path] = {}
    execution_id = journal["transaction_id"]
    for item in packages:
        before_version = item.get("before_version")
        if before_version is None or before_version == item.get("expected_version"):
            continue
        snapshot = item.get("rollback_snapshot")
        if not isinstance(snapshot, dict):
            raise BridgeError(
                f"No retained pre-migration archive is recorded for {item['name']} {before_version}; "
                "this execution journal predates rollback snapshot support or is incomplete."
            )
        if snapshot.get("version") != before_version:
            raise BridgeError(f"Rollback snapshot version mismatch for {item['name']}.")
        paths[item["name"]] = _resolve_snapshot_archive(
            execution_id, item["name"], snapshot, runner=runner,
        )
    return paths


def _preflight_restore_archives(
    paths: dict[str, Path],
    *,
    expected_architectures: dict[str, str],
    runner: Callable,
) -> None:
    if not paths:
        return
    command = [
        "pacman", "-Up", "--print-format", "%n|%v|%s|%r",
        "--", *(str(paths[name]) for name in sorted(paths)),
    ]
    output = _run_capture(command, runner=runner, purpose="Pacman rollback archive preflight")
    selected: dict[str, str] = {}
    for line in output.splitlines():
        if not line:
            continue
        fields = line.split("|")
        if len(fields) != 4 or not _PACKAGE_NAME_RE.fullmatch(fields[0]) or not fields[1]:
            raise BridgeError(f"Unexpected Pacman rollback preflight line: {line!r}")
        if fields[0] in selected or not fields[2].isdigit() or not fields[3]:
            raise BridgeError(f"Invalid or duplicate Pacman rollback preflight entry: {line!r}")
        selected[fields[0]] = fields[1]
    if set(selected) != set(paths):
        raise BridgeError("Pacman rollback preflight did not select every retained previous archive.")
    if set(expected_architectures) != set(paths):
        raise BridgeError("Rollback archive architecture expectations do not match the retained archive set.")
    for name, path in paths.items():
        actual_name, actual_version, actual_architecture = _archive_details(path, runner=runner)
        if (
            selected.get(name) != actual_version
            or actual_name != name
            or actual_architecture != expected_architectures[name]
        ):
            raise BridgeError(f"Pacman rollback preflight changed archive identity/architecture for {name}.")


def _verify_live_solver_selection(
    document: dict,
    *,
    runner: Callable,
    lock_path: str | Path,
) -> list[dict]:
    packages = _expected_packages(document)
    _check_pacman_lock(lock_path)
    if not packages:
        return []
    catalog = _query_sync_package_catalog(runner=runner)
    command = [
        "pacman", "-Sp", "--needed", "--print-format", _PRINT_FORMAT,
        "--", *_pacman_targets(packages),
    ]
    output = _run_capture(command, runner=runner, purpose="Pacman exact-version dependency preflight")
    selected = _parse_print_plan(output, catalog)
    expected = sorted((_package_key(item) for item in packages))
    actual = sorted((_package_key(item) for item in selected))
    if actual != expected:
        raise BridgeError(
            "Pacman sync solver no longer selects the approved package set and exact versions. "
            "The migration transaction is stale; create and approve a new plan."
        )
    _check_pacman_lock(lock_path)
    return selected


def preflight_system_migration_transaction(
    path: str | Path,
    *,
    source_manifest: str | Path | None = None,
    resolver: Callable | None = None,
    runner: Callable = subprocess.run,
    lock_path: str | Path = "/var/lib/pacman/db.lck",
) -> dict:
    """Revalidate approval and current Pacman solver selection without downloads."""
    document, file_digest = _read_transaction(path)
    if document["review"]["state"] != "approved":
        raise BridgeError("Migration transaction must be explicitly approved before preflight.")
    if document["review"]["approved_plan_sha256"] != document["plan_sha256"]:
        raise BridgeError("Migration transaction approval does not match its plan hash.")
    _check_pacman_lock(lock_path)

    verify_kwargs = {"source_manifest": source_manifest}
    if resolver is not None:
        verify_kwargs["resolver"] = resolver
    freshness = verify_system_migration_transaction(path, **verify_kwargs)
    if not freshness["integrity_valid"] or not freshness["destination_current"]:
        raise BridgeError(
            "Migration transaction failed fresh destination verification: "
            + str(freshness.get("freshness_error") or "integrity check failed")
        )
    if not freshness["plan_ready"]:
        raise BridgeError("Migration transaction has blockers and cannot be applied.")

    packages = _expected_packages(document)
    selected = _verify_live_solver_selection(
        document,
        runner=runner,
        lock_path=lock_path,
    )
    installed_now, _ = _query_installed_state(
        [item["name"] for item in packages],
        runner=runner,
    )
    _reject_package_downgrades(packages, installed_now, runner=runner)
    _check_pacman_lock(lock_path)
    rollback_archive_blockers: list[str] = []
    rollback_archives_ready = True
    archive_required = [
        item for item in packages
        if item["name"] in installed_now and installed_now[item["name"]] != item["version"]
    ]
    if archive_required:
        try:
            cache_dirs = _pacman_cache_dirs(runner=runner)
            for item in archive_required:
                try:
                    name = item["name"]
                    installed_info = _parse_info(_run_capture(
                        ["pacman", "-Qi", name],
                        runner=runner,
                        purpose=f"Pacman rollback preflight metadata for {name}",
                    ))
                    installed_fields = installed_info.get(name)
                    if (
                        installed_fields is None
                        or installed_fields.get("Version") != installed_now[name]
                        or not installed_fields.get("Architecture")
                    ):
                        raise BridgeError(
                            f"Cannot determine exact installed architecture for {name}; rollback cannot be guaranteed."
                        )
                    _find_cached_archive(
                        name,
                        installed_now[name],
                        cache_dirs,
                        runner=runner,
                        architecture=installed_fields["Architecture"],
                    )
                except BridgeError as exc:
                    rollback_archive_blockers.append(str(exc))
        except BridgeError as exc:
            rollback_archive_blockers.append(str(exc))
        rollback_archives_ready = not rollback_archive_blockers
    if len(selected) != len(packages):
        raise BridgeError("Pacman preflight package count differs from the approved plan.")
    return {
        "transaction_id": document["transaction_id"],
        "transaction_file_sha256": file_digest,
        "plan_sha256": document["plan_sha256"],
        "integrity_valid": True,
        "approval_valid": True,
        "destination_current": True,
        "status": "READY" if packages else "NOOP",
        "package_count": len(packages),
        "total_download_size_bytes": document["resolution"]["total_download_size_bytes"],
        "targets": _pacman_targets(packages),
        "packages": [
            {
                "name": item["name"],
                "version": item["version"],
                "repository": item["repository"],
                "architecture": item["architecture"],
                "desired_install_reason": item["desired_install_reason"],
                "download_size_bytes": item["download_size_bytes"],
            }
            for item in packages
        ],
        "pacman_solver": "exact package set and versions verified",
        "rollback_archives_ready": rollback_archives_ready,
        "rollback_archive_blockers": rollback_archive_blockers,
        "can_apply": rollback_archives_ready,
        "downloads_started": False,
        "package_changes_started": False,
    }


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _download_and_verify_archives(
    packages: list[dict],
    directory: Path,
    *,
    runner: Callable,
) -> list[dict]:
    if not packages:
        return []
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    command = _privileged([
        "pacman", "-Sw", "--needed", "--cachedir", str(directory),
        "--", *_pacman_targets(packages),
    ])
    _run_capture(command, runner=runner, purpose="Pacman package download")

    expected = {item["name"]: item for item in packages}
    archives: list[dict] = []
    seen: set[str] = set()
    for path in sorted(directory.iterdir()):
        if path.name.endswith(".sig"):
            continue
        if path.is_symlink() or not path.is_file():
            raise BridgeError(f"Unexpected non-regular item in Pacman staging cache: {path.name}")
        if ".pkg.tar." not in path.name:
            raise BridgeError(f"Unexpected file in Pacman staging cache: {path.name}")
        info_output = _run_capture(
            ["pacman", "-Qip", str(path)],
            runner=runner,
            purpose=f"Pacman archive identity check for {path.name}",
        )
        info = _parse_info(info_output)
        if len(info) != 1:
            raise BridgeError(f"Pacman returned malformed archive metadata for {path.name}.")
        name, fields = next(iter(info.items()))
        if name not in expected or name in seen:
            raise BridgeError(f"Downloaded package is not a unique member of the approved plan: {name}")
        target = expected[name]
        if (
            fields.get("Version") != target["version"]
            or fields.get("Architecture") != target["architecture"]
        ):
            raise BridgeError(
                f"Downloaded {name} {fields.get('Version')} ({fields.get('Architecture')}) does not "
                f"match approved {target['version']} ({target['architecture']}); no install started."
            )
        seen.add(name)
        archives.append({
            "name": name,
            "version": fields["Version"],
            "architecture": fields["Architecture"],
            "path": str(path.resolve()),
            "filename": path.name,
            "sha256": _sha256_file(path),
        })
    if seen != set(expected):
        missing = sorted(set(expected) - seen)
        raise BridgeError("Pacman did not stage every approved package archive: " + ", ".join(missing[:30]))
    if len(archives) != len(packages):
        raise BridgeError("Staged archive count does not match the approved package plan.")
    return archives


def _recheck_staged_archives(archives: list[dict], directory: Path) -> None:
    trusted_directory = directory.resolve(strict=True)
    for item in archives:
        path = Path(item["path"])
        if (
            path.is_symlink()
            or not path.is_file()
            or path.resolve(strict=True).parent != trusted_directory
        ):
            raise BridgeError(f"Staged Pacman archive path changed before apply: {item['filename']}")
        if _sha256_file(path) != item["sha256"]:
            raise BridgeError(f"Staged Pacman archive SHA-256 changed before apply: {item['filename']}")


def _preflight_local_archives(
    archives: list[dict],
    *,
    runner: Callable,
) -> None:
    if not archives:
        return
    paths = [item["path"] for item in archives]
    command = [
        "pacman", "-Up", "--needed", "--print-format", "%n|%v|%s|%r",
        "--", *paths,
    ]
    output = _run_capture(command, runner=runner, purpose="Pacman local-archive transaction preflight")
    selected: dict[str, str] = {}
    for line in output.splitlines():
        if not line:
            continue
        fields = line.split("|")
        if len(fields) != 4 or not _PACKAGE_NAME_RE.fullmatch(fields[0]) or not fields[1]:
            raise BridgeError(f"Unexpected Pacman local transaction preflight line: {line!r}")
        if not fields[2].isdigit() or not fields[3]:
            raise BridgeError(f"Invalid Pacman local transaction metadata: {line!r}")
        if fields[0] in selected:
            raise BridgeError(f"Duplicate package in Pacman local transaction preflight: {fields[0]}")
        selected[fields[0]] = fields[1]
    expected = {item["name"]: item["version"] for item in archives}
    if selected != expected:
        raise BridgeError(
            "Pacman local transaction preflight did not select exactly the verified archive set."
        )


def _journal_digest(data: dict) -> str:
    payload = dict(data)
    payload.pop("journal_sha256", None)
    return _canonical_digest(payload)


def _write_journal(path: Path, data: dict, *, replace: bool) -> None:
    if path.is_symlink():
        raise BridgeError(f"Refusing symlinked migration execution journal: {path}")
    stored = dict(data)
    stored["journal_sha256"] = _journal_digest(stored)
    payload = (json.dumps(stored, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")
    descriptor, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    temporary = Path(temp_name)
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        if replace:
            os.replace(temporary, path)
        else:
            os.link(temporary, path, follow_symlinks=False)
            temporary.unlink()
        directory_fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    except FileExistsError as exc:
        raise BridgeError(f"Migration execution journal already exists: {path}") from exc
    finally:
        temporary.unlink(missing_ok=True)


def _read_journal(transaction_id: str) -> tuple[Path, dict]:
    if not isinstance(transaction_id, str) or not _ID_RE.fullmatch(transaction_id):
        raise BridgeError("Migration execution transaction ID must be a canonical UUID.")
    path = _executor_root() / f"{transaction_id}.json"
    try:
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError as exc:
        raise BridgeError(f"Cannot safely open migration execution journal {path}: {exc}") from exc
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise BridgeError("Migration execution journal must be a regular, non-symlink file.")
        with os.fdopen(descriptor, "rb") as stream:
            raw = stream.read(16 * 1024 * 1024 + 1)
    except Exception:
        try:
            os.close(descriptor)
        except OSError:
            pass
        raise
    if len(raw) > 16 * 1024 * 1024:
        raise BridgeError("Migration execution journal exceeds the 16 MiB size limit.")
    try:
        journal = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise BridgeError(f"Migration execution journal JSON is invalid: {exc}") from exc
    base_keys = {
        "format", "format_version", "transaction_id", "migration_transaction_id",
        "transaction_path", "plan_sha256", "started_at", "updated_at", "status",
        "pacman_returncode", "reason_commands", "packages", "error", "journal_sha256",
    }
    version = journal.get("format_version") if isinstance(journal, dict) else None
    expected_keys = base_keys if version == 1 else base_keys | {"rollback"}
    if (
        not isinstance(journal, dict)
        or set(journal) != expected_keys
        or journal.get("format") != _JOURNAL_FORMAT
        or type(version) is not int
        or version not in {1, 2}
        or journal.get("transaction_id") != transaction_id
        or journal.get("status") not in {"applying", "succeeded", "failed", "incomplete"}
        or not isinstance(journal.get("plan_sha256"), str)
        or not re.fullmatch(r"[0-9a-f]{64}", journal["plan_sha256"])
        or not isinstance(journal.get("packages"), list)
        or not 1 <= len(journal["packages"]) <= _TRANSACTION_LIMIT
        or not isinstance(journal.get("reason_commands"), list)
        or not isinstance(journal.get("journal_sha256"), str)
        or _journal_digest(journal) != journal["journal_sha256"]
    ):
        raise BridgeError("Migration execution journal schema or integrity hash is invalid.")
    package_names = set()
    for item in journal["packages"]:
        if (
            not isinstance(item, dict)
            or not isinstance(item.get("name"), str)
            or not _PACKAGE_NAME_RE.fullmatch(item["name"])
            or item["name"] in package_names
            or not isinstance(item.get("expected_version"), str)
            or not _VERSION_RE.fullmatch(item["expected_version"])
            or item.get("desired_install_reason") not in {"explicit", "dependency"}
        ):
            raise BridgeError("Migration execution journal package metadata is invalid.")
        package_names.add(item["name"])
        if version == 2:
            snapshot = item.get("rollback_snapshot")
            before_version = item.get("before_version")
            if snapshot is not None:
                if (
                    not isinstance(snapshot, dict)
                    or set(snapshot) != {
                        "path", "filename", "version", "architecture", "sha256", "size",
                        "signature_path", "signature_sha256",
                    }
                    or not isinstance(snapshot.get("path"), str)
                    or not snapshot["path"].startswith(f"snapshots/{transaction_id}/")
                    or "/" in snapshot["path"][len(f"snapshots/{transaction_id}/"):]
                    or not isinstance(snapshot.get("filename"), str)
                    or snapshot["filename"] in {"", ".", ".."}
                    or Path(snapshot["filename"]).name != snapshot["filename"]
                    or snapshot["path"].rsplit("/", 1)[-1] != snapshot["filename"]
                    or not isinstance(snapshot.get("version"), str)
                    or snapshot["version"] != before_version
                    or not isinstance(snapshot.get("architecture"), str)
                    or not snapshot["architecture"]
                    or not isinstance(snapshot.get("sha256"), str)
                    or not re.fullmatch(r"[0-9a-f]{64}", snapshot["sha256"])
                    or type(snapshot.get("size")) is not int
                    or snapshot["size"] <= 0
                    or snapshot["size"] > 2 * 1024 * 1024 * 1024
                ):
                    raise BridgeError(f"Migration rollback snapshot metadata is invalid for {item['name']}.")
                signature_path = snapshot.get("signature_path")
                signature_digest = snapshot.get("signature_sha256")
                if signature_path is None:
                    if signature_digest is not None:
                        raise BridgeError(f"Migration rollback signature metadata is invalid for {item['name']}.")
                elif (
                    not isinstance(signature_path, str)
                    or not signature_path.startswith(f"snapshots/{transaction_id}/")
                    or "/" in signature_path[len(f"snapshots/{transaction_id}/"):]
                    or not isinstance(signature_digest, str)
                    or not re.fullmatch(r"[0-9a-f]{64}", signature_digest)
                    or signature_path != snapshot["path"] + ".sig"
                ):
                    raise BridgeError(f"Migration rollback signature metadata is invalid for {item['name']}.")
            elif before_version is not None and before_version != item["expected_version"]:
                # A v2 journal must keep a snapshot for every replaced package.
                raise BridgeError(f"Migration journal has no rollback snapshot for replaced package {item['name']}.")
    rollback = journal.get("rollback") if version == 2 else None
    if rollback is not None:
        if (
            not isinstance(rollback, dict)
            or set(rollback) != {
                "status", "started_at", "updated_at", "remove_returncode",
                "restore_returncode", "reason_commands", "removed_packages",
                "restored_packages", "error",
            }
            or rollback.get("status") not in {
                "prepared", "removing", "removed", "restoring", "succeeded", "incomplete"
            }
            or not isinstance(rollback.get("reason_commands"), list)
            or not isinstance(rollback.get("removed_packages"), list)
            or not isinstance(rollback.get("restored_packages"), list)
        ):
            raise BridgeError("Migration rollback journal metadata is invalid.")
    return path, journal


def _load_execution_journals() -> tuple[dict[str, dict], list[dict]]:
    """Load every canonical execution journal; malformed files remain prune blockers."""
    root = _executor_root()
    journals: dict[str, dict] = {}
    errors: list[dict] = []
    for entry in sorted(root.iterdir(), key=lambda item: item.name):
        if not entry.name.endswith(".json"):
            continue
        transaction_id = entry.name[:-5]
        if not _ID_RE.fullmatch(transaction_id):
            errors.append({
                "path": entry.name,
                "error": "journal filename is not a canonical execution UUID",
            })
            continue
        try:
            if entry.is_symlink() or not entry.is_file():
                raise BridgeError("journal path is not a regular non-symlink file")
            if stat.S_IMODE(entry.stat().st_mode) != 0o600:
                raise BridgeError("journal permissions must remain private (mode 0600)")
            _, journal = _read_journal(transaction_id)
            journals[transaction_id] = journal
        except (BridgeError, OSError) as exc:
            errors.append({"path": entry.name, "error": str(exc)[:1000]})
    return journals, errors


def _snapshot_references(journals: dict[str, dict]) -> dict[str, list[dict]]:
    references: dict[str, list[dict]] = {}
    for execution_id, journal in journals.items():
        for item in journal["packages"]:
            snapshot = item.get("rollback_snapshot")
            if snapshot is None:
                continue
            directory_id = snapshot["path"].split("/", 2)[1]
            references.setdefault(directory_id, []).append({
                "execution_id": execution_id,
                "package": item["name"],
                "version": snapshot["version"],
                "architecture": snapshot["architecture"],
                "path": snapshot["path"],
                "signature_path": snapshot["signature_path"],
                "journal_status": journal["status"],
                "rollback_status": (
                    (journal.get("rollback") or {}).get("status")
                    if journal.get("format_version") == 2
                    else None
                ),
            })
    return references


def _snapshot_root() -> Path:
    root = _executor_root()
    snapshots = root / "snapshots"
    if snapshots.is_symlink():
        raise BridgeError("Refusing symlinked migration snapshot root.")
    if snapshots.exists() and not snapshots.is_dir():
        raise BridgeError("Migration snapshot root is not a directory.")
    if snapshots.exists() and stat.S_IMODE(snapshots.stat().st_mode) & 0o077:
        raise BridgeError("Migration snapshot root must remain private (mode 0700).")
    return snapshots


def _snapshot_directory_inventory(snapshots_root: Path) -> tuple[list[dict], list[dict]]:
    entries: list[dict] = []
    issues: list[dict] = []
    if not snapshots_root.exists():
        return entries, issues
    now = datetime.now(timezone.utc).timestamp()
    for directory in sorted(snapshots_root.iterdir(), key=lambda item: item.name):
        record = {
            "execution_id": directory.name,
            "path": f"snapshots/{directory.name}",
            "size_bytes": 0,
            "age_days": None,
            "modified_at": None,
            "directory_device": None,
            "directory_inode": None,
            "directory_mtime_ns": None,
            "safe_to_prune": False,
        }
        try:
            directory_stat = directory.lstat()
            record["modified_at"] = datetime.fromtimestamp(
                directory_stat.st_mtime, timezone.utc
            ).isoformat(timespec="seconds")
            record["directory_device"] = directory_stat.st_dev
            record["directory_inode"] = directory_stat.st_ino
            record["directory_mtime_ns"] = directory_stat.st_mtime_ns
            record["age_days"] = round(max(0.0, now - directory_stat.st_mtime) / 86400, 3)
            if not _ID_RE.fullmatch(directory.name):
                raise BridgeError("snapshot directory name is not a canonical execution UUID")
            if not stat.S_ISDIR(directory_stat.st_mode) or stat.S_ISLNK(directory_stat.st_mode):
                raise BridgeError("snapshot entry is not a regular directory")
            directory_mode = stat.S_IMODE(directory_stat.st_mode)
            if directory_mode & 0o077 or directory_mode & 0o700 != 0o700:
                raise BridgeError("snapshot directory permissions must be private and owner-accessible (mode 0700)")
            safe = True
            for child in directory.iterdir():
                child_stat = child.lstat()
                if not stat.S_ISREG(child_stat.st_mode) or stat.S_ISLNK(child_stat.st_mode):
                    safe = False
                    raise BridgeError(f"unexpected non-regular snapshot entry: {child.name}")
                record["size_bytes"] += child_stat.st_size
            record["safe_to_prune"] = safe
        except (BridgeError, OSError) as exc:
            record["issue"] = str(exc)[:1000]
            issues.append({"path": record["path"], "error": record["issue"]})
        entries.append(record)
    return entries, issues


def list_migration_snapshots() -> dict:
    """List retained and orphan snapshot directories without reading archive payloads."""
    with _executor_lock():
        journals, journal_errors = _load_execution_journals()
        references = _snapshot_references(journals)
        snapshots_root = _snapshot_root()
        directories, directory_issues = _snapshot_directory_inventory(snapshots_root)
        known = {item["execution_id"] for item in directories}
        missing = sorted(set(references) - known)
        snapshots = []
        for item in directories:
            execution_id = item["execution_id"]
            refs = references.get(execution_id, [])
            snapshots.append({
                **item,
                "state": (
                    "referenced" if refs
                    else "orphan" if item["safe_to_prune"]
                    else "unsafe"
                ),
                "reference_count": len(refs),
                "references": refs,
            })
        issues = [
            *({"path": item["path"], "error": item["error"]} for item in journal_errors),
            *directory_issues,
            *({"path": f"snapshots/{item}", "error": "journal references a missing snapshot directory"} for item in missing),
        ]
        return {
            "status": "ISSUES" if issues else "OK",
            "journal_count": len(journals),
            "journal_errors": journal_errors,
            "snapshot_directory_count": len(snapshots),
            "referenced_directory_count": sum(item["state"] == "referenced" for item in snapshots),
            "orphan_directory_count": sum(item["state"] == "orphan" for item in snapshots),
            "snapshots": snapshots,
            "issues": issues,
            "read_only": True,
        }


def audit_migration_snapshots(
    execution_id: str | None = None,
    *,
    runner: Callable = subprocess.run,
) -> dict:
    """Verify every journal-referenced archive, signature, identity, hash and permission."""
    if execution_id is not None and (
        not isinstance(execution_id, str) or not _ID_RE.fullmatch(execution_id)
    ):
        raise BridgeError("Snapshot audit execution ID must be a canonical UUID.")

    with _executor_lock():
        journals, journal_errors = _load_execution_journals()
        if execution_id is not None and execution_id not in journals:
            raise BridgeError(f"Migration execution journal not found or invalid: {execution_id}")
        references = _snapshot_references(journals)
        selected = (
            {execution_id: journals[execution_id]}
            if execution_id is not None
            else journals
        )
        snapshots_root = _snapshot_root()
        directory_entries, directory_issues = _snapshot_directory_inventory(snapshots_root)
        directory_map = {item["execution_id"]: item for item in directory_entries}
        results: list[dict] = []
        issues: list[dict] = [
            *({"path": item["path"], "error": item["error"]} for item in journal_errors),
            *directory_issues,
        ]
        audited_ids = set()
        for current_id, journal in sorted(selected.items()):
            for package in journal["packages"]:
                snapshot = package.get("rollback_snapshot")
                if snapshot is None:
                    continue
                audited_ids.add(current_id)
                record = {
                    "execution_id": current_id,
                    "package": package["name"],
                    "version": snapshot["version"],
                    "architecture": snapshot["architecture"],
                    "path": snapshot["path"],
                    "sha256": snapshot["sha256"],
                    "signature_present": snapshot["signature_path"] is not None,
                    "status": "OK",
                }
                try:
                    resolved = _resolve_snapshot_archive(
                        current_id,
                        package["name"],
                        snapshot,
                        runner=runner,
                    )
                    name, version, architecture = _archive_details(resolved, runner=runner)
                    if (
                        name != package["name"]
                        or version != snapshot["version"]
                        or architecture != snapshot["architecture"]
                    ):
                        raise BridgeError("snapshot package identity does not match its journal")
                    if snapshot["signature_path"] is not None and snapshot["signature_sha256"] is None:
                        raise BridgeError("snapshot signature is missing its SHA-256 reference")
                    record["size_bytes"] = resolved.stat().st_size
                    record["status"] = "PASS"
                except (BridgeError, OSError) as exc:
                    record["status"] = "FAIL"
                    record["error"] = str(exc)[:1000]
                    issues.append({
                        "execution_id": current_id,
                        "package": package["name"],
                        "path": snapshot["path"],
                        "error": record["error"],
                    })
                results.append(record)

        # A referenced execution directory may contain only files named by
        # its journals. Leftover temporaries and unknown entries are audited.
        for current_id in audited_ids:
            directory = directory_map.get(current_id)
            if directory is None:
                continue
            expected = set()
            for reference in references.get(current_id, []):
                expected.add(reference["path"].rsplit("/", 1)[-1])
                if reference["signature_path"] is not None:
                    expected.add(reference["signature_path"].rsplit("/", 1)[-1])
            directory_path = snapshots_root / current_id
            try:
                actual = {child.name for child in directory_path.iterdir()}
                for unexpected in sorted(actual - expected):
                    issues.append({
                        "execution_id": current_id,
                        "path": f"snapshots/{current_id}/{unexpected}",
                        "error": "unreferenced file exists inside a referenced snapshot directory",
                    })
            except OSError as exc:
                issues.append({
                    "execution_id": current_id,
                    "path": f"snapshots/{current_id}",
                    "error": str(exc)[:1000],
                })
        return {
            "status": "PASS" if not issues else "ISSUES",
            "execution_id": execution_id,
            "journal_count": len(selected),
            "snapshot_count": len(results),
            "passed": sum(item["status"] == "PASS" for item in results),
            "failed": sum(item["status"] == "FAIL" for item in results),
            "snapshots": results,
            "issues": issues,
            "read_only": True,
        }


def _remove_orphan_snapshot_directory(
    snapshots_root: Path,
    execution_id: str,
    *,
    older_than_timestamp: float,
    expected_root_identity: tuple[int, int],
    expected_directory_identity: tuple[int, int],
    expected_directory_mtime_ns: int,
) -> int:
    """Delete only direct regular files in one old, unreferenced UUID directory."""
    if not isinstance(execution_id, str) or not _ID_RE.fullmatch(execution_id):
        raise BridgeError("Refusing to prune a non-canonical snapshot directory name.")
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        root_fd = os.open(snapshots_root, flags)
    except OSError as exc:
        raise BridgeError(f"Cannot safely open migration snapshot root: {exc}") from exc
    removed_bytes = 0
    try:
        root_stat = os.fstat(root_fd)
        if (
            not stat.S_ISDIR(root_stat.st_mode)
            or stat.S_IMODE(root_stat.st_mode) & 0o077
            or stat.S_IMODE(root_stat.st_mode) & 0o700 != 0o700
            or (root_stat.st_dev, root_stat.st_ino) != expected_root_identity
        ):
            raise BridgeError("Migration snapshot root changed or is not private.")
        directory_fd = os.open(execution_id, flags, dir_fd=root_fd)
        try:
            directory_stat = os.fstat(directory_fd)
            if (
                not stat.S_ISDIR(directory_stat.st_mode)
                or stat.S_IMODE(directory_stat.st_mode) & 0o077
                or stat.S_IMODE(directory_stat.st_mode) & 0o700 != 0o700
                or directory_stat.st_mtime > older_than_timestamp
                or directory_stat.st_mtime_ns != expected_directory_mtime_ns
                or (directory_stat.st_dev, directory_stat.st_ino) != expected_directory_identity
            ):
                raise BridgeError("Orphan snapshot directory changed after prune preflight.")
            for filename in sorted(os.listdir(directory_fd)):
                if filename in {"", ".", ".."} or "/" in filename:
                    raise BridgeError("Unsafe filename found in orphan snapshot directory.")
                file_stat = os.stat(filename, dir_fd=directory_fd, follow_symlinks=False)
                if not stat.S_ISREG(file_stat.st_mode):
                    raise BridgeError(f"Refusing non-regular orphan snapshot entry: {filename}")
                current_stat = os.stat(filename, dir_fd=directory_fd, follow_symlinks=False)
                if (current_stat.st_dev, current_stat.st_ino) != (file_stat.st_dev, file_stat.st_ino):
                    raise BridgeError(f"Orphan snapshot entry changed during prune: {filename}")
                os.unlink(filename, dir_fd=directory_fd)
                removed_bytes += file_stat.st_size
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
        os.rmdir(execution_id, dir_fd=root_fd)
        os.fsync(root_fd)
    except OSError as exc:
        raise BridgeError(f"Could not safely prune orphan snapshot {execution_id}: {exc}") from exc
    finally:
        os.close(root_fd)
    return removed_bytes


def prune_migration_snapshots(
    *,
    older_than_days: int = 30,
    apply: bool = False,
    confirm: str | None = None,
) -> dict:
    """Dry-run by default; delete only old orphan directories, never journal-referenced snapshots."""
    if type(older_than_days) is not int or not 1 <= older_than_days <= 36500:
        raise BridgeError("Snapshot retention must be an integer from 1 through 36500 days.")
    if apply and confirm != "PRUNE":
        raise BridgeError("Snapshot pruning requires --apply and the exact confirmation PRUNE.")
    if not apply and confirm is not None:
        raise BridgeError("Do not provide --confirm unless --apply is specified.")

    with _executor_lock():
        journals, journal_errors = _load_execution_journals()
        if journal_errors:
            raise BridgeError(
                "Snapshot pruning is blocked because one or more execution journals are unreadable: "
                + "; ".join(item["path"] for item in journal_errors)
            )
        references = _snapshot_references(journals)
        snapshots_root = _snapshot_root()
        directories, directory_issues = _snapshot_directory_inventory(snapshots_root)
        now = datetime.now(timezone.utc).timestamp()
        cutoff = now - older_than_days * 86400
        snapshots_root_stat = snapshots_root.stat() if snapshots_root.exists() else None
        root_identity = (
            (snapshots_root_stat.st_dev, snapshots_root_stat.st_ino)
            if snapshots_root_stat is not None
            else None
        )
        candidates = []
        skipped = []
        for item in directories:
            if item["execution_id"] in references:
                skipped.append({
                    "execution_id": item["execution_id"],
                    "reason": "referenced by an execution journal; retained regardless of age or rollback status",
                })
            elif not item["safe_to_prune"]:
                skipped.append({
                    "execution_id": item["execution_id"],
                    "reason": item.get("issue", "snapshot directory is unsafe"),
                })
            elif item["age_days"] is None or item["age_days"] < older_than_days:
                skipped.append({
                    "execution_id": item["execution_id"],
                    "reason": f"younger than {older_than_days}-day retention threshold",
                })
            else:
                candidates.append(item)

        removed = []
        prune_errors = []
        if apply:
            for item in candidates:
                try:
                    if root_identity is None:
                        raise BridgeError("Migration snapshot root disappeared after prune preflight.")
                    bytes_removed = _remove_orphan_snapshot_directory(
                        snapshots_root,
                        item["execution_id"],
                        older_than_timestamp=cutoff,
                        expected_root_identity=root_identity,
                        expected_directory_identity=(
                            item["directory_device"],
                            item["directory_inode"],
                        ),
                        expected_directory_mtime_ns=item["directory_mtime_ns"],
                    )
                    removed.append({
                        "execution_id": item["execution_id"],
                        "size_bytes": bytes_removed,
                    })
                except BridgeError as exc:
                    prune_errors.append({
                        "execution_id": item["execution_id"],
                        "error": str(exc)[:1000],
                    })
        return {
            "status": (
                "PARTIAL" if apply and (prune_errors or directory_issues)
                else "PRUNED" if apply and removed
                else "NOOP" if apply
                else "DRY_RUN"
            ),
            "older_than_days": older_than_days,
            "apply": apply,
            "journals_scanned": len(journals),
            "journal_errors": journal_errors,
            "candidate_count": len(candidates),
            "candidate_bytes": sum(item["size_bytes"] for item in candidates),
            "candidates": candidates,
            "removed": removed,
            "bytes_removed": sum(item["size_bytes"] for item in removed),
            "skipped": skipped,
            "directory_issues": directory_issues,
            "prune_errors": prune_errors,
            "referenced_snapshots_deleted": False,
        }


def recover_system_migration_execution(
    transaction_id: str,
    *,
    runner: Callable = subprocess.run,
    lock_path: str | Path = "/var/lib/pacman/db.lck",
) -> dict:
    """Read-only comparison of an execution journal with the current package DB."""
    _check_pacman_lock(lock_path)
    _, journal = _read_journal(transaction_id)
    names = [item["name"] for item in journal["packages"]]
    installed, reasons = _query_installed_state(names, runner=runner)
    packages = []
    states = []
    for item in journal["packages"]:
        name = item["name"]
        actual_version = installed.get(name)
        actual_reason = reasons.get(name)
        if actual_version == item.get("expected_version") and actual_reason == item.get("desired_install_reason"):
            state = "applied"
        elif actual_version == item.get("before_version") and actual_reason == item.get("before_install_reason"):
            state = "unchanged"
        else:
            state = "diverged"
        states.append(state)
        packages.append({
            "name": name,
            "before_version": item.get("before_version"),
            "expected_version": item.get("expected_version"),
            "actual_version": actual_version,
            "desired_install_reason": item.get("desired_install_reason"),
            "actual_install_reason": actual_reason,
            "state": state,
        })
    rollback_state = journal.get("rollback") if journal.get("format_version") == 2 else None
    if rollback_state and rollback_state.get("status") == "succeeded" and states and all(
        state == "unchanged" for state in states
    ):
        observed = "ROLLED_BACK"
    elif states and all(state == "applied" for state in states):
        observed = "APPLIED"
    elif states and all(state == "unchanged" for state in states):
        observed = "NOT_APPLIED"
    elif not states:
        observed = "NO_PACKAGES"
    else:
        observed = "PARTIAL_OR_DIVERGED"
    return {
        "transaction_id": transaction_id,
        "journal_status": journal["status"],
        "journal_error": journal.get("error"),
        "rollback_status": rollback_state.get("status") if rollback_state else None,
        "rollback_error": rollback_state.get("error") if rollback_state else None,
        "observed_state": observed,
        "plan_sha256": journal["plan_sha256"],
        "packages": packages,
        "read_only": True,
        "journal_updated": False,
        "recovery_action": (
            "The Pacman transaction appears complete; inspect and reconcile the journal manually."
            if observed == "APPLIED" and journal["status"] == "applying"
            else "Do not blindly rerun. Review package versions and install reasons before deciding the next action."
        ),
    }


def execute_system_migration_transaction(
    path: str | Path,
    *,
    confirm_plan_sha256: str,
    confirm: str,
    source_manifest: str | Path | None = None,
    resolver: Callable | None = None,
    runner: Callable = subprocess.run,
    lock_path: str | Path = "/var/lib/pacman/db.lck",
) -> dict:
    """Download, verify, preflight and apply one approved Pacman transaction."""
    if confirm != "APPLY":
        raise BridgeError("Execution requires the exact confirmation value APPLY.")
    if not isinstance(confirm_plan_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", confirm_plan_sha256):
        raise BridgeError("Execution requires the full 64-character approved plan SHA-256.")
    with _executor_lock():
        document, _ = _read_transaction(path)
        if document["review"]["state"] != "approved":
            raise BridgeError("Migration transaction must be approved before apply.")
        if confirm_plan_sha256 != document["plan_sha256"]:
            raise BridgeError("Confirmation plan SHA-256 does not match the approved transaction.")
        if document["review"]["approved_plan_sha256"] != document["plan_sha256"]:
            raise BridgeError("Recorded approval does not match the current plan hash.")

        initial_preflight = preflight_system_migration_transaction(
            path,
            source_manifest=source_manifest,
            resolver=resolver,
            runner=runner,
            lock_path=lock_path,
        )
        if not initial_preflight.get("rollback_archives_ready", True):
            raise BridgeError(
                "Migration apply blocked because exact pre-migration package archives are unavailable: "
                + "; ".join(initial_preflight.get("rollback_archive_blockers", []))
            )
        packages = _expected_packages(document)
        if not packages:
            return {
                "transaction_id": document["transaction_id"],
                "plan_sha256": document["plan_sha256"],
                "status": "NOOP",
                "package_count": 0,
                "downloads_started": False,
                "package_changes_started": False,
            }

        names = [item["name"] for item in packages]
        before_installed, before_reasons = _query_installed_state(names, runner=runner)
        _reject_package_downgrades(packages, before_installed, runner=runner)
        full_before = _run_capture(["pacman", "-Q"], runner=runner, purpose="Pacman pre-apply inventory")
        journal_id = str(uuid.uuid4())
        try:
            rollback_snapshots = _snapshot_pre_migration_packages(
                packages,
                before_installed,
                journal_id,
                runner=runner,
            )
            rollback_paths = {
                name: _resolve_snapshot_archive(
                    journal_id, name, snapshot, runner=runner,
                )
                for name, snapshot in rollback_snapshots.items()
            }
            _preflight_restore_archives(
                rollback_paths,
                expected_architectures={
                    name: snapshot["architecture"] for name, snapshot in rollback_snapshots.items()
                },
                runner=runner,
            )
        except Exception:
            snapshot_root = _executor_root() / "snapshots" / journal_id
            shutil.rmtree(snapshot_root, ignore_errors=True)
            raise
        with tempfile.TemporaryDirectory(prefix="apt-pacman-migration-") as temp_name:
            staging = Path(temp_name)
            os.chmod(staging, 0o700)
            archives = _download_and_verify_archives(
                packages,
                staging / "packages",
                runner=runner,
            )
            final_preflight = preflight_system_migration_transaction(
                path,
                source_manifest=source_manifest,
                resolver=resolver,
                runner=runner,
                lock_path=lock_path,
            )
            if final_preflight["plan_sha256"] != initial_preflight["plan_sha256"]:
                raise BridgeError("Approved plan hash changed during package download; no install started.")
            full_current = _run_capture(["pacman", "-Q"], runner=runner, purpose="Final pre-apply inventory")
            if full_current != full_before:
                raise BridgeError("Installed Pacman package inventory changed during download; refusing apply.")
            _check_pacman_lock(lock_path)
            _preflight_local_archives(archives, runner=runner)
            full_after_local_preflight = _run_capture(
                ["pacman", "-Q"],
                runner=runner,
                purpose="Last pre-apply installed-package inventory",
            )
            if full_after_local_preflight != full_before:
                raise BridgeError(
                    "Installed Pacman package inventory changed during final preflight; refusing apply."
                )
            _check_pacman_lock(lock_path)
            _recheck_staged_archives(archives, staging / "packages")

            journal_path = _executor_root() / f"{journal_id}.json"
            journal_packages = []
            archive_by_name = {item["name"]: item for item in archives}
            for item in packages:
                journal_packages.append({
                    "name": item["name"],
                    "repository": item["repository"],
                    "expected_version": item["version"],
                    "desired_install_reason": item["desired_install_reason"],
                    "before_version": before_installed.get(item["name"]),
                    "before_install_reason": before_reasons.get(item["name"]),
                    "rollback_snapshot": rollback_snapshots.get(item["name"]),
                    "archive": {
                        key: value for key, value in archive_by_name[item["name"]].items()
                        if key != "path"
                    },
                })
            journal = {
                "format": _JOURNAL_FORMAT,
                "format_version": _JOURNAL_VERSION,
                "transaction_id": journal_id,
                "migration_transaction_id": document["transaction_id"],
                "transaction_path": str(Path(path).expanduser().resolve()),
                "plan_sha256": document["plan_sha256"],
                "started_at": _utc_now(),
                "updated_at": _utc_now(),
                "status": "applying",
                "pacman_returncode": None,
                "reason_commands": [],
                "packages": journal_packages,
                "error": None,
                "rollback": None,
            }
            _write_journal(journal_path, journal, replace=False)

            command = _privileged([
                "pacman", "-U", "--needed", "--", *(item["path"] for item in archives)
            ])
            print(f"Executing one Pacman transaction for {len(archives)} verified migration package(s).")
            print(f"Migration execution journal: {journal_path}")
            try:
                result = _run_apply(command, runner=runner, purpose="Pacman migration transaction")
                journal["pacman_returncode"] = result.returncode
                if result.returncode == 0:
                    dependency_names = [
                        item["name"] for item in packages
                        if item["desired_install_reason"] == "dependency"
                    ]
                    explicit_names = [
                        item["name"] for item in packages
                        if item["desired_install_reason"] == "explicit"
                    ]
                    for reason, reason_names in (("dependency", dependency_names), ("explicit", explicit_names)):
                        if not reason_names:
                            continue
                        flag = "--asdeps" if reason == "dependency" else "--asexplicit"
                        reason_command = _privileged(["pacman", "-D", flag, "--", *reason_names])
                        reason_result = _run_apply(
                            reason_command,
                            runner=runner,
                            purpose=f"Pacman {reason} install-reason update",
                        )
                        journal["reason_commands"].append({
                            "reason": reason,
                            "command": reason_command,
                            "returncode": reason_result.returncode,
                        })
                        if reason_result.returncode:
                            journal["error"] = f"Pacman install-reason update failed for {reason}."
                            break

                after_installed, after_reasons = _query_installed_state(names, runner=runner)
                for item in journal["packages"]:
                    item["after_version"] = after_installed.get(item["name"])
                    item["after_install_reason"] = after_reasons.get(item["name"])
                versions_match = all(
                    after_installed.get(item["name"]) == item["expected_version"]
                    for item in journal["packages"]
                )
                reasons_match = all(
                    after_reasons.get(item["name"]) == item["desired_install_reason"]
                    for item in journal["packages"]
                )
                reasons_ok = all(item["returncode"] == 0 for item in journal["reason_commands"])
                if result.returncode == 0 and versions_match and reasons_match and reasons_ok:
                    journal["status"] = "succeeded"
                elif all(
                    after_installed.get(item["name"]) == item.get("before_version")
                    and after_reasons.get(item["name"]) == item.get("before_install_reason")
                    for item in journal["packages"]
                ):
                    journal["status"] = "failed"
                    if not journal["error"]:
                        journal["error"] = f"Pacman returned exit code {result.returncode}; no selected package state changed."
                else:
                    journal["status"] = "incomplete"
                    if not journal["error"]:
                        journal["error"] = (
                            "Post-transaction package versions or install reasons do not match the approved plan."
                        )
            except (BridgeError, OSError) as exc:
                journal["status"] = "incomplete"
                journal["error"] = str(exc)[:2000]
                try:
                    after_installed, after_reasons = _query_installed_state(names, runner=runner)
                    for item in journal["packages"]:
                        item["after_version"] = after_installed.get(item["name"])
                        item["after_install_reason"] = after_reasons.get(item["name"])
                except BridgeError:
                    pass
            journal["updated_at"] = _utc_now()
            _write_journal(journal_path, journal, replace=True)
            if journal["status"] != "succeeded":
                raise BridgeError(
                    f"Migration transaction journal {journal_id} is {journal['status']}; "
                    "inspect it with system-migration transaction recover before taking further action."
                )
            return {
                "transaction_id": document["transaction_id"],
                "execution_id": journal_id,
                "plan_sha256": document["plan_sha256"],
                "status": "SUCCEEDED",
                "package_count": len(packages),
                "installed_reasons_applied": True,
                "journal": str(journal_path),
                "pacman_returncode": journal["pacman_returncode"],
                "package_changes_started": True,
            }


def _rollback_live_plan(
    journal: dict,
    *,
    runner: Callable,
) -> tuple[list[dict], list[dict], dict[str, Path], dict[str, str], dict[str, str]]:
    items = journal["packages"]
    names = [item["name"] for item in items]
    installed, reasons = _query_installed_state(names, runner=runner)
    remove_items: list[dict] = []
    restore_items: list[dict] = []
    for item in items:
        name = item["name"]
        actual_version = installed.get(name)
        actual_reason = reasons.get(name)
        before_version = item.get("before_version")
        before_reason = item.get("before_install_reason")
        expected_version = item["expected_version"]
        desired_reason = item["desired_install_reason"]

        if before_version is None:
            if actual_version is None and actual_reason is None:
                continue
            if actual_version == expected_version and actual_reason == desired_reason:
                remove_items.append(item)
                continue
            raise BridgeError(
                f"Package {name} has drifted from both its pre-migration and migration result; refusing rollback."
            )

        if actual_version == before_version and actual_reason == before_reason:
            continue
        if actual_version == before_version and actual_reason == desired_reason:
            restore_items.append(item)
            continue
        if actual_version == expected_version and actual_reason in {desired_reason, before_reason}:
            restore_items.append(item)
            continue
        raise BridgeError(
            f"Package {name} has drifted (version={actual_version!r}, reason={actual_reason!r}); "
            "rollback will not overwrite an unrelated package change."
        )

    restore_archive_items = [
        item for item in restore_items
        if item.get("before_version") != item["expected_version"]
        and installed.get(item["name"]) != item.get("before_version")
    ]
    restore_paths = _rollback_archive_paths(
        journal,
        restore_archive_items,
        runner=runner,
    )
    return remove_items, restore_items, restore_paths, installed, reasons


def _preflight_removal_dependents(
    items: list[dict],
    *,
    packages_being_restored: set[str],
    runner: Callable,
) -> None:
    removal_names = {item["name"] for item in items}
    allowed_dependents = removal_names | packages_being_restored
    for item in items:
        output = _run_capture(
            ["pacman", "-Qi", item["name"]],
            runner=runner,
            purpose=f"Pacman rollback reverse-dependency inspection for {item['name']}",
        )
        info = _parse_info(output)
        fields = info.get(item["name"])
        if fields is None:
            raise BridgeError(f"Pacman could not inspect installed package {item['name']} for rollback.")
        required_by = fields.get("Required By", "None").strip()
        dependents = set() if required_by in {"", "None"} else set(required_by.split())
        external = sorted(dependents - allowed_dependents)
        if external:
            raise BridgeError(
                f"Cannot remove migration-introduced package {item['name']}; it is now required by "
                + ", ".join(external)
                + ". Restore or remove those dependents in a separately reviewed operation first."
            )


def _preflight_remove_packages(items: list[dict], *, runner: Callable) -> None:
    if not items:
        return
    names = sorted(item["name"] for item in items)
    output = _run_capture(
        ["pacman", "-Rp", "--", *names],
        runner=runner,
        purpose="Pacman rollback removal preflight",
    )
    selected = [line.strip() for line in output.splitlines() if line.strip()]
    if len(selected) != len(names) or set(selected) != set(names):
        raise BridgeError("Pacman rollback removal preflight did not select exactly the newly introduced packages.")



def _rollback_journal_update(
    path: Path,
    journal: dict,
    rollback: dict,
) -> None:
    rollback["updated_at"] = _utc_now()
    journal["rollback"] = rollback
    journal["updated_at"] = _utc_now()
    _write_journal(path, journal, replace=True)


def rollback_system_migration_execution(
    execution_id: str,
    *,
    confirm_plan_sha256: str,
    confirm: str,
    runner: Callable = subprocess.run,
    lock_path: str | Path = "/var/lib/pacman/db.lck",
) -> dict:
    """Restore exact pre-migration versions/reasons and remove newly introduced packages."""
    if confirm != "ROLLBACK":
        raise BridgeError("Rollback requires the exact confirmation value ROLLBACK.")
    if not isinstance(confirm_plan_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", confirm_plan_sha256):
        raise BridgeError("Rollback requires the full 64-character execution plan SHA-256.")

    with _executor_lock():
        journal_path, journal = _read_journal(execution_id)
        if confirm_plan_sha256 != journal["plan_sha256"]:
            raise BridgeError("Rollback confirmation SHA-256 does not match the execution journal.")
        if journal.get("rollback") and journal["rollback"]["status"] == "succeeded":
            raise BridgeError("This migration execution has already been rolled back.")
        if journal["status"] not in {"succeeded", "incomplete", "applying", "failed"}:
            raise BridgeError(f"Migration execution status {journal['status']!r} is not eligible for rollback.")

        _check_pacman_lock(lock_path)
        remove_items, restore_items, restore_paths, _, _ = _rollback_live_plan(
            journal,
            runner=runner,
        )
        rollback = journal.get("rollback")
        if not remove_items and not restore_items:
            # An interrupted rollback can finish after Pacman's last operation
            # succeeded but before its journal update was flushed.
            if rollback is not None:
                installed, reasons = _query_installed_state(
                    [item["name"] for item in journal["packages"]],
                    runner=runner,
                )
                fully_restored = all(
                    (
                        installed.get(item["name"]) is None
                        and item.get("before_version") is None
                        and item.get("before_install_reason") is None
                    )
                    or (
                        installed.get(item["name"]) == item.get("before_version")
                        and reasons.get(item["name"]) == item.get("before_install_reason")
                        and item.get("before_version") is not None
                    )
                    for item in journal["packages"]
                )
                if fully_restored:
                    rollback["status"] = "succeeded"
                    rollback["error"] = None
                    rollback["removed_packages"] = sorted({
                        item["name"] for item in journal["packages"]
                        if item.get("before_version") is None
                    })
                    rollback["restored_packages"] = sorted({
                        item["name"] for item in journal["packages"]
                        if item.get("before_version") is not None
                    })
                    _rollback_journal_update(journal_path, journal, rollback)
                    return {
                        "execution_id": execution_id,
                        "plan_sha256": journal["plan_sha256"],
                        "status": "ROLLED_BACK",
                        "removed_packages": rollback["removed_packages"],
                        "restored_packages": rollback["restored_packages"],
                        "journal_status": "succeeded",
                        "package_changes_started": True,
                        "journal": str(journal_path),
                    }
            return {
                "execution_id": execution_id,
                "plan_sha256": journal["plan_sha256"],
                "status": "NOTHING_TO_ROLLBACK",
                "package_changes_started": False,
                "journal_updated": False,
            }

        # A dependent package may itself be part of this migration and will be
        # restored before the newly introduced dependency is removed. Any
        # dependent outside this execution blocks rollback before mutation.
        _preflight_removal_dependents(
            remove_items,
            packages_being_restored={item["name"] for item in restore_items},
            runner=runner,
        )
        _preflight_restore_archives(
            restore_paths,
            expected_architectures={
                item["name"]: item["rollback_snapshot"]["architecture"]
                for item in restore_items
                if item["name"] in restore_paths
            },
            runner=runner,
        )
        _check_pacman_lock(lock_path)

        if rollback is None:
            rollback = {
                "status": "prepared",
                "started_at": _utc_now(),
                "updated_at": _utc_now(),
                "remove_returncode": None,
                "restore_returncode": None,
                "reason_commands": [],
                "removed_packages": [],
                "restored_packages": [],
                "error": None,
            }
        full_before = _run_capture(
            ["pacman", "-Q"],
            runner=runner,
            purpose="Pacman pre-rollback inventory",
        )
        _rollback_journal_update(journal_path, journal, rollback)

        # Revalidate the entire package inventory after dry-runs and immediately
        # before the first mutating Pacman operation.
        _check_pacman_lock(lock_path)
        full_current = _run_capture(
            ["pacman", "-Q"],
            runner=runner,
            purpose="Final pre-rollback installed-package inventory",
        )
        if full_current != full_before:
            raise BridgeError("Installed Pacman package inventory changed during rollback preflight; refusing mutation.")

        # Restore old versions first. This removes dependencies introduced by
        # the migration before Pacman evaluates the subsequent package removals.
        if restore_paths:
            rollback["status"] = "restoring"
            rollback["error"] = None
            _rollback_journal_update(journal_path, journal, rollback)
            _check_pacman_lock(lock_path)
            _preflight_restore_archives(
                restore_paths,
                expected_architectures={
                    item["name"]: item["rollback_snapshot"]["architecture"]
                    for item in restore_items
                    if item["name"] in restore_paths
                },
                runner=runner,
            )
            command = _privileged([
                "pacman", "-U", "--", *(str(restore_paths[name]) for name in sorted(restore_paths))
            ])
            try:
                result = _run_apply(command, runner=runner, purpose="Pacman rollback archive restoration")
            except BridgeError as exc:
                rollback["status"] = "incomplete"
                rollback["error"] = str(exc)[:2000]
                _rollback_journal_update(journal_path, journal, rollback)
                raise
            rollback["restore_returncode"] = result.returncode
            if result.returncode:
                rollback["status"] = "incomplete"
                rollback["error"] = f"Pacman archive restoration returned {result.returncode}."
                _rollback_journal_update(journal_path, journal, rollback)
                raise BridgeError(rollback["error"])
            rollback["restored_packages"] = sorted(
                set(rollback["restored_packages"]) | set(restore_paths)
            )

        # Restore explicit/dependency reasons for every package that existed
        # before migration, including packages whose version was already equal.
        current_installed, current_reasons = _query_installed_state(
            [item["name"] for item in journal["packages"]],
            runner=runner,
        )
        explicit_names: list[str] = []
        dependency_names: list[str] = []
        for item in journal["packages"]:
            name = item["name"]
            before_version = item.get("before_version")
            if before_version is None:
                continue
            if current_installed.get(name) != before_version:
                raise BridgeError(f"Package {name} was not restored to its prior version; rollback remains incomplete.")
            desired_reason = item.get("before_install_reason")
            actual_reason = current_reasons.get(name)
            if desired_reason == "explicit" and actual_reason != "explicit":
                explicit_names.append(name)
            elif desired_reason == "dependency" and actual_reason != "dependency":
                dependency_names.append(name)
            elif desired_reason not in {"explicit", "dependency"}:
                raise BridgeError(f"Original install reason is missing for previously installed package {name}.")

        for reason, names in (("dependency", dependency_names), ("explicit", explicit_names)):
            if not names:
                continue
            flag = "--asdeps" if reason == "dependency" else "--asexplicit"
            command = _privileged(["pacman", "-D", flag, "--", *sorted(names)])
            _check_pacman_lock(lock_path)
            try:
                result = _run_apply(
                    command,
                    runner=runner,
                    purpose=f"Pacman rollback {reason} install-reason restoration",
                )
            except BridgeError as exc:
                rollback["status"] = "incomplete"
                rollback["error"] = str(exc)[:2000]
                _rollback_journal_update(journal_path, journal, rollback)
                raise
            rollback["reason_commands"].append({
                "reason": reason,
                "packages": sorted(names),
                "returncode": result.returncode,
            })
            if result.returncode:
                rollback["status"] = "incomplete"
                rollback["error"] = f"Pacman rollback install-reason restoration failed for {reason}."
                _rollback_journal_update(journal_path, journal, rollback)
                raise BridgeError(rollback["error"])

        # Recompute removal candidates after restoring existing packages; then
        # Pacman's own -Rp solver checks reverse dependencies against that state.
        remove_again, restore_again, paths_again, _, _ = _rollback_live_plan(
            journal,
            runner=runner,
        )
        if restore_again or paths_again:
            raise BridgeError("One or more previous package versions remain unrestored.")
        if remove_again:
            _preflight_remove_packages(remove_again, runner=runner)
            _check_pacman_lock(lock_path)
            names = sorted(item["name"] for item in remove_again)
            rollback["status"] = "removing"
            rollback["error"] = None
            _rollback_journal_update(journal_path, journal, rollback)
            command = _privileged(["pacman", "-R", "--", *names])
            try:
                result = _run_apply(command, runner=runner, purpose="Pacman rollback removal of newly introduced packages")
            except BridgeError as exc:
                rollback["status"] = "incomplete"
                rollback["error"] = str(exc)[:2000]
                _rollback_journal_update(journal_path, journal, rollback)
                raise
            rollback["remove_returncode"] = result.returncode
            current, _ = _query_installed_state(names, runner=runner)
            if result.returncode or any(name in current for name in names):
                rollback["status"] = "incomplete"
                rollback["error"] = (
                    f"Pacman package removal returned {result.returncode}; "
                    "inspect the live package state before resuming rollback."
                )
                _rollback_journal_update(journal_path, journal, rollback)
                raise BridgeError(rollback["error"])
            rollback["removed_packages"] = sorted(set(rollback["removed_packages"]) | set(names))

        final_installed, final_reasons = _query_installed_state(
            [item["name"] for item in journal["packages"]],
            runner=runner,
        )
        for item in journal["packages"]:
            name = item["name"]
            if item.get("before_version") is None:
                if name in final_installed or name in final_reasons:
                    rollback["status"] = "incomplete"
                    rollback["error"] = f"New package {name} is still present after rollback."
                    _rollback_journal_update(journal_path, journal, rollback)
                    raise BridgeError(rollback["error"])
            elif (
                final_installed.get(name) != item.get("before_version")
                or final_reasons.get(name) != item.get("before_install_reason")
            ):
                rollback["status"] = "incomplete"
                rollback["error"] = f"Package {name} does not match its exact pre-migration state."
                _rollback_journal_update(journal_path, journal, rollback)
                raise BridgeError(rollback["error"])

        rollback["status"] = "succeeded"
        rollback["error"] = None
        # Final verification above establishes the complete result. Report
        # package sets from that verified state, not only commands issued in
        # the latest resume attempt.
        rollback["removed_packages"] = sorted({
            item["name"] for item in journal["packages"]
            if item.get("before_version") is None
        })
        rollback["restored_packages"] = sorted({
            *rollback["restored_packages"],
            *(item["name"] for item in journal["packages"] if item.get("before_version") is not None),
        })
        _rollback_journal_update(journal_path, journal, rollback)
        return {
            "execution_id": execution_id,
            "plan_sha256": journal["plan_sha256"],
            "status": "ROLLED_BACK",
            "removed_packages": rollback["removed_packages"],
            "restored_packages": rollback["restored_packages"],
            "journal_status": rollback["status"],
            "package_changes_started": True,
            "journal": str(journal_path),
        }



def render_migration_snapshot_report(report: dict) -> None:
    print("Migration Snapshot Lifecycle")
    for key in (
        "status",
        "execution_id",
        "journal_count",
        "snapshot_directory_count",
        "referenced_directory_count",
        "orphan_directory_count",
        "snapshot_count",
        "passed",
        "failed",
        "older_than_days",
        "apply",
        "candidate_count",
        "candidate_bytes",
        "bytes_removed",
        "referenced_snapshots_deleted",
        "read_only",
    ):
        if key in report:
            print(f"{key}: {report[key]}")
    for item in report.get("snapshots", []):
        print(
            f"- {item.get('execution_id')} {item.get('package', '')} "
            f"{item.get('version', '')} {item.get('state', item.get('status', ''))} "
            f"{item.get('size_bytes', 0)} bytes"
        )
    for item in report.get("candidates", []):
        print(f"- prune candidate: {item['execution_id']} ({item['size_bytes']} bytes)")
    for item in report.get("removed", []):
        print(f"- pruned: {item['execution_id']} ({item['size_bytes']} bytes)")
    for item in report.get("skipped", []):
        print(f"- retained: {item['execution_id']} ({item['reason']})")
    for item in report.get("issues", []):
        print(f"- issue: {item.get('path', item.get('execution_id', 'snapshot'))}: {item['error']}")
    for item in report.get("prune_errors", []):
        print(f"- prune error: {item['execution_id']}: {item['error']}")


def render_executor_result(report: dict) -> None:
    print("System Migration Transaction Executor")
    for key in (
        "transaction_id",
        "execution_id",
        "status",
        "plan_sha256",
        "package_count",
        "total_download_size_bytes",
        "approval_valid",
        "destination_current",
        "pacman_solver",
        "downloads_started",
        "package_changes_started",
        "installed_reasons_applied",
        "journal",
        "journal_status",
        "journal_error",
        "rollback_status",
        "rollback_error",
        "observed_state",
        "read_only",
        "recovery_action",
    ):
        if key in report:
            print(f"{key.replace('_', ' ').title()}: {report[key]}")
    if report.get("packages"):
        print("Packages:")
        for item in report["packages"]:
            print(
                f"  {item.get('name')}: {item.get('before_version', '(not installed)')} "
                f"-> {item.get('expected_version', item.get('actual_version'))} "
                f"[{item.get('desired_install_reason') or 'reason unchanged'}]"
            )
    if report.get("error"):
        print(f"Error: {report['error']}")

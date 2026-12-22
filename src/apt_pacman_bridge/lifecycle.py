# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
"""Persistent ownership, transaction history and recovery metadata."""
from __future__ import annotations

import fcntl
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
from typing import Iterator

from .errors import BridgeError

_SCHEMA_VERSION = 1
_PACKAGE_RE = re.compile(r"^[a-z0-9][a-z0-9+._@-]{0,127}$")
_MAX_HISTORY = 1000


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def state_dir() -> Path:
    root = Path(os.environ.get("XDG_STATE_HOME", Path.home() / ".local" / "state")).expanduser()
    return root / "apt-pacman-bridge"


def state_path() -> Path:
    return state_dir() / "lifecycle.json"


def lock_path() -> Path:
    return state_dir() / ".lifecycle.lock"


def _ensure_layout() -> None:
    directory = state_dir()
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    if directory.is_symlink() or not directory.is_dir():
        raise BridgeError(f"Refusing unsafe lifecycle state directory: {directory}")
    os.chmod(directory, 0o700)
    for path in (state_path(), lock_path()):
        if path.is_symlink():
            raise BridgeError(f"Refusing symlinked lifecycle state file: {path}")


@contextmanager
def rollback_operation_lock() -> Iterator[None]:
    """Serialize rollback planning/confirmation/application across bridge processes."""
    _ensure_layout()
    path = state_dir() / ".rollback-operation.lock"
    descriptor = os.open(
        path,
        os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise BridgeError("Refusing non-regular rollback operation lock file.")
        os.fchmod(descriptor, 0o600)
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(descriptor, fcntl.LOCK_UN)
        os.close(descriptor)


@contextmanager
def archive_maintenance_lock() -> Iterator[None]:
    """Serialize archive retention writes and pruning across bridge processes."""
    _ensure_layout()
    path = state_dir() / ".archive-maintenance.lock"
    descriptor = os.open(
        path,
        os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise BridgeError("Refusing non-regular archive maintenance lock file.")
        os.fchmod(descriptor, 0o600)
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(descriptor, fcntl.LOCK_UN)
        os.close(descriptor)


@contextmanager
def _locked() -> Iterator[None]:
    _ensure_layout()
    descriptor = os.open(lock_path(), os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        os.fchmod(descriptor, 0o600)
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(descriptor, fcntl.LOCK_UN)
        os.close(descriptor)


def validate_lifecycle_state_data(data: object, source: str = "lifecycle state") -> dict:
    """Validate a decoded Lifecycle registry without consulting the active state path."""
    if (not isinstance(data, dict)
            or type(data.get("schema_version")) is not int
            or data["schema_version"] != _SCHEMA_VERSION
            or not isinstance(data.get("packages"), dict)
            or not isinstance(data.get("transactions"), list)):
        raise BridgeError(f"Unsupported or invalid lifecycle state schema in {source}.")
    for name, entry in data["packages"].items():
        _valid_package_name(name)
        if not isinstance(entry, dict) or entry.get("pacman_name", name) != name:
            raise BridgeError(f"Invalid managed-package entry for {name!r} in {source}.")
    for record in data["transactions"]:
        if (not isinstance(record, dict)
                or not isinstance(record.get("id"), str)
                or not re.fullmatch(r"[0-9a-f]{32}", record.get("id", ""))
                or record.get("action") not in {"install", "upgrade", "rollback", "remove", "forget", "reconcile"}
                or record.get("status") not in {"pending", "succeeded", "failed", "incomplete", "superseded", "rolled-back"}
                or not isinstance(record.get("packages"), list)
                or ("metadata" in record and not isinstance(record["metadata"], dict))):
            raise BridgeError(f"Invalid transaction-history entry in {source}.")
        for item in record["packages"]:
            if not isinstance(item, dict):
                raise BridgeError(f"Invalid package entry in transaction history {record.get('id')}.")
            _valid_package_name(item.get("pacman_name"))
    return data


def _unique_json_object(pairs: list[tuple[str, object]]) -> dict:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise BridgeError(f"Duplicate JSON key in Lifecycle state: {key!r}")
        result[key] = value
    return result


def _read_state() -> dict:
    path = state_path()
    if not path.exists():
        return {"schema_version": _SCHEMA_VERSION, "packages": {}, "transactions": []}
    try:
        with path.open("r", encoding="utf-8") as stream:
            data = json.load(stream, object_pairs_hook=_unique_json_object)
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise BridgeError(f"Cannot read lifecycle state {path}: {exc}") from exc
    return validate_lifecycle_state_data(data, str(path))


def _atomic_write(path: Path, data: dict) -> None:
    if path.is_symlink():
        raise BridgeError(f"Refusing to overwrite symlinked lifecycle state: {path}")
    descriptor, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    temporary = Path(temporary_name)
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(data, stream, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        os.chmod(path, 0o600)
        directory_fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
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


def _valid_package_name(name: str) -> str:
    if not isinstance(name, str) or not _PACKAGE_RE.fullmatch(name):
        raise BridgeError(f"Invalid Pacman package name in lifecycle operation: {name!r}")
    return name


def load_managed_packages() -> dict[str, dict]:
    with _locked():
        return dict(_read_state()["packages"])


def load_transactions(limit: int | None = None) -> list[dict]:
    with _locked():
        items = list(_read_state()["transactions"])
    if limit is not None:
        if limit < 1 or limit > _MAX_HISTORY:
            raise BridgeError(f"History limit must be between 1 and {_MAX_HISTORY}.")
        return items[-limit:]
    return items


def begin_transaction(action: str, packages: list[dict], before: dict[str, str] | None = None,
                      metadata: dict | None = None) -> str:
    if action not in {"install", "upgrade", "rollback", "remove", "forget"}:
        raise BridgeError(f"Unsupported lifecycle transaction action: {action!r}")
    if not packages or len(packages) > 64:
        raise BridgeError("Lifecycle transactions require between 1 and 64 package entries.")
    normalized = []
    names: set[str] = set()
    for item in packages:
        if not isinstance(item, dict):
            raise BridgeError("Lifecycle package metadata must be an object.")
        name = _valid_package_name(item.get("pacman_name"))
        if name in names:
            raise BridgeError(f"Duplicate package in lifecycle transaction: {name}")
        names.add(name)
        normalized.append(dict(item, pacman_name=name))
    if metadata is not None:
        if not isinstance(metadata, dict):
            raise BridgeError("Lifecycle transaction metadata must be an object.")
        try:
            metadata = json.loads(json.dumps(metadata, ensure_ascii=False))
        except (TypeError, ValueError) as exc:
            raise BridgeError(f"Lifecycle transaction metadata is not JSON serializable: {exc}") from exc
    identifier = uuid.uuid4().hex
    record = {
        "id": identifier,
        "action": action,
        "status": "pending",
        "started_at": _utc_now(),
        "finished_at": None,
        "return_code": None,
        "packages": normalized,
        "metadata": metadata or {},
        "before": {name: (before or {}).get(name) for name in sorted(names)},
        "after": None,
        "note": "",
    }
    with _locked():
        state = _read_state()
        if action == "rollback":
            rollback_of = metadata.get("rollback_of") if isinstance(metadata, dict) else None
            restore = metadata.get("restore_managed") if isinstance(metadata, dict) else None
            if not isinstance(rollback_of, str) or not re.fullmatch(r"[0-9a-f]{32}", rollback_of):
                raise BridgeError("Rollback transactions require a valid original upgrade transaction ID.")
            if not isinstance(restore, dict) or set(restore) != names:
                raise BridgeError("Rollback transaction requires previous ownership metadata for every restored package.")
            original = next((item for item in reversed(state["transactions"]) if item.get("id") == rollback_of), None)
            if (original is None or original.get("action") != "upgrade"
                    or original.get("status") not in {"succeeded", "pending", "failed", "incomplete"}
                    or original.get("rolled_back_by")):
                raise BridgeError("Rollback target must be an eligible, not-yet-rolled-back upgrade transaction.")
            original_snapshots = (original.get("metadata") or {}).get("rollback_packages", {})
            if not isinstance(original_snapshots, dict):
                raise BridgeError("Original upgrade transaction has no valid rollback archive journal.")
            for item in normalized:
                name = item["pacman_name"]
                previous = restore.get(name)
                snapshot = original_snapshots.get(name)
                archive_path = previous.get("package_archive") if isinstance(previous, dict) else None
                archive_digest = previous.get("package_archive_sha256") if isinstance(previous, dict) else None
                archive_size = previous.get("package_archive_size") if isinstance(previous, dict) else None
                if (not isinstance(previous, dict)
                        or previous.get("pacman_name", name) != name
                        or previous.get("installed_version") != item.get("expected_version")
                        or previous.get("source_type") not in {"apt-repository", "local-deb"}
                        or not isinstance(snapshot, dict)
                        or snapshot.get("version") != item.get("expected_version")
                        or not isinstance(archive_path, str)
                        or not re.fullmatch(r"archives/[A-Za-z0-9+._@-]+", archive_path)
                        or archive_path != snapshot.get("package_archive")
                        or not isinstance(archive_digest, str)
                        or not re.fullmatch(r"[0-9a-f]{64}", archive_digest)
                        or archive_digest != snapshot.get("package_archive_sha256")
                        or type(archive_size) is not int or archive_size <= 0
                        or archive_size != snapshot.get("package_archive_size")):
                    raise BridgeError(f"Rollback restoration metadata is invalid for {name}.")
        state["transactions"].append(record)
        state["transactions"] = state["transactions"][-_MAX_HISTORY:]
        _atomic_write(state_path(), state)
    return identifier


def finish_transaction(identifier: str, return_code: int, after: dict[str, str]) -> dict:
    with _locked():
        state = _read_state()
        record = next((item for item in reversed(state["transactions"]) if item.get("id") == identifier), None)
        if record is None:
            raise BridgeError(f"Lifecycle transaction {identifier!r} was not found.")
        if record.get("status") != "pending":
            raise BridgeError(f"Lifecycle transaction {identifier!r} is already finalized.")
        record["finished_at"] = _utc_now()
        record["return_code"] = int(return_code)
        record["after"] = {item["pacman_name"]: after.get(item["pacman_name"]) for item in record["packages"]}

        complete = return_code == 0
        if record["action"] in {"install", "upgrade", "rollback"}:
            complete = complete and all(
                after.get(item["pacman_name"]) == item.get("expected_version")
                for item in record["packages"]
            )
        else:
            complete = complete and all(after.get(item["pacman_name"]) is None for item in record["packages"])
        record["status"] = "succeeded" if complete else ("failed" if return_code else "incomplete")
        if not complete:
            record["note"] = "Installed package state did not match the expected transaction result; inspect recovery metadata."

        if complete and record["action"] in {"install", "upgrade"}:
            for item in record["packages"]:
                name = item["pacman_name"]
                state["packages"][name] = {
                    **item,
                    "installed_version": after[name],
                    "installed_at": record["finished_at"],
                    "last_transaction": identifier,
                }
        elif complete and record["action"] == "rollback":
            metadata = record.get("metadata", {})
            restore = metadata.get("restore_managed")
            rollback_of = metadata.get("rollback_of")
            if not isinstance(restore, dict) or not isinstance(rollback_of, str):
                raise BridgeError("Successful rollback transaction is missing restoration metadata.")
            affected = {item["pacman_name"] for item in record["packages"]}
            if set(restore) != affected:
                raise BridgeError("Rollback restoration metadata does not match its package transaction.")
            original = next((
                item for item in reversed(state["transactions"])
                if item.get("id") == rollback_of
            ), None)
            if original is None or original.get("action") != "upgrade":
                raise BridgeError("Rollback target upgrade transaction was not found in lifecycle history.")
            if original.get("rolled_back_by"):
                raise BridgeError("Upgrade transaction has already been rolled back.")
            for name, previous in restore.items():
                _valid_package_name(name)
                if not isinstance(previous, dict) or previous.get("pacman_name", name) != name:
                    raise BridgeError(f"Invalid previous ownership metadata for rollback package {name}.")
                state["packages"][name] = {
                    **previous,
                    "installed_version": after[name],
                    "installed_at": record["finished_at"],
                    "last_transaction": identifier,
                    "rolled_back_from": rollback_of,
                }
            original["rolled_back_by"] = identifier
            original["rolled_back_at"] = record["finished_at"]
            original["status"] = "rolled-back"
            for previous_attempt in state["transactions"]:
                if (previous_attempt.get("action") == "rollback"
                        and previous_attempt.get("status") == "pending"
                        and (previous_attempt.get("metadata") or {}).get("rollback_of") == rollback_of
                        and previous_attempt.get("id") != identifier):
                    previous_attempt["status"] = "superseded"
                    previous_attempt["finished_at"] = record["finished_at"]
                    previous_attempt["note"] = f"Superseded by completed rollback transaction {identifier}."
        elif complete and record["action"] in {"remove", "forget"}:
            for item in record["packages"]:
                state["packages"].pop(item["pacman_name"], None)

        state["transactions"] = state["transactions"][-_MAX_HISTORY:]
        _atomic_write(state_path(), state)
        return dict(record)


def get_transaction(identifier: str) -> dict:
    if not isinstance(identifier, str) or not re.fullmatch(r"[0-9a-f]{32}", identifier):
        raise BridgeError("Invalid lifecycle transaction ID.")
    with _locked():
        record = next((
            item for item in reversed(_read_state()["transactions"])
            if item.get("id") == identifier
        ), None)
    if record is None:
        raise BridgeError(f"Lifecycle transaction {identifier!r} was not found.")
    return record


def _sha256_file(path: Path) -> tuple[str, int]:
    import hashlib
    try:
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError as exc:
        raise BridgeError(f"Cannot safely open archive for SHA-256 verification: {path}: {exc}") from exc
    digest = hashlib.sha256()
    size = 0
    with os.fdopen(descriptor, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise BridgeError(f"Refusing non-regular archive for SHA-256 verification: {path}")
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def _archive_store_dir() -> Path:
    root = state_dir()
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    if root.is_symlink() or not root.is_dir():
        raise BridgeError(f"Refusing unsafe lifecycle state directory: {root}")
    os.chmod(root, 0o700)
    archive_dir = root / "archives"
    archive_dir.mkdir(mode=0o700, exist_ok=True)
    if archive_dir.is_symlink() or not archive_dir.is_dir():
        raise BridgeError(f"Refusing unsafe lifecycle archive directory: {archive_dir}")
    os.chmod(archive_dir, 0o700)
    return archive_dir


def store_package_archive(path: str | Path, package_name: str, package_version: str,
                          *, archive_lock_held: bool = False) -> dict:
    """Persist an exact Pacman package archive for future verified rollback."""
    if archive_lock_held:
        return _store_package_archive_unlocked(path, package_name, package_version)
    with archive_maintenance_lock():
        return _store_package_archive_unlocked(path, package_name, package_version)


def _store_package_archive_unlocked(path: str | Path, package_name: str, package_version: str) -> dict:
    """Write one archive while the archive-maintenance lock is held."""
    name = _valid_package_name(package_name)
    source = Path(path).expanduser()
    try:
        source_fd = os.open(source, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError as exc:
        raise BridgeError(f"Cannot safely open package archive to retain for rollback: {source}: {exc}") from exc
    with os.fdopen(source_fd, "rb") as source_stream:
        source_stat = os.fstat(source_stream.fileno())
        if not stat.S_ISREG(source_stat.st_mode) or source_stat.st_size <= 0:
            raise BridgeError(f"Refusing non-regular or empty package archive: {source}")
        digest = __import__("hashlib").sha256()
        size = 0
        while True:
            chunk = source_stream.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
            size += len(chunk)
        if size > 2 * 1024 * 1024 * 1024:
            raise BridgeError("A managed Pacman package archive exceeds the 2 GiB retention limit.")
        package_digest = digest.hexdigest()
        suffix = next((
            value for value in (".pkg.tar.zst", ".pkg.tar.xz", ".pkg.tar.gz", ".pkg.tar.bz2", ".pkg.tar")
            if source.name.endswith(value)
        ), ".pkg")
        archive_dir = _archive_store_dir()
        filename = f"{name}-{package_digest[:24]}{suffix}"
        destination = archive_dir / filename
        if destination.exists():
            if destination.is_symlink() or not destination.is_file():
                raise BridgeError(f"Refusing unsafe existing rollback archive: {destination}")
            existing_digest, existing_size = _sha256_file(destination)
            if existing_digest != package_digest or existing_size != size:
                raise BridgeError(f"Existing rollback archive has unexpected content: {destination}")
        else:
            descriptor, temporary_name = tempfile.mkstemp(
                prefix=f".{name}.", suffix=".tmp", dir=archive_dir,
            )
            temporary = Path(temporary_name)
            try:
                os.fchmod(descriptor, 0o600)
                source_stream.seek(0)
                with os.fdopen(descriptor, "wb") as output:
                    while True:
                        chunk = source_stream.read(1024 * 1024)
                        if not chunk:
                            break
                        output.write(chunk)
                    output.flush()
                    os.fsync(output.fileno())
                copied_digest, copied_size = _sha256_file(temporary)
                if copied_digest != package_digest or copied_size != size:
                    raise BridgeError("Package archive changed while being copied into rollback storage.")
                os.replace(temporary, destination)
                os.chmod(destination, 0o600)
                directory_fd = os.open(archive_dir, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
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

    # Verify identity from the persisted bytes, not only from the caller's path.
    actual_name, actual_version = _query_archive_identity(destination)
    if actual_name != name or actual_version != package_version:
        raise BridgeError(
            f"Persisted package archive identity {actual_name} {actual_version} does not match {name} {package_version}."
        )
    return {
        "package_archive": str(Path("archives") / filename),
        "package_archive_sha256": package_digest,
        "package_archive_size": size,
    }


def resolve_stored_package_archive(metadata: dict) -> Path:
    """Resolve and verify an archive reference stored in lifecycle ownership metadata."""
    if not isinstance(metadata, dict):
        raise BridgeError("Rollback archive metadata must be an object.")
    relative = metadata.get("package_archive")
    digest = metadata.get("package_archive_sha256")
    size = metadata.get("package_archive_size")
    if (not isinstance(relative, str) or not re.fullmatch(r"archives/[A-Za-z0-9+._@-]+", relative)
            or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)
            or type(size) is not int or size <= 0):
        raise BridgeError("Lifecycle package archive reference is missing or malformed.")
    root = state_dir()
    path = root / relative
    archive_dir = root / "archives"
    if root.is_symlink() or archive_dir.is_symlink() or path.is_symlink():
        raise BridgeError("Refusing symlinked lifecycle rollback archive path.")
    try:
        if not path.is_file():
            raise BridgeError(f"Rollback package archive is missing: {path}")
        actual_digest, actual_size = _sha256_file(path)
    except OSError as exc:
        raise BridgeError(f"Cannot read rollback package archive {path}: {exc}") from exc
    if actual_digest != digest or actual_size != size:
        raise BridgeError(f"Rollback package archive failed SHA-256/size verification: {path}")
    return path


def query_installed_versions(package_names: list[str] | tuple[str, ...]) -> dict[str, str]:
    names = sorted({_valid_package_name(name) for name in package_names})
    if not names:
        return {}
    proc = subprocess.run(["pacman", "-Q", "--", *names], text=True, capture_output=True, check=False)
    found: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        fields = line.split()
        if len(fields) != 2 or fields[0] not in names:
            raise BridgeError(f"Pacman returned malformed installed-package state: {line!r}")
        found[fields[0]] = fields[1]
    if proc.returncode not in (0, 1):
        raise BridgeError("Cannot query installed Pacman packages: " + proc.stderr.strip())
    return found


def _query_archive_identity(path: Path) -> tuple[str, str]:
    proc = subprocess.run(["pacman", "-Qp", str(path)], text=True, capture_output=True, check=False)
    if proc.returncode:
        raise BridgeError("Cannot identify Pacman package archive: " + proc.stderr.strip())
    fields = proc.stdout.strip().split()
    if len(fields) != 2:
        raise BridgeError(f"Pacman returned malformed archive identity for {path}.")
    return _valid_package_name(fields[0]), fields[1]


def remove_managed_package(package_name: str, assume_yes: bool = False) -> int:
    name = _valid_package_name(package_name)
    managed = load_managed_packages()
    entry = managed.get(name)
    if entry is None:
        raise BridgeError(f"{name} is not recorded as installed by APT-Pacman Bridge; refusing managed removal.")
    before = query_installed_versions([name])
    installed = before.get(name)
    if installed is None:
        raise BridgeError(f"{name} is already absent from Pacman; use `lifecycle recover` to inspect stale tracking.")
    expected = entry.get("installed_version")
    if installed != expected:
        raise BridgeError(
            f"{name} changed outside the bridge (tracked {expected}, installed {installed}); "
            "refusing to remove a package with drifted ownership metadata."
        )

    identifier = begin_transaction("remove", [{
        "pacman_name": name,
        "previous_version": installed,
        "debian_name": entry.get("debian_name"),
        "debian_version": entry.get("debian_version"),
        "source_type": entry.get("source_type"),
    }], before)
    command = ["pacman", "-R"]
    if assume_yes:
        command.append("--noconfirm")
    command += ["--", name]
    if os.geteuid() != 0:
        if not shutil.which("sudo"):
            finish_transaction(identifier, 1, before)
            raise BridgeError("Removing requires root privileges; install sudo or run through an authorized desktop helper.")
        command.insert(0, "sudo")
    result = subprocess.run(command, check=False)
    after = query_installed_versions([name])
    record = finish_transaction(identifier, result.returncode, after)
    print(f"Lifecycle transaction {identifier}: {record['status']}")
    return result.returncode


def forget_absent_managed_package(package_name: str) -> str:
    """Drop stale ownership metadata only when Pacman confirms the package is absent."""
    name = _valid_package_name(package_name)
    entry = load_managed_packages().get(name)
    if entry is None:
        raise BridgeError(f"No lifecycle ownership record exists for {name}.")
    before = query_installed_versions([name])
    if name in before:
        raise BridgeError(f"{name} is still installed ({before[name]}); refusing to forget an installed package.")
    identifier = begin_transaction("forget", [{
        "pacman_name": name,
        "previous_version": entry.get("installed_version"),
        "debian_name": entry.get("debian_name"),
        "debian_version": entry.get("debian_version"),
        "source_type": entry.get("source_type"),
    }], before)
    record = finish_transaction(identifier, 0, {})
    if record["status"] != "succeeded":
        raise BridgeError(f"Could not reconcile stale ownership record for {name}.")
    return identifier


def recovery_candidates() -> list[dict]:
    return [item for item in load_transactions() if item.get("status") in {"pending", "failed", "incomplete"}]

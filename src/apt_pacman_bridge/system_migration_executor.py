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
_JOURNAL_VERSION = 1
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
    required = {
        "format", "format_version", "transaction_id", "migration_transaction_id",
        "transaction_path", "plan_sha256", "started_at", "updated_at", "status",
        "pacman_returncode", "reason_commands", "packages", "error", "journal_sha256",
    }
    if (
        not isinstance(journal, dict)
        or set(journal) != required
        or journal.get("format") != _JOURNAL_FORMAT
        or type(journal.get("format_version")) is not int
        or journal.get("format_version") != _JOURNAL_VERSION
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
    return path, journal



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
    if states and all(state == "applied" for state in states):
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

            journal_id = str(uuid.uuid4())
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

# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
"""Verified rollback planning and execution for Bridge-managed APT upgrades."""
from __future__ import annotations

import hashlib
import os
import subprocess
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .errors import BridgeError
from .lifecycle import (
    _query_archive_identity,
    get_transaction,
    query_installed_versions,
    resolve_stored_package_archive,
    rollback_operation_lock,
    state_dir,
    store_package_archive,
)
from .package_builder import install_pacman_packages, preflight_pacman_transaction, validate_pacman_package
from .repository import cache_root

_MAX_ROLLBACK_ARCHIVE_BYTES = 8 * 1024 * 1024 * 1024
_TRACKED_SOURCES = {"apt-repository", "local-deb"}


@dataclass(frozen=True)
class RollbackItem:
    package_name: str
    previous_version: str | None
    current_version: str | None
    target_version: str | None
    archive_path: Path | None
    status: str


@dataclass(frozen=True)
class RollbackPlan:
    transaction_id: str
    transaction_status: str
    items: tuple[RollbackItem, ...]
    blockers: tuple[str, ...]
    current_versions: dict[str, str | None]
    restore_managed: dict[str, dict]

    @property
    def packages_to_restore(self) -> tuple[RollbackItem, ...]:
        # Include packages already at the prior version so the same archive can
        # be re-applied and Lifecycle ownership reconciled after an interrupted
        # earlier rollback attempt.
        return tuple(item for item in self.items if item.status in {"restore", "already-restored"})

    @property
    def can_apply(self) -> bool:
        return bool(self.packages_to_restore) and not self.blockers

    @property
    def already_restored(self) -> bool:
        return bool(self.items) and not self.packages_to_restore and not self.blockers


def _sha256_file(path: Path) -> tuple[str, int]:
    try:
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError as exc:
        raise BridgeError(f"Cannot safely open rollback archive {path}: {exc}") from exc
    digest = hashlib.sha256()
    size = 0
    with os.fdopen(descriptor, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise BridgeError(f"Refusing non-regular rollback archive: {path}")
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def _pacman_cache_dirs() -> tuple[Path, ...]:
    configured: list[str] = []
    try:
        result = subprocess.run(
            ["pacman-conf", "CacheDir"], text=True, capture_output=True, check=False,
        )
        if result.returncode == 0:
            configured = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    except OSError:
        pass
    if not configured:
        configured = ["/var/cache/pacman/pkg"]

    # Bridge's historical build directory is also a trusted candidate source,
    # but the stored Lifecycle digest must match before it can be reused.
    configured.append(str(cache_root() / "transactions" / "build"))
    roots: list[Path] = []
    seen: set[Path] = set()
    for raw in configured:
        candidate = Path(raw).expanduser()
        try:
            if candidate.is_symlink() or not candidate.is_dir():
                continue
            resolved = candidate.resolve(strict=True)
        except OSError:
            continue
        if resolved not in seen:
            seen.add(resolved)
            roots.append(resolved)
    return tuple(roots)


def _find_cached_archive(package_name: str, package_version: str,
                         expected_sha256: str) -> Path:
    matches: list[Path] = []
    for directory in _pacman_cache_dirs():
        for path in sorted(directory.glob(f"{package_name}-*.pkg.tar.*")):
            if path.name.endswith(".sig") or path.is_symlink() or not path.is_file():
                continue
            try:
                name, version = _query_archive_identity(path)
                if name != package_name or version != package_version:
                    continue
                digest, size = _sha256_file(path)
                if size <= 0 or digest != expected_sha256:
                    continue
                validate_pacman_package(path)
                matches.append(path)
            except (BridgeError, OSError):
                continue
    if not matches:
        raise BridgeError(
            f"No cached archive exactly matching {package_name} {package_version} and its Lifecycle SHA-256 was found. "
            "Keep the original package archive or install this version again through the updated Bridge before upgrading."
        )
    unique: dict[str, Path] = {}
    for path in matches:
        digest, _ = _sha256_file(path)
        unique[digest] = path
    if len(unique) != 1:
        raise BridgeError(f"Multiple different cached archives match {package_name} {package_version}; refusing ambiguity.")
    return next(iter(unique.values()))


def ensure_previous_package_archive(package_name: str, package_version: str,
                                    managed_entry: dict, *, archive_lock_held: bool = False) -> dict:
    """Return immutable archive metadata, importing a matching legacy cache entry if needed."""
    if not isinstance(managed_entry, dict):
        raise BridgeError(f"Lifecycle ownership metadata is missing for {package_name}.")
    if managed_entry.get("installed_version") != package_version:
        raise BridgeError(f"Lifecycle version metadata does not match the installed version for {package_name}.")
    if managed_entry.get("source_type") not in _TRACKED_SOURCES:
        raise BridgeError(f"{package_name} is not a Bridge-managed Debian package and cannot be rolled back.")

    if managed_entry.get("package_archive"):
        archive = resolve_stored_package_archive(managed_entry)
        name, version = _query_archive_identity(archive)
        if name != package_name or version != package_version:
            raise BridgeError(f"Stored rollback archive identity does not match {package_name} {package_version}.")
        validate_pacman_package(archive)
        if managed_entry.get("artifact_sha256") != managed_entry["package_archive_sha256"]:
            raise BridgeError(f"Stored archive digest does not match the original Lifecycle artifact digest for {package_name}.")
        return {
            "package_archive": managed_entry["package_archive"],
            "package_archive_sha256": managed_entry["package_archive_sha256"],
            "package_archive_size": managed_entry["package_archive_size"],
        }

    expected_digest = managed_entry.get("artifact_sha256")
    if not isinstance(expected_digest, str) or len(expected_digest) != 64:
        raise BridgeError(f"Lifecycle record for {package_name} has no trustworthy previous artifact SHA-256.")
    source = _find_cached_archive(package_name, package_version, expected_digest)
    return store_package_archive(
        source, package_name, package_version, archive_lock_held=archive_lock_held,
    )


@dataclass(frozen=True)
class UpgradeRollbackSnapshot:
    metadata: dict
    snapshot_count: int


def capture_upgrade_rollback_snapshot(package_names: list[str] | tuple[str, ...],
                                      before: dict[str, str | None],
                                      managed: dict[str, dict], *,
                                      archive_lock_held: bool = False) -> UpgradeRollbackSnapshot:
    """Capture exact previous package archives and ownership for installed transaction members."""
    rollback_packages: dict[str, dict] = {}
    restore_managed: dict[str, dict] = {}
    total_bytes = 0
    for name in package_names:
        previous_version = before.get(name)
        if previous_version is None:
            continue
        entry = managed.get(name)
        if not isinstance(entry, dict) or entry.get("installed_version") != previous_version:
            raise BridgeError(
                f"Cannot create rollback snapshot for {name}: installed version and Lifecycle ownership do not match."
            )
        archive_metadata = ensure_previous_package_archive(
            name, previous_version, entry, archive_lock_held=archive_lock_held,
        )
        archive = resolve_stored_package_archive(archive_metadata)
        digest, size = _sha256_file(archive)
        if digest != archive_metadata["package_archive_sha256"] or size != archive_metadata["package_archive_size"]:
            raise BridgeError(f"Rollback snapshot verification failed for {name}.")
        total_bytes += size
        if total_bytes > _MAX_ROLLBACK_ARCHIVE_BYTES:
            raise BridgeError("Rollback snapshots exceed the 8 GiB safety limit for one upgrade transaction.")
        rollback_packages[name] = {
            "version": previous_version,
            **archive_metadata,
        }
        restore_managed[name] = {**entry, **archive_metadata}

    if not rollback_packages:
        raise BridgeError("Upgrade transaction has no previously installed Bridge-managed package to snapshot.")
    return UpgradeRollbackSnapshot({
        "rollback_packages": rollback_packages,
        "restore_managed": restore_managed,
        "rollback_policy": "restore-previous-versions; retain-new-dependencies",
    }, len(rollback_packages))


class LifecycleRecoveryManager:
    """Build a verified rollback plan from an existing upgrade transaction."""

    def plan_rollback(self, transaction_id: str) -> RollbackPlan:
        record = get_transaction(transaction_id)
        if record.get("action") != "upgrade":
            raise BridgeError("Only Lifecycle upgrade transactions can be rolled back by this command.")
        if record.get("status") not in {"succeeded", "pending", "failed", "incomplete"}:
            raise BridgeError(f"Upgrade transaction status {record.get('status')!r} is not eligible for rollback.")
        if record.get("rolled_back_by"):
            raise BridgeError(f"Upgrade transaction was already rolled back by {record['rolled_back_by']}.")

        metadata = record.get("metadata", {})
        snapshots = metadata.get("rollback_packages") if isinstance(metadata, dict) else None
        restore = metadata.get("restore_managed") if isinstance(metadata, dict) else None
        if not isinstance(snapshots, dict) or not isinstance(restore, dict):
            raise BridgeError(
                "This upgrade has no rollback archive journal. It was created before rollback snapshots were enabled."
            )

        package_records = record.get("packages", [])
        names = [item.get("pacman_name") for item in package_records]
        if not names or len(names) != len(set(names)) or not all(isinstance(name, str) for name in names):
            raise BridgeError("Upgrade transaction package list is malformed.")
        live = query_installed_versions(names)
        before = record.get("before", {})
        items: list[RollbackItem] = []
        blockers: list[str] = []
        restore_managed: dict[str, dict] = {}

        for item in package_records:
            name = item["pacman_name"]
            old_version = before.get(name)
            new_version = item.get("expected_version")
            current_version = live.get(name)
            if old_version is None:
                if current_version is None:
                    status = "not-installed"
                elif current_version == new_version:
                    # New dependencies are intentionally retained: removing them
                    # could break packages installed after the original transaction.
                    status = "retained-new-dependency"
                else:
                    blockers.append(
                        f"{name} is now {current_version}, which matches neither its pre-upgrade nor expected version."
                    )
                    status = "conflict"
                items.append(RollbackItem(name, None, current_version, None, None, status))
                continue

            if not isinstance(old_version, str) or not isinstance(new_version, str):
                blockers.append(f"Transaction has invalid version metadata for {name}.")
                items.append(RollbackItem(name, old_version, current_version, None, None, "conflict"))
                continue
            if current_version not in {None, new_version, old_version}:
                blockers.append(
                    f"{name} changed after the upgrade (current {current_version}; expected {new_version} or {old_version}); refusing to overwrite it."
                )
                items.append(RollbackItem(name, old_version, current_version, old_version, None, "conflict"))
                continue

            snapshot = snapshots.get(name)
            previous_entry = restore.get(name)
            if not isinstance(snapshot, dict) or not isinstance(previous_entry, dict):
                blockers.append(f"No previous package archive/ownership snapshot exists for {name}.")
                items.append(RollbackItem(name, old_version, current_version, old_version, None, "missing-archive"))
                continue
            try:
                if snapshot.get("version") != old_version:
                    raise BridgeError(f"Rollback archive version does not match the original version of {name}.")
                archive = resolve_stored_package_archive(snapshot)
                archive_name, archive_version = _query_archive_identity(archive)
                if archive_name != name or archive_version != old_version:
                    raise BridgeError(f"Rollback archive identity mismatch for {name}.")
                validate_pacman_package(archive)
                if (previous_entry.get("pacman_name", name) != name
                        or previous_entry.get("installed_version") != old_version
                        or previous_entry.get("source_type") not in _TRACKED_SOURCES
                        or previous_entry.get("package_archive") != snapshot.get("package_archive")
                        or previous_entry.get("package_archive_sha256") != snapshot.get("package_archive_sha256")
                        or previous_entry.get("package_archive_size") != snapshot.get("package_archive_size")
                        or previous_entry.get("artifact_sha256") != snapshot.get("package_archive_sha256")):
                    raise BridgeError(f"Previous Lifecycle ownership/archive journal metadata is invalid for {name}.")
            except (BridgeError, OSError) as exc:
                blockers.append(f"{name}: {exc}")
                items.append(RollbackItem(name, old_version, current_version, old_version, None, "invalid-archive"))
                continue
            status = "already-restored" if current_version == old_version else "restore"
            items.append(RollbackItem(name, old_version, current_version, old_version, archive, status))
            restore_managed[name] = previous_entry

        return RollbackPlan(
            transaction_id, record.get("status", "unknown"), tuple(items), tuple(blockers),
            {name: live.get(name) for name in names}, restore_managed,
        )

    @staticmethod
    def render_plan(plan: RollbackPlan) -> int:
        print(f"Rollback Plan for upgrade {plan.transaction_id}")
        print(f"Original transaction status: {plan.transaction_status}")
        for item in plan.items:
            if item.status == "restore":
                print(f"RESTORE {item.package_name}: {item.current_version or '(absent)'} -> {item.previous_version}")
                print(f"  Archive: {item.archive_path}")
            elif item.status == "retained-new-dependency":
                print(f"KEEP {item.package_name}: newly installed dependency {item.current_version} (not removed)")
            elif item.status == "already-restored":
                print(f"ALREADY-RESTORED {item.package_name}: {item.previous_version} (verified archive will be reapplied to reconcile Lifecycle)")
            elif item.status == "not-installed":
                print(f"NOT-INSTALLED {item.package_name}: no rollback removal will be attempted")
            else:
                print(f"BLOCKED {item.package_name}: {item.status}")
        if plan.blockers:
            print("Rollback blockers:")
            for blocker in plan.blockers:
                print("  " + blocker)
        if plan.can_apply:
            print(f"Ready to restore/reconcile {len(plan.packages_to_restore)} previous package version(s) in one Pacman transaction.")
            print("New dependencies are intentionally retained; rollback will not cascade-remove them.")
        elif plan.already_restored:
            print("The previous versions are already present; no package transaction is needed.")
        else:
            print("Rollback is blocked or no previous package versions need restoring.")
        return 1 if plan.blockers else 0

    def apply_rollback(self, transaction_id: str, *, assume_yes: bool = False,
                       confirm: Callable[[str], bool] | None = None) -> int:
        if os.geteuid() == 0:
            raise BridgeError("Run lifecycle rollback as your normal user; privilege escalation is handled by Pacman.")
        # Hold the operation lock across planning, user confirmation and the
        # Pacman command so two processes cannot apply the same rollback at once.
        with rollback_operation_lock():
            return self._apply_rollback_locked(
                transaction_id, assume_yes=assume_yes, confirm=confirm,
            )

    def _apply_rollback_locked(self, transaction_id: str, *, assume_yes: bool = False,
                               confirm: Callable[[str], bool] | None = None) -> int:
        plan = self.plan_rollback(transaction_id)
        if plan.blockers:
            raise BridgeError("Rollback has blockers: " + "; ".join(plan.blockers))
        if not plan.can_apply:
            if plan.already_restored:
                print("Rollback not required: all previously installed package versions are already restored.")
                return 0
            raise BridgeError("No previous package archives need restoring for this transaction.")

        paths = tuple(item.archive_path for item in plan.packages_to_restore)
        if any(path is None for path in paths):
            raise BridgeError("Rollback plan contains a package without a verified archive.")
        preflight_pacman_transaction(paths)
        print("Pacman rollback preflight passed.")
        if assume_yes:
            print("Explicit --yes supplied; interactive rollback confirmation is skipped.")
        else:
            expected = f"ROLLBACK {transaction_id[:8]}"
            confirmer = confirm or (lambda prompt: input(prompt).strip() == expected)
            try:
                accepted = confirmer(f"Type {expected} to restore previous package versions: ")
            except (EOFError, KeyboardInterrupt):
                accepted = False
            if not accepted:
                print("Rollback cancelled. No Pacman transaction was executed.")
                return 1

        latest = self.plan_rollback(transaction_id)
        if latest.blockers or not latest.can_apply:
            raise BridgeError("Rollback state changed after confirmation; rerun lifecycle rollback --plan-only.")
        if latest.current_versions != plan.current_versions:
            raise BridgeError("Installed package versions changed after rollback confirmation; refusing stale rollback.")
        original_archives = {item.package_name: item.archive_path for item in plan.packages_to_restore}
        latest_archives = {item.package_name: item.archive_path for item in latest.packages_to_restore}
        if latest_archives != original_archives:
            raise BridgeError("Rollback archive selection changed after confirmation; refusing stale rollback.")
        paths = tuple(item.archive_path for item in latest.packages_to_restore)
        preflight_pacman_transaction(paths)

        provenance: list[dict] = []
        for item in latest.packages_to_restore:
            previous = latest.restore_managed[item.package_name]
            provenance.append({
                key: previous[key]
                for key in ("debian_name", "debian_version", "debian_sha256", "source_type", "repository", "repository_uri")
                if key in previous
            })
        metadata = {
            "rollback_of": transaction_id,
            "restore_managed": latest.restore_managed,
        }
        return install_pacman_packages(
            paths,
            assume_yes=True,
            provenance=provenance,
            transaction_action="rollback",
            expected_before={
                item.package_name: latest.current_versions[item.package_name]
                for item in latest.packages_to_restore
            },
            transaction_metadata=metadata,
            expected_archive_digests={
                item.package_name: latest.restore_managed[item.package_name]["package_archive_sha256"]
                for item in latest.packages_to_restore
            },
        )

# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
"""Inspect, verify and conservatively prune the private Lifecycle archive store."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from .errors import BridgeError
from .lifecycle import (
    _locked,
    _query_archive_identity,
    _read_state,
    _sha256_file,
    archive_maintenance_lock,
    state_dir,
)

_ARCHIVE_NAME_RE = re.compile(
    r"^(?P<package>[a-z0-9][a-z0-9+._@-]{0,127})-"
    r"(?P<digest>[0-9a-f]{24})"
    r"(?P<suffix>\.pkg(?:\.tar(?:\.(?:zst|xz|gz|bz2))?)?)$"
)
_REFERENCE_RE = re.compile(r"^archives/[A-Za-z0-9+._@-]+$")
_ELIGIBLE_UPGRADE_STATES = {"succeeded", "pending", "failed", "incomplete"}
_RECOVERY_STATES = {"pending", "failed", "incomplete"}


@dataclass(frozen=True)
class ArchiveEntry:
    name: str
    path: Path
    size: int
    modified_at: float
    age_days: float
    sha256: str | None
    references: tuple[str, ...]
    status: str
    detail: str = ""


@dataclass(frozen=True)
class ArchiveReport:
    entries: tuple[ArchiveEntry, ...]
    missing_references: tuple[str, ...]
    invalid_references: tuple[str, ...]
    unsafe_entries: tuple[str, ...]
    reference_conflicts: tuple[str, ...]
    older_than_days: int

    @property
    def total_bytes(self) -> int:
        return sum(item.size for item in self.entries)

    @property
    def referenced_bytes(self) -> int:
        return sum(item.size for item in self.entries if item.references)

    @property
    def orphan_bytes(self) -> int:
        return sum(
            item.size for item in self.entries
            if not item.references and item.status in {"orphan-young", "orphan-eligible", "integrity-error"}
        )

    @property
    def prune_candidates(self) -> tuple[ArchiveEntry, ...]:
        return tuple(item for item in self.entries if item.status == "orphan-eligible")

    @property
    def integrity_errors(self) -> tuple[ArchiveEntry, ...]:
        return tuple(item for item in self.entries if item.status == "integrity-error")

    @property
    def has_errors(self) -> bool:
        return bool(
            self.missing_references or self.invalid_references or self.unsafe_entries
            or self.reference_conflicts or self.integrity_errors
        )


@dataclass(frozen=True)
class PruneResult:
    planned: int
    removed: tuple[str, ...]
    bytes_reclaimed: int


def _reference_metadata(metadata: object, source: str,
                        refs: dict[str, dict[str, object]],
                        invalid: list[str], conflicts: list[str]) -> None:
    if not isinstance(metadata, dict):
        return
    relative = metadata.get("package_archive")
    if relative is None:
        return
    if not isinstance(relative, str) or not _REFERENCE_RE.fullmatch(relative):
        invalid.append(f"{source}: malformed archive path {relative!r}")
        return
    digest = metadata.get("package_archive_sha256")
    size = metadata.get("package_archive_size")
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        invalid.append(f"{source}: malformed SHA-256 for {relative}")
        digest = None
    if type(size) is not int or size <= 0:
        invalid.append(f"{source}: malformed archive size for {relative}")
        size = None
    current = refs.setdefault(relative, {"sources": [], "digests": set(), "sizes": set()})
    current["sources"].append(source)
    if digest:
        current["digests"].add(digest)
    if size:
        current["sizes"].add(size)
    if len(current["digests"]) > 1 or len(current["sizes"]) > 1:
        conflicts.append(f"{relative}: lifecycle records disagree on archive digest/size")


def _upgrade_journal_still_rollbackable(record: dict, managed: dict) -> bool:
    """Ignore an older rollback journal when a Bridge transaction superseded its versions."""
    packages = record.get("packages")
    before = record.get("before")
    if not isinstance(packages, list) or not packages or not isinstance(before, dict):
        return False
    current_packages = managed if isinstance(managed, dict) else {}
    for item in packages:
        if not isinstance(item, dict):
            return False
        name = item.get("pacman_name")
        expected = item.get("expected_version")
        previous = before.get(name)
        current_entry = current_packages.get(name)
        current = current_entry.get("installed_version") if isinstance(current_entry, dict) else None
        if current is not None and current not in {expected, previous}:
            return False
    return True


def _collect_references(state: dict) -> tuple[dict[str, dict[str, object]], list[str], list[str]]:
    refs: dict[str, dict[str, object]] = {}
    invalid: list[str] = []
    conflicts: list[str] = []

    for package, entry in state.get("packages", {}).items():
        _reference_metadata(entry, f"managed package {package}", refs, invalid, conflicts)

    for record in state.get("transactions", []):
        action = record.get("action")
        status = record.get("status")
        identifier = record.get("id", "unknown")
        if status in _RECOVERY_STATES:
            for index, item in enumerate(record.get("packages", [])):
                _reference_metadata(item, f"{action} transaction {identifier} package {index}", refs, invalid, conflicts)
            metadata = record.get("metadata", {})
            if action == "rollback" and isinstance(metadata, dict):
                restore = metadata.get("restore_managed", {})
                if isinstance(restore, dict):
                    for package, entry in restore.items():
                        _reference_metadata(entry, f"rollback transaction {identifier} restore {package}", refs, invalid, conflicts)

        # An unrolled-back upgrade's previous archives are its rollback journal.
        # Keep those references even when the upgrade itself succeeded.
        if (action == "upgrade" and status in _ELIGIBLE_UPGRADE_STATES
                and not record.get("rolled_back_by")
                and _upgrade_journal_still_rollbackable(record, state.get("packages", {}))):
            metadata = record.get("metadata", {})
            if isinstance(metadata, dict):
                snapshots = metadata.get("rollback_packages", {})
                restore = metadata.get("restore_managed", {})
                if isinstance(snapshots, dict):
                    for package, entry in snapshots.items():
                        _reference_metadata(entry, f"upgrade transaction {identifier} rollback archive {package}", refs, invalid, conflicts)
                if isinstance(restore, dict):
                    for package, entry in restore.items():
                        _reference_metadata(entry, f"upgrade transaction {identifier} restore metadata {package}", refs, invalid, conflicts)

    return refs, invalid, conflicts


def _scan_locked(older_than_days: int, *, verify_identity: bool = True,
                 now: float | None = None) -> ArchiveReport:
    if type(older_than_days) is not int or older_than_days < 1 or older_than_days > 3650:
        raise BridgeError("Archive grace period must be between 1 and 3650 days.")
    archive_dir = state_dir() / "archives"
    if archive_dir.is_symlink():
        raise BridgeError(f"Refusing symlinked archive store directory: {archive_dir}")
    refs, invalid, conflicts = _collect_references(_read_state())
    missing: list[str] = []
    unsafe: list[str] = []
    entries: list[ArchiveEntry] = []
    current_time = datetime.now(timezone.utc).timestamp() if now is None else now

    if not archive_dir.exists():
        missing = [f"{relative}: archive store directory is missing" for relative in refs]
        return ArchiveReport((), tuple(missing), tuple(invalid), (), tuple(conflicts), older_than_days)
    if not archive_dir.is_dir():
        raise BridgeError(f"Archive store path is not a directory: {archive_dir}")

    for path in sorted(archive_dir.iterdir(), key=lambda item: item.name):
        try:
            info = path.lstat()
        except OSError as exc:
            unsafe.append(f"{path.name}: cannot stat entry: {exc}")
            continue
        if path.is_symlink() or not path.is_file():
            unsafe.append(f"{path.name}: not a regular archive file")
            continue
        match = _ARCHIVE_NAME_RE.fullmatch(path.name)
        if not match:
            unsafe.append(f"{path.name}: unrecognized archive filename; not eligible for pruning")
            entries.append(ArchiveEntry(
                path.name, path, info.st_size, info.st_mtime,
                max(0.0, (current_time - info.st_mtime) / 86400),
                None, (), "unsafe", "unrecognized archive filename; never automatically deleted",
            ))
            continue

        relative = f"archives/{path.name}"
        ref = refs.get(relative)
        sources = tuple(sorted(set(ref["sources"]))) if ref else ()
        try:
            digest, size = _sha256_file(path)
        except (OSError, BridgeError) as exc:
            entries.append(ArchiveEntry(path.name, path, info.st_size, info.st_mtime,
                                        max(0.0, (current_time - info.st_mtime) / 86400),
                                        None, sources, "integrity-error", str(exc)))
            continue
        age = max(0.0, (current_time - info.st_mtime) / 86400)
        problems: list[str] = []
        if not digest.startswith(match.group("digest")):
            problems.append("filename digest prefix does not match content")
        if ref:
            digests = ref["digests"]
            sizes = ref["sizes"]
            if digests and digest not in digests:
                problems.append("content SHA-256 does not match Lifecycle references")
            if sizes and size not in sizes:
                problems.append("content size does not match Lifecycle references")
        if verify_identity:
            try:
                package_name, _ = _query_archive_identity(path)
                if package_name != match.group("package"):
                    problems.append(f"Pacman identity {package_name!r} does not match archive filename")
            except (BridgeError, OSError) as exc:
                problems.append(f"Pacman cannot identify archive: {exc}")

        status = "integrity-error" if problems else (
            "referenced" if ref else "orphan-eligible" if age >= older_than_days else "orphan-young"
        )
        entries.append(ArchiveEntry(
            path.name, path, size, info.st_mtime, age, digest, sources, status,
            "; ".join(problems),
        ))

    existing = {f"archives/{item.name}" for item in entries}
    for relative, ref in refs.items():
        if relative not in existing:
            missing.append(f"{relative}: referenced by {', '.join(sorted(set(ref['sources'])))} but file is missing")
    return ArchiveReport(
        tuple(entries), tuple(missing), tuple(invalid), tuple(unsafe), tuple(conflicts), older_than_days,
    )


def inspect_archive_store(older_than_days: int = 7, *, verify_identity: bool = True) -> ArchiveReport:
    # Lock order is archive store first, then Lifecycle state. Install/upgrade
    # uses the same order, so a new journal reference cannot race a scan.
    with archive_maintenance_lock():
        with _locked():
            return _scan_locked(older_than_days, verify_identity=verify_identity)


def render_archive_report(report: ArchiveReport) -> int:
    print(f"Lifecycle archive store: {state_dir() / 'archives'}")
    print(f"Archive files: {len(report.entries)} | Total: {report.total_bytes:,} bytes | Referenced: {report.referenced_bytes:,} bytes")
    print(f"Unreferenced: {report.orphan_bytes:,} bytes | Prune candidates (older than {report.older_than_days} days): {len(report.prune_candidates)}")
    for item in report.entries:
        print(f"{item.status.upper():16} {item.size:>12,} bytes  {item.age_days:7.1f} days  {item.name}")
        if item.detail:
            print("  " + item.detail)
        for source in item.references:
            print("  Referenced by: " + source)
    for heading, values in (
        ("Missing references", report.missing_references),
        ("Invalid references", report.invalid_references),
        ("Unsafe store entries", report.unsafe_entries),
        ("Conflicting references", report.reference_conflicts),
    ):
        if values:
            print(heading + ":")
            for value in values:
                print("  " + value)
    return 1 if report.has_errors else 0


def prune_archive_store(older_than_days: int = 7, *, apply: bool = False,
                        assume_yes: bool = False,
                        confirm: Callable[[str], bool] | None = None) -> PruneResult:
    if assume_yes and not apply:
        raise BridgeError("--yes is only valid together with lifecycle archive prune --apply.")
    with archive_maintenance_lock():
        with _locked():
            return _prune_archive_store_locked(
                older_than_days, apply=apply, assume_yes=assume_yes, confirm=confirm,
            )


def _prune_archive_store_locked(older_than_days: int, *, apply: bool,
                                assume_yes: bool,
                                confirm: Callable[[str], bool] | None) -> PruneResult:
    plan = _scan_locked(older_than_days)
    if plan.has_errors:
        raise BridgeError("Archive pruning is blocked by integrity, reference or filesystem errors; run lifecycle archive verify.")
    candidates = plan.prune_candidates
    if not candidates:
        print("No unreferenced archives are old enough to prune.")
        return PruneResult(0, (), 0)
    total = sum(item.size for item in candidates)
    print(f"Archive prune plan: {len(candidates)} unreferenced file(s), {total:,} bytes can be reclaimed.")
    for item in candidates:
        print(f"  DELETE {item.name} ({item.size:,} bytes; {item.age_days:.1f} days old)")
    if not apply:
        print("Dry run only. No archive files were deleted.")
        return PruneResult(len(candidates), (), 0)

    if not assume_yes:
        expected = f"PRUNE ARCHIVES {len(candidates)}"
        confirmer = confirm or (lambda prompt: input(prompt).strip() == expected)
        try:
            accepted = confirmer(f"Type {expected} to delete only these orphan archives: ")
        except (EOFError, KeyboardInterrupt):
            accepted = False
        if not accepted:
            print("Archive pruning cancelled. No files were deleted.")
            return PruneResult(len(candidates), (), 0)

    # Recompute while still holding the operation lock; candidate identity,
    # content digest, size and mtime must match the preview exactly.
    latest = _scan_locked(older_than_days)
    if latest.has_errors:
        raise BridgeError("Archive store changed after confirmation and now has integrity blockers.")
    expected_items = {item.name: (item.sha256, item.size, item.modified_at) for item in candidates}
    actual_items = {item.name: (item.sha256, item.size, item.modified_at) for item in latest.prune_candidates}
    if expected_items != actual_items:
        raise BridgeError("Archive prune candidates changed after confirmation; rerun lifecycle archive prune --plan-only.")

    archive_dir = state_dir() / "archives"
    removed: list[str] = []
    reclaimed = 0
    for item in latest.prune_candidates:
        current = item.path.lstat()
        if item.path.is_symlink() or not item.path.is_file() or current.st_mtime != item.modified_at:
            raise BridgeError(f"Archive changed immediately before deletion: {item.name}")
        digest, size = _sha256_file(item.path)
        if digest != item.sha256 or size != item.size:
            raise BridgeError(f"Archive content changed immediately before deletion: {item.name}")
        item.path.unlink()
        removed.append(item.name)
        reclaimed += size
    directory_fd = os.open(archive_dir, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)
    print(f"Pruned {len(removed)} orphan archive(s); reclaimed {reclaimed:,} bytes.")
    return PruneResult(len(candidates), tuple(removed), reclaimed)

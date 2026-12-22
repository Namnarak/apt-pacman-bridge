# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
"""Reviewable, hash-bound transaction manifests for full-system migrations.

This module deliberately does not execute or download package transactions.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from . import __version__
from .errors import BridgeError
from .system_migration import (
    _PACKAGE_NAME_RE,
    _REPO_NAME_RE,
    _canonical_digest,
    _read_manifest,
    _safe_destination,
    _unique_object,
)
from .system_migration_resolution import resolve_system_manifest_dependencies

_FORMAT = "apt-pacman-bridge-migration-transaction"
_FORMAT_VERSION = 1
_MAX_TRANSACTION_BYTES = 128 * 1024 * 1024
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_APPROVER_RE = re.compile(r"^[^\x00-\x1f\x7f]{1,128}$")


def _stable_resolution_payload(resolution: dict) -> dict:
    stable = dict(resolution)
    stable.pop("generated_at", None)
    stable.pop("source_manifest", None)
    return stable


def _resolution_digest(resolution: dict) -> str:
    return _canonical_digest(_stable_resolution_payload(resolution))


def _transaction_digest(document: dict) -> str:
    payload = dict(document)
    payload.pop("integrity_sha256", None)
    return _canonical_digest(payload)


def _validate_resolution(resolution: dict) -> None:
    required = {
        "source_manifest",
        "source_sha256",
        "target_architecture",
        "target_os",
        "source_package_count",
        "target_package_count",
        "target_sync_package_count",
        "target_inventory_sha256",
        "sync_catalog_sha256",
        "pacman_architectures",
        "supported_target_architectures",
        "requested_roots",
        "pacman_packages",
        "pacman_install_groups",
        "source_dependency_groups",
        "additional_dependencies",
        "missing_explicit_unavailable",
        "missing_dependency_unavailable",
        "missing_foreign_packages",
        "incompatible_package_architectures",
        "total_download_size_bytes",
        "blockers",
        "warnings",
        "generated_at",
        "ready",
        "status",
        "summary",
    }
    if not required.issubset(resolution):
        raise BridgeError("Migration transaction resolution is missing required planner fields.")
    _validate_timestamp(resolution.get("generated_at"), "resolution.generated_at")
    if not isinstance(resolution.get("source_manifest"), str) or not resolution["source_manifest"]:
        raise BridgeError("Migration transaction resolution source path is invalid.")
    for field in ("source_sha256", "target_inventory_sha256", "sync_catalog_sha256"):
        if not isinstance(resolution.get(field), str) or not _SHA256_RE.fullmatch(resolution[field]):
            raise BridgeError(f"Migration transaction resolution {field} is invalid.")
    if not isinstance(resolution.get("target_architecture"), str) or not resolution["target_architecture"]:
        raise BridgeError("Migration transaction resolution target architecture is invalid.")
    for field in ("source_package_count", "target_package_count", "target_sync_package_count", "total_download_size_bytes"):
        value = resolution.get(field)
        if type(value) is not int or value < 0:
            raise BridgeError(f"Migration transaction resolution {field} must be a non-negative integer.")
    ready = resolution.get("ready")
    blockers = resolution.get("blockers")
    warnings = resolution.get("warnings")
    if type(ready) is not bool or not isinstance(blockers, list) or any(not isinstance(item, str) for item in blockers):
        raise BridgeError("Migration transaction resolution readiness/blockers are invalid.")
    if not isinstance(warnings, list) or any(not isinstance(item, str) for item in warnings):
        raise BridgeError("Migration transaction resolution warnings are invalid.")
    if ready != (not blockers) or resolution.get("status") != ("READY" if ready else "BLOCKED"):
        raise BridgeError("Migration transaction resolution status does not match its blockers.")
    if not isinstance(resolution.get("summary"), dict):
        raise BridgeError("Migration transaction resolution summary is invalid.")

    supported_architectures = resolution.get("supported_target_architectures")
    if not isinstance(supported_architectures, list) or not supported_architectures or any(
        not isinstance(item, str) or not item for item in supported_architectures
    ) or len(set(supported_architectures)) != len(supported_architectures):
        raise BridgeError("Migration transaction supported CPU architectures are invalid.")

    roots = resolution.get("requested_roots")
    if not isinstance(roots, list) or any(
        not isinstance(name, str) or not _PACKAGE_NAME_RE.fullmatch(name) for name in roots
    ) or len(set(roots)) != len(roots):
        raise BridgeError("Migration transaction requested roots are invalid.")

    packages = resolution.get("pacman_packages")
    if not isinstance(packages, list):
        raise BridgeError("Migration transaction resolved Pacman package list is invalid.")
    package_names: set[str] = set()
    package_fields = {
        "name", "version", "repository", "download_size_bytes",
        "architecture", "desired_install_reason",
    }
    for item in packages:
        if not isinstance(item, dict) or set(item) != package_fields:
            raise BridgeError("Migration transaction resolved package fields are invalid.")
        name = item.get("name")
        if not isinstance(name, str) or not _PACKAGE_NAME_RE.fullmatch(name) or name in package_names:
            raise BridgeError(f"Migration transaction has an invalid or duplicate resolved package name: {name!r}")
        package_names.add(name)
        if not isinstance(item.get("version"), str) or not item["version"]:
            raise BridgeError(f"Migration transaction resolved version is invalid for {name}.")
        if not isinstance(item.get("repository"), str) or not _REPO_NAME_RE.fullmatch(item["repository"]):
            raise BridgeError(f"Migration transaction resolved repository is invalid for {name}.")
        if not isinstance(item.get("architecture"), str) or not item["architecture"]:
            raise BridgeError(f"Migration transaction resolved architecture is invalid for {name}.")
        size = item.get("download_size_bytes")
        if type(size) is not int or size < 0:
            raise BridgeError(f"Migration transaction download size is invalid for {name}.")
        if item.get("desired_install_reason") not in {"explicit", "dependency"}:
            raise BridgeError(f"Migration transaction desired install reason is invalid for {name}.")
    if sum(item["download_size_bytes"] for item in packages) != resolution["total_download_size_bytes"]:
        raise BridgeError("Migration transaction package download sizes do not match the declared total.")

    groups = resolution.get("pacman_install_groups")
    if not isinstance(groups, list):
        raise BridgeError("Migration transaction Pacman install groups are invalid.")
    grouped_names: list[str] = []
    for group in groups:
        if not isinstance(group, dict) or set(group) != {"packages", "cyclic"}:
            raise BridgeError("Migration transaction dependency group fields are invalid.")
        members = group.get("packages")
        if not isinstance(members, list) or not members or any(
            not isinstance(name, str) or name not in package_names for name in members
        ) or type(group.get("cyclic")) is not bool:
            raise BridgeError("Migration transaction dependency group members are invalid.")
        grouped_names.extend(members)
    if len(set(grouped_names)) != len(grouped_names):
        raise BridgeError("Migration transaction dependency groups contain duplicate packages.")
    if ready and set(grouped_names) != package_names:
        raise BridgeError("READY migration transaction dependency groups do not cover all resolved packages.")

    additional = resolution.get("additional_dependencies")
    if not isinstance(additional, list) or any(
        not isinstance(name, str) or name not in package_names for name in additional
    ) or len(set(additional)) != len(additional):
        raise BridgeError("Migration transaction additional dependencies are invalid.")


def _validate_transaction(document: object) -> dict:
    if not isinstance(document, dict):
        raise BridgeError("Migration transaction manifest must be a JSON object.")
    expected_keys = {
        "format",
        "format_version",
        "bridge_version",
        "transaction_id",
        "created_at",
        "source_manifest",
        "destination",
        "resolution",
        "plan_sha256",
        "review",
        "integrity_sha256",
    }
    if set(document) != expected_keys:
        raise BridgeError("Migration transaction manifest has missing or unexpected top-level fields.")
    if document.get("format") != _FORMAT or type(document.get("format_version")) is not int or document["format_version"] != _FORMAT_VERSION:
        raise BridgeError("Unsupported migration transaction format/version.")
    if not isinstance(document.get("bridge_version"), str) or not document["bridge_version"]:
        raise BridgeError("Migration transaction bridge_version is invalid.")
    try:
        parsed_id = uuid.UUID(document.get("transaction_id", ""))
    except (ValueError, TypeError, AttributeError) as exc:
        raise BridgeError("Migration transaction_id must be a UUID.") from exc
    if str(parsed_id) != document["transaction_id"]:
        raise BridgeError("Migration transaction_id is not in canonical UUID form.")
    _validate_timestamp(document.get("created_at"), "created_at")

    source = document.get("source_manifest")
    if not isinstance(source, dict) or set(source) != {"path", "sha256"}:
        raise BridgeError("Migration transaction source_manifest fields are invalid.")
    if not isinstance(source.get("path"), str) or not source["path"]:
        raise BridgeError("Migration transaction source manifest path is invalid.")
    if not isinstance(source.get("sha256"), str) or not _SHA256_RE.fullmatch(source["sha256"]):
        raise BridgeError("Migration transaction source manifest SHA-256 is invalid.")

    destination = document.get("destination")
    destination_keys = {
        "architecture",
        "os",
        "target_inventory_sha256",
        "sync_catalog_sha256",
        "pacman_architectures",
    }
    if not isinstance(destination, dict) or set(destination) != destination_keys:
        raise BridgeError("Migration transaction destination fields are invalid.")
    if not isinstance(destination.get("architecture"), str) or not destination["architecture"]:
        raise BridgeError("Migration transaction destination architecture is invalid.")
    if destination.get("os") is not None and not isinstance(destination["os"], str):
        raise BridgeError("Migration transaction destination OS is invalid.")
    for key in ("target_inventory_sha256", "sync_catalog_sha256"):
        if not isinstance(destination.get(key), str) or not _SHA256_RE.fullmatch(destination[key]):
            raise BridgeError(f"Migration transaction {key} is invalid.")
    architectures = destination.get("pacman_architectures")
    if not isinstance(architectures, list) or not architectures or any(
        not isinstance(item, str) or not item for item in architectures
    ) or len(set(architectures)) != len(architectures):
        raise BridgeError("Migration transaction Pacman architecture list is invalid.")

    resolution = document.get("resolution")
    if not isinstance(resolution, dict):
        raise BridgeError("Migration transaction resolution must be an object.")
    _validate_resolution(resolution)
    if resolution.get("source_sha256") != source["sha256"]:
        raise BridgeError("Migration transaction source hash differs from its resolution.")
    if (
        resolution.get("target_architecture") != destination["architecture"]
        or resolution.get("target_os") != destination["os"]
        or resolution.get("target_inventory_sha256") != destination["target_inventory_sha256"]
        or resolution.get("sync_catalog_sha256") != destination["sync_catalog_sha256"]
        or resolution.get("pacman_architectures") != destination["pacman_architectures"]
    ):
        raise BridgeError("Migration transaction destination snapshot differs from its resolution.")
    plan_digest = document.get("plan_sha256")
    if not isinstance(plan_digest, str) or not _SHA256_RE.fullmatch(plan_digest):
        raise BridgeError("Migration transaction plan_sha256 is invalid.")
    if _resolution_digest(resolution) != plan_digest:
        raise BridgeError("Migration transaction plan SHA-256 does not match the resolution content.")

    review = document.get("review")
    if not isinstance(review, dict) or set(review) != {
        "state", "approved_by", "approved_at", "approved_plan_sha256", "note"
    }:
        raise BridgeError("Migration transaction review fields are invalid.")
    if review.get("state") == "pending":
        if any(review.get(key) is not None for key in ("approved_by", "approved_at", "approved_plan_sha256", "note")):
            raise BridgeError("Pending migration transaction must not contain approval metadata.")
    elif review.get("state") == "approved":
        approver = review.get("approved_by")
        if not isinstance(approver, str) or not approver.strip() or not _APPROVER_RE.fullmatch(approver):
            raise BridgeError("Migration transaction approver is invalid.")
        _validate_timestamp(review.get("approved_at"), "review.approved_at")
        if review.get("approved_plan_sha256") != plan_digest:
            raise BridgeError("Migration transaction approval is not bound to its current plan hash.")
        note = review.get("note")
        if note is not None and (
            not isinstance(note, str) or len(note) > 500
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in note)
        ):
            raise BridgeError("Migration transaction approval note is invalid.")
    else:
        raise BridgeError("Migration transaction review state must be pending or approved.")

    checksum = document.get("integrity_sha256")
    if not isinstance(checksum, str) or not _SHA256_RE.fullmatch(checksum):
        raise BridgeError("Migration transaction integrity SHA-256 is invalid.")
    if _transaction_digest(document) != checksum:
        raise BridgeError("Migration transaction integrity SHA-256 does not match its content.")
    return document


def _validate_timestamp(value: object, field: str) -> None:
    if not isinstance(value, str):
        raise BridgeError(f"Migration transaction {field} timestamp is invalid.")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise BridgeError(f"Migration transaction {field} timestamp is invalid.") from exc
    if parsed.tzinfo is None:
        raise BridgeError(f"Migration transaction {field} timestamp must include a timezone.")


def _read_transaction(path: str | Path) -> tuple[dict, str]:
    source = Path(path).expanduser()
    try:
        descriptor = os.open(source, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError as exc:
        raise BridgeError(f"Cannot safely open migration transaction manifest {source}: {exc}") from exc
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise BridgeError("Migration transaction manifest must be a regular, non-symlink file.")
        with os.fdopen(descriptor, "rb") as stream:
            raw = stream.read(_MAX_TRANSACTION_BYTES + 1)
    except Exception:
        try:
            os.close(descriptor)
        except OSError:
            pass
        raise
    if len(raw) > _MAX_TRANSACTION_BYTES:
        raise BridgeError("Migration transaction manifest exceeds the 128 MiB size limit.")
    try:
        document = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise BridgeError(f"Migration transaction JSON is invalid: {exc}") from exc
    _validate_transaction(document)
    return document, hashlib.sha256(raw).hexdigest()


def _atomic_write_transaction(path: Path, document: dict, *, force: bool) -> None:
    payload = (json.dumps(document, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")
    if len(payload) > _MAX_TRANSACTION_BYTES:
        raise BridgeError("Migration transaction manifest exceeds the 128 MiB size limit.")
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
    )
    temporary = Path(temporary_name)
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        if force:
            if path.is_symlink() or (path.exists() and not path.is_file()):
                raise BridgeError(f"Migration transaction destination is unsafe: {path}")
            os.replace(temporary, path)
            os.chmod(path, 0o600)
        else:
            os.link(temporary, path, follow_symlinks=False)
            temporary.unlink()
        directory_fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    except FileExistsError as exc:
        raise BridgeError(f"Migration transaction destination already exists: {path}") from exc
    except Exception:
        try:
            os.close(descriptor)
        except OSError:
            pass
        temporary.unlink(missing_ok=True)
        raise
    finally:
        temporary.unlink(missing_ok=True)


def create_system_migration_transaction(
    source_manifest: str | Path,
    destination: str | Path,
    *,
    force: bool = False,
    resolver: Callable = resolve_system_manifest_dependencies,
) -> dict:
    """Resolve and persist a mode-0600, hash-bound review transaction; no apply."""
    target = _safe_destination(destination, force=force)
    plan = resolver(source_manifest)
    resolution = plan.to_dict()
    plan_hash = _resolution_digest(resolution)
    source_path = Path(source_manifest).expanduser().resolve(strict=True)
    _, current_source_sha256 = _read_manifest(source_path)
    if current_source_sha256 != resolution["source_sha256"]:
        raise BridgeError(
            "Source manifest changed while creating the migration transaction; discard and retry."
        )
    document = {
        "format": _FORMAT,
        "format_version": _FORMAT_VERSION,
        "bridge_version": __version__,
        "transaction_id": str(uuid.uuid4()),
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "source_manifest": {
            "path": str(source_path),
            "sha256": resolution["source_sha256"],
        },
        "destination": {
            "architecture": resolution["target_architecture"],
            "os": resolution["target_os"],
            "target_inventory_sha256": resolution["target_inventory_sha256"],
            "sync_catalog_sha256": resolution["sync_catalog_sha256"],
            "pacman_architectures": resolution["pacman_architectures"],
        },
        "resolution": resolution,
        "plan_sha256": plan_hash,
        "review": {
            "state": "pending",
            "approved_by": None,
            "approved_at": None,
            "approved_plan_sha256": None,
            "note": None,
        },
    }
    document["integrity_sha256"] = _transaction_digest(document)
    _atomic_write_transaction(target, document, force=force)
    return {
        "path": str(target),
        "transaction_id": document["transaction_id"],
        "status": resolution["status"],
        "plan_sha256": plan_hash,
        "integrity_sha256": document["integrity_sha256"],
        "review_state": "pending",
        "package_count": len(resolution["pacman_packages"]),
        "blockers": resolution["blockers"],
        "warnings": resolution["warnings"],
        "mode": "0600",
    }


def verify_system_migration_transaction(
    path: str | Path,
    *,
    source_manifest: str | Path | None = None,
    resolver: Callable = resolve_system_manifest_dependencies,
) -> dict:
    """Verify document integrity and re-resolve on the current destination."""
    document, file_sha256 = _read_transaction(path)
    source_path = Path(
        source_manifest or document["source_manifest"]["path"]
    ).expanduser()
    report = {
        "transaction_id": document["transaction_id"],
        "file": str(Path(path).expanduser().resolve()),
        "file_sha256": file_sha256,
        "plan_sha256": document["plan_sha256"],
        "integrity_sha256": document["integrity_sha256"],
        "integrity_valid": True,
        "destination_current": False,
        "plan_ready": bool(document["resolution"].get("ready")),
        "review_state": document["review"]["state"],
        "approvable": False,
        "freshness_error": None,
    }
    try:
        current_plan = resolver(source_path)
        current_resolution = current_plan.to_dict()
        _, current_source_sha256 = _read_manifest(source_path)
        if current_source_sha256 != current_resolution.get("source_sha256"):
            raise BridgeError("Source manifest changed during destination verification; retry.")
        if current_resolution.get("source_sha256") != document["source_manifest"]["sha256"]:
            raise BridgeError("Source manifest content changed since this transaction was created.")
        if _resolution_digest(current_resolution) != document["plan_sha256"]:
            raise BridgeError(
                "Destination inventory, sync databases, architecture or resolved package transaction "
                "changed since this plan was created."
            )
    except (BridgeError, OSError, ValueError) as exc:
        report["freshness_error"] = str(exc)
        return report

    report["destination_current"] = True
    report["plan_ready"] = bool(current_resolution.get("ready"))
    report["approvable"] = (
        report["destination_current"]
        and report["plan_ready"]
        and report["review_state"] == "pending"
    )
    return report


def approve_system_migration_transaction(
    path: str | Path,
    *,
    approver: str,
    expected_plan_sha256: str,
    confirm: str,
    source_manifest: str | Path | None = None,
    note: str | None = None,
    resolver: Callable = resolve_system_manifest_dependencies,
) -> dict:
    """Record an explicit human approval only after a fresh destination re-resolution."""
    approver = approver.strip() if isinstance(approver, str) else ""
    if not _APPROVER_RE.fullmatch(approver):
        raise BridgeError("Approver must be 1-128 printable characters.")
    if not isinstance(expected_plan_sha256, str) or not _SHA256_RE.fullmatch(expected_plan_sha256):
        raise BridgeError("Expected plan SHA-256 must be 64 lowercase hexadecimal characters.")
    if confirm != "APPROVE":
        raise BridgeError("Approval requires the exact confirmation value APPROVE.")
    if note is not None and (
        not isinstance(note, str) or len(note) > 500
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in note)
    ):
        raise BridgeError("Approval note must be at most 500 printable characters.")

    original, original_file_sha256 = _read_transaction(path)
    if original["plan_sha256"] != expected_plan_sha256:
        raise BridgeError("Expected plan SHA-256 does not match the transaction's current plan.")
    if original["review"]["state"] != "pending":
        raise BridgeError("Migration transaction is not pending approval.")

    report = verify_system_migration_transaction(
        path,
        source_manifest=source_manifest,
        resolver=resolver,
    )
    if not report["destination_current"]:
        raise BridgeError(
            "Cannot approve a stale migration transaction: "
            + str(report["freshness_error"])
        )
    if not report["plan_ready"]:
        raise BridgeError("Cannot approve a blocked migration transaction; resolve all blockers first.")

    current, current_file_sha256 = _read_transaction(path)
    if current_file_sha256 != original_file_sha256 or current["integrity_sha256"] != original["integrity_sha256"]:
        raise BridgeError("Migration transaction changed during approval; retry from a fresh review.")
    current["review"] = {
        "state": "approved",
        "approved_by": approver,
        "approved_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "approved_plan_sha256": current["plan_sha256"],
        "note": note,
    }
    current["integrity_sha256"] = _transaction_digest(current)
    target = Path(path).expanduser()
    if target.is_symlink() or not target.is_file():
        raise BridgeError("Migration transaction file must remain a regular, non-symlink file.")
    _atomic_write_transaction(target.resolve(strict=True), current, force=True)
    return {
        "transaction_id": current["transaction_id"],
        "plan_sha256": current["plan_sha256"],
        "integrity_sha256": current["integrity_sha256"],
        "review_state": "approved",
        "approved_by": approver,
        "approved_at": current["review"]["approved_at"],
        "note": note,
        "digital_signature": False,
    }


def render_transaction_result(report: dict) -> None:
    print("Migration Transaction Manifest")
    for key in (
        "path", "transaction_id", "status", "plan_sha256", "integrity_sha256",
        "review_state", "package_count", "approved_by", "approved_at",
    ):
        if key in report:
            print(f"{key.replace('_', ' ').title()}: {report[key]}")
    if "freshness_error" in report:
        print(f"Integrity: {'OK' if report['integrity_valid'] else 'FAILED'}")
        print(f"Destination current: {'YES' if report['destination_current'] else 'NO'}")
        print(f"Plan ready: {'YES' if report['plan_ready'] else 'NO'}")
        print(f"Approvable: {'YES' if report['approvable'] else 'NO'}")
        if report["freshness_error"]:
            print(f"Freshness error: {report['freshness_error']}")
    if "digital_signature" in report:
        print("Digital signature: no (local review record only)")
    if report.get("blockers"):
        print("Blockers:")
        for item in report["blockers"]:
            print(f"  - {item}")
    if report.get("warnings"):
        print("Warnings:")
        for item in report["warnings"]:
            print(f"  - {item}")
    print("Transaction planning and approval do not download or install packages.")

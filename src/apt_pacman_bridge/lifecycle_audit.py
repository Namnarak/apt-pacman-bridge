# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
"""Read-only Lifecycle/Pacman/archive audit and explicit ownership reconciliation."""
from __future__ import annotations

import json
import re
import subprocess
import uuid
from dataclasses import asdict, dataclass
from typing import Callable

from .archive_store import ArchiveReport, _scan_locked
from .errors import BridgeError
from .lifecycle import (
    _MAX_HISTORY,
    _atomic_write,
    _locked,
    _read_state,
    _query_archive_identity,
    _utc_now,
    _valid_package_name,
    archive_maintenance_lock,
    resolve_stored_package_archive,
    state_path,
)

_RECOVERY_STATES = {"pending", "failed", "incomplete"}
_OWNED_SOURCES = {"apt-repository", "local-deb"}


@dataclass(frozen=True)
class AuditFinding:
    severity: str
    code: str
    package: str | None
    detail: str
    suggested_action: str = ""
    transaction_id: str = ""


@dataclass(frozen=True)
class LifecycleAuditReport:
    managed_count: int
    pacman_installed_count: int
    consistent_count: int
    findings: tuple[AuditFinding, ...]
    archive_report: ArchiveReport

    @property
    def error_count(self) -> int:
        return sum(item.severity == "error" for item in self.findings)

    @property
    def warning_count(self) -> int:
        return sum(item.severity == "warning" for item in self.findings)

    @property
    def info_count(self) -> int:
        return sum(item.severity == "info" for item in self.findings)

    @property
    def reconciliation_candidates(self) -> tuple[AuditFinding, ...]:
        return tuple(item for item in self.findings if item.code == "recoverable-ownership")

    def to_dict(self) -> dict:
        return {
            "managed_count": self.managed_count,
            "pacman_installed_count": self.pacman_installed_count,
            "consistent_count": self.consistent_count,
            "error_count": self.error_count,
            "warning_count": self.warning_count,
            "info_count": self.info_count,
            "findings": [asdict(item) for item in self.findings],
            "archives": {
                "count": len(self.archive_report.entries),
                "total_bytes": self.archive_report.total_bytes,
                "referenced_bytes": self.archive_report.referenced_bytes,
                "orphan_bytes": self.archive_report.orphan_bytes,
                "prune_candidates": len(self.archive_report.prune_candidates),
                "missing_references": list(self.archive_report.missing_references),
                "invalid_references": list(self.archive_report.invalid_references),
                "unsafe_entries": list(self.archive_report.unsafe_entries),
                "reference_conflicts": list(self.archive_report.reference_conflicts),
                "integrity_errors": [
                    {"name": item.name, "detail": item.detail}
                    for item in self.archive_report.integrity_errors
                ],
            },
        }


def query_all_installed_versions() -> dict[str, str]:
    """Read the Pacman local database; never invokes an install/remove operation."""
    try:
        proc = subprocess.run(["pacman", "-Q"], text=True, capture_output=True, check=False)
    except OSError as exc:
        raise BridgeError(f"Cannot query the Pacman local database: {exc}") from exc
    if proc.returncode != 0:
        raise BridgeError("Cannot query the Pacman local database: " + proc.stderr.strip())
    result: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        fields = line.split()
        if len(fields) != 2:
            raise BridgeError(f"Pacman returned malformed local database entry: {line!r}")
        name = _valid_package_name(fields[0])
        if name in result:
            raise BridgeError(f"Pacman returned duplicate local database entry for {name}.")
        result[name] = fields[1]
    return result


def _latest_package_event(state: dict, package: str) -> dict | None:
    for record in reversed(state.get("transactions", [])):
        if any(item.get("pacman_name") == package for item in record.get("packages", [])):
            return record
    return None


def _ownership_candidate(state: dict, package: str, installed_version: str) -> tuple[dict, str] | None:
    if package in state["packages"]:
        return None
    # A pending/failed operation is a recovery problem, not an ownership-adoption candidate.
    for record in state.get("transactions", []):
        if record.get("status") in _RECOVERY_STATES and any(
            item.get("pacman_name") == package for item in record.get("packages", [])
        ):
            return None
    latest = _latest_package_event(state, package)
    if latest is None or latest.get("status") != "succeeded":
        return None

    source_record: dict | None = None
    source_version: str | None = None
    if latest.get("action") in {"install", "upgrade"}:
        source_record = next((
            item for item in latest.get("packages", [])
            if item.get("pacman_name") == package
        ), None)
        source_version = source_record.get("expected_version") if isinstance(source_record, dict) else None
    elif latest.get("action") == "rollback":
        restore = (latest.get("metadata") or {}).get("restore_managed", {})
        source_record = restore.get(package) if isinstance(restore, dict) else None
        source_version = source_record.get("installed_version") if isinstance(source_record, dict) else None
    else:
        return None

    if (not isinstance(source_record, dict) or source_version != installed_version
            or source_record.get("source_type") not in _OWNED_SOURCES
            or source_record.get("pacman_name", package) != package
            or not isinstance(source_record.get("debian_name"), str) or not source_record["debian_name"]
            or not isinstance(source_record.get("debian_version"), str) or not source_record["debian_version"]):
        return None
    archive_keys = {"package_archive", "package_archive_sha256", "package_archive_size"}
    archive_fields = archive_keys.intersection(source_record)
    if archive_fields:
        if archive_fields != archive_keys:
            return None
        try:
            archive = resolve_stored_package_archive(source_record)
            archive_name, archive_version = _query_archive_identity(archive)
        except BridgeError:
            return None
        if archive_name != package or archive_version != installed_version:
            return None
    candidate = dict(source_record)
    candidate.pop("expected_version", None)
    candidate["pacman_name"] = package
    candidate["installed_version"] = installed_version
    return candidate, latest["id"]


def _archive_findings(report: ArchiveReport) -> list[AuditFinding]:
    findings: list[AuditFinding] = []
    for item in report.missing_references:
        findings.append(AuditFinding("error", "archive-reference-missing", None, item,
                                     "Restore the verified archive from a Lifecycle backup; do not prune."))
    for item in report.invalid_references:
        findings.append(AuditFinding("error", "archive-reference-invalid", None, item,
                                     "Inspect Lifecycle metadata and backup before making changes."))
    for item in report.reference_conflicts:
        findings.append(AuditFinding("error", "archive-reference-conflict", None, item,
                                     "Resolve conflicting journal metadata before archive maintenance."))
    for item in report.unsafe_entries:
        findings.append(AuditFinding("error", "archive-entry-unsafe", None, item,
                                     "Inspect the archive directory manually; automated cleanup is blocked."))
    for item in report.integrity_errors:
        if item.references:
            action = "This archive is referenced by Lifecycle state; restore a verified copy from backup before any rollback."
        else:
            action = "This file is unreferenced and cannot be used for rollback; inspect/quarantine it manually. Automated prune remains blocked while integrity errors exist."
        findings.append(AuditFinding("error", "archive-integrity-failed", None,
                                     f"{item.name}: {item.detail}", action))
    for item in report.prune_candidates:
        findings.append(AuditFinding("info", "archive-orphan-eligible", None,
                                     f"{item.name}: {item.size:,} bytes, {item.age_days:.1f} days old.",
                                     "Review `lifecycle archive prune --plan-only`; this audit does not delete it."))
    young = [item for item in report.entries if item.status == "orphan-young"]
    if young:
        findings.append(AuditFinding("info", "archive-orphan-young", None,
                                     f"{len(young)} unreferenced archive(s) are inside the grace period."))
    return findings


def build_lifecycle_audit_report(state: dict, installed: dict[str, str],
                                 archive_report: ArchiveReport) -> LifecycleAuditReport:
    """Build findings from one already captured state/database/archive snapshot."""
    findings: list[AuditFinding] = []
    consistent = 0
    managed = state["packages"]
    for name, entry in sorted(managed.items()):
        actual = installed.get(name)
        tracked = entry.get("installed_version")
        if actual is None:
            findings.append(AuditFinding(
                "warning", "managed-package-absent", name,
                f"Lifecycle records {tracked!r}, but Pacman reports the package absent.",
                f"Review `apt-pacman-bridge lifecycle forget {name}` after confirming the package is intentionally removed.",
            ))
        elif actual != tracked:
            findings.append(AuditFinding(
                "warning", "managed-version-drift", name,
                f"Pacman has {actual}; Lifecycle ownership records {tracked!r}.",
                "No automatic repair is offered because package origin and rollback archive may no longer match. Inspect the package and reconcile manually.",
            ))
        else:
            consistent += 1

    latest_names = sorted({
        item.get("pacman_name")
        for record in state["transactions"]
        for item in record.get("packages", [])
        if isinstance(item, dict) and isinstance(item.get("pacman_name"), str)
    } - set(managed))
    for name in latest_names:
        actual = installed.get(name)
        if actual is None:
            continue
        candidate = _ownership_candidate(state, name, actual)
        if candidate:
            _entry, transaction_id = candidate
            findings.append(AuditFinding(
                "warning", "recoverable-ownership", name,
                f"Pacman has {actual}; Lifecycle ownership is missing, but the latest successful Bridge transaction {transaction_id} matches this exact version.",
                f"Run `apt-pacman-bridge lifecycle reconcile apply {name} --from-transaction {transaction_id}` to restore only the ownership metadata.",
                transaction_id,
            ))
        else:
            latest = _latest_package_event(state, name)
            findings.append(AuditFinding(
                "info", "history-only-installed-package", name,
                f"Pacman has {actual}, but no active Lifecycle ownership record exists; latest history action is {latest.get('action') if latest else 'unknown'}.",
                "No automatic adoption is safe without a latest successful install/upgrade/rollback record matching the installed version.",
                latest.get("id", "") if latest else "",
            ))

    for record in state["transactions"]:
        if record.get("status") not in _RECOVERY_STATES:
            continue
        for item in record.get("packages", []):
            name = item.get("pacman_name")
            if not isinstance(name, str):
                continue
            actual = installed.get(name)
            before = (record.get("before") or {}).get(name)
            expected = item.get("expected_version")
            if actual == expected:
                detail = f"Current Pacman version {actual} matches the transaction's expected result, but its journal remains {record['status']}."
            elif actual == before or (actual is None and before is None):
                detail = f"Current Pacman version {actual or 'absent'} still matches the recorded pre-transaction state; journal remains {record['status']}."
            else:
                detail = f"Current Pacman version {actual or 'absent'} matches neither before={before or 'absent'} nor expected={expected or 'unknown'}."
            findings.append(AuditFinding(
                "warning", "transaction-recovery-required", name,
                f"Transaction {record['id']} ({record.get('action')}/{record['status']}): {detail}",
                f"Run `apt-pacman-bridge lifecycle recover` and inspect `apt-pacman-bridge lifecycle history` before any repair.",
                record["id"],
            ))

    findings.extend(_archive_findings(archive_report))
    return LifecycleAuditReport(
        len(managed), len(installed), consistent,
        tuple(findings), archive_report,
    )


def audit_lifecycle() -> LifecycleAuditReport:
    """Compare managed ownership, all Pacman installed packages and archive integrity."""
    with archive_maintenance_lock():
        with _locked():
            state = _read_state()
            installed = query_all_installed_versions()
            archive_report = _scan_locked(7, verify_identity=True)
    return build_lifecycle_audit_report(state, installed, archive_report)


def render_audit_report(report: LifecycleAuditReport) -> int:
    print("Lifecycle / Pacman / Archive Audit")
    print(f"Managed packages: {report.managed_count} | Pacman installed: {report.pacman_installed_count} | Version-consistent: {report.consistent_count}")
    print(f"Findings: {report.error_count} error(s), {report.warning_count} warning(s), {report.info_count} info")
    print(f"Archives: {len(report.archive_report.entries)} files | {report.archive_report.total_bytes:,} bytes | {report.archive_report.referenced_bytes:,} referenced | {report.archive_report.orphan_bytes:,} unreferenced")
    if not report.findings:
        print("No Lifecycle ownership, transaction or archive inconsistencies were found.")
        return 0
    for item in report.findings:
        package = f" [{item.package}]" if item.package else ""
        print(f"{item.severity.upper():7} {item.code}{package}: {item.detail}")
        if item.suggested_action:
            print("  Action: " + item.suggested_action)
    return 1 if report.error_count else 0


def plan_reconciliation(package: str | None = None) -> tuple[AuditFinding, ...]:
    report = audit_lifecycle()
    candidates = report.reconciliation_candidates
    if package is not None:
        name = _valid_package_name(package)
        candidates = tuple(item for item in candidates if item.package == name)
        if not candidates:
            raise BridgeError(f"No safe history-based ownership reconciliation candidate exists for {name}.")
    return candidates


def apply_ownership_reconciliation(package: str, transaction_id: str, *,
                                   assume_yes: bool = False,
                                   confirm: Callable[[str], bool] | None = None) -> str:
    name = _valid_package_name(package)
    if not isinstance(transaction_id, str) or not re.fullmatch(r"[0-9a-f]{32}", transaction_id):
        raise BridgeError("Reconciliation requires the full 32-character source transaction ID.")

    with archive_maintenance_lock():
        with _locked():
            state = _read_state()
            if name in state["packages"]:
                raise BridgeError(f"{name} already has Lifecycle ownership; refusing to overwrite it.")
            installed = query_all_installed_versions()
            actual = installed.get(name)
            if actual is None:
                raise BridgeError(f"{name} is absent from Pacman; use the existing lifecycle forget workflow for stale metadata instead.")
            candidate = _ownership_candidate(state, name, actual)
            if candidate is None or candidate[1] != transaction_id:
                raise BridgeError("The selected transaction is no longer the latest safe ownership source for the currently installed version.")
            entry, source_id = candidate
            # Validate retained archive metadata if present; never adopt a broken rollback reference.
            archive_keys = {"package_archive", "package_archive_sha256", "package_archive_size"}
            archive_fields = archive_keys.intersection(entry)
            if archive_fields and archive_fields != archive_keys:
                raise BridgeError("The historical package archive metadata is incomplete; ownership cannot be reconciled safely.")
            if archive_fields:
                archive = resolve_stored_package_archive(entry)
                archive_name, archive_version = _query_archive_identity(archive)
                if archive_name != name or archive_version != actual:
                    raise BridgeError("The historical archive identity does not match the currently installed package version.")
            token = f"RECONCILE {name} {source_id[:8]}"
            if not assume_yes:
                confirmer = confirm or (lambda prompt: input(prompt).strip() == token)
                try:
                    accepted = confirmer(f"Type {token} to restore Lifecycle ownership only: ")
                except (EOFError, KeyboardInterrupt):
                    accepted = False
                if not accepted:
                    print("Ownership reconciliation cancelled; no Lifecycle changes were made.")
                    return ""

            # Recheck package version and latest event immediately before updating metadata.
            latest_state = _read_state()
            if name in latest_state["packages"]:
                raise BridgeError(f"{name} acquired Lifecycle ownership while awaiting confirmation.")
            latest_installed = query_all_installed_versions()
            if latest_installed.get(name) != actual:
                raise BridgeError(f"{name} changed in Pacman after confirmation; reconciliation aborted.")
            latest_candidate = _ownership_candidate(latest_state, name, actual)
            if latest_candidate is None or latest_candidate[1] != source_id:
                raise BridgeError("Lifecycle history changed after confirmation; reconciliation aborted.")
            state = latest_state
            entry = latest_candidate[0]
            if archive_fields:
                archive = resolve_stored_package_archive(entry)
                archive_name, archive_version = _query_archive_identity(archive)
                if archive_name != name or archive_version != actual:
                    raise BridgeError("Historical package archive changed after confirmation; reconciliation aborted.")

            now = _utc_now()
            identifier = uuid.uuid4().hex
            state["packages"][name] = {
                **entry,
                "installed_version": actual,
                "installed_at": now,
                "last_transaction": identifier,
                "reconciled_from_transaction": source_id,
            }
            state["transactions"].append({
                "id": identifier,
                "action": "reconcile",
                "status": "succeeded",
                "started_at": now,
                "finished_at": now,
                "return_code": 0,
                "packages": [{"pacman_name": name, "expected_version": actual}],
                "metadata": {
                    "operation": "restore-missing-ownership-from-history",
                    "source_transaction": source_id,
                    "source_action": _latest_package_event(state, name).get("action"),
                },
                "before": {name: actual},
                "after": {name: actual},
                "note": "Lifecycle ownership metadata restored from the latest successful Bridge transaction; Pacman package state was not changed.",
            })
            state["transactions"] = state["transactions"][-_MAX_HISTORY:]
            _atomic_write(state_path(), state)
            return identifier


def render_reconciliation_plan(findings: tuple[AuditFinding, ...]) -> int:
    if not findings:
        print("No safe ownership reconciliation candidates found.")
        return 0
    print(f"Safe ownership reconciliation candidates: {len(findings)}")
    for item in findings:
        print(f"{item.package}: {item.detail}")
        print(f"  Apply: {item.suggested_action}")
    print("Apply restores Lifecycle ownership metadata only. Pacman packages and files are not changed.")
    return 0

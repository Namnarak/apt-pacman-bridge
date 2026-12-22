# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
"""Read-only migration readiness and post-restore validation."""
from __future__ import annotations

from dataclasses import asdict, dataclass
import os
from pathlib import Path

from .archive_store import ArchiveReport, _scan_locked
from .errors import BridgeError
from .lifecycle import _locked, _read_state, archive_maintenance_lock
from .lifecycle_audit import build_lifecycle_audit_report, query_all_installed_versions
from .lifecycle_backup import _verified_bundle

PACMAN_DB_LOCK_PATH = Path("/var/lib/pacman/db.lck")


@dataclass(frozen=True)
class MigrationFinding:
    level: str
    code: str
    detail: str
    package: str | None = None


@dataclass(frozen=True)
class MigrationReadinessReport:
    ready: bool
    backup_path: str | None
    backup_sha256: str | None
    backup_created_at: str | None
    backup_architecture: str | None
    target_architecture: str
    registry_matches_backup: bool | None
    managed_packages: int
    installed_packages: int
    matched_managed_packages: int
    backup_archives: int
    backup_archive_bytes: int
    blockers: int
    warnings: int
    findings: tuple[MigrationFinding, ...]

    def to_dict(self) -> dict:
        return {
            "ready": self.ready,
            "backup": {
                "path": self.backup_path,
                "sha256": self.backup_sha256,
                "created_at": self.backup_created_at,
                "source_architecture": self.backup_architecture,
                "verified": self.backup_sha256 is not None,
                "registry_matches_live_state": self.registry_matches_backup,
                "archive_count": self.backup_archives,
                "archive_bytes": self.backup_archive_bytes,
            },
            "target_architecture": self.target_architecture,
            "packages": {
                "managed": self.managed_packages,
                "installed": self.installed_packages,
                "matched": self.matched_managed_packages,
            },
            "blocker_count": self.blockers,
            "warning_count": self.warnings,
            "findings": [asdict(item) for item in self.findings],
        }


def _state_delta(snapshot: dict, live: dict) -> list[MigrationFinding]:
    findings: list[MigrationFinding] = []
    source_packages = snapshot.get("packages", {})
    live_packages = live.get("packages", {})
    for name in sorted(set(source_packages) - set(live_packages)):
        findings.append(MigrationFinding(
            "blocker", "registry-package-missing",
            "Managed ownership in backup is absent from live Lifecycle registry.", name,
        ))
    for name in sorted(set(live_packages) - set(source_packages)):
        findings.append(MigrationFinding(
            "blocker", "registry-package-added-after-backup",
            "Live registry has ownership not present in backup.", name,
        ))
    for name in sorted(set(source_packages) & set(live_packages)):
        if source_packages[name] != live_packages[name]:
            findings.append(MigrationFinding(
                "blocker", "registry-package-changed-after-backup",
                f"Ownership/provenance differs (backup version={source_packages[name].get('installed_version')!r}, live version={live_packages[name].get('installed_version')!r}).",
                name,
            ))
    if snapshot.get("transactions") != live.get("transactions"):
        findings.append(MigrationFinding(
            "blocker", "transaction-history-differs-from-backup",
            f"Transaction journal differs (backup={len(snapshot.get('transactions', []))}, live={len(live.get('transactions', []))}).",
        ))
    if not findings:
        findings.append(MigrationFinding(
            "info", "registry-matches-backup",
            "Managed ownership and complete transaction history exactly match the verified backup.",
        ))
    return findings


def _audit_findings(audit, archive_report: ArchiveReport) -> list[MigrationFinding]:
    findings: list[MigrationFinding] = []
    for item in audit.findings:
        if item.code in {
            "managed-package-absent", "managed-version-drift",
            "recoverable-ownership", "transaction-recovery-required",
        }:
            findings.append(MigrationFinding("blocker", item.code, item.detail, item.package))
        elif item.code in {
            "archive-reference-missing", "archive-reference-invalid", "archive-reference-conflict",
        }:
            findings.append(MigrationFinding("blocker", item.code, item.detail, item.package))
        elif item.code == "archive-integrity-failed":
            name = item.detail.split(":", 1)[0]
            archive = next((entry for entry in archive_report.integrity_errors if entry.name == name), None)
            level = "blocker" if archive and archive.references else "warning"
            findings.append(MigrationFinding(level, item.code, item.detail))
        elif item.code == "archive-entry-unsafe":
            findings.append(MigrationFinding("warning", item.code, item.detail))
        elif item.code in {
            "history-only-installed-package", "archive-orphan-eligible", "archive-orphan-young",
        }:
            findings.append(MigrationFinding("info", item.code, item.detail, item.package))
    return findings


def check_migration_readiness(backup_path: str | Path | None = None) -> MigrationReadinessReport:
    """Validate one consistent live snapshot against an optional verified backup bundle."""
    snapshot_state = None
    backup_report = None
    backup_name = str(Path(backup_path).expanduser()) if backup_path is not None else None
    findings: list[MigrationFinding] = []
    if backup_path is None:
        findings.append(MigrationFinding(
            "blocker", "verified-backup-required",
            "Supply a verified .apb bundle with --backup before migration.",
        ))
    else:
        try:
            with _verified_bundle(backup_path) as bundle:
                snapshot_state = bundle.state
                backup_report = bundle.report
        except BridgeError as exc:
            findings.append(MigrationFinding("blocker", "backup-verification-failed", str(exc)))

    with archive_maintenance_lock():
        with _locked():
            live_state = _read_state()
            pacman_locked = PACMAN_DB_LOCK_PATH.exists()
            installed = query_all_installed_versions()
            archive_report = _scan_locked(7, verify_identity=True)
            audit = build_lifecycle_audit_report(live_state, installed, archive_report)

    target_architecture = os.uname().machine
    if pacman_locked:
        findings.append(MigrationFinding(
            "blocker", "pacman-transaction-in-progress",
            f"Pacman database lock exists at {PACMAN_DB_LOCK_PATH}; wait for the package operation to finish and rerun this check.",
        ))
    findings.extend(_audit_findings(audit, archive_report))
    matched = 0
    backup_architecture = getattr(backup_report, "source_architecture", None) if backup_report else None
    if snapshot_state is not None and backup_report is not None:
        if backup_architecture is None:
            findings.append(MigrationFinding(
                "warning", "backup-architecture-unknown",
                "This backup predates source-architecture metadata; verify the destination CPU architecture manually.",
            ))
        elif backup_architecture != target_architecture:
            findings.append(MigrationFinding(
                "blocker", "backup-target-architecture-mismatch",
                f"Backup was created on {backup_architecture}; current system is {target_architecture}. Pacman package archives may not be compatible.",
            ))
        else:
            findings.append(MigrationFinding(
                "info", "backup-target-architecture-matches",
                f"Backup source and current system architecture both match {target_architecture}.",
            ))
        delta = _state_delta(snapshot_state, live_state)
        findings.extend(delta)
        registry_matches = not any(item.level == "blocker" for item in delta)
        for name, entry in sorted(snapshot_state.get("packages", {}).items()):
            expected = entry.get("installed_version")
            actual = installed.get(name)
            if actual is None:
                findings.append(MigrationFinding(
                    "blocker", "backup-managed-package-absent-on-target",
                    f"Backup requires {name} {expected}; package is absent from Pacman.", name,
                ))
            elif actual != expected:
                findings.append(MigrationFinding(
                    "blocker", "backup-managed-package-version-mismatch",
                    f"Backup requires {name} {expected}; Pacman has {actual}.", name,
                ))
            else:
                matched += 1
        if not snapshot_state.get("packages"):
            findings.append(MigrationFinding(
                "info", "backup-has-no-managed-packages",
                "Backup contains no Bridge-managed packages; native Pacman packages are outside Lifecycle ownership.",
            ))
    else:
        registry_matches = None

    blockers = sum(item.level == "blocker" for item in findings)
    warnings = sum(item.level == "warning" for item in findings)
    return MigrationReadinessReport(
        blockers == 0,
        str(backup_report.path) if backup_report else backup_name,
        backup_report.sha256 if backup_report else None,
        backup_report.created_at if backup_report else None,
        backup_architecture,
        target_architecture,
        registry_matches,
        len(live_state.get("packages", {})),
        len(installed),
        matched,
        backup_report.archive_count if backup_report else 0,
        backup_report.archive_bytes if backup_report else 0,
        blockers,
        warnings,
        tuple(findings),
    )


def render_migration_readiness(report: MigrationReadinessReport) -> int:
    print("Lifecycle Migration Readiness")
    print("Status:", "READY" if report.ready else "NOT READY")
    print(f"Managed: {report.managed_packages} | Pacman installed: {report.installed_packages} | Backup matched: {report.matched_managed_packages}")
    print("Backup:", report.backup_path or "not supplied")
    print("Target architecture:", report.target_architecture)
    if report.backup_sha256:
        print("Backup SHA-256:", report.backup_sha256)
        print("Backup architecture:", report.backup_architecture or "unknown")
        print(f"Backup archives: {report.backup_archives} | {report.backup_archive_bytes:,} bytes")
        print("Registry matches backup:", "yes" if report.registry_matches_backup else "no")
    print(f"Findings: {report.blockers} blocker(s), {report.warnings} warning(s)")
    for item in report.findings:
        package = f" [{item.package}]" if item.package else ""
        print(f"{item.level.upper():8} {item.code}{package}: {item.detail}")
    if report.ready:
        print("Lifecycle snapshot, transaction journal, managed versions and referenced archives are ready.")
    else:
        print("Resolve every blocker and rerun migration-check before moving Lifecycle state.")
    return 0 if report.ready else 1

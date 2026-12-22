# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
"""Inspect bridge-managed packages and their transaction recovery history."""
from __future__ import annotations

import argparse
import json

from .errors import BridgeError
from .archive_store import inspect_archive_store, prune_archive_store, render_archive_report
from .recovery import LifecycleRecoveryManager
from .lifecycle_audit import (
    apply_ownership_reconciliation,
    audit_lifecycle,
    plan_reconciliation,
    render_audit_report,
    render_reconciliation_plan,
)
from .lifecycle_migration import (
    check_migration_readiness,
    render_migration_readiness,
)
from .lifecycle_backup import (
    create_lifecycle_backup,
    restore_lifecycle_backup,
    verify_lifecycle_backup,
)
from .lifecycle import (
    load_managed_packages,
    load_transactions,
    query_installed_versions,
    recovery_candidates,
    remove_managed_package,
    forget_absent_managed_package,
)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="apt-pacman-bridge lifecycle")
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("list", help="list packages recorded as installed by the bridge")
    show = commands.add_parser("show", help="show ownership and provenance for one package")
    show.add_argument("package")
    remove = commands.add_parser("remove", help="remove one bridge-managed package without cascading dependencies")
    remove.add_argument("package")
    remove.add_argument("--yes", action="store_true", help="pass --noconfirm to pacman")
    forget = commands.add_parser("forget", help="drop stale ownership metadata for a package that is already absent")
    forget.add_argument("package")
    history = commands.add_parser("history", help="show recorded install/upgrade/remove transactions")
    history.add_argument("--limit", type=int, default=20)
    commands.add_parser("recover", help="inspect pending, failed or incomplete transactions")
    rollback = commands.add_parser("rollback", help="restore previous versions from a verified upgrade transaction")
    rollback.add_argument("transaction_id", help="full 32-character Lifecycle upgrade transaction ID")
    mode = rollback.add_mutually_exclusive_group(required=True)
    mode.add_argument("--plan-only", action="store_true", help="verify rollback archives and show the restore plan")
    mode.add_argument("--apply", action="store_true", help="restore packages after explicit confirmation")
    rollback.add_argument("--yes", action="store_true", help="skip the confirmation prompt; requires --apply")
    archive = commands.add_parser("archive", help="inspect and maintain retained rollback package archives")
    archive_commands = archive.add_subparsers(dest="archive_action", required=True)
    archive_commands.add_parser("list", help="list stored archives, references, age and disk usage")
    archive_commands.add_parser("verify", help="verify archive hashes, package identity and Lifecycle references")
    prune = archive_commands.add_parser("prune", help="dry-run or delete only old, unreferenced archive files")
    prune.add_argument("--older-than-days", type=int, default=7, help="minimum age for an orphan (default: 7 days)")
    prune_mode = prune.add_mutually_exclusive_group()
    prune_mode.add_argument("--plan-only", action="store_true", help="show deletion plan only (default)")
    prune_mode.add_argument("--apply", action="store_true", help="delete the verified orphan candidates after confirmation")
    prune.add_argument("--yes", action="store_true", help="skip confirmation; requires --apply")
    backup = commands.add_parser("backup", help="create, verify or restore a portable Lifecycle backup")
    backup_commands = backup.add_subparsers(dest="backup_action", required=True)
    create = backup_commands.add_parser("create", help="create a private, non-overwriting Lifecycle backup bundle")
    create.add_argument("destination")
    verify = backup_commands.add_parser("verify", help="verify backup manifest, state and every rollback archive")
    verify.add_argument("backup_file")
    restore = backup_commands.add_parser("restore", help="restore into an empty Lifecycle state directory")
    restore.add_argument("backup_file")
    restore_mode = restore.add_mutually_exclusive_group(required=True)
    restore_mode.add_argument("--plan-only", action="store_true", help="verify and preview restore without writing files")
    restore_mode.add_argument("--apply", action="store_true", help="restore after explicit confirmation")
    restore.add_argument("--yes", action="store_true", help="skip confirmation; requires --apply")
    audit = commands.add_parser("audit", help="compare Lifecycle ownership, Pacman database and rollback archives")
    audit.add_argument("--json", action="store_true", help="emit machine-readable audit findings")
    migration = commands.add_parser("migration-check", help="validate Lifecycle backup and current Pacman state before/after migration")
    migration.add_argument("--backup", help="verified .apb Lifecycle backup bundle")
    migration.add_argument("--json", action="store_true", help="emit machine-readable readiness report")
    reconcile = commands.add_parser("reconcile", help="preview or explicitly restore missing Lifecycle ownership metadata")
    reconcile_commands = reconcile.add_subparsers(dest="reconcile_action", required=True)
    plan = reconcile_commands.add_parser("plan", help="show only safe history-based ownership reconciliation candidates")
    plan.add_argument("package", nargs="?", help="limit preview to one package")
    apply = reconcile_commands.add_parser("apply", help="restore ownership from one exact successful Bridge transaction")
    apply.add_argument("package")
    apply.add_argument("--from-transaction", required=True, help="full transaction ID shown by reconcile plan")
    apply.add_argument("--yes", action="store_true", help="skip confirmation; metadata only")
    return parser


def _installed_state(name: str, expected: str | None, actual: str | None) -> str:
    if actual is None:
        return "absent"
    if expected is not None and actual != expected:
        return f"drifted (installed {actual}; tracked {expected})"
    return f"installed ({actual})"


def main(argv: list[str]) -> int:
    args = _parser().parse_args(argv)
    if args.action == "migration-check":
        report = check_migration_readiness(args.backup)
        if args.json:
            print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2, sort_keys=True))
            return 0 if report.ready else 1
        return render_migration_readiness(report)

    if args.action == "audit":
        report = audit_lifecycle()
        if args.json:
            print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2, sort_keys=True))
            return 1 if report.error_count else 0
        return render_audit_report(report)

    if args.action == "reconcile":
        if args.reconcile_action == "plan":
            return render_reconciliation_plan(plan_reconciliation(args.package))
        identifier = apply_ownership_reconciliation(
            args.package, args.from_transaction, assume_yes=args.yes,
        )
        if identifier:
            print(f"Lifecycle ownership restored for {args.package}; reconciliation transaction {identifier} recorded.")
            print("Pacman packages and files were not changed.")
        return 0

    if args.action == "backup":
        if args.backup_action == "create":
            report = create_lifecycle_backup(args.destination)
            print(f"Lifecycle backup created: {report.path}")
            print(f"SHA-256: {report.sha256}")
            print(f"Packages: {report.package_count} | Transactions: {report.transaction_count}")
            print(f"Rollback archives: {report.archive_count} | {report.archive_bytes:,} bytes")
            print(f"Verified payload: {report.total_payload_bytes:,} bytes")
            print(f"Source architecture: {report.source_architecture or 'unknown'}")
            return 0
        if args.backup_action == "verify":
            report = verify_lifecycle_backup(args.backup_file)
            print(f"Lifecycle backup verified: {report.path}")
            print(f"SHA-256: {report.sha256}")
            print(f"Created: {report.created_at}")
            print(f"Packages: {report.package_count} | Transactions: {report.transaction_count}")
            print(f"Rollback archives: {report.archive_count} | {report.archive_bytes:,} bytes")
            print(f"Source architecture: {report.source_architecture or 'unknown'}")
            print("Manifest, Lifecycle state, archive references, SHA-256 and Pacman identities: OK")
            return 0
        if args.yes and not args.apply:
            raise BridgeError("--yes is only valid together with lifecycle backup restore --apply.")
        restore_lifecycle_backup(
            args.backup_file, apply=args.apply, assume_yes=args.yes,
        )
        return 0

    if args.action == "archive":
        if args.archive_action in {"list", "verify"}:
            report = inspect_archive_store()
            result = render_archive_report(report)
            if args.archive_action == "verify" and not report.has_errors:
                print("Archive integrity and Lifecycle references: OK")
            return result
        if args.yes and not args.apply:
            raise BridgeError("--yes is only valid together with lifecycle archive prune --apply.")
        prune_archive_store(
            older_than_days=args.older_than_days,
            apply=args.apply,
            assume_yes=args.yes,
        )
        return 0

    if args.action == "rollback":
        if args.yes and not args.apply:
            raise BridgeError("--yes is only valid together with lifecycle rollback --apply.")
        manager = LifecycleRecoveryManager()
        plan = manager.plan_rollback(args.transaction_id)
        rendered = manager.render_plan(plan)
        if args.plan_only or rendered:
            return rendered
        return manager.apply_rollback(args.transaction_id, assume_yes=args.yes)

    if args.action == "list":
        managed = load_managed_packages()
        if not managed:
            print("No packages are currently recorded as installed by APT-Pacman Bridge.")
            return 0
        installed = query_installed_versions(list(managed))
        for name, entry in sorted(managed.items()):
            state = _installed_state(name, entry.get("installed_version"), installed.get(name))
            print(f"{name} | {state} | Debian: {entry.get('debian_name', '?')} {entry.get('debian_version', '')}")
        return 0

    if args.action == "show":
        managed = load_managed_packages()
        entry = managed.get(args.package)
        if entry is None:
            raise BridgeError(f"No lifecycle ownership record exists for {args.package!r}.")
        actual = query_installed_versions([args.package]).get(args.package)
        print(json.dumps({**entry, "current_state": _installed_state(
            args.package, entry.get("installed_version"), actual,
        )}, ensure_ascii=False, indent=2, sort_keys=True))
        return 0

    if args.action == "remove":
        return remove_managed_package(args.package, assume_yes=args.yes)

    if args.action == "forget":
        identifier = forget_absent_managed_package(args.package)
        print(f"Removed stale lifecycle metadata for {args.package}; audit transaction {identifier} recorded.")
        return 0

    if args.action == "history":
        records = load_transactions(args.limit)
        if not records:
            print("No lifecycle transactions recorded.")
            return 0
        for record in records:
            packages = ", ".join(
                item.get("pacman_name", "?") + (" " + item.get("expected_version", item.get("previous_version", "")))
                for item in record.get("packages", [])
            )
            print(f"{record.get('id')} | {record.get('action')} | {record.get('status')} | {record.get('started_at')} | {packages}")
        return 0

    if args.action == "recover":
        records = recovery_candidates()
        if not records:
            print("No pending, failed or incomplete lifecycle transactions.")
            return 0
        names = sorted({
            item.get("pacman_name")
            for record in records for item in record.get("packages", [])
            if isinstance(item.get("pacman_name"), str)
        })
        current = query_installed_versions(names)
        for record in records:
            print(f"Transaction {record.get('id')} | {record.get('action')} | {record.get('status')}")
            print(f"  Started: {record.get('started_at')} | Finished: {record.get('finished_at') or 'not finalized'}")
            for item in record.get("packages", []):
                name = item.get("pacman_name", "?")
                before = (record.get("before") or {}).get(name)
                after = (record.get("after") or {}).get(name)
                now = current.get(name)
                print(f"  {name}: before={before or 'absent'} recorded_after={after or 'unknown'} current={now or 'absent'}")
            if record.get("note"):
                print("  Note:", record["note"])
            if (record.get("action") == "upgrade"
                    and isinstance(record.get("metadata"), dict)
                    and record["metadata"].get("rollback_packages")
                    and not record.get("rolled_back_by")):
                print(f"  Rollback plan: apt-pacman-bridge lifecycle rollback {record['id']} --plan-only")
            elif (record.get("action") == "rollback"
                    and isinstance(record.get("metadata"), dict)
                    and isinstance(record["metadata"].get("rollback_of"), str)):
                original_id = record["metadata"]["rollback_of"]
                print(f"  Retry original rollback plan: apt-pacman-bridge lifecycle rollback {original_id} --plan-only")
        print("Recovery output is diagnostic only; no package changes were made.")
        return 0

    raise BridgeError(f"Unsupported lifecycle action: {args.action}")

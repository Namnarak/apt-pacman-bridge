# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
"""CLI for exporting, verifying and planning full-system Pacman migrations."""
from __future__ import annotations

import argparse
import json

from .system_migration_executor import (
    execute_system_migration_transaction,
    preflight_system_migration_transaction,
    recover_system_migration_execution,
    rollback_system_migration_execution,
    render_executor_result,
)
from .system_migration_transaction import (
    approve_system_migration_transaction,
    create_system_migration_transaction,
    render_transaction_result,
    verify_system_migration_transaction,
)
from .system_migration_resolution import (
    render_system_migration_dependency_plan,
    render_system_migration_dependency_plan_json,
    resolve_system_manifest_dependencies,
)
from .system_migration import (
    compare_system_manifest,
    export_system_manifest,
    render_system_migration_comparison,
    render_system_migration_comparison_json,
    render_system_manifest_plan,
    render_system_manifest_report,
    render_system_manifest_verification,
    verify_system_manifest,
)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="apt-pacman-bridge system-migration")
    commands = parser.add_subparsers(dest="action", required=True)
    export = commands.add_parser("export", help="export every installed Pacman package and repository source")
    export.add_argument("destination")
    export.add_argument("--force", action="store_true", help="replace an existing manifest")
    verify = commands.add_parser("verify", help="verify manifest schema, package groups and SHA-256")
    verify.add_argument("manifest")
    plan = commands.add_parser("plan", help="show explicit repository installs and foreign package rebuilds")
    plan.add_argument("manifest")
    plan.add_argument("--target-architecture", help="target CPU architecture (default: current machine)")
    compare = commands.add_parser(
        "compare",
        help="compare a source manifest with the current target machine and sync databases",
    )
    compare.add_argument("manifest")
    compare.add_argument("--json", action="store_true", help="emit a machine-readable comparison report")
    resolve = commands.add_parser(
        "resolve",
        help="resolve a destination dependency closure and install ordering without applying it",
    )
    resolve.add_argument("manifest")
    resolve.add_argument("--json", action="store_true", help="emit a machine-readable dependency plan")
    transaction = commands.add_parser(
        "transaction",
        help="create, verify and approve a hash-bound migration transaction manifest",
    )
    transaction_commands = transaction.add_subparsers(dest="transaction_action", required=True)
    create = transaction_commands.add_parser(
        "create",
        help="resolve packages and write a private review transaction manifest",
    )
    create.add_argument("manifest", help="source system migration manifest")
    create.add_argument("--output", required=True, help="transaction manifest destination")
    create.add_argument("--force", action="store_true", help="replace an existing transaction manifest")
    create.add_argument("--json", action="store_true", help="emit a machine-readable creation report")
    verify_transaction = transaction_commands.add_parser(
        "verify",
        help="verify integrity and re-resolve against the current destination",
    )
    verify_transaction.add_argument("transaction")
    verify_transaction.add_argument("--source-manifest", help="override the source manifest path stored in the transaction")
    verify_transaction.add_argument("--json", action="store_true", help="emit a machine-readable verification report")
    approve = transaction_commands.add_parser(
        "approve",
        help="record human approval bound to the exact, freshly verified plan hash",
    )
    approve.add_argument("transaction")
    approve.add_argument("--source-manifest", help="override the source manifest path stored in the transaction")
    approve.add_argument("--approver", required=True, help="reviewer's name or identifier")
    approve.add_argument("--expected-plan-sha256", required=True, help="exact plan hash reviewed by the approver")
    approve.add_argument("--confirm", required=True, choices=["APPROVE"])
    approve.add_argument("--note", help="optional review note (max 500 characters)")
    approve.add_argument("--json", action="store_true", help="emit a machine-readable approval report")
    preflight = transaction_commands.add_parser(
        "preflight",
        help="revalidate an approved transaction and dry-run the exact Pacman package set",
    )
    preflight.add_argument("transaction")
    preflight.add_argument("--source-manifest", help="override the source manifest path")
    preflight.add_argument("--json", action="store_true", help="emit a machine-readable preflight report")
    apply = transaction_commands.add_parser(
        "apply",
        help="download verified archives and apply one approved Pacman transaction",
    )
    apply.add_argument("transaction")
    apply.add_argument("--source-manifest", help="override the source manifest path")
    apply.add_argument("--confirm-plan-sha256", required=True, help="full SHA-256 of the plan you reviewed")
    apply.add_argument("--confirm", required=True, choices=["APPLY"])
    apply.add_argument("--json", action="store_true", help="emit a machine-readable execution report")
    recover = transaction_commands.add_parser(
        "recover",
        help="read-only inspection of a migration execution journal after interruption",
    )
    recover.add_argument("execution_id", help="execution UUID printed before Pacman was invoked")
    recover.add_argument("--json", action="store_true", help="emit a machine-readable recovery report")
    rollback = transaction_commands.add_parser(
        "rollback",
        help="restore exact pre-migration package versions/reasons and remove newly introduced packages",
    )
    rollback.add_argument("execution_id", help="execution UUID printed by the apply command")
    rollback.add_argument("--confirm-plan-sha256", required=True, help="full execution plan SHA-256")
    rollback.add_argument("--confirm", required=True, choices=["ROLLBACK"])
    rollback.add_argument("--json", action="store_true", help="emit a machine-readable rollback report")
    return parser


def main(argv: list[str]) -> int:
    args = _parser().parse_args(argv)
    if args.action == "export":
        report = export_system_manifest(args.destination, force=args.force)
        render_system_manifest_report(report)
        return 0
    if args.action == "verify":
        render_system_manifest_verification(verify_system_manifest(args.manifest))
        return 0
    if args.action == "plan":
        return render_system_manifest_plan(args.manifest, target_architecture=args.target_architecture)
    if args.action == "compare":
        report = compare_system_manifest(args.manifest)
        if args.json:
            render_system_migration_comparison_json(report)
        else:
            render_system_migration_comparison(report)
        return 0 if report.ready else 1
    if args.action == "resolve":
        plan = resolve_system_manifest_dependencies(args.manifest)
        if args.json:
            render_system_migration_dependency_plan_json(plan)
        else:
            render_system_migration_dependency_plan(plan)
        return 0 if plan.ready else 1
    if args.action == "transaction":
        if args.transaction_action == "create":
            report = create_system_migration_transaction(
                args.manifest,
                args.output,
                force=args.force,
            )
            if args.json:
                print(json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2))
            else:
                render_transaction_result(report)
            return 0 if report["status"] == "READY" else 1
        if args.transaction_action == "verify":
            report = verify_system_migration_transaction(
                args.transaction,
                source_manifest=args.source_manifest,
            )
            if args.json:
                print(json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2))
            else:
                render_transaction_result(report)
            return 0 if report["integrity_valid"] and report["destination_current"] else 1
        if args.transaction_action == "approve":
            report = approve_system_migration_transaction(
                args.transaction,
                source_manifest=args.source_manifest,
                approver=args.approver,
                expected_plan_sha256=args.expected_plan_sha256,
                confirm=args.confirm,
                note=args.note,
            )
            if args.json:
                print(json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2))
            else:
                render_transaction_result(report)
            return 0
        if args.transaction_action == "preflight":
            report = preflight_system_migration_transaction(
                args.transaction,
                source_manifest=args.source_manifest,
            )
            if args.json:
                print(json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2))
            else:
                render_executor_result(report)
            return 0
        if args.transaction_action == "apply":
            report = execute_system_migration_transaction(
                args.transaction,
                source_manifest=args.source_manifest,
                confirm_plan_sha256=args.confirm_plan_sha256,
                confirm=args.confirm,
            )
            if args.json:
                print(json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2))
            else:
                render_executor_result(report)
            return 0
        if args.transaction_action == "recover":
            report = recover_system_migration_execution(args.execution_id)
            if args.json:
                print(json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2))
            else:
                render_executor_result(report)
            return 0
        if args.transaction_action == "rollback":
            report = rollback_system_migration_execution(
                args.execution_id,
                confirm_plan_sha256=args.confirm_plan_sha256,
                confirm=args.confirm,
            )
            if args.json:
                print(json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2))
            else:
                render_executor_result(report)
            return 0
    return 2

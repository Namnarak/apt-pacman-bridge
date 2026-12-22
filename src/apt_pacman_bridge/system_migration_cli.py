# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
"""CLI for exporting, verifying and planning full-system Pacman migrations."""
from __future__ import annotations

import argparse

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
    return 2

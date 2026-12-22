# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
"""Read-only command-line APT upgrade and dependency impact planner."""
from __future__ import annotations

import argparse

from .errors import BridgeError
from .upgrade import AptUpgradeExecutor, UpgradePlan


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="apt-pacman-bridge upgrade",
        description="Plan upgrades, or apply them through one confirmed Pacman transaction.",
    )
    parser.add_argument("package", nargs="*", help="optional Debian package names; defaults to all managed Debian packages")
    parser.add_argument("--repo", dest="repository", help="restrict candidates and dependency closure to one configured repository")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--plan-only", action="store_true", help="show the plan without downloading or changing packages")
    mode.add_argument("--apply", action="store_true", help="download, build and apply one transaction after confirmation")
    parser.add_argument("--yes", action="store_true",
                         help="skip the interactive UPGRADE prompt; requires --apply")
    return parser


def render_plan(plan: UpgradePlan, *, plan_only: bool = True) -> int:
    print("APT Upgrade Plan (read-only)")
    print(f"Repositories: {', '.join(plan.repositories) if plan.repositories else 'none'}")
    counts: dict[str, int] = {}
    for item in plan.items:
        counts[item.status] = counts.get(item.status, 0) + 1
    print(f"Managed Debian packages examined: {len(plan.items)}")
    if counts:
        print("Status: " + ", ".join(f"{key}={value}" for key, value in sorted(counts.items())))

    if not plan.items:
        print("No bridge-managed Debian package identities were found.")

    for item in plan.items:
        if item.status == "upgrade":
            candidate = item.candidate
            assert candidate is not None
            pin = f", pin {item.priority}" if item.priority is not None else ""
            print(
                f"UPGRADE {item.debian_name} [{item.pacman_name}]: "
                f"{item.installed_debian_version} -> {candidate.version} "
                f"({candidate.repository.name}{pin})"
            )
        elif item.status == "held":
            print(f"HELD {item.debian_name}: {item.installed_debian_version} -> {item.candidate_version or 'no candidate'}")
        elif item.status == "downgrade-blocked":
            print(f"BLOCKED-DOWNGRADE {item.debian_name}: {item.installed_debian_version} -> {item.candidate_version}")
            print("  " + item.reason)
        elif item.status in {"current", "absent"}:
            print(f"{item.status.upper()} {item.debian_name}: {item.reason}")
        else:
            print(f"SKIP {item.debian_name} [{item.pacman_name}] ({item.status}): {item.reason}")

    if plan.closure is not None:
        print("Dependency impact:")
        if plan.closure.edges:
            for owner, targets in plan.closure.edges:
                if targets:
                    print(f"  {owner} -> {', '.join(targets)}")
        else:
            print("  No additional dependency edges.")
        additional = plan.dependencies
        if additional:
            print(f"Additional APT package(s) required: {len(additional)}")
            for package in additional:
                print(f"  ADD {package.name} {package.version} ({package.repository.name})")
        else:
            print("Additional APT packages: none")
        print(f"APT archive estimate: {plan.closure.total_download_bytes} bytes")

    if plan.blockers:
        print("Plan blockers:")
        for blocker in plan.blockers:
            for line in blocker.splitlines():
                print("  " + line)
    if plan.downgrades:
        print("One or more selected candidates are downgrades; those packages are excluded from the upgrade closure.")

    if plan_only:
        print("Plan-only: no package archives were downloaded, no packages were built, and no Pacman transaction was executed.")
    else:
        print("Apply mode: archives will be downloaded and built; no package changes occur before explicit confirmation.")
    return 1 if plan.blockers or plan.downgrades else 0


def main(argv: list[str]) -> int:
    args = _parser().parse_args(argv)
    if args.yes and not args.apply:
        raise BridgeError("--yes is only valid together with --apply.")
    executor = AptUpgradeExecutor(repository_name=args.repository)
    plan = executor.plan(args.package or None)
    rendered = render_plan(plan, plan_only=args.plan_only)
    if args.plan_only or rendered:
        return rendered
    return executor.apply(plan, assume_yes=args.yes)


if __name__ == "__main__":
    raise SystemExit(main())

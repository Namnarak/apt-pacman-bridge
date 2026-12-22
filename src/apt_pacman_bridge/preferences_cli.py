# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
"""Inspect and validate APT-style pin preferences."""
from __future__ import annotations

import argparse

from .preferences import load_preferences


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="apt-pacman-bridge preferences")
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("show", help="show the default priority and configured pin rules")
    commands.add_parser("validate", help="validate preferences.toml without changing it")
    return parser


def main(argv: list[str]) -> int:
    args = _parser().parse_args(argv)
    preferences = load_preferences()
    if args.action == "validate":
        print(f"APT preferences valid: {preferences.path}")
        print(f"Default priority: {preferences.default_priority}; pin rules: {len(preferences.pins)}")
        return 0

    print(f"Preferences: {preferences.path}")
    print(f"Default priority: {preferences.default_priority}")
    if not preferences.pins:
        print("No pin rules configured.")
    for index, rule in enumerate(preferences.pins, start=1):
        selectors = [f"package={rule.package}"]
        if rule.repository is not None:
            selectors.append(f"repository={rule.repository}")
        if rule.suite is not None:
            selectors.append(f"suite={rule.suite}")
        if rule.version is not None:
            selectors.append(f"version={rule.version}")
        print(f"{index}. priority={rule.priority} | " + ", ".join(selectors))
    print("Selection: highest priority, then most specific rule, then latest matching rule.")
    print("Candidates with a negative priority are excluded.")
    if preferences.held_packages:
        print("Held Debian packages: " + ", ".join(preferences.held_packages))
    else:
        print("No held Debian packages.")
    return 0

# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
"""CLI for reviewing and maintaining Debian-to-pacman package mappings."""
from __future__ import annotations

import argparse

from .compatibility import (
    PackageMapping,
    add_mapping,
    get_mapping,
    load_mappings,
    remove_mapping,
    suggest_candidates,
    validate_mappings,
)
from .dependencies import PacmanDatabase
from .errors import BridgeError


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="apt-pacman-bridge compat")
    commands = parser.add_subparsers(dest="action", required=True)

    commands.add_parser("list", help="list new and legacy package mappings")

    show = commands.add_parser("show", help="show one Debian-to-pacman mapping")
    show.add_argument("debian")

    suggest = commands.add_parser("suggest", help="find possible Pacman package-name candidates")
    suggest.add_argument("debian")
    suggest.add_argument("--limit", type=int, default=8)

    add = commands.add_parser("add", help="add a reviewed package mapping")
    add.add_argument("debian")
    add.add_argument("pacman")
    add.add_argument("--evidence", required=True, help="why these packages are considered equivalent")
    add.add_argument("--source", default="manual", help="evidence source label")
    add.add_argument("--version-compatible", action="store_true",
                     help="allow Debian version constraints to be compared against Pacman versions")
    add.add_argument("--replace", action="store_true", help="replace an existing database or legacy mapping")

    remove = commands.add_parser("remove", help="remove a mapping from the new database")
    remove.add_argument("debian")

    commands.add_parser("validate", help="check every mapping against enabled Pacman sync databases")
    return parser


def _print_mapping(mapping: PackageMapping) -> None:
    version = "Debian-comparable" if mapping.version_compatible else "name-only"
    print(f"Debian: {mapping.debian}")
    print(f"Pacman: {mapping.pacman}")
    print(f"Version mode: {version}")
    print(f"Source: {mapping.source} ({mapping.origin})")
    if mapping.evidence:
        print(f"Evidence: {mapping.evidence}")


def main(argv: list[str]) -> int:
    args = _parser().parse_args(argv)

    if args.action == "list":
        mappings = list(load_mappings().values())
        if not mappings:
            print("No explicit package mappings. Unmapped names use identity matching.")
            return 0
        for mapping in sorted(mappings, key=lambda item: item.debian):
            mode = "version-compatible" if mapping.version_compatible else "name-only"
            print(f"{mapping.debian} -> {mapping.pacman} | {mode} | {mapping.origin}")
        return 0

    if args.action == "show":
        mapping = get_mapping(args.debian)
        if mapping is None:
            print(f"No explicit mapping for {args.debian}; identity matching is used.")
            return 1
        _print_mapping(mapping)
        return 0

    if args.action == "suggest":
        candidates = suggest_candidates(args.debian, limit=args.limit)
        if not candidates:
            print("No name candidates found in enabled Pacman sync databases.")
            return 1
        print(f"Name candidates for Debian package {args.debian} (not equivalence assertions):")
        for candidate in candidates:
            print(f"{candidate.pacman} | {candidate.match} | score {candidate.score:.3f}")
        print("Review package descriptions, contents, dependencies and upstream documentation before adding a mapping.")
        return 0

    if args.action == "add":
        database = PacmanDatabase(installed={}, owners={})
        version = database.sync_version(args.pacman)
        if version is None:
            raise BridgeError(
                f"Pacman package {args.pacman!r} was not found in enabled sync databases. "
                "Refresh them with `pacman -Sy` before adding this mapping."
            )
        mapping = add_mapping(
            args.debian,
            args.pacman,
            evidence=args.evidence,
            source=args.source,
            version_compatible=args.version_compatible,
            replace=args.replace,
        )
        print(f"Added: {mapping.debian} -> {mapping.pacman} (Pacman version {version})")
        print("Version constraints: " + ("enabled by explicit opt-in" if mapping.version_compatible else "disabled"))
        return 0

    if args.action == "remove":
        if not remove_mapping(args.debian):
            raise BridgeError(f"No mapping for {args.debian!r} exists in compatibility.toml.")
        print(f"Removed {args.debian} from the new compatibility database.")
        legacy = get_mapping(args.debian)
        if legacy is not None:
            print(f"A legacy mapping is still active: {legacy.pacman} ({legacy.origin}).")
        return 0

    if args.action == "validate":
        results = validate_mappings()
        if not results:
            print("No explicit mappings to validate.")
            return 0
        failures = 0
        for result in results:
            if result.available:
                print(f"OK   {result.mapping.debian} -> {result.mapping.pacman} ({result.version})")
            else:
                failures += 1
                print(f"FAIL {result.mapping.debian} -> {result.mapping.pacman}: {result.error}")
        print(f"Validated {len(results)} mapping(s): {len(results) - failures} available, {failures} unavailable.")
        return 1 if failures else 0

    raise BridgeError(f"Unsupported compatibility action: {args.action}")

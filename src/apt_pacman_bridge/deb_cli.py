# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
"""Local Debian package inspection/build/install commands."""
from __future__ import annotations

import argparse

from .deb import inspect_deb
from .package_builder import install_pacman_packages, inspect_summary
from .transactions import build_deb_transaction


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="apt-pacman-bridge deb")
    commands = parser.add_subparsers(dest="action", required=True)
    inspect = commands.add_parser("inspect", help="inspect metadata and installation-policy restrictions")
    inspect.add_argument("file")
    build = commands.add_parser("build", help="convert one or more safe .deb files and preflight them together")
    build.add_argument("files", nargs="+", help="one or more .deb archives")
    build.add_argument("--output-dir")
    install = commands.add_parser("install", help="convert and install one or more safe .deb files in one transaction")
    install.add_argument("files", nargs="+", help="one or more .deb archives")
    install.add_argument("--output-dir")
    install.add_argument("--yes", action="store_true", help="pass --noconfirm to pacman")
    return parser


def main(argv: list[str]) -> int:
    args = _parser().parse_args(argv)
    if args.action == "inspect":
        package = inspect_deb(args.file)
        print(inspect_summary(package))
        return 0
    plan = build_deb_transaction(args.files, getattr(args, "output_dir", None))
    if args.action == "build":
        for path in plan.package_paths:
            print(path)
        return 0
    return install_pacman_packages(
        plan.package_paths,
        assume_yes=args.yes,
        provenance=[artifact.provenance() for artifact in plan.artifacts],
    )

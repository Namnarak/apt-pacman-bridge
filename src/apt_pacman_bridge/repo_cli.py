# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
"""Command-line management for explicitly trusted APT repositories."""
from __future__ import annotations

import argparse
from pathlib import Path

from .errors import BridgeError
from .repository_install import install_from_repositories, install_many_from_repositories
from . import upgrade_cli
from .repository import (
    RepositoryConfig,
    get_repository,
    list_repositories,
    remove_repository,
    save_repository,
    search_packages,
    package_records,
    update_repository,
)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="apt-pacman-bridge repo")
    commands = parser.add_subparsers(dest="action", required=True)

    add = commands.add_parser("add", help="add a signed HTTPS APT repository")
    add.add_argument("--name", required=True)
    add.add_argument("--uri", required=True, help="Repository base URI (HTTPS only)")
    add.add_argument("--suite", required=True, help="APT suite, e.g. stable or bookworm")
    add.add_argument("--component", action="append", required=True, dest="components")
    add.add_argument("--keyring", required=True, help="Absolute path to the repository's public key file (.asc or .gpg)")
    add.add_argument("--fingerprint", required=True, help="Full trusted primary-key fingerprint")
    add.add_argument("--arch", action="append", dest="architectures", help="Debian architecture; defaults to native architecture")

    commands.add_parser("list", help="list configured repositories")
    remove = commands.add_parser("remove", help="remove a repository configuration")
    remove.add_argument("name")

    update = commands.add_parser("update", help="verify Release metadata and download Packages indexes")
    update.add_argument("name", nargs="?", help="repository name; omit to update all enabled repositories")

    search = commands.add_parser("search", help="search cached repository indexes")
    search.add_argument("query")
    search.add_argument("--repo", dest="repository")

    show = commands.add_parser("show", help="show package metadata from cached indexes")
    show.add_argument("package")
    show.add_argument("--repo", dest="repository")

    install = commands.add_parser("install", help="resolve recursive dependencies, verify DEBs and run one Pacman transaction")
    install.add_argument("package", nargs="+", help="one or more Debian root package names; APT dependencies are resolved recursively")
    install.add_argument("--repo", dest="repository")
    install.add_argument("--version", help="exact Debian version for a single root package")
    install.add_argument("--yes", action="store_true", help="pass --noconfirm to pacman")
    install.add_argument("--build-only", action="store_true", help="build a pacman package without installing it")
    install.add_argument("--output-dir", help="directory for the generated pacman package")

    upgrade = commands.add_parser(
        "upgrade", help="show a read-only upgrade plan for Bridge-managed Debian packages",
    )
    upgrade.add_argument("package", nargs="*", help="optional Debian package names")
    upgrade.add_argument("--repo", dest="repository")
    upgrade_mode = upgrade.add_mutually_exclusive_group(required=True)
    upgrade_mode.add_argument("--plan-only", action="store_true", help="show the plan without package changes")
    upgrade_mode.add_argument("--apply", action="store_true", help="apply one confirmed upgrade transaction")
    upgrade.add_argument("--yes", action="store_true", help="skip confirmation; requires --apply")
    return parser


def main(argv: list[str]) -> int:
    args = _parser().parse_args(argv)
    if args.action == "add":
        config = RepositoryConfig.from_mapping({
            "name": args.name,
            "uri": args.uri,
            "suite": args.suite,
            "components": args.components,
            "keyring": str(Path(args.keyring).expanduser()),
            "fingerprint": args.fingerprint,
            "architectures": args.architectures or None,
            "enabled": True,
        })
        path = save_repository(config)
        print(f"Added repository {config.name}: {path}")
        print("Trust is limited to the pinned signing-key fingerprint in this config.")
        return 0

    if args.action == "list":
        repositories = list_repositories()
        if not repositories:
            print("No APT repositories configured.")
            return 0
        for repo in repositories:
            status = "enabled" if repo.enabled else "disabled"
            print(f"{repo.name} [{status}] {repo.uri} {repo.suite} {' '.join(repo.components)}")
            print(f"  architectures: {', '.join(repo.architectures)} | key: {repo.fingerprint}")
        return 0

    if args.action == "remove":
        remove_repository(args.name)
        print(f"Removed repository config: {args.name}")
        print("Cached indexes were retained; remove them manually only if desired.")
        return 0

    if args.action == "update":
        repositories = [get_repository(args.name)] if args.name else list_repositories()
        if not repositories:
            raise BridgeError("No APT repositories configured. Add one with `repo add` first.")
        total = 0
        for repo in repositories:
            if not repo.enabled:
                print(f"Skip disabled repository: {repo.name}")
                continue
            count = update_repository(repo)
            total += count
            print(f"Updated {repo.name}: {count} Packages index(es), Release signature verified.")
        print(f"Updated total: {total} Packages index(es).")
        return 0

    if args.action == "upgrade":
        upgrade_args = ["--apply" if args.apply else "--plan-only"]
        if args.repository:
            upgrade_args += ["--repo", args.repository]
        if args.yes:
            upgrade_args.append("--yes")
        upgrade_args += args.package
        return upgrade_cli.main(upgrade_args)

    if args.action == "install":
        if len(args.package) > 1:
            if args.version:
                raise BridgeError("--version is supported only when installing one package; run separate single-package commands for exact versions.")
            result = install_many_from_repositories(
                args.package,
                repository_name=args.repository,
                assume_yes=args.yes,
                build_only=args.build_only,
                output_dir=args.output_dir,
            )
        else:
            result = install_from_repositories(
                args.package[0],
                repository_name=args.repository,
                version=args.version,
                assume_yes=args.yes,
                build_only=args.build_only,
                output_dir=args.output_dir,
            )
        if result is None:
            raise BridgeError("One or more packages were not found in enabled, updated repositories; no transaction was started.")
        return result

    if args.action in ("search", "show"):
        repositories = [get_repository(args.repository)] if args.repository else list_repositories()
        if args.action == "search":
            matches = search_packages(args.query, repositories)
        else:
            matches = [
                (repo.name, record)
                for repo in repositories
                for record in package_records(repo)
                if record.get("Package") == args.package
            ]
        if not matches:
            print("No matching packages found in cached, verified indexes.")
            return 1
        for repo_name, record in matches:
            print(f"{record.get('Package', '?')} | {record.get('Version', '?')} | {repo_name} | {record.get('Architecture', '?')}")
            description = record.get("Description", "").splitlines()[0]
            if description:
                print(f"  {description}")
        return 0

    raise BridgeError(f"Unsupported repository action: {args.action}")

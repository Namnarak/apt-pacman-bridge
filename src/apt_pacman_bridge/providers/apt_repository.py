# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
"""Provider for packages from explicitly configured, signature-verified APT sources."""
from __future__ import annotations

import re

from ..errors import BridgeError
from ..repository import package_records, list_repositories
from ..dependencies import deb_version_compare
from ..repository_install import install_from_repositories, install_many_from_repositories

name = "generic-apt-repositories"
_PACKAGE_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]{0,127}(?:=[A-Za-z0-9.+:~_-]+)?$")
_SUPPORTED_FLAGS = {"-y", "--yes", "--assume-yes"}


def _package_targets(args: list[str]) -> tuple[list[tuple[str, str | None]], bool] | None:
    if any(item.startswith("-") and item not in _SUPPORTED_FLAGS for item in args):
        return None
    raw_targets = [item for item in args if not item.startswith("-")]
    if not raw_targets or not all(_PACKAGE_RE.fullmatch(item) for item in raw_targets):
        return None
    targets: list[tuple[str, str | None]] = []
    for raw in raw_targets:
        if "=" in raw:
            package, version = raw.split("=", 1)
        else:
            package, version = raw, None
        targets.append((package, version))
    if len(targets) > 1 and any(version for _package, version in targets):
        return None
    return targets, any(item in _SUPPORTED_FLAGS for item in args)


def handle(command: str, args: list[str]) -> int | None:
    """Handle supported package operations from configured, updated repositories."""
    if command not in {"install", "reinstall", "search", "show", "policy"}:
        return None
    parsed = _package_targets(args)
    if parsed is None:
        return None
    targets, assume_yes = parsed
    if command in {"install", "reinstall"}:
        try:
            if len(targets) > 1:
                return install_many_from_repositories(
                    [package for package, _version in targets], assume_yes=assume_yes,
                )
            package, version = targets[0]
            return install_from_repositories(package, version=version, assume_yes=assume_yes)
        except BridgeError:
            raise
    if len(targets) > 1:
        return None
    package, version = targets[0]
    matches = []
    for repo in list_repositories():
        if not repo.enabled:
            continue
        try:
            matches.extend((repo.name, record) for record in package_records(repo)
                           if record.get("Package") == package and
                           (version is None or record.get("Version") == version))
        except BridgeError:
            continue
    if not matches:
        return None
    if command == "search":
        for repo_name, record in matches:
            print(f"{record.get('Package', '?')} | {record.get('Version', '?')} | {repo_name} | {record.get('Architecture', '?')}")
            description = record.get("Description", "").splitlines()[0]
            if description:
                print("  " + description)
        return 0
    repo_name, record = matches[0]
    for candidate_repo, candidate_record in matches[1:]:
        if deb_version_compare(candidate_record.get("Version", "0"), record.get("Version", "0")) > 0:
            repo_name, record = candidate_repo, candidate_record
    print(f"{package} | {record.get('Version', '?')} | {repo_name} | {record.get('Architecture', '?')}")
    print("APT source metadata verified; package installation is handled by Pacman.")
    return 0

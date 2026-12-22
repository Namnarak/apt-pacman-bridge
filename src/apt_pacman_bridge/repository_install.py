# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
"""Install script-free Debian packages from already verified APT indexes."""
from __future__ import annotations

import re
from pathlib import Path

from .apt import repository_url
from .deb import inspect_deb
from .dependencies import PacmanDatabase, deb_version_compare
from .closure import resolve_repository_closure
from .errors import BridgeError
from .package_builder import install_pacman_packages
from .transactions import build_deb_transaction
from .repository import (
    RepositoryConfig,
    _check_digest,
    cache_root,
    fetch_https,
    get_repository,
    list_repositories,
    package_records,
    native_architecture,
)

_PACKAGE_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]{0,127}$")


def _find_candidate(package_name: str, repository_name: str | None = None,
                    version: str | None = None) -> tuple[RepositoryConfig, dict[str, str]] | None:
    if not _PACKAGE_RE.fullmatch(package_name):
        raise BridgeError("Invalid Debian package name.")
    repositories = [get_repository(repository_name)] if repository_name else list_repositories()
    native = native_architecture()
    matches: list[tuple[RepositoryConfig, dict[str, str]]] = []
    errors: list[str] = []
    for repo in repositories:
        if not repo.enabled:
            continue
        try:
            records = package_records(repo)
        except BridgeError as exc:
            if repository_name:
                raise
            errors.append(f"{repo.name}: {exc}")
            continue
        for record in records:
            if (record.get("Package") == package_name
                    and record.get("Architecture") in (native, "all")
                    and (version is None or record.get("Version") == version)):
                matches.append((repo, record))
    if not matches:
        if repository_name and errors:
            raise BridgeError("Repository index unavailable: " + "; ".join(errors))
        return None
    best = matches[0]
    for candidate in matches[1:]:
        if deb_version_compare(candidate[1].get("Version", "0"), best[1].get("Version", "0")) > 0:
            best = candidate
    return best


def _download_candidate_package(package_name: str, repo: RepositoryConfig,
                                record: dict[str, str]) -> tuple[Path, object]:
    digest = record.get("SHA256", "").lower()
    try:
        size = int(record.get("Size", "0"))
    except ValueError as exc:
        raise BridgeError("Invalid package size in signed Packages index.") from exc
    if not re.fullmatch(r"[0-9a-f]{64}", digest) or size <= 0 or size > 2 * 1024 * 1024 * 1024:
        raise BridgeError("Package index SHA-256 or size is missing/invalid.")
    url = repository_url(repo.uri.rstrip("/") + "/", record.get("Filename", ""))
    archive = cache_root() / repo.name / "archives" / f"{package_name}_{digest[:24]}.deb"
    if archive.is_file():
        try:
            _check_digest(archive, digest, size)
        except (BridgeError, OSError):
            archive.unlink(missing_ok=True)
    if not archive.is_file():
        fetch_https(url, archive, max_bytes=min(size + 1024, 2 * 1024 * 1024 * 1024))
    _check_digest(archive, digest, size)
    package = inspect_deb(archive)
    if (package.name != package_name or package.version != record.get("Version")
            or package.architecture != record.get("Architecture")):
        raise BridgeError("Downloaded DEB control metadata does not match its signed Packages index entry.")
    control = getattr(package, "control", None)
    if isinstance(control, dict):
        for field in ("Pre-Depends", "Depends", "Conflicts", "Breaks", "Provides", "Replaces"):
            index_value = " ".join(record.get(field, "").split())
            deb_value = " ".join(control.get(field, "").split())
            if index_value != deb_value:
                raise BridgeError(
                    f"Downloaded DEB {field} metadata does not match its signed Packages index entry."
                )
    package.installable_by_policy()
    return archive, package


def _install_dependency_closure(package_names: list[str] | tuple[str, ...], *,
                                repository_name: str | None = None,
                                versions: dict[str, str] | None = None,
                                assume_yes: bool = False,
                                build_only: bool = False,
                                output_dir: str | Path | None = None) -> int | None:
    if not package_names:
        raise BridgeError("At least one package name is required.")
    if len(package_names) > 64:
        raise BridgeError("A dependency closure is limited to 64 root packages.")
    if len(set(package_names)) != len(package_names):
        raise BridgeError("A package transaction contains duplicate root package names.")
    if not all(_PACKAGE_RE.fullmatch(name) for name in package_names):
        raise BridgeError("One or more Debian package names are invalid.")
    database = PacmanDatabase()
    closure = resolve_repository_closure(
        package_names,
        repository_name=repository_name,
        versions=versions,
        database=database,
    )
    if closure is None:
        return None

    print(
        f"Resolved dependency closure: {len(closure.packages)} package(s), "
        f"{closure.total_download_bytes} bytes, repositories: {', '.join(closure.repositories)}"
    )
    for owner, targets in closure.edges:
        if targets:
            print(f"  {owner} -> {', '.join(targets)}")

    archives: list[Path] = []
    source_metadata: dict[str, dict] = {}
    for candidate in closure.packages:
        archive, package = _download_candidate_package(
            candidate.name, candidate.repository, candidate.record,
        )
        archives.append(archive)
        source_metadata[package.name] = {
            "source_type": "apt-repository",
            "repository": candidate.repository.name,
            "repository_uri": candidate.repository.uri,
        }
        print(f"Selected {package.name} {package.version} from {candidate.repository.name}")

    destination = (
        Path(output_dir).expanduser()
        if output_dir
        else cache_root() / "transactions" / "build"
    )
    plan = build_deb_transaction(
        archives,
        destination,
        database=database,
        source_metadata=source_metadata,
    )
    if build_only:
        print("Build-only mode; no packages were installed.")
        for path in plan.package_paths:
            print(path)
        return 0
    return install_pacman_packages(
        plan.package_paths,
        assume_yes=assume_yes,
        provenance=[artifact.provenance() for artifact in plan.artifacts],
    )


def install_from_repositories(package_name: str, *, repository_name: str | None = None,
                              version: str | None = None, assume_yes: bool = False,
                              build_only: bool = False, output_dir: str | Path | None = None) -> int | None:
    versions = {package_name: version} if version else None
    return _install_dependency_closure(
        [package_name],
        repository_name=repository_name,
        versions=versions,
        assume_yes=assume_yes,
        build_only=build_only,
        output_dir=output_dir,
    )


def install_many_from_repositories(package_names: list[str] | tuple[str, ...], *,
                                   repository_name: str | None = None,
                                   assume_yes: bool = False, build_only: bool = False,
                                   output_dir: str | Path | None = None) -> int | None:
    """Resolve and install all explicit roots plus their recursive APT dependencies."""
    if not package_names:
        raise BridgeError("At least one package name is required.")
    return _install_dependency_closure(
        package_names,
        repository_name=repository_name,
        assume_yes=assume_yes,
        build_only=build_only,
        output_dir=output_dir,
    )

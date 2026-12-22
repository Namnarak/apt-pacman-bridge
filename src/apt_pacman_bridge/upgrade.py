# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
"""Plan and execute confirmed upgrades for bridge-managed Debian package identities."""
from __future__ import annotations

import os
import re
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable

from .closure import DependencyClosure, DependencyClosureResolver, RepositoryPackage
from .dependencies import PacmanDatabase, deb_version_compare
from .errors import BridgeError
from .lifecycle import _query_archive_identity, archive_maintenance_lock, load_managed_packages
from .recovery import capture_upgrade_rollback_snapshot
from .preferences import AptPreferences, load_preferences
from .repository import RepositoryConfig, cache_root, get_repository, list_repositories
from .repository_install import _download_candidate_package
from .transactions import build_deb_transaction
from .package_builder import (
    _makepkg_version,
    install_pacman_packages,
    preflight_pacman_transaction,
)

_DEBIAN_PACKAGE_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]{0,127}$")
_TRACKED_SOURCES = {"apt-repository", "local-deb"}


@dataclass(frozen=True)
class UpgradeItem:
    debian_name: str
    pacman_name: str
    installed_debian_version: str | None
    installed_pacman_version: str | None
    candidate: RepositoryPackage | None
    status: str
    reason: str = ""
    priority: int | None = None

    @property
    def candidate_version(self) -> str | None:
        return self.candidate.version if self.candidate else None

    @property
    def repository_name(self) -> str | None:
        return self.candidate.repository.name if self.candidate else None


@dataclass(frozen=True)
class UpgradePlan:
    items: tuple[UpgradeItem, ...]
    closure: DependencyClosure | None
    blockers: tuple[str, ...]
    repositories: tuple[str, ...]

    @property
    def upgrades(self) -> tuple[UpgradeItem, ...]:
        return tuple(item for item in self.items if item.status == "upgrade")

    @property
    def held(self) -> tuple[UpgradeItem, ...]:
        return tuple(item for item in self.items if item.status == "held")

    @property
    def downgrades(self) -> tuple[UpgradeItem, ...]:
        return tuple(item for item in self.items if item.status == "downgrade-blocked")

    @property
    def dependencies(self) -> tuple[RepositoryPackage, ...]:
        if self.closure is None:
            return ()
        roots = {item.debian_name for item in self.upgrades}
        return tuple(package for package in self.closure.packages if package.name not in roots)

    @property
    def can_proceed(self) -> bool:
        return bool(self.upgrades) and not self.blockers and not self.downgrades


class AptUpgradePlanner:
    """Plan newer candidates for Bridge-managed Debian package identities only."""

    def __init__(self, *, repositories: Iterable[RepositoryConfig] | None = None,
                 database: PacmanDatabase | None = None,
                 managed_packages: dict[str, dict] | None = None,
                 preferences: AptPreferences | None = None,
                 repository_name: str | None = None):
        if repositories is not None:
            configured = list(repositories)
        elif repository_name:
            configured = [get_repository(repository_name)]
        else:
            configured = list(list_repositories())
        if repository_name:
            selected = next((repo for repo in configured if repo.name == repository_name), None)
            if selected is None:
                raise BridgeError(f"Unknown repository: {repository_name}")
            if not selected.enabled:
                raise BridgeError(f"Repository {repository_name!r} is disabled.")
            configured = [selected]
        self.repositories = [repo for repo in configured if repo.enabled]
        if not self.repositories:
            raise BridgeError("No enabled, verified APT repositories are configured.")
        self.database = database or PacmanDatabase()
        self.managed = managed_packages if managed_packages is not None else load_managed_packages()
        self.preferences = preferences if preferences is not None else load_preferences()

    def _resolver(self, replacing_packages: set[str] | None = None,
                  blocked_packages: set[str] | None = None) -> DependencyClosureResolver:
        return DependencyClosureResolver(
            self.repositories,
            database=self.database,
            preferences=self.preferences,
            replacing_packages=replacing_packages,
            blocked_packages=blocked_packages,
        )

    def plan(self, package_names: Iterable[str] | None = None) -> UpgradePlan:
        requested = None
        if package_names is not None:
            if isinstance(package_names, str):
                raise BridgeError("Upgrade package filters must be a sequence of Debian package names, not one string.")
            raw_requested = list(package_names)
            if (not raw_requested
                    or any(not isinstance(name, str) or not _DEBIAN_PACKAGE_RE.fullmatch(name)
                           for name in raw_requested)):
                raise BridgeError("Upgrade package filters must contain valid Debian package names.")
            if len(raw_requested) != len(set(raw_requested)):
                raise BridgeError("Upgrade package filters must not contain duplicate Debian package names.")
            requested = set(raw_requested)

        # Build the signed-index catalog once. It performs no network access and
        # reads only previously refreshed, signature-verified repository indexes.
        resolver = self._resolver()
        current = self.database.installed
        all_items: list[UpgradeItem] = []
        identity_owners: dict[str, set[str]] = {}
        for owner_name, owner_entry in self.managed.items():
            if not isinstance(owner_entry, dict) or owner_entry.get("source_type") not in _TRACKED_SOURCES:
                continue
            identity = owner_entry.get("debian_name")
            if isinstance(identity, str) and _DEBIAN_PACKAGE_RE.fullmatch(identity):
                identity_owners.setdefault(identity, set()).add(owner_name)
        ambiguous_identities = {
            identity for identity, owners in identity_owners.items() if len(owners) > 1
        }

        for pacman_name, entry in sorted(self.managed.items()):
            if not isinstance(entry, dict):
                continue
            debian_name = entry.get("debian_name")
            source_type = entry.get("source_type")
            if source_type not in _TRACKED_SOURCES or not isinstance(debian_name, str):
                continue
            if not _DEBIAN_PACKAGE_RE.fullmatch(debian_name):
                continue
            if debian_name in ambiguous_identities:
                other_owners = sorted(identity_owners[debian_name] - {pacman_name})
                all_items.append(UpgradeItem(
                    debian_name=debian_name,
                    pacman_name=pacman_name,
                    installed_debian_version=entry.get("debian_version"),
                    installed_pacman_version=current.get(pacman_name),
                    candidate=None,
                    status="identity-conflict",
                    reason=("Debian package identity is tracked by multiple Pacman packages: "
                            + ", ".join(other_owners) + "."),
                ))
                continue

            installed_pacman = current.get(pacman_name)
            expected_pacman = entry.get("installed_version")
            installed_debian = entry.get("debian_version")
            candidates = resolver._candidate_order(resolver._catalog.get(debian_name, []))
            candidate = None
            candidate_error = ""
            for option in candidates:
                try:
                    resolver._validate_candidate(option)
                except BridgeError as exc:
                    candidate_error = str(exc)
                    continue
                candidate = option
                break
            priority = (
                self.preferences.priority_for(
                    candidate.name, candidate.repository.name,
                    candidate.repository.suite, candidate.version,
                ) if candidate else None
            )

            if installed_pacman is None:
                status, reason = "absent", "Pacman no longer reports this bridge-managed package as installed."
            elif not isinstance(expected_pacman, str) or installed_pacman != expected_pacman:
                status, reason = (
                    "drifted",
                    f"Installed Pacman version {installed_pacman} differs from the lifecycle-tracked version {expected_pacman!r}.",
                )
            elif not isinstance(installed_debian, str) or not installed_debian:
                status, reason = "unknown-version", "Lifecycle metadata has no original Debian version; comparison is unsafe."
            elif debian_name in self.preferences.held_packages:
                status, reason = "held", "Package is listed in preferences.toml held_packages."
            elif candidate is None:
                if candidate_error:
                    status, reason = "invalid-candidate", candidate_error
                elif resolver._catalog.get(debian_name):
                    status, reason = "pinned", "All matching APT candidates are excluded by pin priorities."
                else:
                    status, reason = "unavailable", "No candidate exists in the selected, refreshed APT indexes."
            else:
                comparison = deb_version_compare(candidate.version, installed_debian)
                if comparison > 0:
                    status, reason = "upgrade", "A newer candidate satisfies the configured pin policy."
                elif comparison == 0:
                    status, reason = "current", "Installed Debian version already matches the selected candidate."
                else:
                    status, reason = (
                        "downgrade-blocked",
                        "Pin policy selects an older Debian version; automatic downgrades are not allowed by this planner.",
                    )

            all_items.append(UpgradeItem(
                debian_name=debian_name,
                pacman_name=pacman_name,
                installed_debian_version=installed_debian if isinstance(installed_debian, str) else None,
                installed_pacman_version=installed_pacman,
                candidate=candidate,
                status=status,
                reason=reason,
                priority=priority,
            ))

        if requested is not None:
            found = {item.debian_name for item in all_items}
            missing = requested - found
            if missing:
                raise BridgeError(
                    "No bridge-managed Debian identity found for: " + ", ".join(sorted(missing))
                )
            items = [item for item in all_items if item.debian_name in requested]
        else:
            items = all_items

        upgrade_items = [item for item in items if item.status == "upgrade"]
        blockers: list[str] = []
        closure = None
        if upgrade_items:
            roots = [item.debian_name for item in upgrade_items]
            replacing = {item.pacman_name for item in upgrade_items}
            # A duplicate Debian name is blocked above; never pass ambiguous roots.
            if len(roots) != len(set(roots)):
                blockers.append("More than one managed Pacman package maps to the same Debian package identity.")
            else:
                try:
                    # Reuse the already loaded signed-index catalog. Only the
                    # conflict view changes: installed packages in this root set
                    # are replaced by their staged candidates during resolution.
                    resolver.replacing_packages = replacing
                    protected_items = [
                        item for item in all_items
                        if item.status in {"drifted", "unknown-version", "identity-conflict", "downgrade-blocked"}
                    ]
                    resolver.blocked_packages = set(self.preferences.held_packages) | {
                        item.debian_name for item in protected_items
                    }
                    # A drifted/unknown managed package must not satisfy a
                    # dependency merely because its current Pacman version
                    # happens to compare greater than the requested Debian one.
                    blocked_pacman_names = {item.pacman_name for item in protected_items}
                    if blocked_pacman_names:
                        resolver.database = PacmanDatabase(
                            installed={
                                name: version for name, version in self.database.installed.items()
                                if name not in blocked_pacman_names
                            },
                            sync_candidates=self.database.sync_candidates,
                            owners=self.database.owners,
                        )
                    closure = resolver.resolve(roots)
                except BridgeError as exc:
                    blockers.append(str(exc))
                if closure is None and not blockers:
                    blockers.append("The complete upgrade dependency closure could not be resolved from verified APT indexes.")

        repositories = tuple(sorted({
            item.candidate.repository.name for item in items if item.candidate is not None
        }))
        return UpgradePlan(tuple(items), closure, tuple(blockers), repositories)


def plan_upgrades(package_names: Iterable[str] | None = None, *,
                  repository_name: str | None = None,
                  database: PacmanDatabase | None = None,
                  managed_packages: dict[str, dict] | None = None,
                  preferences: AptPreferences | None = None) -> UpgradePlan:
    return AptUpgradePlanner(
        database=database,
        managed_packages=managed_packages,
        preferences=preferences,
        repository_name=repository_name,
    ).plan(package_names)


class AptUpgradeExecutor:
    """Prepare, confirm and execute one atomic Pacman transaction for an upgrade plan."""

    def __init__(self, *, repositories: Iterable[RepositoryConfig] | None = None,
                 database: PacmanDatabase | None = None,
                 managed_packages: dict[str, dict] | None = None,
                 preferences: AptPreferences | None = None,
                 repository_name: str | None = None):
        self.database = database if database is not None else PacmanDatabase()
        self.managed = managed_packages if managed_packages is not None else load_managed_packages()
        self.preferences = preferences if preferences is not None else load_preferences()
        self.planner = AptUpgradePlanner(
            repositories=repositories,
            database=self.database,
            managed_packages=self.managed,
            preferences=self.preferences,
            repository_name=repository_name,
        )

    def plan(self, package_names: Iterable[str] | None = None) -> UpgradePlan:
        return self.planner.plan(package_names)

    @staticmethod
    def _build_root() -> Path:
        root = cache_root()
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        if root.is_symlink() or not root.is_dir():
            raise BridgeError(f"Refusing unsafe APT repository cache directory: {root}")
        transactions = root / "transactions"
        transactions.mkdir(mode=0o700, exist_ok=True)
        if transactions.is_symlink() or not transactions.is_dir():
            raise BridgeError(f"Refusing unsafe transaction cache directory: {transactions}")
        os.chmod(transactions, 0o700)
        return transactions

    def _validate_plan(self, plan: UpgradePlan) -> tuple[RepositoryPackage, ...]:
        if not plan.upgrades:
            raise BridgeError("No eligible Bridge-managed package upgrades were selected.")
        if plan.blockers:
            raise BridgeError("Upgrade plan has dependency blockers: " + "; ".join(plan.blockers))
        if plan.downgrades:
            names = ", ".join(item.debian_name for item in plan.downgrades)
            raise BridgeError("Upgrade plan contains downgrade candidates and cannot be applied: " + names)
        if plan.closure is None or not plan.can_proceed:
            raise BridgeError("Upgrade plan is incomplete or unsafe; rerun `upgrade --plan-only` for details.")
        packages = plan.closure.packages
        if not packages or len(packages) > 64:
            raise BridgeError("Upgrade closure is empty or exceeds the 64-package transaction limit.")
        package_names = [candidate.name for candidate in packages]
        if len(package_names) != len(set(package_names)):
            raise BridgeError("Upgrade closure contains duplicate Debian package names.")

        by_name = {candidate.name: candidate for candidate in packages}
        for item in plan.upgrades:
            candidate = item.candidate
            selected = by_name.get(item.debian_name)
            if candidate is None or selected is None:
                raise BridgeError(f"Upgrade closure omitted selected root package {item.debian_name}.")
            if (selected.version != candidate.version
                    or selected.repository.name != candidate.repository.name
                    or selected.digest != candidate.digest):
                raise BridgeError(f"Upgrade closure changed candidate identity for {item.debian_name}; refusing stale plan.")
            # The DEB converter keeps the Debian package name as Pacman pkgname.
            # A different tracked Pacman name would leave the old package installed.
            if item.pacman_name != item.debian_name:
                raise BridgeError(
                    f"Cannot safely replace {item.debian_name}: Lifecycle tracks Pacman package "
                    f"{item.pacman_name}, but converted DEBs keep the Debian package name."
                )

        tracked_by_debian: dict[str, set[str]] = {}
        for pacman_name, entry in self.managed.items():
            if (isinstance(entry, dict)
                    and entry.get("source_type") in _TRACKED_SOURCES
                    and isinstance(entry.get("debian_name"), str)):
                tracked_by_debian.setdefault(entry["debian_name"], set()).add(pacman_name)

        # Never let an APT dependency silently overwrite a native/untracked
        # Pacman package just because both ecosystems use the same pkgname.
        for candidate in packages:
            owners = tracked_by_debian.get(candidate.name, set())
            if owners and owners != {candidate.name}:
                raise BridgeError(
                    f"Cannot safely stage {candidate.name}: it is tracked under Pacman name(s) "
                    + ", ".join(sorted(owners)) + "."
                )
            installed_version = self.database.installed.get(candidate.name)
            if installed_version is None:
                continue
            entry = self.managed.get(candidate.name)
            if (not isinstance(entry, dict)
                    or entry.get("source_type") not in _TRACKED_SOURCES
                    or entry.get("debian_name") != candidate.name):
                raise BridgeError(
                    f"Cannot safely replace installed Pacman package {candidate.name}: "
                    "it is not tracked as the same Bridge-managed Debian identity."
                )
            if entry.get("installed_version") != installed_version:
                raise BridgeError(
                    f"Cannot safely replace {candidate.name}: its installed Pacman version has drifted "
                    "from Lifecycle ownership metadata."
                )
            installed_debian_version = entry.get("debian_version")
            if not isinstance(installed_debian_version, str) or not installed_debian_version:
                raise BridgeError(
                    f"Cannot safely replace {candidate.name}: Lifecycle has no trusted Debian version baseline."
                )
            if deb_version_compare(candidate.version, installed_debian_version) < 0:
                raise BridgeError(
                    f"Cannot safely stage {candidate.name} {candidate.version}: it would downgrade "
                    f"the tracked Debian version {installed_debian_version}."
                )
        return packages

    def _recheck_live_state(self, plan: UpgradePlan, package_names: set[str]) -> None:
        fresh_database = PacmanDatabase()
        if fresh_database.installed != self.database.installed:
            raise BridgeError(
                "The installed Pacman package database changed while the upgrade was being prepared; "
                "no transaction was started. Rerun the planner."
            )
        fresh_managed = load_managed_packages()
        staged_names = {candidate.name for candidate in plan.closure.packages}
        def staged_owners(entries: dict[str, dict]) -> dict[str, dict]:
            return {
                pacman_name: entry
                for pacman_name, entry in entries.items()
                if isinstance(entry, dict)
                and entry.get("source_type") in _TRACKED_SOURCES
                and entry.get("debian_name") in staged_names
            }
        if staged_owners(fresh_managed) != staged_owners(self.managed):
            raise BridgeError(
                "Lifecycle ownership for one or more staged packages changed during preparation; "
                "refusing stale upgrade."
            )
        for item in plan.upgrades:
            current = fresh_database.installed.get(item.pacman_name)
            if current != item.installed_pacman_version:
                raise BridgeError(
                    f"Installed version for {item.pacman_name} changed during preparation; refusing stale upgrade."
                )
        if package_names != staged_names:
            raise BridgeError("Prepared artifact set no longer matches the resolved upgrade closure.")

    def apply(self, plan: UpgradePlan, *, assume_yes: bool = False,
              confirm: Callable[[str], bool] | None = None) -> int:
        """Download, verify, build, preflight and install only after explicit consent."""
        if os.geteuid() == 0:
            raise BridgeError("Run the upgrade executor as your normal user; privilege escalation is handled by Pacman.")
        candidates = self._validate_plan(plan)

        archives: list[Path] = []
        source_metadata: dict[str, dict] = {}
        for candidate in candidates:
            archive, package = _download_candidate_package(
                candidate.name, candidate.repository, candidate.record,
            )
            if (package.name != candidate.name or package.version != candidate.version
                    or package.architecture != candidate.architecture):
                raise BridgeError(f"Downloaded DEB identity changed for {candidate.name}; refusing transaction.")
            archives.append(archive)
            source_metadata[package.name] = {
                "source_type": "apt-repository",
                "repository": candidate.repository.name,
                "repository_uri": candidate.repository.uri,
            }
            print(f"Verified APT archive: {package.name} {package.version} ({candidate.repository.name})")

        replacement_names = {candidate.name for candidate in candidates}
        build_database = PacmanDatabase(
            installed={
                name: version for name, version in self.database.installed.items()
                if name not in replacement_names
            },
            sync_candidates=self.database.sync_candidates,
            owners=self.database.owners,
        )

        with tempfile.TemporaryDirectory(
            prefix="upgrade-", dir=self._build_root(),
        ) as build_directory:
            transaction = build_deb_transaction(
                archives,
                Path(build_directory),
                database=build_database,
                source_metadata=source_metadata,
            )
            if len(transaction.artifacts) != len(candidates):
                raise BridgeError("Built artifact count does not match the resolved upgrade closure.")
            candidate_order = [candidate.name for candidate in candidates]
            artifact_order = [artifact.debian_name for artifact in transaction.artifacts]
            if artifact_order != candidate_order:
                raise BridgeError("Built artifact order/identity does not match the resolved APT closure.")

            staged_names: set[str] = set()
            print("Pacman transaction diff:")
            for candidate, artifact in zip(candidates, transaction.artifacts, strict=True):
                if (artifact.debian_version != candidate.version
                        or artifact.repository != candidate.repository.name
                        or artifact.repository_uri != candidate.repository.uri
                        or artifact.debian_sha256 != candidate.digest):
                    raise BridgeError(
                        f"Built artifact provenance does not match the signed APT candidate for {candidate.name}."
                    )
                epoch, pkgver, pkgrel = _makepkg_version(candidate.version)
                expected_pacman_version = f"{epoch}:{pkgver}-{pkgrel}" if epoch else f"{pkgver}-{pkgrel}"
                pacman_name, pacman_version = _query_archive_identity(artifact.pacman_path)
                if pacman_name != artifact.debian_name:
                    raise BridgeError(
                        f"Converted artifact name {pacman_name} does not match Debian identity {artifact.debian_name}."
                    )
                if pacman_version != expected_pacman_version:
                    raise BridgeError(
                        f"Converted Pacman version for {pacman_name} does not match the Debian version mapping."
                    )
                if pacman_name in staged_names:
                    raise BridgeError(f"Duplicate Pacman package in upgrade transaction: {pacman_name}.")
                staged_names.add(pacman_name)
                previous = self.database.installed.get(pacman_name)
                action = "UPDATE" if previous is not None else "INSTALL"
                print(f"  {action} {pacman_name}: {previous or '(not installed)'} -> {pacman_version}")

            preflight_pacman_transaction(transaction.package_paths)
            print(f"Pacman preflight passed for one transaction containing {len(transaction.package_paths)} package(s).")

            # Hold the archive-maintenance lock continuously from snapshot
            # creation through consent and the Pacman transaction. Otherwise a
            # long confirmation wait plus a short GC grace period could remove a
            # just-imported legacy archive before its upgrade journal references it.
            with archive_maintenance_lock():
                rollback_snapshot = capture_upgrade_rollback_snapshot(
                    staged_names,
                    {name: self.database.installed.get(name) for name in staged_names},
                    self.managed,
                    archive_lock_held=True,
                )
                print(f"Rollback archive snapshot verified: {rollback_snapshot.snapshot_count} previous package(s).")
                print("No packages have been installed yet.")

                if assume_yes:
                    print("Explicit --yes supplied; interactive confirmation is skipped.")
                else:
                    confirmer = confirm or (lambda prompt: input(prompt).strip() == "UPGRADE")
                    try:
                        accepted = confirmer("Type UPGRADE to execute this Pacman transaction: ")
                    except (EOFError, KeyboardInterrupt):
                        accepted = False
                    if not accepted:
                        print("Upgrade cancelled. No Pacman transaction was executed.")
                        return 1

                self._recheck_live_state(plan, staged_names)
                # The installer receives the held-lock flag and records the
                # transaction before releasing archive maintenance to pruning.
                preflight_pacman_transaction(transaction.package_paths)
                return install_pacman_packages(
                    transaction.package_paths,
                    assume_yes=True,
                    provenance=[artifact.provenance() for artifact in transaction.artifacts],
                    transaction_action="upgrade",
                    expected_before={
                        name: self.database.installed.get(name) for name in staged_names
                    },
                    transaction_metadata=rollback_snapshot.metadata,
                    archive_lock_held=True,
                )


def execute_upgrade(package_names: Iterable[str] | None = None, *,
                    repository_name: str | None = None,
                    assume_yes: bool = False,
                    confirm: Callable[[str], bool] | None = None) -> int:
    executor = AptUpgradeExecutor(repository_name=repository_name)
    plan = executor.plan(package_names)
    return executor.apply(plan, assume_yes=assume_yes, confirm=confirm)

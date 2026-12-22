# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
"""Resolve recursive Debian dependency closures from authenticated APT indexes."""
from __future__ import annotations

import re
from dataclasses import dataclass
from functools import cmp_to_key
from typing import Iterable

from .dependencies import (
    DependencyAtom,
    PacmanDatabase,
    _satisfies,
    load_package_map,
    load_version_compatible,
    parse_relations,
    deb_version_compare,
    check_package_conflicts,
)
from .apt import repository_url
from .errors import BridgeError
from .preferences import AptPreferences, load_preferences
from .repository import (
    RepositoryConfig,
    get_repository,
    list_repositories,
    native_architecture,
    package_records,
)

_MAX_CLOSURE_PACKAGES = 64
_MAX_CLOSURE_DEPTH = 64
_MAX_CLOSURE_DOWNLOAD_BYTES = 8 * 1024 * 1024 * 1024
_MAX_CLOSURE_SEARCH_STEPS = 4096
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_PACKAGE_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]{0,127}$")


@dataclass(frozen=True)
class RepositoryPackage:
    repository: RepositoryConfig
    record: dict[str, str]

    @property
    def name(self) -> str:
        return self.record["Package"]

    @property
    def version(self) -> str:
        return self.record["Version"]

    @property
    def architecture(self) -> str:
        return self.record["Architecture"]

    @property
    def filename(self) -> str:
        return self.record["Filename"]

    @property
    def digest(self) -> str:
        return self.record["SHA256"].lower()

    @property
    def size(self) -> int:
        return int(self.record["Size"])


@dataclass(frozen=True)
class DependencyClosure:
    roots: tuple[str, ...]
    packages: tuple[RepositoryPackage, ...]
    edges: tuple[tuple[str, tuple[str, ...]], ...]
    repositories: tuple[str, ...]

    @property
    def total_download_bytes(self) -> int:
        return sum(package.size for package in self.packages)

    def packages_for(self, name: str) -> tuple[RepositoryPackage, ...]:
        return tuple(package for package in self.packages if package.name == name)


@dataclass
class _State:
    selected: dict[str, RepositoryPackage]
    expanded: set[str]
    edges: dict[str, set[str]]
    root_choices: dict[str, str]

    def clone(self) -> "_State":
        return _State(
            selected=dict(self.selected),
            expanded=set(self.expanded),
            edges={name: set(values) for name, values in self.edges.items()},
            root_choices=dict(self.root_choices),
        )


class DependencyClosureResolver:
    """Backtracking resolver that prefers installed/sync providers before APT archives."""

    def __init__(self, repositories: Iterable[RepositoryConfig] | None = None,
                 database: PacmanDatabase | None = None,
                 package_map: dict[str, str] | None = None,
                 version_compatible: set[str] | None = None,
                 preferences: AptPreferences | None = None,
                 replacing_packages: set[str] | None = None,
                 blocked_packages: set[str] | None = None):
        configured = list(repositories if repositories is not None else list_repositories())
        self.repositories = [repo for repo in configured if repo.enabled]
        if not self.repositories:
            raise BridgeError("No enabled, verified APT repositories are configured.")
        self.database = database or PacmanDatabase()
        self.package_map = package_map if package_map is not None else load_package_map()
        self.version_compatible = (
            version_compatible if version_compatible is not None else load_version_compatible()
        )
        self.preferences = preferences if preferences is not None else load_preferences()
        self.replacing_packages = set(replacing_packages or ())
        self.blocked_packages = set(blocked_packages or ())
        self.architecture = native_architecture()
        self._catalog: dict[str, list[RepositoryPackage]] = {}
        self._virtual_catalog: dict[str, list[tuple[RepositoryPackage, str | None]]] = {}
        self._repository_order = {repo.name: index for index, repo in enumerate(self.repositories)}
        self._load_catalog()
        self._failures: list[str] = []
        self._search_steps = 0

    def _load_catalog(self) -> None:
        errors: list[str] = []
        for repository in self.repositories:
            if self.architecture not in repository.architectures:
                continue
            try:
                records = package_records(repository)
            except BridgeError as exc:
                errors.append(f"{repository.name}: {exc}")
                continue
            for record in records:
                name = record.get("Package", "")
                architecture = record.get("Architecture", "")
                version = record.get("Version", "")
                if (not isinstance(name, str) or not _PACKAGE_RE.fullmatch(name)
                        or not isinstance(version, str) or not version
                        or architecture not in (self.architecture, "all")):
                    continue
                candidate = RepositoryPackage(repository, record)
                self._catalog.setdefault(name, []).append(candidate)
                for group in parse_relations(record.get("Provides", ""), self.architecture):
                    if len(group) != 1:
                        raise BridgeError(
                            f"Unsupported alternative syntax in Provides for {name} {version}."
                        )
                    provided = group[0]
                    if provided.qualifier or provided.operator not in (None, "="):
                        raise BridgeError(
                            f"Unsupported version/architecture syntax in Provides for {name} {version}: {provided}."
                        )
                    if provided.name == name:
                        continue
                    self._virtual_catalog.setdefault(provided.name, []).append(
                        (candidate, provided.version)
                    )
        if errors:
            raise BridgeError(
                "Cannot build a complete dependency catalog because enabled repository indexes are unavailable: "
                + "; ".join(errors)
            )

    def _candidate_order(self, candidates: list[RepositoryPackage],
                         preferred_repo: str | None = None) -> list[RepositoryPackage]:
        def priority(candidate: RepositoryPackage) -> int:
            return self.preferences.priority_for(
                candidate.name,
                candidate.repository.name,
                candidate.repository.suite,
                candidate.version,
            )

        eligible = [
            candidate for candidate in candidates
            if priority(candidate) >= 0 and candidate.name not in self.blocked_packages
        ]

        def compare(left: RepositoryPackage, right: RepositoryPackage) -> int:
            left_priority, right_priority = priority(left), priority(right)
            if left_priority != right_priority:
                return -1 if left_priority > right_priority else 1
            version_order = deb_version_compare(left.version, right.version)
            if version_order:
                return -version_order  # highest pin first, then newest Debian version
            left_preferred = left.repository.name == preferred_repo
            right_preferred = right.repository.name == preferred_repo
            if left_preferred != right_preferred:
                return -1 if left_preferred else 1
            left_order = self._repository_order.get(left.repository.name, 10_000)
            right_order = self._repository_order.get(right.repository.name, 10_000)
            if left_order != right_order:
                return -1 if left_order < right_order else 1
            if left.name != right.name:
                return -1 if left.name < right.name else 1
            return (left.repository.name > right.repository.name) - (left.repository.name < right.repository.name)
        return sorted(eligible, key=cmp_to_key(compare))

    def _validate_candidate(self, candidate: RepositoryPackage) -> None:
        filename = candidate.record.get("Filename")
        digest = candidate.record.get("SHA256", "")
        size_text = candidate.record.get("Size")
        if not isinstance(candidate.repository.uri, str) or not candidate.repository.uri.startswith("https://"):
            raise BridgeError(f"Refusing non-HTTPS APT candidate source for {candidate.name}.")
        if not isinstance(filename, str):
            raise BridgeError(f"Invalid or missing Filename in signed Packages record for {candidate.name}.")
        repository_url(candidate.repository.uri.rstrip("/") + "/", filename)
        if not isinstance(digest, str) or not _SHA256_RE.fullmatch(digest.lower()):
            raise BridgeError(f"Invalid or missing SHA256 in signed Packages record for {candidate.name} {candidate.version}.")
        try:
            size = int(size_text)
        except (TypeError, ValueError) as exc:
            raise BridgeError(f"Invalid Size in signed Packages record for {candidate.name}.") from exc
        if size <= 0 or size > 2 * 1024 * 1024 * 1024:
            raise BridgeError(f"Invalid or excessive package Size in signed Packages record for {candidate.name}.")

    def _candidate_provides(self, candidate: RepositoryPackage, atom: DependencyAtom) -> bool:
        for provider, provided_version in self._virtual_catalog.get(atom.name, []):
            if provider is not candidate:
                continue
            if not atom.operator:
                return True
            if provided_version is not None and _satisfies(provided_version, atom):
                return True
        return False

    def _matches_atom(self, candidate: RepositoryPackage, atom: DependencyAtom) -> bool:
        if candidate.name == atom.name and _satisfies(candidate.version, atom):
            return True
        return self._candidate_provides(candidate, atom)

    def _apt_candidates(self, atom: DependencyAtom, preferred_repo: str | None) -> list[RepositoryPackage]:
        matches: list[RepositoryPackage] = []
        seen: set[tuple[str, str, str]] = set()
        direct = self._catalog.get(atom.name, [])
        virtual = [candidate for candidate, _provided_version in self._virtual_catalog.get(atom.name, [])]
        for candidate in (*direct, *virtual):
            identity = (candidate.name, candidate.version, candidate.repository.name)
            if identity in seen or not self._matches_atom(candidate, atom):
                continue
            seen.add(identity)
            matches.append(candidate)
        return self._candidate_order(matches, preferred_repo)

    def _external_provider(self, atom: DependencyAtom) -> tuple[str, str] | None:
        target = self.package_map.get(atom.name, atom.name)
        mapped = target != atom.name
        if mapped and atom.operator and atom.name not in self.version_compatible:
            return None
        installed_version = self.database.installed.get(target)
        if installed_version is not None and _satisfies(installed_version, atom):
            return target, installed_version
        sync_version = self.database.sync_version(target)
        if sync_version is not None and _satisfies(sync_version, atom):
            return target, sync_version
        return None

    def _groups(self, candidate: RepositoryPackage) -> list[tuple[str, list[DependencyAtom]]]:
        groups: list[tuple[str, list[DependencyAtom]]] = []
        for field in ("Pre-Depends", "Depends"):
            for group in parse_relations(candidate.record.get(field, ""), self.architecture):
                groups.append((field, group))
        return groups

    def _consume_search_step(self) -> bool:
        self._search_steps += 1
        if self._search_steps > _MAX_CLOSURE_SEARCH_STEPS:
            self._failures.append(
                f"dependency candidate search exceeded {_MAX_CLOSURE_SEARCH_STEPS} steps"
            )
            return False
        return True

    def _candidate_conflicts(self, candidate: RepositoryPackage, state: _State) -> list[str]:
        conflict_database = self.database
        if self.replacing_packages:
            conflict_database = PacmanDatabase(
                installed={
                    name: version for name, version in self.database.installed.items()
                    if name not in self.replacing_packages
                },
                sync_candidates=self.database.sync_candidates,
                owners=self.database.owners,
            )
        issues = check_package_conflicts(
            candidate.record,
            conflict_database,
            package_map=self.package_map,
            architecture=self.architecture,
            version_compatible=self.version_compatible,
        )
        for other in state.selected.values():
            if other.name == candidate.name:
                continue
            for field in ("Conflicts", "Breaks"):
                for group in parse_relations(other.record.get(field, ""), self.architecture):
                    if any(self._matches_atom(candidate, atom) for atom in group):
                        issues.append(
                            f"{candidate.name} {candidate.version} is matched by "
                            f"{other.name} {other.version} ({field})"
                        )
                for group in parse_relations(candidate.record.get(field, ""), self.architecture):
                    if any(self._matches_atom(other, atom) for atom in group):
                        issues.append(
                            f"{other.name} {other.version} is matched by "
                            f"{candidate.name} {candidate.version} ({field})"
                        )
        return list(dict.fromkeys(issues))

    def _resolve_groups(self, owner: RepositoryPackage,
                        groups: list[tuple[str, list[DependencyAtom]]], index: int,
                        state: _State, stack: tuple[str, ...]) -> _State | None:
        if index >= len(groups):
            completed = state.clone()
            completed.expanded.add(owner.name)
            return completed

        field, group = groups[index]
        reasons: list[str] = []

        # First pass: prefer packages already staged in this closure. This keeps
        # explicit roots and shared dependencies from being duplicated.
        for atom in group:
            staged_matches = [
                item for item in state.selected.values()
                if self._matches_atom(item, atom)
            ]
            for staged in staged_matches:
                expanded = self._expand(staged, state, stack)
                if expanded is None:
                    continue
                branch = expanded.clone()
                branch.edges.setdefault(owner.name, set()).add(staged.name)
                result = self._resolve_groups(owner, groups, index + 1, branch, stack)
                if result is not None:
                    return result

        # Second pass: reuse installed/sync Pacman packages across the entire OR
        # group before choosing any Debian archive alternative.
        for atom in group:
            if any(self._matches_atom(item, atom) for item in state.selected.values()):
                continue
            staged_target = self.package_map.get(atom.name, atom.name)
            if staged_target in state.selected:
                staged_package = state.selected[staged_target]
                reasons.append(
                    f"staged {staged_target} {staged_package.version} does not satisfy {atom}; "
                    "an older installed Pacman version cannot override the staged package"
                )
                continue
            external = self._external_provider(atom)
            if external is None:
                continue
            target, version = external
            branch = state.clone()
            branch.edges.setdefault(owner.name, set()).add(f"pacman:{target}")
            result = self._resolve_groups(owner, groups, index + 1, branch, stack)
            if result is not None:
                return result
            reasons.append(f"Pacman provider {target} {version} could not satisfy the remaining closure")

        # Third pass: download/build APT packages only when no existing provider
        # can satisfy any alternative. Candidate versions are tried newest first,
        # with backtracking when their own dependency closure cannot be completed.
        for atom in group:
            if any(self._matches_atom(item, atom) for item in state.selected.values()):
                continue
            candidates = self._apt_candidates(atom, owner.repository.name)
            if not candidates:
                blocked = [
                    candidate.name for candidate in (
                        *self._catalog.get(atom.name, []),
                        *(item[0] for item in self._virtual_catalog.get(atom.name, [])),
                    ) if candidate.name in self.blocked_packages and self._matches_atom(candidate, atom)
                ]
                mapped = self.package_map.get(atom.name)
                if blocked:
                    reasons.append(
                        f"{atom} requires package(s) blocked by upgrade policy: "
                        + ", ".join(sorted(set(blocked)))
                    )
                elif mapped and atom.operator and atom.name not in self.version_compatible:
                    reasons.append(
                        f"{atom} maps to Pacman package {mapped}, but Debian/Pacman versions are not declared comparable"
                    )
                else:
                    reasons.append(f"no installed, sync or signed APT candidate satisfies {atom}")
                continue

            for candidate in candidates:
                if not self._consume_search_step():
                    return None
                try:
                    self._validate_candidate(candidate)
                except BridgeError as exc:
                    reasons.append(str(exc))
                    continue
                branch = self._expand(candidate, state, stack)
                if branch is None:
                    continue
                branch = branch.clone()
                branch.edges.setdefault(owner.name, set()).add(candidate.name)
                result = self._resolve_groups(owner, groups, index + 1, branch, stack)
                if result is not None:
                    return result

        chain = " -> ".join(stack or (owner.name,))
        self._failures.append(
            f"{chain}: {field} {' | '.join(str(atom) for atom in group)}"
            + (f" ({'; '.join(dict.fromkeys(reasons))})" if reasons else "")
        )
        return None

    def _expand(self, candidate: RepositoryPackage, state: _State,
                stack: tuple[str, ...]) -> _State | None:
        existing = state.selected.get(candidate.name)
        if existing is not None:
            if existing.version != candidate.version:
                self._failures.append(
                    f"one transaction requires conflicting versions of {candidate.name}: "
                    f"{existing.version} and {candidate.version}"
                )
                return None
            candidate = existing
        conflict_issues = self._candidate_conflicts(candidate, state)
        if conflict_issues:
            self._failures.append(
                f"candidate {candidate.name} {candidate.version} conflicts: "
                + "; ".join(conflict_issues)
            )
            return None
        if existing is not None:
            if candidate.name in stack or candidate.name in state.expanded:
                return state
        else:
            state = state.clone()
            state.selected[candidate.name] = candidate
            if len(state.selected) > _MAX_CLOSURE_PACKAGES:
                self._failures.append(f"dependency closure exceeds {_MAX_CLOSURE_PACKAGES} packages")
                return None
            total_bytes = sum(item.size for item in state.selected.values())
            if total_bytes > _MAX_CLOSURE_DOWNLOAD_BYTES:
                self._failures.append(
                    f"dependency closure download size {total_bytes} exceeds the {_MAX_CLOSURE_DOWNLOAD_BYTES}-byte limit"
                )
                return None
        if len(stack) >= _MAX_CLOSURE_DEPTH:
            self._failures.append(f"dependency graph exceeds {_MAX_CLOSURE_DEPTH} levels at {candidate.name}")
            return None
        return self._resolve_groups(
            candidate,
            self._groups(candidate),
            0,
            state,
            stack + (candidate.name,),
        )

    def _select_and_expand_roots(
        self,
        roots: list[tuple[str, list[RepositoryPackage]]],
        index: int,
        state: _State,
    ) -> _State | None:
        if index >= len(roots):
            completed = state
            for root_name, _candidates in roots:
                selected_name = completed.root_choices[root_name]
                selected = completed.selected[selected_name]
                completed = self._expand(selected, completed, ())
                if completed is None:
                    return None
            return completed

        name, candidates = roots[index]
        for candidate in candidates:
            if not self._consume_search_step():
                return None
            try:
                self._validate_candidate(candidate)
            except BridgeError as exc:
                self._failures.append(str(exc))
                continue
            branch = state.clone()
            existing = branch.selected.get(candidate.name)
            if existing is not None and existing.version != candidate.version:
                self._failures.append(
                    f"root choices require conflicting versions of {candidate.name}: "
                    f"{existing.version} and {candidate.version}"
                )
                continue
            branch.selected[candidate.name] = candidate
            branch.root_choices[name] = candidate.name
            if candidate.name != name:
                branch.edges.setdefault(name, set()).add(candidate.name)
            if len(branch.selected) > _MAX_CLOSURE_PACKAGES:
                self._failures.append(f"dependency closure exceeds {_MAX_CLOSURE_PACKAGES} packages")
                return None
            total = sum(item.size for item in branch.selected.values())
            if total > _MAX_CLOSURE_DOWNLOAD_BYTES:
                self._failures.append(
                    f"dependency closure download size {total} exceeds the {_MAX_CLOSURE_DOWNLOAD_BYTES}-byte limit"
                )
                return None
            result = self._select_and_expand_roots(roots, index + 1, branch)
            if result is not None:
                return result
        return None

    def resolve(self, package_names: list[str] | tuple[str, ...],
                versions: dict[str, str] | None = None) -> DependencyClosure | None:
        if not package_names:
            raise BridgeError("At least one root package is required for dependency resolution.")
        if not all(isinstance(name, str) and _PACKAGE_RE.fullmatch(name) for name in package_names):
            raise BridgeError("One or more root package names are invalid.")
        if versions and any(name not in package_names or not isinstance(version, str) or not version
                            for name, version in versions.items()):
            raise BridgeError("Exact version constraints must refer to a named root package and a non-empty version.")
        if len(package_names) > _MAX_CLOSURE_PACKAGES:
            raise BridgeError(f"A dependency closure is limited to {_MAX_CLOSURE_PACKAGES} root packages.")
        if len(set(package_names)) != len(package_names):
            raise BridgeError("Dependency closure contains duplicate root package names.")
        versions = versions or {}
        roots: list[tuple[str, list[RepositoryPackage]]] = []
        for name in package_names:
            if name in versions:
                # --version identifies the actual Debian package version; do not
                # reinterpret it as a virtual Provides version or provider version.
                candidates = [
                    candidate for candidate in self._catalog.get(name, [])
                    if candidate.version == versions[name]
                ]
                candidates = self._candidate_order(candidates)
            else:
                candidates = self._apt_candidates(DependencyAtom(name), None)
            if not candidates:
                return None
            roots.append((name, candidates))

        self._failures.clear()
        self._search_steps = 0
        state = self._select_and_expand_roots(
            roots,
            0,
            _State(selected={}, expanded=set(), edges={}, root_choices={}),
        )
        if state is None:
            details = "\n - ".join(dict.fromkeys(self._failures[-30:]))
            raise BridgeError("Unable to resolve the complete Debian dependency closure:\n - " + details)

        packages = tuple(state.selected.values())
        total_bytes = sum(package.size for package in packages)
        if total_bytes > _MAX_CLOSURE_DOWNLOAD_BYTES:
            raise BridgeError(
                f"Dependency closure download size {total_bytes} exceeds the {_MAX_CLOSURE_DOWNLOAD_BYTES}-byte limit."
            )
        return DependencyClosure(
            roots=tuple(package_names),
            packages=packages,
            edges=tuple(
                (name, tuple(sorted(targets)))
                for name, targets in sorted(state.edges.items())
            ),
            repositories=tuple(sorted({item.repository.name for item in packages})),
        )


def resolve_repository_closure(package_names: list[str] | tuple[str, ...], *,
                               repository_name: str | None = None,
                               versions: dict[str, str] | None = None,
                               database: PacmanDatabase | None = None) -> DependencyClosure | None:
    if repository_name:
        repositories = [get_repository(repository_name)]
        if not repositories[0].enabled:
            raise BridgeError(f"Repository {repository_name!r} is disabled.")
    else:
        repositories = [repository for repository in list_repositories() if repository.enabled]
        # Preserve provider fall-through when this user has not configured an
        # APT source; the generic compatibility backend may handle the request.
        if not repositories:
            return None
    return DependencyClosureResolver(repositories, database=database).resolve(package_names, versions)

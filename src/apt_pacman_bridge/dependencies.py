# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
"""Conservative Debian-to-pacman dependency mapping and transaction preflight."""
from __future__ import annotations

import os
import re
import subprocess
import tomllib
from dataclasses import dataclass
from pathlib import Path

from .errors import BridgeError

_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]*$")
_ATOM_RE = re.compile(
    r"^\s*([a-z0-9][a-z0-9+.-]*)(?::([a-z0-9-]+))?"
    r"(?:\s*\(\s*(<<|<=|=|>=|>>)\s*([^()\s]+)\s*\))?"
    r"(?:\s*\[([^]]*)\])?\s*(?:<([^>]*)>)?\s*$"
)


@dataclass(frozen=True)
class DependencyAtom:
    name: str
    qualifier: str | None = None
    operator: str | None = None
    version: str | None = None

    def __str__(self) -> str:
        suffix = f" ({self.operator} {self.version})" if self.operator else ""
        qualifier = f":{self.qualifier}" if self.qualifier else ""
        return self.name + qualifier + suffix


@dataclass(frozen=True)
class DependencyResolution:
    pacman_depends: tuple[str, ...]
    selected: tuple[str, ...]
    missing: tuple[str, ...]


def _split_top_level(value: str, separator: str) -> list[str]:
    result: list[str] = []
    start = 0
    depth_paren = depth_bracket = depth_angle = 0
    for index, char in enumerate(value):
        if char == "(":
            depth_paren += 1
        elif char == ")":
            depth_paren -= 1
        elif char == "[":
            depth_bracket += 1
        elif char == "]":
            depth_bracket -= 1
        elif char == "<":
            # Version operators use < inside parentheses; profile blocks use it outside.
            if depth_paren == 0:
                depth_angle += 1
        elif char == ">" and depth_angle:
            depth_angle -= 1
        elif char == separator and depth_paren == depth_bracket == depth_angle == 0:
            result.append(value[start:index].strip())
            start = index + 1
        if min(depth_paren, depth_bracket, depth_angle) < 0:
            raise BridgeError(f"Malformed Debian dependency expression: {value!r}")
    if depth_paren or depth_bracket or depth_angle:
        raise BridgeError(f"Malformed Debian dependency expression: {value!r}")
    result.append(value[start:].strip())
    return [item for item in result if item]


def parse_relations(value: str, architecture: str) -> list[list[DependencyAtom]]:
    """Parse a Debian relationship field into comma-separated OR groups."""
    if not value.strip():
        return []
    groups: list[list[DependencyAtom]] = []
    for group_text in _split_top_level(value, ","):
        group: list[DependencyAtom] = []
        for atom_text in _split_top_level(group_text, "|"):
            match = _ATOM_RE.fullmatch(atom_text)
            if not match:
                raise BridgeError(f"Unsupported Debian dependency expression: {atom_text!r}")
            name, qualifier, operator, version, arch_restrictions, profiles = match.groups()
            if profiles:
                raise BridgeError(f"Build-profile dependency restrictions are unsupported: {atom_text!r}")
            if qualifier not in (None, "any", "native", architecture):
                continue
            if arch_restrictions:
                tokens = arch_restrictions.split()
                positives = {token for token in tokens if not token.startswith("!")}
                negatives = {token[1:] for token in tokens if token.startswith("!")}
                if architecture in negatives or (positives and architecture not in positives):
                    continue
            group.append(DependencyAtom(name, qualifier, operator, version))
        if group:
            groups.append(group)
    return groups


def _order(char: str) -> int:
    if char == "~":
        return -1
    if not char:
        return 0
    if char.isalpha():
        return ord(char)
    return ord(char) + 256


def _verrevcmp(left: str, right: str) -> int:
    i = j = 0
    while i < len(left) or j < len(right):
        while ((i < len(left) and not left[i].isdigit()) or
               (j < len(right) and not right[j].isdigit())):
            a = left[i] if i < len(left) and not left[i].isdigit() else ""
            b = right[j] if j < len(right) and not right[j].isdigit() else ""
            oa, ob = _order(a), _order(b)
            if oa != ob:
                return -1 if oa < ob else 1
            if a:
                i += 1
            if b:
                j += 1
        while i < len(left) and left[i] == "0":
            i += 1
        while j < len(right) and right[j] == "0":
            j += 1
        first_i, first_j = i, j
        while i < len(left) and left[i].isdigit():
            i += 1
        while j < len(right) and right[j].isdigit():
            j += 1
        len_i, len_j = i - first_i, j - first_j
        if len_i != len_j:
            return -1 if len_i < len_j else 1
        digits_i, digits_j = left[first_i:i], right[first_j:j]
        if digits_i != digits_j:
            return -1 if digits_i < digits_j else 1
    return 0


def deb_version_compare(left: str, right: str) -> int:
    """Compare Debian versions following epoch/upstream/revision ordering."""
    def split(value: str) -> tuple[int, str, str]:
        if ":" in value:
            epoch_text, value = value.split(":", 1)
            if not epoch_text.isdigit():
                raise BridgeError(f"Invalid Debian version epoch: {epoch_text!r}")
            epoch = int(epoch_text)
        else:
            epoch = 0
        if "-" in value:
            upstream, revision = value.rsplit("-", 1)
        else:
            upstream, revision = value, "0"
        if not upstream or not revision:
            raise BridgeError(f"Invalid Debian version: {left!r} or {right!r}")
        return epoch, upstream, revision

    epoch_a, upstream_a, revision_a = split(left)
    epoch_b, upstream_b, revision_b = split(right)
    if epoch_a != epoch_b:
        return -1 if epoch_a < epoch_b else 1
    upstream_cmp = _verrevcmp(upstream_a, upstream_b)
    return upstream_cmp if upstream_cmp else _verrevcmp(revision_a, revision_b)


def _satisfies(actual: str, atom: DependencyAtom) -> bool:
    if not atom.operator or not atom.version:
        return True
    comparison = deb_version_compare(actual, atom.version)
    return {
        "<<": comparison < 0,
        "<=": comparison <= 0,
        "=": comparison == 0,
        ">=": comparison >= 0,
        ">>": comparison > 0,
    }[atom.operator]


def load_package_map() -> dict[str, str]:
    from .compatibility import load_package_map as _load_package_map
    return _load_package_map()


def load_version_compatible() -> set[str]:
    from .compatibility import load_version_compatible as _load_version_compatible
    return _load_version_compatible()


class PacmanDatabase:
    def __init__(self, installed: dict[str, str] | None = None,
                 sync_candidates: dict[str, str | None] | None = None,
                 owners: dict[str, str] | None = None):
        self.installed = installed if installed is not None else self._read_installed()
        self.sync_candidates = sync_candidates or {}
        self.owners = owners if owners is not None else self._read_owners()

    @staticmethod
    def _read_installed() -> dict[str, str]:
        proc = subprocess.run(["pacman", "-Q"], text=True, capture_output=True, check=False)
        if proc.returncode:
            raise BridgeError("Cannot read installed package database: " + proc.stderr.strip())
        result: dict[str, str] = {}
        for line in proc.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 2:
                result[parts[0]] = parts[1]
        return result

    @staticmethod
    def _read_owners() -> dict[str, str]:
        proc = subprocess.run(["pacman", "-Ql"], text=True, capture_output=True, check=False)
        if proc.returncode:
            raise BridgeError("Cannot read installed file ownership database: " + proc.stderr.strip())
        result: dict[str, str] = {}
        for line in proc.stdout.splitlines():
            parts = line.split(" ", 1)
            if len(parts) == 2:
                result[parts[1].rstrip("/") or "/"] = parts[0]
        return result

    def sync_version(self, name: str) -> str | None:
        if name in self.sync_candidates:
            return self.sync_candidates[name]
        proc = subprocess.run(["pacman", "-Si", name], text=True, capture_output=True, check=False)
        if proc.returncode:
            self.sync_candidates[name] = None
            return None
        name_match = re.search(r"^Name\s*:\s*(\S+)", proc.stdout, re.M)
        match = re.search(r"^Version\s*:\s*(\S+)", proc.stdout, re.M)
        version = match.group(1) if name_match and name_match.group(1) == name and match else None
        self.sync_candidates[name] = version
        return version

    def candidate_version(self, name: str) -> str | None:
        return self.installed.get(name) or self.sync_version(name)

    def is_installed(self, name: str) -> bool:
        return name in self.installed

    def check_file_collisions(self, package_name: str, payload: list[tuple[str, str]]) -> list[str]:
        collisions: list[str] = []
        for relative, kind in payload:
            absolute = "/" + relative
            owner = self.owners.get(absolute.rstrip("/") or "/")
            exists = os.path.lexists(absolute)
            if not exists:
                continue
            if kind == "dir" and os.path.isdir(absolute) and not os.path.islink(absolute):
                continue
            if owner == package_name:
                continue
            collisions.append(f"{absolute} (owner: {owner or 'unowned existing file'})")
        return collisions


def resolve_dependencies(control: dict[str, str], architecture: str,
                          database: PacmanDatabase | None = None,
                          package_map: dict[str, str] | None = None,
                          version_compatible: set[str] | None = None,
                          staged_packages: dict[str, str] | None = None,
                          staged_provides: dict[str, list[tuple[str, str | None]]] | None = None) -> DependencyResolution:
    database = database or PacmanDatabase()
    package_map = package_map if package_map is not None else load_package_map()
    version_compatible = version_compatible if version_compatible is not None else load_version_compatible()
    staged_packages = staged_packages or {}
    staged_provides = staged_provides or {}
    selected: list[str] = []
    missing: list[str] = []
    pacman_depends: list[str] = []

    for field in ("Pre-Depends", "Depends"):
        for group in parse_relations(control.get(field, ""), architecture):
            resolved: tuple[DependencyAtom, str] | None = None
            available: list[tuple[DependencyAtom, str, str]] = []
            unsafe_aliases: list[str] = []
            for atom in group:
                # Packages staged in the same transaction retain their Debian
                # names in the generated pacman archives. Compare their original
                # Debian versions, then emit an unversioned transaction-local dep;
                # Pacman will validate the complete local-file transaction.
                staged_version = staged_packages.get(atom.name)
                target = atom.name if staged_version is not None else package_map.get(atom.name, atom.name)
                if staged_version is not None:
                    available.append((atom, target, staged_version))
                    if _satisfies(staged_version, atom):
                        resolved = (atom, target)
                        break
                    continue
                staged_providers = staged_provides.get(atom.name, [])
                matched_staged_provider = next((
                    (provider_name, provided_version)
                    for provider_name, provided_version in staged_providers
                    if not atom.operator or (
                        provided_version is not None and _satisfies(provided_version, atom)
                    )
                ), None)
                if matched_staged_provider is not None:
                    resolved = (atom, matched_staged_provider[0])
                    break
                target = package_map.get(atom.name, atom.name)
                staged_target_version = staged_packages.get(target)
                if staged_target_version is not None:
                    if target != atom.name and atom.operator and atom.name not in version_compatible:
                        unsafe_aliases.append(
                            f"{atom.name} maps to staged package {target}, but its Debian version constraint is not declared compatible"
                        )
                    else:
                        available.append((atom, target, staged_target_version))
                        if _satisfies(staged_target_version, atom):
                            resolved = (atom, target)
                    continue
                if target != atom.name and atom.operator and atom.name not in version_compatible:
                    unsafe_aliases.append(
                        f"{atom.name} maps to {target}, but its Debian version constraint is not declared compatible; "
                        f"add [version_compatible] {atom.name} = true only after verifying the version scheme"
                    )
                    continue
                installed_version = database.installed.get(target)
                if installed_version is not None:
                    available.append((atom, target, installed_version))
                    if _satisfies(installed_version, atom):
                        resolved = (atom, target)
                        break
                sync_version = database.sync_version(target)
                if sync_version is not None:
                    available.append((atom, target, sync_version))
                    if _satisfies(sync_version, atom) and resolved is None:
                        # Pacman can include this sync-repository package (or upgrade it)
                        # in the same transaction as a local -U package.
                        resolved = (atom, target)
            if resolved is None:
                if available:
                    atom, target, version = available[0]
                    missing.append(f"{target} (available version {version} does not satisfy {atom.operator} {atom.version})")
                elif unsafe_aliases:
                    missing.extend(unsafe_aliases)
                else:
                    missing.append(" | ".join(str(atom) for atom in group))
                continue
            atom, target = resolved
            if target not in selected:
                selected.append(target)
            requirement = target
            if target not in staged_packages and atom.operator and atom.version:
                op = {"<<": "<", ">>": ">"}.get(atom.operator, atom.operator)
                requirement += op + atom.version
            if requirement not in pacman_depends:
                pacman_depends.append(requirement)

    return DependencyResolution(tuple(pacman_depends), tuple(selected), tuple(missing))


def check_package_conflicts(control: dict[str, str], database: PacmanDatabase,
                            package_map: dict[str, str] | None = None,
                            architecture: str = "amd64",
                            version_compatible: set[str] | None = None) -> list[str]:
    """Check Debian Conflicts/Breaks against installed packages without guessing aliases."""
    package_map = package_map if package_map is not None else load_package_map()
    version_compatible = version_compatible if version_compatible is not None else load_version_compatible()
    own_name = control.get("Package", "")
    conflicts: list[str] = []
    for field in ("Conflicts", "Breaks"):
        for group in parse_relations(control.get(field, ""), architecture):
            for atom in group:
                target = package_map.get(atom.name, atom.name)
                if target == own_name:
                    continue
                if target != atom.name and atom.operator and atom.name not in version_compatible:
                    conflicts.append(
                        f"cannot safely compare mapped version constraint {atom.name} → {target} ({field})"
                    )
                    continue
                version = database.installed.get(target)
                if version is not None and _satisfies(version, atom):
                    conflicts.append(f"{target} {version} ({field}: {atom})")
    return conflicts


def pacman_architecture(debian_arch: str) -> str:
    mapping = {"amd64": "x86_64", "arm64": "aarch64", "i386": "i686", "all": "any"}
    try:
        return mapping[debian_arch]
    except KeyError as exc:
        raise BridgeError(f"Debian architecture {debian_arch!r} has no safe pacman mapping.") from exc

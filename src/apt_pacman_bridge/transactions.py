# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
"""Build and validate multi-package Debian-to-pacman transactions."""
from __future__ import annotations

import hashlib
import os
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path

from .deb import DebPackage, extract_deb_payload, inspect_deb
from .dependencies import PacmanDatabase, _satisfies, load_package_map, parse_relations
from .errors import BridgeError
from .package_builder import build_deb_package, preflight_pacman_transaction


@dataclass(frozen=True)
class TransactionArtifact:
    debian_name: str
    debian_version: str
    deb_path: Path
    pacman_path: Path
    debian_sha256: str
    source_type: str = "local-deb"
    repository: str | None = None
    repository_uri: str | None = None

    def provenance(self) -> dict:
        return {
            "debian_name": self.debian_name,
            "debian_version": self.debian_version,
            "debian_sha256": self.debian_sha256,
            "source_type": self.source_type,
            "repository": self.repository,
            "repository_uri": self.repository_uri,
        }


@dataclass(frozen=True)
class TransactionPlan:
    artifacts: tuple[TransactionArtifact, ...]

    @property
    def package_paths(self) -> tuple[Path, ...]:
        return tuple(item.pacman_path for item in self.artifacts)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _dependency_architecture(package: DebPackage) -> str:
    if package.architecture != "all":
        return package.architecture
    from .repository import native_architecture
    return native_architecture()


def _check_transaction_relationships(packages: list[DebPackage]) -> None:
    """Check staged Debian Conflicts/Breaks against real and virtual package names."""
    provided: dict[str, list[tuple[DebPackage, str | None]]] = {}
    for package in packages:
        architecture = _dependency_architecture(package)
        for group in parse_relations(package.control.get("Provides", ""), architecture):
            if len(group) != 1:
                raise BridgeError(f"Unsupported alternative syntax in Provides for {package.name}.")
            atom = group[0]
            if atom.qualifier or atom.operator not in (None, "="):
                raise BridgeError(f"Unsupported version/architecture syntax in Provides for {package.name}: {atom}.")
            if atom.name != package.name:
                provided.setdefault(atom.name, []).append((package, atom.version))

    for package in packages:
        architecture = _dependency_architecture(package)
        for field in ("Conflicts", "Breaks"):
            for group in parse_relations(package.control.get(field, ""), architecture):
                for atom in group:
                    matches: list[tuple[DebPackage, str]] = []
                    for other in packages:
                        if other.name == package.name:
                            continue
                        if other.name == atom.name and _satisfies(other.version, atom):
                            matches.append((other, other.version))
                    for other, provided_version in provided.get(atom.name, []):
                        if other.name == package.name or other.name == atom.name:
                            continue
                        if not atom.operator or (
                            provided_version is not None and _satisfies(provided_version, atom)
                        ):
                            matches.append((other, provided_version or other.version))
                    if matches:
                        other, other_version = matches[0]
                        raise BridgeError(
                            f"Transaction package conflict: {package.name} {package.version} "
                            f"declares {field} against staged package/provider {other.name} {other_version} "
                            f"(matched {atom.name})."
                        )


def _check_payload_overlaps(payloads: dict[str, list[tuple[str, str]]]) -> None:
    owners: dict[str, tuple[str, str]] = {}
    conflicts: list[str] = []
    for package, records in payloads.items():
        for relative, kind in records:
            previous = owners.get(relative)
            if previous is None:
                owners[relative] = (package, kind)
                continue
            previous_package, previous_kind = previous
            if previous_kind == kind == "dir":
                continue
            conflicts.append(
                f"/{relative} ({previous_package}:{previous_kind} vs {package}:{kind})"
            )
    if conflicts:
        preview = "; ".join(conflicts[:12])
        extra = f" (+{len(conflicts) - 12} more)" if len(conflicts) > 12 else ""
        raise BridgeError("Transaction payload path collision(s): " + preview + extra)


def inspect_transaction(deb_paths: list[str | Path] | tuple[str | Path, ...]) -> tuple[DebPackage, ...]:
    if not deb_paths:
        raise BridgeError("A package transaction must contain at least one DEB archive.")
    if len(deb_paths) > 64:
        raise BridgeError("A single transaction is limited to 64 input packages.")
    packages: list[DebPackage] = []
    names: set[str] = set()
    paths: set[Path] = set()
    for raw_path in deb_paths:
        package = inspect_deb(raw_path)
        package.installable_by_policy()
        if package.name in names:
            raise BridgeError(f"Transaction contains more than one archive for Debian package {package.name!r}.")
        if package.path in paths:
            raise BridgeError(f"Transaction contains the same DEB archive more than once: {package.path}")
        names.add(package.name)
        paths.add(package.path)
        packages.append(package)
    return tuple(packages)


def build_deb_transaction(deb_paths: list[str | Path] | tuple[str | Path, ...],
                          output_dir: str | Path | None = None,
                          database: PacmanDatabase | None = None,
                          source_metadata: dict[str, dict] | None = None) -> TransactionPlan:
    """Build every input package, validate the combined Pacman transaction, and publish artifacts."""
    if os.geteuid() == 0:
        raise BridgeError("Do not build Debian packages as root; run the bridge as your normal user.")
    packages = list(inspect_transaction(deb_paths))
    _check_transaction_relationships(packages)
    database = database or PacmanDatabase()
    staged_packages = {package.name: package.version for package in packages}
    staged_provides: dict[str, list[tuple[str, str | None]]] = {}
    for package in packages:
        architecture = _dependency_architecture(package)
        for group in parse_relations(package.control.get("Provides", ""), architecture):
            if len(group) != 1:
                raise BridgeError(f"Unsupported alternative syntax in Provides for {package.name}.")
            provided = group[0]
            if provided.qualifier or provided.operator not in (None, "="):
                raise BridgeError(f"Unsupported version/architecture syntax in Provides for {package.name}: {provided}.")
            if provided.name != package.name:
                staged_provides.setdefault(provided.name, []).append((package.name, provided.version))
    normalized_sources: dict[str, dict] = {}
    debian_digests = {package.name: _sha256_file(package.path) for package in packages}
    for package in packages:
        source = dict((source_metadata or {}).get(package.name, {}))
        source_type = source.get("source_type", "local-deb")
        if source_type not in {"local-deb", "apt-repository"}:
            raise BridgeError(f"Unsupported transaction source type: {source_type!r}")
        if source_type == "apt-repository":
            repository = source.get("repository")
            repository_uri = source.get("repository_uri")
            if not isinstance(repository, str) or not repository or not isinstance(repository_uri, str) or not repository_uri.startswith("https://"):
                raise BridgeError("APT repository transaction provenance needs a repository name and HTTPS URI.")
        normalized_sources[package.name] = {
            "source_type": source_type,
            "repository": source.get("repository"),
            "repository_uri": source.get("repository_uri"),
        }

    output = Path(output_dir).expanduser().resolve() if output_dir else Path.cwd() / "dist"
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="apt-pacman-bridge-transaction-") as directory:
        work = Path(directory)
        payload_root = work / "payloads"
        payload_root.mkdir()
        payloads: dict[str, list[tuple[str, str]]] = {}
        for index, package in enumerate(packages):
            staged_root = payload_root / f"{index:02d}-{package.name}"
            payloads[package.name] = extract_deb_payload(package, staged_root)
        _check_payload_overlaps(payloads)

        build_stage = work / "artifacts"
        build_stage.mkdir()
        built_paths: list[Path] = []
        for package in packages:
            print(f"Building transaction member: {package.name} {package.version}")
            built = build_deb_package(
                package.path,
                build_stage,
                database=database,
                staged_packages=staged_packages,
                staged_provides=staged_provides,
                defer_transaction_preflight=True,
            )
            built_paths.append(built)

        preflight_pacman_transaction(built_paths)
        destinations = [output / built.name for built in built_paths]
        for destination in destinations:
            if destination.is_symlink():
                raise BridgeError(f"Refusing to publish over a symlinked package artifact: {destination}")
        staged_copies: list[Path] = []
        try:
            # Copy every artifact to a fresh sibling first. Only after all copies
            # succeed are final names atomically replaced into the output folder.
            for built in built_paths:
                fd, temporary_name = tempfile.mkstemp(
                    prefix=f".{built.name}.", suffix=".tmp", dir=output,
                )
                os.close(fd)
                temporary_path = Path(temporary_name)
                staged_copies.append(temporary_path)
                shutil.copy2(built, temporary_path, follow_symlinks=False)
            for temporary_path, destination in zip(staged_copies, destinations, strict=True):
                os.replace(temporary_path, destination)
        except Exception:
            for temporary_path in staged_copies:
                temporary_path.unlink(missing_ok=True)
            raise
        published: list[TransactionArtifact] = []
        for package, destination in zip(packages, destinations, strict=True):
            source = normalized_sources[package.name]
            published.append(TransactionArtifact(
                debian_name=package.name,
                debian_version=package.version,
                deb_path=package.path,
                pacman_path=destination,
                debian_sha256=debian_digests[package.name],
                source_type=source["source_type"],
                repository=source.get("repository"),
                repository_uri=source.get("repository_uri"),
            ))
    print(f"Transaction preflight passed: {len(published)} package(s), one Pacman transaction.")
    print("No packages were installed during transaction planning/build.")
    return TransactionPlan(tuple(published))

# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
"""User-reviewed Debian-to-pacman compatibility database and candidate discovery."""
from __future__ import annotations

import difflib
import json
import os
import re
import subprocess
import tempfile
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from .errors import BridgeError

_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]{0,127}$")
_DATABASE_VERSION = 1


@dataclass(frozen=True)
class PackageMapping:
    debian: str
    pacman: str
    version_mode: str = "none"
    evidence: str = ""
    source: str = "manual"
    origin: str = "database"

    @property
    def version_compatible(self) -> bool:
        return self.version_mode == "debian"


@dataclass(frozen=True)
class PackageCandidate:
    pacman: str
    score: float
    match: str


@dataclass(frozen=True)
class DatabaseValidation:
    mapping: PackageMapping
    available: bool
    version: str | None
    error: str | None = None


def config_home() -> Path:
    return Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")).expanduser()


def database_path() -> Path:
    return config_home() / "apt-pacman-bridge" / "compatibility.toml"


def legacy_map_path() -> Path:
    return config_home() / "apt-pacman-bridge" / "package-map.toml"


def _validate_name(value: object, label: str) -> str:
    if not isinstance(value, str) or not _NAME_RE.fullmatch(value):
        raise BridgeError(f"Invalid {label} package name: {value!r}")
    return value


def _load_database(path: Path | None = None) -> dict[str, PackageMapping]:
    path = path or database_path()
    if not path.exists():
        return {}
    try:
        with path.open("rb") as stream:
            raw = tomllib.load(stream)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise BridgeError(f"Cannot read compatibility database {path}: {exc}") from exc
    version = raw.get("schema_version")
    if type(version) is not int or version != _DATABASE_VERSION:
        raise BridgeError(
            f"Unsupported compatibility database schema {version!r}; expected {_DATABASE_VERSION}."
        )
    packages = raw.get("packages", {})
    if not isinstance(packages, dict):
        raise BridgeError("Compatibility database [packages] must be a table.")
    result: dict[str, PackageMapping] = {}
    for debian, entry in packages.items():
        _validate_name(debian, "Debian")
        if not isinstance(entry, dict):
            raise BridgeError(f"Mapping for {debian} must be an inline TOML table.")
        pacman = _validate_name(entry.get("pacman"), "Pacman")
        version_mode = entry.get("version_mode", "none")
        if not isinstance(version_mode, str) or version_mode not in {"none", "debian"}:
            raise BridgeError(f"Invalid version_mode for {debian}: {version_mode!r}")
        evidence = entry.get("evidence", "")
        source = entry.get("source", "manual")
        if not isinstance(evidence, str) or not isinstance(source, str):
            raise BridgeError(f"Mapping evidence/source for {debian} must be text.")
        result[debian] = PackageMapping(
            debian=debian,
            pacman=pacman,
            version_mode=version_mode,
            evidence=evidence,
            source=source,
            origin="database",
        )
    return result


def _load_legacy(path: Path | None = None) -> dict[str, PackageMapping]:
    path = path or legacy_map_path()
    if not path.exists():
        return {}
    try:
        with path.open("rb") as stream:
            raw = tomllib.load(stream)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise BridgeError(f"Cannot read legacy package map {path}: {exc}") from exc
    packages = raw.get("packages", {})
    compatible = raw.get("version_compatible", {})
    if not isinstance(packages, dict) or not isinstance(compatible, dict):
        raise BridgeError("Legacy package-map.toml must define [packages] and [version_compatible] tables.")
    for name, value in compatible.items():
        _validate_name(name, "Debian")
        if not isinstance(value, bool):
            raise BridgeError(f"Legacy version_compatible value for {name} must be boolean.")
    result: dict[str, PackageMapping] = {}
    for debian, pacman in packages.items():
        _validate_name(debian, "Debian")
        _validate_name(pacman, "Pacman")
        result[debian] = PackageMapping(
            debian=debian,
            pacman=pacman,
            version_mode="debian" if compatible.get(debian, False) else "none",
            evidence="Imported from legacy package-map.toml",
            source="legacy",
            origin="legacy",
        )
    return result


def load_mappings(include_legacy: bool = True) -> dict[str, PackageMapping]:
    """Load user mappings; the new database overrides legacy entries of the same name."""
    merged = _load_legacy() if include_legacy else {}
    merged.update(_load_database())
    return merged


def load_package_map() -> dict[str, str]:
    return {name: mapping.pacman for name, mapping in load_mappings().items()}


def load_version_compatible() -> set[str]:
    return {
        name for name, mapping in load_mappings().items()
        if mapping.version_compatible
    }


def _write_database(mappings: dict[str, PackageMapping], path: Path | None = None) -> Path:
    path = path or database_path()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    lines = [f"schema_version = {_DATABASE_VERSION}"]
    for debian in sorted(mappings):
        mapping = mappings[debian]
        lines.extend([
            "",
            f"[packages.{json.dumps(debian, ensure_ascii=False)}]",
            f"pacman = {json.dumps(mapping.pacman, ensure_ascii=False)}",
            f"version_mode = {json.dumps(mapping.version_mode)}",
            f"evidence = {json.dumps(mapping.evidence, ensure_ascii=False)}",
            f"source = {json.dumps(mapping.source, ensure_ascii=False)}",
        ])
    content = "\n".join(lines) + "\n"
    fd, temporary = tempfile.mkstemp(prefix=".compatibility-", suffix=".tmp", dir=path.parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        os.chmod(path, 0o600)
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        Path(temporary).unlink(missing_ok=True)
        raise
    return path


def add_mapping(debian: str, pacman: str, *, evidence: str,
                version_compatible: bool = False, source: str = "manual",
                replace: bool = False, path: Path | None = None) -> PackageMapping:
    debian = _validate_name(debian, "Debian")
    pacman = _validate_name(pacman, "Pacman")
    if not isinstance(evidence, str) or not evidence.strip() or any(ord(char) < 0x20 and char not in "\n\t" for char in evidence):
        raise BridgeError("Mapping evidence is required and must contain valid text.")
    if version_compatible and len(evidence.strip()) < 12:
        raise BridgeError("Version compatibility needs specific evidence (at least 12 characters).")
    if not isinstance(version_compatible, bool):
        raise BridgeError("version_compatible must be a boolean.")
    if not isinstance(source, str) or not source.strip() or any(ord(char) < 0x20 for char in source):
        raise BridgeError("Mapping source must be a non-empty, single-line value.")
    source = source.strip()
    mappings = _load_database(path)
    if path is None and debian in load_mappings() and not replace:
        raise BridgeError(f"A mapping for {debian} already exists; use --replace to change it.")
    if debian in mappings and not replace:
        raise BridgeError(f"A mapping for {debian} already exists; use --replace to change it.")
    mapping = PackageMapping(
        debian=debian,
        pacman=pacman,
        version_mode="debian" if version_compatible else "none",
        evidence=evidence.strip(),
        source=source,
        origin="database",
    )
    mappings[debian] = mapping
    _write_database(mappings, path)
    return mapping


def remove_mapping(debian: str, path: Path | None = None) -> bool:
    debian = _validate_name(debian, "Debian")
    mappings = _load_database(path)
    if debian not in mappings:
        return False
    del mappings[debian]
    _write_database(mappings, path)
    return True


def get_mapping(debian: str) -> PackageMapping | None:
    _validate_name(debian, "Debian")
    return load_mappings().get(debian)


def discover_pacman_packages() -> list[str]:
    proc = subprocess.run(["pacman", "-Slq"], text=True, capture_output=True, check=False)
    if proc.returncode:
        raise BridgeError("Cannot read Pacman sync databases. Run `pacman -Sy` first: " + proc.stderr.strip())
    return sorted(set(line.strip() for line in proc.stdout.splitlines() if _NAME_RE.fullmatch(line.strip())))


def suggest_candidates(debian: str, pacman_names: Iterable[str] | None = None,
                       limit: int = 8) -> list[PackageCandidate]:
    debian = _validate_name(debian, "Debian")
    if limit < 1 or limit > 50:
        raise BridgeError("Candidate limit must be between 1 and 50.")
    names = list(pacman_names) if pacman_names is not None else discover_pacman_packages()
    normalized: dict[str, list[str]] = {}
    for name in names:
        if not isinstance(name, str) or not _NAME_RE.fullmatch(name):
            continue
        normalized.setdefault(name.lower(), []).append(name)
    if debian in normalized:
        return [PackageCandidate(debian, 1.0, "exact-name")]

    # Matching is for discovery only; candidates are never applied automatically.
    debian_compact = re.sub(r"[-.+]", "", debian)
    scored: list[PackageCandidate] = []
    for name in normalized:
        compact = re.sub(r"[-.+]", "", name)
        similarity = difflib.SequenceMatcher(None, debian, name).ratio()
        compact_similarity = difflib.SequenceMatcher(None, debian_compact, compact).ratio()
        score = max(similarity, compact_similarity)
        if score >= 0.42:
            match = "normalized-name" if compact == debian_compact else "similar-name"
            scored.append(PackageCandidate(name, score, match))
    scored.sort(key=lambda item: (-item.score, item.pacman))
    return scored[:limit]


def validate_mappings(mappings: Iterable[PackageMapping] | None = None,
                      lookup=None) -> list[DatabaseValidation]:
    mappings = list(mappings if mappings is not None else load_mappings().values())
    if lookup is None:
        from .dependencies import PacmanDatabase
        database = PacmanDatabase(installed={}, owners={})
        lookup = database.sync_version
    result: list[DatabaseValidation] = []
    for mapping in sorted(mappings, key=lambda item: item.debian):
        try:
            version = lookup(mapping.pacman)
            if version is None:
                result.append(DatabaseValidation(mapping, False, None, "not present in enabled Pacman sync databases"))
            else:
                result.append(DatabaseValidation(mapping, True, version))
        except (BridgeError, OSError) as exc:
            result.append(DatabaseValidation(mapping, False, None, str(exc)))
    return result

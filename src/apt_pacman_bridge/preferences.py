# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
"""Small, explicit APT-style package pin preferences for bridge repositories."""
from __future__ import annotations

import errno
import fnmatch
import os
import re
import stat
import tomllib
from dataclasses import dataclass
from pathlib import Path

from .errors import BridgeError

_SCHEMA_VERSION = 1
_DEFAULT_PRIORITY = 500
_MIN_PRIORITY = -1000
_MAX_PRIORITY = 1001
_PACKAGE_PATTERN_RE = re.compile(r"^[a-z0-9+.*?-]{1,128}$")
_REPOSITORY_PATTERN_RE = re.compile(r"^[a-z0-9][a-z0-9._*-]{0,127}$")
_SUITE_PATTERN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._/*-]{0,127}$")


@dataclass(frozen=True)
class PinRule:
    package: str = "*"
    repository: str | None = None
    suite: str | None = None
    version: str | None = None
    priority: int = _DEFAULT_PRIORITY
    order: int = 0

    @property
    def specificity(self) -> int:
        values = (self.package, self.repository, self.suite, self.version)
        exact = sum(bool(value) and not any(char in value for char in "*?") for value in values)
        constrained = sum(value is not None and value != "*" for value in values)
        return exact * 100 + constrained

    def matches(self, package: str, repository: str, suite: str, version: str) -> bool:
        return (
            fnmatch.fnmatchcase(package, self.package)
            and (self.repository is None or fnmatch.fnmatchcase(repository, self.repository))
            and (self.suite is None or fnmatch.fnmatchcase(suite, self.suite))
            and (self.version is None or fnmatch.fnmatchcase(version, self.version))
        )


@dataclass(frozen=True)
class PinDecision:
    priority: int
    rule: PinRule | None


@dataclass(frozen=True)
class AptPreferences:
    default_priority: int = _DEFAULT_PRIORITY
    pins: tuple[PinRule, ...] = ()
    held_packages: tuple[str, ...] = ()
    path: Path | None = None

    def decision(self, package: str, repository: str, suite: str, version: str) -> PinDecision:
        matches = [
            rule for rule in self.pins
            if rule.matches(package, repository, suite, version)
        ]
        if not matches:
            return PinDecision(self.default_priority, None)
        # Highest pin wins; equal priority uses the most constrained rule, then
        # declaration order so the file remains deterministic and reviewable.
        selected = max(matches, key=lambda rule: (rule.priority, rule.specificity, rule.order))
        return PinDecision(selected.priority, selected)

    def priority_for(self, package: str, repository: str, suite: str, version: str) -> int:
        return self.decision(package, repository, suite, version).priority


def preferences_path() -> Path:
    root = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")).expanduser()
    return root / "apt-pacman-bridge" / "preferences.toml"


def _priority(value: object, label: str) -> int:
    if type(value) is not int or value < _MIN_PRIORITY or value > _MAX_PRIORITY or value == 0:
        raise BridgeError(
            f"{label} must be an integer from {_MIN_PRIORITY} to {_MAX_PRIORITY}, excluding zero."
        )
    return value


def load_preferences(path: Path | None = None) -> AptPreferences:
    path = path or preferences_path()
    try:
        initial_metadata = path.lstat()
    except FileNotFoundError:
        return AptPreferences(path=path)
    except OSError as exc:
        raise BridgeError(f"Cannot inspect APT preferences {path}: {exc}") from exc
    if stat.S_ISLNK(initial_metadata.st_mode):
        raise BridgeError(f"APT preferences must be a regular, non-symlink file: {path}")
    descriptor = None
    try:
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(path, flags)
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise BridgeError(f"APT preferences must be a regular, non-symlink file: {path}")
        with os.fdopen(descriptor, "rb") as stream:
            descriptor = None
            raw = tomllib.load(stream)
    except BridgeError:
        raise
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise BridgeError(f"APT preferences must be a regular, non-symlink file: {path}") from exc
        raise BridgeError(f"Cannot read APT preferences {path}: {exc}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise BridgeError(f"Cannot read APT preferences {path}: {exc}") from exc
    finally:
        if descriptor is not None:
            os.close(descriptor)

    schema_version = raw.get("schema_version", _SCHEMA_VERSION)
    if type(schema_version) is not int or schema_version != _SCHEMA_VERSION:
        raise BridgeError(
            f"Unsupported APT preferences schema {schema_version!r}; expected {_SCHEMA_VERSION}."
        )
    allowed_top = {"schema_version", "default_priority", "pins", "held_packages"}
    unknown_top = set(raw) - allowed_top
    if unknown_top:
        raise BridgeError("Unknown APT preferences field(s): " + ", ".join(sorted(unknown_top)))
    default_priority = _priority(raw.get("default_priority", _DEFAULT_PRIORITY), "default_priority")
    raw_pins = raw.get("pins", [])
    if not isinstance(raw_pins, list):
        raise BridgeError("APT preferences [[pins]] must be an array of tables.")
    raw_holds = raw.get("held_packages", [])
    if (not isinstance(raw_holds, list)
            or any(not isinstance(name, str) or not re.fullmatch(r"[a-z0-9][a-z0-9+.-]{0,127}", name)
                   for name in raw_holds)
            or len(set(raw_holds)) != len(raw_holds)):
        raise BridgeError("held_packages must be an array of unique Debian package names.")

    pins: list[PinRule] = []
    allowed_pin = {"package", "repository", "suite", "version", "priority"}
    for index, item in enumerate(raw_pins):
        label = f"pins[{index}]"
        if not isinstance(item, dict):
            raise BridgeError(f"{label} must be a TOML table.")
        unknown = set(item) - allowed_pin
        if unknown:
            raise BridgeError(f"Unknown {label} field(s): " + ", ".join(sorted(unknown)))

        package = item.get("package", "*")
        if not isinstance(package, str) or not _PACKAGE_PATTERN_RE.fullmatch(package):
            raise BridgeError(f"Invalid package pattern in {label}: {package!r}")

        repository = item.get("repository")
        if repository is not None and (
            not isinstance(repository, str) or not _REPOSITORY_PATTERN_RE.fullmatch(repository)
        ):
            raise BridgeError(f"Invalid repository pattern in {label}: {repository!r}")

        suite = item.get("suite")
        if suite is not None and (
            not isinstance(suite, str) or not _SUITE_PATTERN_RE.fullmatch(suite)
            or any(part in ("", ".", "..") for part in suite.split("/"))
        ):
            raise BridgeError(f"Invalid suite pattern in {label}: {suite!r}")

        version = item.get("version")
        if version is not None and (
            not isinstance(version, str) or not version or len(version) > 200
            or any(char.isspace() or ord(char) < 0x20 for char in version)
            or not re.fullmatch(r"[A-Za-z0-9.+:~_*?%!-]+", version)
        ):
            raise BridgeError(f"Invalid version pattern in {label}: {version!r}")

        if package == "*" and repository is None and suite is None and version is None:
            raise BridgeError(f"{label} must constrain package, repository, suite or version; refusing a global catch-all pin.")

        pins.append(PinRule(
            package=package,
            repository=repository,
            suite=suite,
            version=version,
            priority=_priority(item.get("priority"), f"{label}.priority"),
            order=index,
        ))

    return AptPreferences(
        default_priority=default_priority,
        pins=tuple(pins),
        held_packages=tuple(raw_holds),
        path=path,
    )

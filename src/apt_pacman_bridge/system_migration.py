# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
"""Read-only full-system Pacman inventory, export, verification and install planning."""
from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import stat
import subprocess
import tempfile
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable
from urllib.parse import urlsplit, urlunsplit

from . import __version__
from .errors import BridgeError

_FORMAT = "apt-pacman-bridge-system-migration"
_FORMAT_VERSION = 1
_MAX_MANIFEST_BYTES = 64 * 1024 * 1024
_PACKAGE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9@._+-]{0,127}$")
_REPO_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$")
_FIELD_RE = re.compile(r"^([A-Za-z][A-Za-z ]*?)\s*:\s*(.*)$")


@dataclass(frozen=True)
class SystemMigrationReport:
    path: Path
    sha256: str
    package_count: int
    explicit_count: int
    dependency_count: int
    native_count: int
    foreign_count: int
    orphan_dependency_count: int
    repository_count: int
    source_architecture: str
    repository_unknown_package_count: int
    package_architectures: dict[str, int]


@dataclass(frozen=True)
class SystemMigrationVerification:
    path: Path
    sha256: str
    package_count: int
    explicit_count: int
    dependency_count: int
    native_count: int
    foreign_count: int
    repository_count: int
    source_architecture: str
    generated_at: str
    repository_unknown_package_count: int
    package_architectures: dict[str, int]

    def to_dict(self) -> dict:
        return asdict(self) | {"path": str(self.path)}


def _run(command: list[str], *, runner: Callable = subprocess.run,
         allow_no_result: bool = False) -> str:
    env = os.environ.copy()
    env["LC_ALL"] = "C"
    try:
        result = runner(command, check=False, capture_output=True, text=True,
                        encoding="utf-8", errors="replace", env=env)
    except OSError as exc:
        raise BridgeError(f"Cannot execute {' '.join(command)}: {exc}") from exc
    allowed_codes = {0, 1} if allow_no_result else {0}
    if result.returncode not in allowed_codes or (allow_no_result and result.returncode == 1 and result.stderr.strip()):
        detail = (result.stderr or result.stdout or "").strip()
        raise BridgeError(f"Command {' '.join(command)} failed ({result.returncode}): {detail[:1200]}")
    return result.stdout or ""


def _query_names(args: list[str], *, runner: Callable, allow_no_result: bool = False) -> set[str]:
    output = _run(["pacman", *args], runner=runner, allow_no_result=allow_no_result)
    names: set[str] = set()
    for line in output.splitlines():
        name = line.strip()
        if not name:
            continue
        if not _PACKAGE_NAME_RE.fullmatch(name) or name in names:
            raise BridgeError(f"Invalid or duplicate package name returned by pacman {' '.join(args)}: {name!r}")
        names.add(name)
    return names


def _parse_installed(output: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for line in output.splitlines():
        fields = line.split()
        if len(fields) != 2 or not _PACKAGE_NAME_RE.fullmatch(fields[0]) or not fields[1]:
            raise BridgeError(f"Unexpected pacman -Q output line: {line!r}")
        if fields[0] in result:
            raise BridgeError(f"Duplicate installed package in pacman output: {fields[0]}")
        result[fields[0]] = fields[1]
    return result


def _parse_info(output: str) -> dict[str, dict[str, str]]:
    packages: dict[str, dict[str, str]] = {}
    current: dict[str, str] = {}
    last_field: str | None = None

    def finish() -> None:
        if not current:
            return
        name = current.get("Name", "")
        if not _PACKAGE_NAME_RE.fullmatch(name) or name in packages:
            raise BridgeError(f"Invalid or duplicate package name in pacman -Qi output: {name!r}")
        packages[name] = dict(current)

    for line in output.splitlines():
        match = _FIELD_RE.match(line)
        if match:
            key, value = match.group(1).strip(), match.group(2).strip()
            if ((key == "Name" and "Name" in current)
                    or (key in {"Installed From", "Repository"} and "Name" in current)):
                finish()
                current = {}
            current[key] = value
            last_field = key
        elif line[:1].isspace() and last_field and line.strip():
            current[last_field] += "\n" + line.strip()
        elif not line.strip():
            continue
        elif current:
            raise BridgeError(f"Unrecognized continuation in pacman -Qi output: {line[:160]!r}")
    finish()
    return packages


def _split_package_values(value: str | None) -> list[str]:
    if not value or value.strip() in {"None", "(none)"}:
        return []
    values = [item for item in value.replace("\n", " ").split() if item not in {"None", "(none)"}]
    # Pacman's Depends On field can contain duplicate soname/package requirements;
    # preserve first-seen ordering while normalizing duplicate tokens.
    return list(dict.fromkeys(values))


def _optional_dependency_names(value: str | None) -> list[str]:
    names: list[str] = []
    for line in (value or "").splitlines():
        token = line.strip().split(maxsplit=1)[0] if line.strip() else ""
        name = re.split(r"[<>=:]+", token, maxsplit=1)[0]
        if name and _PACKAGE_NAME_RE.fullmatch(name):
            names.append(name)
    return sorted(set(names))


def _parse_groups(output: str, installed: set[str]) -> dict[str, list[str]]:
    result: dict[str, set[str]] = {}
    for line in output.splitlines():
        fields = line.split(maxsplit=1)
        if len(fields) != 2:
            raise BridgeError(f"Unexpected pacman -Qg output line: {line!r}")
        group, package = fields
        if not _REPO_NAME_RE.fullmatch(group) or not _PACKAGE_NAME_RE.fullmatch(package):
            raise BridgeError(f"Invalid group/package returned by pacman -Qg: {line!r}")
        if package in installed:
            result.setdefault(group, set()).add(package)
    return {group: sorted(names) for group, names in sorted(result.items())}


def _sanitize_server(value: str) -> str:
    """Remove URL credentials, query strings and fragments before export."""
    value = value.strip()
    if not value:
        return ""
    try:
        parsed = urlsplit(value)
        if not parsed.scheme:
            return value.split("?", 1)[0].split("#", 1)[0]
        host = parsed.hostname or ""
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        if parsed.port is not None:
            host = f"{host}:{parsed.port}"
        if parsed.username is not None or parsed.password is not None:
            # Never write credential-bearing URL userinfo to the manifest.
            pass
        return urlunsplit((parsed.scheme, host, parsed.path, "", ""))
    except ValueError:
        return "[invalid repository URL omitted]"


def _repository_inventory(*, runner: Callable) -> list[dict]:
    names_output = _run(["pacman-conf", "--repo-list"], runner=runner)
    names = [line.strip() for line in names_output.splitlines() if line.strip()]
    if len(names) != len(set(names)) or any(not _REPO_NAME_RE.fullmatch(name) for name in names):
        raise BridgeError("pacman-conf returned invalid or duplicate repository names.")
    repositories = []
    for name in names:
        servers_output = _run(["pacman-conf", "--repo", name, "Server"], runner=runner)
        servers = sorted({
            safe for line in servers_output.splitlines()
            if (safe := _sanitize_server(line))
        })
        repositories.append({"name": name, "servers": servers})
    return repositories


def _canonical_digest(payload: dict) -> str:
    encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True,
                         separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _collect_inventory(*, runner: Callable = subprocess.run,
                        lock_path: str | Path = "/var/lib/pacman/db.lck") -> dict:
    lock = Path(lock_path)
    if lock.exists():
        raise BridgeError(f"Pacman database lock exists at {lock}; wait for package operations to finish.")

    installed = _parse_installed(_run(["pacman", "-Q"], runner=runner))
    installed_names = set(installed)
    explicit = _query_names(["-Qqe"], runner=runner)
    dependencies = _query_names(["-Qqd"], runner=runner)
    native = _query_names(["-Qqn"], runner=runner)
    foreign = _query_names(["-Qqm"], runner=runner)
    orphan_dependencies = _query_names(["-Qdtq"], runner=runner, allow_no_result=True)
    info = _parse_info(_run(["pacman", "-Qi"], runner=runner))
    groups = _parse_groups(_run(["pacman", "-Qg"], runner=runner), installed_names)

    if set(info) != installed_names:
        missing = sorted(installed_names - set(info))
        extra = sorted(set(info) - installed_names)
        raise BridgeError(f"Pacman package database changed during inventory (missing info={missing[:5]}, extra={extra[:5]}).")
    if explicit & dependencies or explicit | dependencies != installed_names:
        raise BridgeError("Pacman explicit/dependency classifications do not partition the installed package database.")
    if native & foreign or native | foreign != installed_names:
        raise BridgeError("Pacman native/foreign classifications do not partition the installed package database.")
    if not orphan_dependencies.issubset(dependencies):
        raise BridgeError("Pacman orphan dependency query returned packages not marked as dependency-installed.")

    packages = []
    for name in sorted(installed_names):
        fields = info[name]
        version = installed[name]
        architecture = fields.get("Architecture", "")
        if not architecture:
            raise BridgeError(f"Pacman did not report an architecture for {name}.")
        reason = "explicit" if name in explicit else "dependency"
        origin = "repository" if name in native else "foreign"
        repository = fields.get("Installed From", "")
        if repository in {"", "local", "(none)", "None"}:
            repository = None
        package_groups = sorted(set(_split_package_values(fields.get("Groups"))))
        depends_on = _split_package_values(fields.get("Depends On"))
        optional_dependencies = _optional_dependency_names(fields.get("Optional Deps"))
        required_by = _split_package_values(fields.get("Required By"))
        optional_for = _split_package_values(fields.get("Optional For"))
        packages.append({
            "name": name,
            "version": version,
            "architecture": architecture,
            "install_reason": reason,
            "origin": origin,
            "repository": repository,
            "groups": package_groups,
            "depends_on": depends_on,
            "optional_dependencies": optional_dependencies,
            "required_by": required_by,
            "optional_for": optional_for,
        })

    repositories = _repository_inventory(runner=runner)
    repo_names = {item["name"] for item in repositories}
    unknown_repositories = sorted({
        item["repository"] for item in packages
        if item["repository"] is not None and item["repository"] not in repo_names
    })
    repository_unknown_packages = sorted({
        item["name"] for item in packages
        if item["origin"] == "repository" and item["repository"] is None
    })
    package_architectures = {
        architecture: sum(item["architecture"] == architecture for item in packages)
        for architecture in sorted({item["architecture"] for item in packages})
    }

    if (_parse_installed(_run(["pacman", "-Q"], runner=runner)) != installed
            or _query_names(["-Qqe"], runner=runner) != explicit
            or _query_names(["-Qqd"], runner=runner) != dependencies
            or _query_names(["-Qqn"], runner=runner) != native
            or _query_names(["-Qqm"], runner=runner) != foreign
            or _query_names(["-Qdtq"], runner=runner, allow_no_result=True) != orphan_dependencies):
        raise BridgeError("Pacman package state changed during inventory; discard this manifest and retry.")
    if lock.exists():
        raise BridgeError(f"Pacman database lock appeared during inventory at {lock}; discard this snapshot and retry.")

    try:
        os_release = platform.freedesktop_os_release()
    except (OSError, AttributeError):
        os_release = {}
    version_lines = _run(["pacman", "--version"], runner=runner).splitlines()
    version_match = next((match for line in version_lines
                          if (match := re.search(r"Pacman v[0-9][^\r\n]*", line))), None)
    pacman_version = version_match.group(0).strip() if version_match else "unknown"
    source = {
        "architecture": os.uname().machine,
        "kernel_release": os.uname().release,
        "os_id": os_release.get("ID"),
        "os_version": os_release.get("VERSION_ID"),
        "os_pretty_name": os_release.get("PRETTY_NAME"),
        "pacman_version": pacman_version,
    }
    explicit_native = sorted(explicit & native)
    explicit_foreign = sorted(explicit & foreign)
    dependency_only = sorted(dependencies)
    manifest = {
        "format": _FORMAT,
        "format_version": _FORMAT_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "bridge_version": __version__,
        "source": source,
        "repositories": repositories,
        "packages": packages,
        "package_groups": groups,
        "dependency_groups": {
            "explicit": sorted(explicit),
            "explicit_repository": explicit_native,
            "explicit_foreign": explicit_foreign,
            "dependencies": dependency_only,
            "orphan_dependencies": sorted(orphan_dependencies),
            "foreign_packages": sorted(foreign),
        },
        "summary": {
            "installed": len(installed_names),
            "explicit": len(explicit),
            "dependencies": len(dependencies),
            "native": len(native),
            "foreign": len(foreign),
            "orphan_dependencies": len(orphan_dependencies),
            "repositories": len(repositories),
            "groups": len(groups),
            "unknown_repository_labels": len(unknown_repositories),
            "repository_unknown_packages": len(repository_unknown_packages),
            "package_architecture_variants": len(package_architectures),
        },
        "unknown_repository_labels": unknown_repositories,
        "repository_unknown_packages": repository_unknown_packages,
        "package_architectures": package_architectures,
    }
    manifest["inventory_sha256"] = _canonical_digest(manifest)
    return manifest


def _safe_destination(path: str | Path, *, force: bool) -> Path:
    target = Path(path).expanduser()
    parent = target.parent
    if not target.name or parent.is_symlink() or not parent.exists() or not parent.is_dir():
        raise BridgeError("System migration manifest destination must have an existing, non-symlink parent directory.")
    target = parent.resolve(strict=True) / target.name
    if target.is_symlink() or (target.exists() and not force):
        raise BridgeError(f"Destination exists; use --force to replace it: {target}")
    if target.exists() and not target.is_file():
        raise BridgeError(f"Destination is not a regular file: {target}")
    return target


def export_system_manifest(destination: str | Path, *, force: bool = False,
                            runner: Callable = subprocess.run,
                            lock_path: str | Path = "/var/lib/pacman/db.lck") -> SystemMigrationReport:
    target = _safe_destination(destination, force=force)
    manifest = _collect_inventory(runner=runner, lock_path=lock_path)
    payload = (json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")
    if len(payload) > _MAX_MANIFEST_BYTES:
        raise BridgeError("System migration manifest exceeds the 64 MiB size limit.")
    descriptor, temp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=target.parent)
    temporary = Path(temp_name)
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        if force:
            os.replace(temporary, target)
        else:
            os.link(temporary, target, follow_symlinks=False)
            temporary.unlink()
        directory_fd = os.open(target.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    except Exception:
        try:
            os.close(descriptor)
        except OSError:
            pass
        temporary.unlink(missing_ok=True)
        raise
    summary = manifest["summary"]
    return SystemMigrationReport(
        target, hashlib.sha256(payload).hexdigest(), summary["installed"],
        summary["explicit"], summary["dependencies"], summary["native"],
        summary["foreign"], summary["orphan_dependencies"], summary["repositories"],
        manifest["source"]["architecture"], summary["repository_unknown_packages"],
        manifest["package_architectures"],
    )


def _unique_object(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise BridgeError(f"Duplicate JSON key in system migration manifest: {key!r}")
        result[key] = value
    return result


def _read_manifest(path: str | Path) -> tuple[dict, str]:
    source = Path(path).expanduser()
    try:
        descriptor = os.open(source, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError as exc:
        raise BridgeError(f"Cannot safely open system migration manifest {source}: {exc}") from exc
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise BridgeError("System migration manifest must be a regular, non-symlink file.")
        with os.fdopen(descriptor, "rb") as stream:
            raw = stream.read(_MAX_MANIFEST_BYTES + 1)
    except Exception:
        try:
            os.close(descriptor)
        except OSError:
            pass
        raise
    if len(raw) > _MAX_MANIFEST_BYTES:
        raise BridgeError("System migration manifest exceeds the 64 MiB size limit.")
    try:
        manifest = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise BridgeError(f"System migration manifest JSON is invalid: {exc}") from exc
    if not isinstance(manifest, dict) or manifest.get("format") != _FORMAT or type(manifest.get("format_version")) is not int or manifest["format_version"] != _FORMAT_VERSION:
        raise BridgeError("Unsupported system migration manifest format/version.")
    digest = manifest.get("inventory_sha256")
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise BridgeError("System migration manifest has no valid inventory SHA-256.")
    payload = dict(manifest)
    payload.pop("inventory_sha256")
    if _canonical_digest(payload) != digest:
        raise BridgeError("System migration manifest inventory SHA-256 does not match its content.")
    _validate_manifest(manifest)
    return manifest, hashlib.sha256(raw).hexdigest()


def _validate_manifest(manifest: dict) -> None:
    source = manifest.get("source")
    summary = manifest.get("summary")
    packages = manifest.get("packages")
    repositories = manifest.get("repositories")
    groups = manifest.get("package_groups")
    dependency_groups = manifest.get("dependency_groups")
    if not isinstance(source, dict) or not isinstance(summary, dict) or not isinstance(packages, list):
        raise BridgeError("System migration manifest is missing source, summary or packages data.")
    if (not isinstance(repositories, list) or not isinstance(groups, dict)
            or not isinstance(dependency_groups, dict)
            or not isinstance(manifest.get("unknown_repository_labels"), list)
            or any(not isinstance(item, str) for item in manifest["unknown_repository_labels"])
            or not isinstance(manifest.get("repository_unknown_packages"), list)
            or any(name not in {item.get("name") for item in packages if isinstance(item, dict)} for name in manifest["repository_unknown_packages"])
            or not isinstance(manifest.get("package_architectures"), dict)
            or any(not isinstance(key, str) or type(count) is not int or count < 0 for key, count in manifest["package_architectures"].items())):
        raise BridgeError("System migration manifest repository/group data is invalid.")
    architecture = source.get("architecture")
    if not isinstance(architecture, str) or not architecture or len(architecture) > 128:
        raise BridgeError("System migration manifest source architecture is invalid.")
    for field in ("kernel_release", "pacman_version"):
        if not isinstance(source.get(field), str) or not source[field]:
            raise BridgeError(f"System migration manifest source {field} is invalid.")
    if not isinstance(source.get("os_id"), (str, type(None))) or not isinstance(source.get("os_version"), (str, type(None))) or not isinstance(source.get("os_pretty_name"), (str, type(None))):
        raise BridgeError("System migration manifest operating-system metadata is invalid.")
    try:
        generated = datetime.fromisoformat(manifest.get("generated_at", ""))
    except (TypeError, ValueError) as exc:
        raise BridgeError("System migration manifest generated_at timestamp is invalid.") from exc
    if generated.tzinfo is None:
        raise BridgeError("System migration manifest generated_at must include a timezone.")
    if len(packages) > 100000 or len(repositories) > 1000:
        raise BridgeError("System migration manifest contains too many packages or repositories.")
    names: set[str] = set()
    for item in packages:
        if not isinstance(item, dict):
            raise BridgeError("System migration package entry must be an object.")
        name, version = item.get("name"), item.get("version")
        if not isinstance(name, str) or not _PACKAGE_NAME_RE.fullmatch(name) or name in names:
            raise BridgeError(f"Invalid or duplicate package entry: {name!r}")
        if not isinstance(version, str) or not version or any(ord(char) < 0x20 for char in version):
            raise BridgeError(f"Invalid version for package {name}.")
        if item.get("install_reason") not in {"explicit", "dependency"} or item.get("origin") not in {"repository", "foreign"}:
            raise BridgeError(f"Invalid classification for package {name}.")
        if not isinstance(item.get("architecture"), str) or not item["architecture"]:
            raise BridgeError(f"Invalid architecture for package {name}.")
        if item.get("repository") is not None and not isinstance(item.get("repository"), str):
            raise BridgeError(f"Invalid repository label for package {name}.")
        for field in ("groups", "depends_on", "optional_dependencies", "required_by", "optional_for"):
            values = item.get(field)
            if not isinstance(values, list) or any(not isinstance(value, str) for value in values):
                raise BridgeError(f"Invalid {field} list for package {name}.")
            if len(values) != len(set(values)):
                raise BridgeError(f"Duplicate value in {field} list for package {name}.")
        names.add(name)
    for field in ("installed", "explicit", "dependencies", "native", "foreign", "orphan_dependencies", "repositories", "groups", "unknown_repository_labels", "repository_unknown_packages", "package_architecture_variants"):
        if type(summary.get(field)) is not int or summary[field] < 0:
            raise BridgeError(f"Invalid system migration summary count: {field}")
    if summary["installed"] != len(packages):
        raise BridgeError("System migration package count does not match package entries.")
    if summary["explicit"] + summary["dependencies"] != len(packages) or summary["native"] + summary["foreign"] != len(packages):
        raise BridgeError("System migration package classifications do not partition the inventory.")
    if not isinstance(manifest.get("generated_at"), str) or not isinstance(manifest.get("bridge_version"), str):
        raise BridgeError("System migration generated_at or bridge_version is invalid.")
    if (summary["repositories"] != len(repositories) or summary["groups"] != len(groups)
            or summary["unknown_repository_labels"] != len(manifest["unknown_repository_labels"])
            or summary["repository_unknown_packages"] != len(manifest["repository_unknown_packages"])
            or summary["package_architecture_variants"] != len(manifest["package_architectures"])
            or sum(manifest["package_architectures"].values()) != len(packages)):
        raise BridgeError("System migration repository/group/architecture counts do not match their entries.")
    package_by_name = {item["name"]: item for item in packages}
    expected_sets = {
        "explicit": {name for name, item in package_by_name.items() if item["install_reason"] == "explicit"},
        "explicit_repository": {name for name, item in package_by_name.items() if item["install_reason"] == "explicit" and item["origin"] == "repository"},
        "explicit_foreign": {name for name, item in package_by_name.items() if item["install_reason"] == "explicit" and item["origin"] == "foreign"},
        "dependencies": {name for name, item in package_by_name.items() if item["install_reason"] == "dependency"},
        "foreign_packages": {name for name, item in package_by_name.items() if item["origin"] == "foreign"},
    }
    for field, expected in expected_sets.items():
        values = dependency_groups.get(field, [])
        if len(values) != len(set(values)) or set(values) != expected:
            raise BridgeError(f"System migration dependency group {field} does not match package classifications.")
    expected_orphans = {
        name for name, item in package_by_name.items()
        if item["install_reason"] == "dependency" and not item["required_by"] and not item["optional_for"]
    }
    if (len(dependency_groups.get("orphan_dependencies", [])) != len(set(dependency_groups.get("orphan_dependencies", [])))
            or set(dependency_groups.get("orphan_dependencies", [])) != expected_orphans):
        raise BridgeError("Orphan dependency list does not match reverse dependency metadata.")
    actual_native = sum(item["origin"] == "repository" for item in packages)
    actual_foreign = len(packages) - actual_native
    actual_explicit = len(expected_sets["explicit"])
    actual_dependencies = len(expected_sets["dependencies"])
    if (summary["native"] != actual_native or summary["foreign"] != actual_foreign
            or summary["explicit"] != actual_explicit or summary["dependencies"] != actual_dependencies
            or summary["orphan_dependencies"] != len(dependency_groups["orphan_dependencies"])):
        raise BridgeError("System migration summary counts do not match package classifications.")
    for group, members in groups.items():
        for name in members:
            if group not in package_by_name[name]["groups"]:
                raise BridgeError(f"Package group {group} is inconsistent for {name}.")
    actual_architectures: dict[str, int] = {}
    for item in packages:
        actual_architectures[item["architecture"]] = actual_architectures.get(item["architecture"], 0) + 1
    if actual_architectures != manifest["package_architectures"]:
        raise BridgeError("System migration package architecture counts do not match package entries.")
    expected_unknown_packages = {
        item["name"] for item in packages
        if item["origin"] == "repository" and item["repository"] is None
    }
    if set(manifest["repository_unknown_packages"]) != expected_unknown_packages or len(manifest["repository_unknown_packages"]) != len(expected_unknown_packages):
        raise BridgeError("Repository-unknown package list does not match package provenance fields.")
    if len(manifest["unknown_repository_labels"]) != len(set(manifest["unknown_repository_labels"])):
        raise BridgeError("Duplicate unknown repository labels in system migration manifest.")
    repo_names: set[str] = set()
    for repo in repositories:
        if not isinstance(repo, dict) or not isinstance(repo.get("name"), str) or not _REPO_NAME_RE.fullmatch(repo["name"]):
            raise BridgeError("Invalid repository entry in system migration manifest.")
        if repo["name"] in repo_names or not isinstance(repo.get("servers"), list) or any(not isinstance(url, str) for url in repo["servers"]):
            raise BridgeError("Duplicate or invalid repository servers in system migration manifest.")
        if len(repo["servers"]) != len(set(repo["servers"])):
            raise BridgeError(f"Duplicate server URL for repository {repo['name']}.")
        if any(_sanitize_server(url) != url for url in repo["servers"]):
            raise BridgeError(f"Repository {repo['name']} contains a credential/query-bearing or invalid server URL.")
        repo_names.add(repo["name"])
    for item in packages:
        label = item["repository"]
        if label is not None and label not in repo_names and label not in manifest["unknown_repository_labels"]:
            raise BridgeError(f"Package {item['name']} references an unlisted repository label {label!r}.")
    for group, members in groups.items():
        if not isinstance(group, str) or not _REPO_NAME_RE.fullmatch(group) or not isinstance(members, list):
            raise BridgeError("Invalid package group mapping.")
        if len(members) != len(set(members)) or any(name not in names for name in members):
            raise BridgeError(f"Package group {group} has duplicates or references an unknown package.")
    for name, item in package_by_name.items():
        if any(name not in groups.get(group, []) for group in item["groups"]):
            raise BridgeError(f"Package group membership is inconsistent for {name}.")
    for field in ("explicit", "explicit_repository", "explicit_foreign", "dependencies", "orphan_dependencies", "foreign_packages"):
        values = dependency_groups.get(field)
        if not isinstance(values, list) or any(name not in names for name in values):
            raise BridgeError(f"Invalid or unknown package in dependency group {field}.")


def verify_system_manifest(path: str | Path) -> SystemMigrationVerification:
    manifest, digest = _read_manifest(path)
    summary = manifest["summary"]
    return SystemMigrationVerification(
        Path(path).expanduser(), digest, summary["installed"], summary["explicit"],
        summary["dependencies"], summary["native"], summary["foreign"],
        summary["repositories"], manifest["source"]["architecture"],
        manifest["generated_at"], summary["repository_unknown_packages"],
        manifest["package_architectures"],
    )


def render_system_manifest_plan(path: str | Path, *, target_architecture: str | None = None) -> int:
    manifest, _digest = _read_manifest(path)
    source = manifest["source"]
    groups = manifest["dependency_groups"]
    target = target_architecture or os.uname().machine
    mismatch = source["architecture"] != target
    print("System Migration Install Plan")
    print(f"Source: {source.get('os_pretty_name') or 'unknown OS'} | {source['architecture']} | {source.get('pacman_version', 'unknown')}")
    print(f"Target architecture: {target}")
    print(f"Packages: {manifest['summary']['installed']} | Explicit: {manifest['summary']['explicit']} | Dependencies: {manifest['summary']['dependencies']}")
    print(f"Repositories: {manifest['summary']['repositories']} | Package groups: {manifest['summary']['groups']}")
    print("Package architectures:", ", ".join(f"{name}={count}" for name, count in manifest["package_architectures"].items()))
    if target == source["architecture"] and any(
        name not in {"any", target} for name in manifest["package_architectures"]
    ):
        print("NOTICE: Some packages use architecture-specific variants beyond the host label; confirm the target CPU supports those package builds.")
    if mismatch:
        print("BLOCKER: source and target architectures differ; inspect/rebuild foreign packages and do not blindly reuse package archives.")
    native_explicit = groups["explicit_repository"]
    foreign_explicit = groups["explicit_foreign"]
    print(f"\n1. Explicit repository packages ({len(native_explicit)}):")
    if native_explicit:
        print("pacman -S --needed -- " + " ".join(native_explicit))
    else:
        print("(none)")
    print(f"\n2. Explicit foreign/local packages ({len(foreign_explicit)}):")
    if foreign_explicit:
        for name in foreign_explicit:
            package = next(item for item in manifest["packages"] if item["name"] == name)
            print(f"{name} {package['version']} ({package.get('repository') or 'foreign; repository source not recorded'}) — reinstall/rebuild from its trusted source; not sent to pacman -S automatically")
    else:
        print("(none)")
    print(f"\n3. Dependencies ({len(groups['dependencies'])}): installed automatically as explicit roots are restored; {len(groups['orphan_dependencies'])} dependency-only package(s) have no current reverse dependency and need manual review.")
    print(f"\n4. Foreign packages total: {len(groups['foreign_packages'])}; all foreign packages are listed in the manifest for source review.")
    if manifest["summary"]["repository_unknown_packages"] or manifest["summary"]["unknown_repository_labels"]:
        print(f"Repository provenance needs review: {manifest['summary']['repository_unknown_packages']} package(s) without a repo label; {manifest['summary']['unknown_repository_labels']} label(s) absent from the current config.")
    if mismatch:
        return 1
    print("Plan only. No package commands were executed.")
    return 0


def render_system_manifest_report(report: SystemMigrationReport) -> None:
    print(f"System migration manifest exported: {report.path}")
    print(f"SHA-256: {report.sha256}")
    print(f"Architecture: {report.source_architecture}")
    print(f"Packages: {report.package_count} | Explicit: {report.explicit_count} | Dependencies: {report.dependency_count}")
    print(f"Native: {report.native_count} | Foreign: {report.foreign_count} | Orphan dependencies: {report.orphan_dependency_count}")
    print(f"Repositories: {report.repository_count}")
    print(f"Packages without exact repository provenance: {report.repository_unknown_package_count}")
    print("Package architectures:", ", ".join(f"{name}={count}" for name, count in report.package_architectures.items()))
    print("Manifest permissions: 0600 | Package operations: none")


def render_system_manifest_verification(report: SystemMigrationVerification) -> None:
    print(f"System migration manifest verified: {report.path}")
    print(f"SHA-256: {report.sha256}")
    print(f"Generated: {report.generated_at} | Architecture: {report.source_architecture}")
    print(f"Packages: {report.package_count} | Explicit: {report.explicit_count} | Dependencies: {report.dependency_count}")
    print(f"Native: {report.native_count} | Foreign: {report.foreign_count} | Repositories: {report.repository_count}")
    print(f"Packages without exact repository provenance: {report.repository_unknown_package_count}")
    print("Package architectures:", ", ".join(f"{name}={count}" for name, count in report.package_architectures.items()))
    print("JSON schema, package classification and inventory SHA-256: OK")


@dataclass(frozen=True)
class SystemMigrationComparison:
    source_manifest: str
    source_sha256: str
    target_architecture: str
    target_os: str | None
    target_package_count: int
    target_sync_package_count: int
    target_repositories: list[str]
    target_supported_architectures: list[str]
    compatible_package_architectures: list[str]
    incompatible_package_architectures: list[str]
    missing_repository_available: list[dict]
    missing_repository_unavailable: list[dict]
    missing_dependency_available: list[dict]
    missing_dependency_unavailable: list[dict]
    missing_foreign_packages: list[dict]
    installed_version_drift: list[dict]
    install_reason_drift: list[dict]
    origin_drift: list[dict]
    extra_target_packages: list[str]
    missing_repositories: list[str]
    added_repositories: list[str]
    changed_repositories: list[dict]
    blockers: list[str]
    warnings: list[str]
    source_package_count: int
    exact_installed_count: int
    generated_at: str

    @property
    def ready(self) -> bool:
        return not self.blockers

    def to_dict(self) -> dict:
        data = asdict(self)
        data["ready"] = self.ready
        data["status"] = "READY" if self.ready else "BLOCKED"
        data["summary"] = {
            "source_packages": self.source_package_count,
            "target_packages": self.target_package_count,
            "exact_installed": self.exact_installed_count,
            "missing_repository_available": len(self.missing_repository_available),
            "missing_repository_unavailable": len(self.missing_repository_unavailable),
            "missing_dependency_available": len(self.missing_dependency_available),
            "missing_dependency_unavailable": len(self.missing_dependency_unavailable),
            "missing_foreign_packages": len(self.missing_foreign_packages),
            "installed_version_drift": len(self.installed_version_drift),
            "install_reason_drift": len(self.install_reason_drift),
            "origin_drift": len(self.origin_drift),
            "extra_target_packages": len(self.extra_target_packages),
            "blockers": len(self.blockers),
            "warnings": len(self.warnings),
        }
        return data


def _query_sync_package_catalog(*, runner: Callable) -> dict[str, list[dict[str, str]]]:
    """Read the already-populated sync databases. Never refresh them here."""
    output = _run(["pacman", "-Sl"], runner=runner)
    catalog: dict[str, list[dict[str, str]]] = {}
    seen: set[tuple[str, str]] = set()
    for line in output.splitlines():
        fields = line.split()
        status = fields[3:]
        valid_status = (
            not status
            or status == ["[installed]"]
            or (len(status) == 2 and status[0] == "[installed:" and status[1].endswith("]"))
        )
        if len(fields) < 3 or not valid_status:
            raise BridgeError(f"Unexpected pacman -Sl output line: {line!r}")
        repository, name, version = fields[:3]
        if not _REPO_NAME_RE.fullmatch(repository) or not _PACKAGE_NAME_RE.fullmatch(name):
            raise BridgeError(f"Invalid repository/package in pacman -Sl output: {line!r}")
        if not version or any(ord(char) < 0x20 for char in version):
            raise BridgeError(f"Invalid sync package version in pacman -Sl output: {line!r}")
        identity = (repository, name)
        if identity in seen:
            raise BridgeError(f"Duplicate sync package entry: {repository}/{name}")
        seen.add(identity)
        catalog.setdefault(name, []).append({"repository": repository, "version": version})
    for candidates in catalog.values():
        candidates.sort(key=lambda item: (item["repository"], item["version"]))
    return catalog


def _query_target_architectures(*, runner: Callable) -> list[str]:
    output = _run(["pacman-conf", "Architecture"], runner=runner)
    architectures = [line.strip() for line in output.splitlines() if line.strip()]
    if not architectures or any(
        not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}", item)
        for item in architectures
    ):
        raise BridgeError("pacman-conf returned an empty or invalid Architecture setting.")
    return list(dict.fromkeys(architectures))


def _read_cpu_flags(cpuinfo_path: str | Path = "/proc/cpuinfo") -> set[str]:
    """Return CPU feature flags common to every online processor."""
    try:
        content = Path(cpuinfo_path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return set()
    processor_flags: list[set[str]] = []
    for line in content.splitlines():
        if re.match(r"^(flags|Features)\s*:", line):
            _key, values = line.split(":", 1)
            processor_flags.append(set(values.split()))
    if not processor_flags:
        return set()
    common = processor_flags[0]
    for flags in processor_flags[1:]:
        common &= flags
    return common


def _supported_target_architectures(
    configured: list[str],
    *,
    machine: str,
    cpu_flags: set[str],
) -> list[str]:
    """Intersect Pacman's configured architectures with CPU capabilities."""
    configured_set = set(configured)
    if machine != "x86_64":
        if "auto" in configured_set:
            return [machine]
        return sorted(configured_set)

    v2 = {
        "cx16", "lahf_lm", "popcnt", "pni",
        "sse4_1", "sse4_2", "ssse3",
    }
    v3_base = v2 | {
        "avx", "avx2", "bmi1", "bmi2", "f16c", "fma",
        "movbe", "xsave",
    }
    # Linux reports the LZCNT CPUID feature as "abm" on some CPUs
    # (including Intel), while other kernels expose "lzcnt".
    has_lzcnt = bool({"lzcnt", "abm"} & cpu_flags)
    v3_supported = v3_base.issubset(cpu_flags) and has_lzcnt
    v4 = v3_base | {"avx512f", "avx512bw", "avx512cd", "avx512dq", "avx512vl"}
    hardware = {"x86_64"}
    if v2.issubset(cpu_flags):
        hardware.add("x86_64_v2")
    if v3_supported:
        hardware.add("x86_64_v3")
    if v3_supported and v4.issubset(cpu_flags):
        hardware.add("x86_64_v4")
    if "auto" in configured_set:
        # Pacman's "auto" resolves the machine architecture; it does not
        # prove that micro-architecture-specific repository builds are enabled.
        return ["x86_64"]
    return sorted(hardware & configured_set)


def _comparison_package(package: dict, candidates: list[dict[str, str]]) -> dict:
    return {
        "name": package["name"],
        "source_version": package["version"],
        "install_reason": package["install_reason"],
        "origin": package["origin"],
        "source_repository": package.get("repository"),
        "sync_candidates": candidates,
    }


def _target_inventory_fingerprint(inventory: dict) -> str:
    fields = (
        "source",
        "repositories",
        "packages",
        "package_groups",
        "dependency_groups",
        "summary",
    )
    return _canonical_digest({field: inventory[field] for field in fields})


def compare_system_manifest(
    path: str | Path,
    *,
    runner: Callable = subprocess.run,
    lock_path: str | Path = "/var/lib/pacman/db.lck",
) -> SystemMigrationComparison:
    """Compare a verified source manifest against this target's live Pacman state."""
    source, source_digest = _read_manifest(path)
    lock = Path(lock_path)
    target = _collect_inventory(runner=runner, lock_path=lock)
    if lock.exists():
        raise BridgeError(f"Pacman database lock appeared before destination comparison at {lock}.")

    sync_catalog = _query_sync_package_catalog(runner=runner)
    target_architectures = _query_target_architectures(runner=runner)
    target_packages = {item["name"]: item for item in target["packages"]}
    source_packages = {item["name"]: item for item in source["packages"]}
    source_architecture = source["source"]["architecture"]
    target_architecture = target["source"]["architecture"]
    target_supported_architectures = _supported_target_architectures(
        target_architectures,
        machine=target_architecture,
        cpu_flags=_read_cpu_flags(),
    )

    compatible_architectures: list[str] = []
    incompatible_architectures: list[str] = []
    for architecture in sorted(source["package_architectures"]):
        if architecture == "any" or architecture in target_supported_architectures:
            compatible_architectures.append(architecture)
        else:
            incompatible_architectures.append(architecture)

    missing_repository_available: list[dict] = []
    missing_repository_unavailable: list[dict] = []
    missing_dependency_available: list[dict] = []
    missing_dependency_unavailable: list[dict] = []
    missing_foreign_packages: list[dict] = []
    installed_version_drift: list[dict] = []
    install_reason_drift: list[dict] = []
    origin_drift: list[dict] = []
    exact_installed = 0

    for name, package in source_packages.items():
        current = target_packages.get(name)
        if current is not None:
            if current["version"] == package["version"]:
                exact_installed += 1
            else:
                sync_candidates = sync_catalog.get(name, [])
                installed_version_drift.append({
                    "name": name,
                    "source_version": package["version"],
                    "target_version": current["version"],
                    "source_version_available_in_sync": any(
                        candidate["version"] == package["version"]
                        for candidate in sync_candidates
                    ),
                    "sync_candidates": sync_candidates,
                })
            if current["install_reason"] != package["install_reason"]:
                install_reason_drift.append({
                    "name": name,
                    "source_reason": package["install_reason"],
                    "target_reason": current["install_reason"],
                })
            if current["origin"] != package["origin"]:
                origin_drift.append({
                    "name": name,
                    "source_origin": package["origin"],
                    "target_origin": current["origin"],
                })
            continue

        candidates = sync_catalog.get(name, [])
        entry = _comparison_package(package, candidates)
        if package["origin"] == "foreign":
            missing_foreign_packages.append(entry)
        elif package["install_reason"] == "explicit":
            if candidates:
                missing_repository_available.append(entry)
            else:
                missing_repository_unavailable.append(entry)
        elif candidates:
            missing_dependency_available.append(entry)
        else:
            missing_dependency_unavailable.append(entry)

    source_repositories = {
        item["name"]: sorted(item["servers"]) for item in source["repositories"]
    }
    target_repositories = {
        item["name"]: sorted(item["servers"]) for item in target["repositories"]
    }
    source_repo_names = set(source_repositories)
    target_repo_names = set(target_repositories)
    missing_repositories = sorted(source_repo_names - target_repo_names)
    added_repositories = sorted(target_repo_names - source_repo_names)
    changed_repositories = [
        {
            "name": name,
            "source_servers": source_repositories[name],
            "target_servers": target_repositories[name],
        }
        for name in sorted(source_repo_names & target_repo_names)
        if source_repositories[name] != target_repositories[name]
    ]

    blockers: list[str] = []
    warnings: list[str] = []
    if source_architecture != target_architecture:
        blockers.append(
            f"CPU architecture mismatch: source {source_architecture}, target {target_architecture}."
        )
    if incompatible_architectures:
        blockers.append(
            "Target Pacman Architecture does not include required package architectures: "
            + ", ".join(incompatible_architectures)
            + "."
        )
    if missing_repository_unavailable:
        blockers.append(
            f"{len(missing_repository_unavailable)} missing explicit repository package(s) are absent from target sync databases."
        )
    if missing_dependency_unavailable:
        blockers.append(
            f"{len(missing_dependency_unavailable)} missing dependency package(s) are absent from target sync databases."
        )
    if missing_foreign_packages:
        blockers.append(
            f"{len(missing_foreign_packages)} missing foreign package(s) require a trusted-source rebuild/reinstall or an explicitly reviewed replacement."
        )
    if installed_version_drift:
        warnings.append(
            f"{len(installed_version_drift)} package(s) are installed at a different version from the source snapshot."
        )
    if install_reason_drift:
        warnings.append(
            f"{len(install_reason_drift)} package(s) have a different explicit/dependency install reason."
        )
    if origin_drift:
        warnings.append(
            f"{len(origin_drift)} package(s) changed between repository-backed and foreign origin."
        )
    if missing_repository_available:
        warnings.append(
            f"{len(missing_repository_available)} missing explicit repository package(s) are available in target sync databases but still need installation."
        )
    if missing_dependency_available:
        warnings.append(
            f"{len(missing_dependency_available)} missing dependency package(s) are available in target sync databases and can be resolved when explicit roots are installed."
        )
    if missing_repositories:
        warnings.append(
            "Source repositories are not configured on target: " + ", ".join(missing_repositories) + "."
        )
    if changed_repositories:
        warnings.append(
            f"{len(changed_repositories)} repository server configuration(s) differ from the source."
        )
    if source["source"].get("os_id") != target["source"].get("os_id"):
        warnings.append(
            f"Operating-system ID differs: source {source['source'].get('os_id')!r}, target {target['source'].get('os_id')!r}."
        )
    if source["source"].get("os_version") != target["source"].get("os_version"):
        warnings.append(
            f"Operating-system version differs: source {source['source'].get('os_version')!r}, target {target['source'].get('os_version')!r}."
        )
    if source["source"].get("pacman_version") != target["source"].get("pacman_version"):
        warnings.append(
            f"Pacman version differs: source {source['source'].get('pacman_version')!r}, target {target['source'].get('pacman_version')!r}."
        )
    if source["summary"]["repository_unknown_packages"]:
        warnings.append(
            f"Source has {source['summary']['repository_unknown_packages']} native package(s) without exact repository provenance."
        )
    if target["summary"]["repository_unknown_packages"]:
        warnings.append(
            f"Target has {target['summary']['repository_unknown_packages']} native package(s) without exact repository provenance."
        )

    if lock.exists():
        raise BridgeError(f"Pacman database lock appeared during destination comparison at {lock}.")
    final_target = _collect_inventory(runner=runner, lock_path=lock)
    final_sync_catalog = _query_sync_package_catalog(runner=runner)
    final_target_architectures = _query_target_architectures(runner=runner)
    if (
        _target_inventory_fingerprint(final_target) != _target_inventory_fingerprint(target)
        or final_sync_catalog != sync_catalog
        or final_target_architectures != target_architectures
    ):
        raise BridgeError(
            "Target Pacman package/repository/sync state changed during destination comparison; discard this report and retry."
        )
    if lock.exists():
        raise BridgeError(f"Pacman database lock appeared during destination comparison at {lock}.")

    return SystemMigrationComparison(
        source_manifest=str(Path(path).expanduser()),
        source_sha256=source_digest,
        target_architecture=target_architecture,
        target_os=target["source"].get("os_pretty_name"),
        target_package_count=target["summary"]["installed"],
        target_sync_package_count=len(sync_catalog),
        target_repositories=sorted(target_repo_names),
        target_supported_architectures=target_supported_architectures,
        compatible_package_architectures=compatible_architectures,
        incompatible_package_architectures=incompatible_architectures,
        missing_repository_available=missing_repository_available,
        missing_repository_unavailable=missing_repository_unavailable,
        missing_dependency_available=missing_dependency_available,
        missing_dependency_unavailable=missing_dependency_unavailable,
        missing_foreign_packages=missing_foreign_packages,
        installed_version_drift=sorted(installed_version_drift, key=lambda item: item["name"]),
        install_reason_drift=sorted(install_reason_drift, key=lambda item: item["name"]),
        origin_drift=sorted(origin_drift, key=lambda item: item["name"]),
        extra_target_packages=sorted(set(target_packages) - set(source_packages)),
        missing_repositories=missing_repositories,
        added_repositories=added_repositories,
        changed_repositories=changed_repositories,
        blockers=blockers,
        warnings=warnings,
        source_package_count=len(source_packages),
        exact_installed_count=exact_installed,
        generated_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
    )


def render_system_migration_comparison(report: SystemMigrationComparison) -> None:
    print("System Migration Destination Comparison")
    print(f"Status: {'READY' if report.ready else 'BLOCKED'}")
    print(f"Source: {report.source_manifest}")
    print(f"Source SHA-256: {report.source_sha256}")
    print(f"Target: {report.target_os or 'unknown OS'} | {report.target_architecture}")
    print(
        f"Packages: source {report.source_package_count} | target {report.target_package_count} "
        f"| exact installed {report.exact_installed_count}"
    )
    print(f"Target sync packages: {report.target_sync_package_count}")
    print(
        "Target CPU/Pacman architectures supported: "
        + (", ".join(report.target_supported_architectures) or "(none)")
    )
    print(
        "Package architectures compatible: "
        + (", ".join(report.compatible_package_architectures) or "(none)")
    )
    if report.incompatible_package_architectures:
        print(
            "Package architectures incompatible: "
            + ", ".join(report.incompatible_package_architectures)
        )
    print(
        "Missing explicit repository packages: "
        f"{len(report.missing_repository_available)} available in target repos, "
        f"{len(report.missing_repository_unavailable)} unavailable"
    )
    print(
        "Missing dependencies: "
        f"{len(report.missing_dependency_available)} available in target repos, "
        f"{len(report.missing_dependency_unavailable)} unavailable"
    )
    print(f"Missing foreign packages requiring manual action: {len(report.missing_foreign_packages)}")
    print(f"Installed version drift: {len(report.installed_version_drift)}")
    print(f"Install reason drift: {len(report.install_reason_drift)}")
    print(f"Package origin drift: {len(report.origin_drift)}")
    print(f"Extra target packages: {len(report.extra_target_packages)}")
    print(
        f"Repositories: {len(report.missing_repositories)} missing, "
        f"{len(report.added_repositories)} added, {len(report.changed_repositories)} URL/config changed"
    )
    if report.blockers:
        print("\nBlockers:")
        for item in report.blockers:
            print(f"  - {item}")
    if report.warnings:
        print("\nWarnings:")
        for item in report.warnings:
            print(f"  - {item}")

    detail_sections = [
        ("Missing explicit repository packages available", report.missing_repository_available),
        ("Missing explicit repository packages unavailable", report.missing_repository_unavailable),
        ("Missing dependencies available", report.missing_dependency_available),
        ("Missing dependencies unavailable", report.missing_dependency_unavailable),
        ("Missing foreign packages requiring manual action", report.missing_foreign_packages),
    ]
    for title, packages in detail_sections:
        if not packages:
            continue
        print(f"\n{title}:")
        for item in packages[:30]:
            candidates = ", ".join(
                f"{candidate['repository']}/{candidate['version']}"
                for candidate in item["sync_candidates"]
            ) or "no exact-name sync candidate"
            print(f"  - {item['name']} {item['source_version']} -> {candidates}")
        if len(packages) > 30:
            print(f"  ... {len(packages) - 30} more; use --json for the complete report.")

    for title, drift, fields in (
        ("Installed version drift", report.installed_version_drift, ("source_version", "target_version")),
        ("Install reason drift", report.install_reason_drift, ("source_reason", "target_reason")),
        ("Package origin drift", report.origin_drift, ("source_origin", "target_origin")),
    ):
        if not drift:
            continue
        print(f"\n{title}:")
        for item in drift[:30]:
            print(f"  - {item['name']}: {item[fields[0]]} -> {item[fields[1]]}")
        if len(drift) > 30:
            print(f"  ... {len(drift) - 30} more; use --json for the complete report.")

    if report.missing_repositories:
        print("\nSource repositories missing on target: " + ", ".join(report.missing_repositories))
    if report.added_repositories:
        print("\nAdditional target repositories: " + ", ".join(report.added_repositories))
    if report.changed_repositories:
        print("\nRepository server URL differences:")
        for item in report.changed_repositories[:30]:
            print(f"  - {item['name']}: source={item['source_servers']} target={item['target_servers']}")
        if len(report.changed_repositories) > 30:
            print(f"  ... {len(report.changed_repositories) - 30} more; use --json for the complete report.")
    if report.extra_target_packages:
        names = report.extra_target_packages[:30]
        print("\nExtra target packages: " + ", ".join(names))
        if len(report.extra_target_packages) > 30:
            print(f"  ... {len(report.extra_target_packages) - 30} more; use --json for the complete report.")
    if report.ready:
        print("\nREADY: no blocking package or architecture gaps detected.")
    print("Comparison is read-only. No repository refresh or package operation was executed.")


def render_system_migration_comparison_json(report: SystemMigrationComparison) -> None:
    print(json.dumps(report.to_dict(), ensure_ascii=False, sort_keys=True, indent=2))

# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
"""Build restricted, script-free Debian payloads as native pacman packages."""
from __future__ import annotations

import hashlib
import os
import re
import shlex
import shutil
import subprocess
import tempfile
from pathlib import Path, PurePosixPath

from .deb import DebPackage, extract_deb_payload, inspect_deb
from .dependencies import (
    PacmanDatabase,
    check_package_conflicts,
    pacman_architecture,
    resolve_dependencies,
    load_version_compatible,
)
from .errors import BridgeError


_VERSION_RE = re.compile(r"^[A-Za-z0-9.+~]+$")
_RELEASE_RE = re.compile(r"^[A-Za-z0-9.+~]+$")


def _makepkg_version(debian_version: str) -> tuple[int, str, str]:
    if ":" in debian_version:
        epoch_text, remainder = debian_version.split(":", 1)
        if not epoch_text.isdigit():
            raise BridgeError(f"Invalid Debian package epoch: {epoch_text!r}")
        epoch = int(epoch_text)
    else:
        epoch, remainder = 0, debian_version
    if "-" in remainder:
        upstream, revision = remainder.rsplit("-", 1)
    else:
        upstream, revision = remainder, "0"
    if not _VERSION_RE.fullmatch(upstream) or not _RELEASE_RE.fullmatch(revision):
        raise BridgeError(
            f"Debian version {debian_version!r} contains characters that cannot be mapped safely to pacman."
        )
    # makepkg only accepts numeric pkgrel values. Preserve Debian's revision
    # in pkgver so numeric and tilde ordering remains visible to pacman.
    mapped_pkgver = upstream + "+deb" + revision
    return epoch, mapped_pkgver, "1"


def _array(name: str, values: list[str] | tuple[str, ...]) -> str:
    if not values:
        return ""
    return f"{name}=({ ' '.join(shlex.quote(value) for value in values) })\n"


def _relations_to_pacman(field_value: str, architecture: str, relation_field: str = "") -> list[str]:
    from .dependencies import load_package_map, load_version_compatible, parse_relations
    package_map = load_package_map()
    version_compatible = load_version_compatible()
    result: list[str] = []
    for group in parse_relations(field_value, architecture):
        if len(group) != 1:
            raise BridgeError(f"Cannot translate alternative relation field safely: {field_value!r}")
        atom = group[0]
        target = package_map.get(atom.name, atom.name)
        if target != atom.name and atom.operator and atom.name not in version_compatible:
            raise BridgeError(
                f"{relation_field or 'Relationship'} {atom.name} maps to {target} with a version constraint; "
                "declare it in [version_compatible] only after verifying the version scheme."
            )
        if relation_field == "Provides" and atom.operator not in (None, "="):
            raise BridgeError("Debian Provides only supports unversioned or exact-version mappings in this converter.")
        value = target
        if atom.operator and atom.version:
            op = {"<<": "<", ">>": ">"}.get(atom.operator, atom.operator)
            value += op + atom.version
        result.append(value)
    return result


def _build_metadata(package: DebPackage, architecture: str, debian_architecture: str,
                    depends: tuple[str, ...], payload_root: Path) -> str:
    control = package.control
    epoch, pkgver, pkgrel = _makepkg_version(package.version)
    description = control.get("Description", "Imported Debian package").splitlines()[0].strip().replace("\r", " ").replace("\t", " ")
    if not description:
        description = "Imported Debian package"
    homepage = control.get("Homepage", "")
    licenses = control.get("License", "")
    license_values = [item.strip() for item in re.split(r"[,|]", licenses) if item.strip()]
    if not license_values:
        license_values = ["custom:unknown"]
    conflicts = _relations_to_pacman(
        control.get("Conflicts", "") + "," + control.get("Breaks", ""),
        debian_architecture, "Conflicts/Breaks",
    )
    provides = _relations_to_pacman(control.get("Provides", ""), debian_architecture, "Provides")
    replaces = _relations_to_pacman(control.get("Replaces", ""), debian_architecture, "Replaces")

    lines = [
        f"pkgname={shlex.quote(package.name)}",
        f"pkgver={shlex.quote(pkgver)}",
        f"pkgrel={shlex.quote(pkgrel)}",
        f"pkgdesc={shlex.quote(description)}",
        f"arch=({shlex.quote(architecture)})",
        f"license=({' '.join(shlex.quote(value) for value in license_values)})",
        f"url={shlex.quote(homepage)}",
        "options=(!strip)",
    ]
    if epoch:
        lines.append(f"epoch={epoch}")
    lines.extend([
        _array("depends", list(depends)).rstrip(),
        _array("conflicts", conflicts).rstrip(),
        _array("provides", provides).rstrip(),
        _array("replaces", replaces).rstrip(),
    ])
    return (
        "\n".join(line for line in lines if line)
        + "\n\npackage() {\n  install -dm755 \"$pkgdir\"\n  cp -a -- "
        + shlex.quote(str(payload_root))
        + "/. \"$pkgdir/\"\n}\n"
    )


def _preflight(package: DebPackage, payload: list[tuple[str, str]],
               database: PacmanDatabase,
               staged_packages: dict[str, str] | None = None,
               staged_provides: dict[str, list[tuple[str, str | None]]] | None = None) -> tuple[str, ...]:
    architecture = package.architecture
    from .repository import native_architecture
    dependency_architecture = native_architecture() if architecture == "all" else architecture
    pacman_architecture(architecture)
    version_compatible = load_version_compatible()
    conflicts = check_package_conflicts(
        package.control, database,
        architecture=dependency_architecture,
        version_compatible=version_compatible,
    )
    if conflicts:
        raise BridgeError("Installed package conflict(s): " + "; ".join(conflicts))
    collisions = database.check_file_collisions(package.name, payload)
    if collisions:
        preview = "; ".join(collisions[:12])
        extra = f" (+{len(collisions) - 12} more)" if len(collisions) > 12 else ""
        raise BridgeError("Payload file conflict(s): " + preview + extra)
    resolution = resolve_dependencies(
        package.control, dependency_architecture, database,
        version_compatible=version_compatible,
        staged_packages=staged_packages,
        staged_provides=staged_provides,
    )
    if resolution.missing:
        missing = "; ".join(resolution.missing)
        raise BridgeError(
            "Unresolved Debian dependencies. Install/map these with pacman first, then retry: " + missing
        )
    return resolution.pacman_depends


def build_deb_package(deb_path: str | Path, output_dir: str | Path | None = None,
                      database: PacmanDatabase | None = None,
                      staged_packages: dict[str, str] | None = None,
                      staged_provides: dict[str, list[tuple[str, str | None]]] | None = None,
                      defer_transaction_preflight: bool = False) -> Path:
    package = inspect_deb(deb_path)
    package.installable_by_policy()
    if os.geteuid() == 0:
        raise BridgeError("Do not build Debian packages as root; run the bridge as your normal user.")
    database = database or PacmanDatabase()
    host_arch = os.uname().machine
    target_arch = pacman_architecture(package.architecture)
    if target_arch not in ("any", pacman_architecture({"x86_64": "amd64", "aarch64": "arm64", "i686": "i386", "i386": "i386"}.get(host_arch, "unsupported"))):
        raise BridgeError(f"DEB architecture {package.architecture} does not match this host ({host_arch}).")

    output = Path(output_dir).expanduser().resolve() if output_dir else Path.cwd() / "dist"
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=f"apt-pacman-bridge-{package.name}-") as directory:
        work = Path(directory)
        payload_root = work / "root"
        payload = extract_deb_payload(package, payload_root)
        depends = _preflight(
            package, payload, database,
            staged_packages=staged_packages,
            staged_provides=staged_provides,
        )
        pkgdest = work / "pkgdest"
        pkgdest.mkdir()
        debian_arch = package.architecture
        if debian_arch == "all":
            from .repository import native_architecture
            debian_arch = native_architecture()
        pkgbuild = _build_metadata(package, target_arch, debian_arch, depends, payload_root)
        (work / "PKGBUILD").write_text(pkgbuild, encoding="utf-8")
        env = os.environ.copy()
        env["PKGDEST"] = str(pkgdest)
        env["SRCDEST"] = str(work / "sources")
        env["BUILDDIR"] = str(work / "build")
        env["PACKAGER"] = "APT-Pacman Bridge <bridge@localhost>"
        Path(env["SRCDEST"]).mkdir(parents=True, exist_ok=True)
        Path(env["BUILDDIR"]).mkdir(parents=True, exist_ok=True)
        command = ["makepkg", "--nodeps", "--noconfirm", "--force", "--clean"]
        proc = subprocess.run(command, cwd=work, env=env, text=True, capture_output=True, check=False)
        if proc.returncode:
            raise BridgeError("makepkg failed to build the safe payload package: " + (proc.stderr or proc.stdout).strip())
        candidates = sorted(pkgdest.glob(f"{package.name}-*-{target_arch}.pkg.tar.*"),
                            key=lambda item: item.stat().st_mtime, reverse=True)
        for built in candidates:
            query = subprocess.run(["pacman", "-Qp", str(built)],
                                   text=True, capture_output=True, check=False)
            info = subprocess.run(["bsdtar", "-xOf", str(built), ".PKGINFO"],
                                  text=True, capture_output=True, check=False)
            expected_arch = target_arch
            epoch, mapped_pkgver, mapped_pkgrel = _makepkg_version(package.version)
            expected_version = f"{epoch}:{mapped_pkgver}-{mapped_pkgrel}" if epoch else f"{mapped_pkgver}-{mapped_pkgrel}"
            valid_metadata = (
                info.returncode == 0
                and re.search(r"^pkgname = " + re.escape(package.name) + r"$", info.stdout, re.M)
                and re.search(r"^pkgver = " + re.escape(expected_version) + r"$", info.stdout, re.M)
                and re.search(r"^arch = " + re.escape(expected_arch) + r"$", info.stdout, re.M)
            )
            query_parts = query.stdout.strip().split()
            if query.returncode == 0 and len(query_parts) == 2 and query_parts[0] == package.name and query_parts[1] == expected_version and valid_metadata:
                if not defer_transaction_preflight:
                    dry_run = subprocess.run(
                        ["pacman", "-Up", "--print-format", "%n|%v|%s|%r", "--", str(built)],
                        text=True, capture_output=True, check=False,
                    )
                    if dry_run.returncode:
                        raise BridgeError(
                            "Pacman transaction preflight failed: "
                            + (dry_run.stderr or dry_run.stdout).strip()
                        )
                validate_pacman_package(built)
                candidate = output / built.name
                shutil.copy2(built, candidate)
                print("Built safe pacman package:", candidate)
                if not defer_transaction_preflight:
                    print("Pacman transaction preflight: OK")
                print("Debian maintainer scripts were not executed or included.")
                return candidate
        raise BridgeError("makepkg completed but the resulting pacman package failed metadata verification.")


def validate_pacman_package(path: str | Path) -> None:
    """Refuse scriptlets and default pacman hook paths, including a replaced artifact."""
    package = Path(path).expanduser().resolve()
    listing = subprocess.run(["bsdtar", "-tf", str(package)], text=True,
                             capture_output=True, check=False)
    if listing.returncode:
        raise BridgeError("Cannot inspect generated pacman package archive: " + listing.stderr.strip())
    reserved = {".INSTALL", ".PKGINFO", ".MTREE", ".BUILDINFO"}
    hook_dirs = ("usr/share/libalpm/hooks", "usr/lib/pacman/hooks", "etc/pacman.d/hooks")
    for raw in listing.stdout.splitlines():
        member = raw
        while member.startswith("./"):
            member = member[2:]
        member = member.rstrip("/")
        member_path = PurePosixPath(member)
        if (not member or member_path.is_absolute()
                or any(part in ("", ".", "..") for part in member_path.parts)
                or "\\" in member or "\x00" in member):
            raise BridgeError(f"Refusing pacman package with unsafe archive path: {raw!r}")
        if member in reserved:
            if member == ".INSTALL":
                raise BridgeError("Refusing pacman package with an .INSTALL scriptlet.")
            if member in {".PKGINFO", ".MTREE", ".BUILDINFO"}:
                # These are package metadata members; one of each is expected.
                continue
        if any(member == hook_dir or member.startswith(hook_dir + "/") for hook_dir in hook_dirs):
            raise BridgeError(f"Refusing pacman package with a Pacman hook: {member}")


def preflight_pacman_transaction(package_paths: list[str | Path] | tuple[str | Path, ...]) -> tuple[Path, ...]:
    """Validate every artifact and ask Pacman to solve the whole local-file transaction."""
    if not package_paths:
        raise BridgeError("A package transaction must contain at least one package.")
    paths = tuple(Path(item).expanduser().resolve() for item in package_paths)
    if len(set(paths)) != len(paths):
        raise BridgeError("A package transaction contains the same artifact more than once.")
    package_names: set[str] = set()
    for path in paths:
        if not path.is_file():
            raise BridgeError(f"Pacman package not found: {path}")
        validate_pacman_package(path)
        query = subprocess.run(["pacman", "-Qp", str(path)],
                               text=True, capture_output=True, check=False)
        if query.returncode:
            raise BridgeError("Refusing to transact a file that Pacman cannot identify: " + query.stderr.strip())
        fields = query.stdout.strip().split()
        if len(fields) != 2:
            raise BridgeError(f"Pacman returned malformed package identity for {path}.")
        if fields[0] in package_names:
            raise BridgeError(f"Transaction contains duplicate Pacman package name: {fields[0]}.")
        package_names.add(fields[0])
    command = ["pacman", "-Up", "--print-format", "%n|%v|%s|%r", "--", *(str(path) for path in paths)]
    dry_run = subprocess.run(command, text=True, capture_output=True, check=False)
    if dry_run.returncode:
        raise BridgeError(
            "Pacman transaction preflight failed: "
            + (dry_run.stderr or dry_run.stdout).strip()
        )
    return paths


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def install_pacman_packages(package_paths: list[str | Path] | tuple[str | Path, ...],
                            assume_yes: bool = False,
                            provenance: list[dict] | tuple[dict, ...] | None = None,
                            transaction_action: str = "install",
                            expected_before: dict[str, str | None] | None = None,
                            transaction_metadata: dict | None = None,
                            expected_archive_digests: dict[str, str] | None = None,
                            *, archive_lock_held: bool = False) -> int:
    """Install packages while excluding concurrent archive pruning."""
    from .lifecycle import archive_maintenance_lock

    if archive_lock_held:
        return _install_pacman_packages_unlocked(
            package_paths, assume_yes, provenance, transaction_action,
            expected_before, transaction_metadata, expected_archive_digests,
        )
    with archive_maintenance_lock():
        return _install_pacman_packages_unlocked(
            package_paths, assume_yes, provenance, transaction_action,
            expected_before, transaction_metadata, expected_archive_digests,
        )


def _install_pacman_packages_unlocked(
    package_paths: list[str | Path] | tuple[str | Path, ...],
    assume_yes: bool = False,
    provenance: list[dict] | tuple[dict, ...] | None = None,
    transaction_action: str = "install",
    expected_before: dict[str, str | None] | None = None,
    transaction_metadata: dict | None = None,
    expected_archive_digests: dict[str, str] | None = None,
) -> int:
    """Install all supplied local packages in one Pacman transaction and record lifecycle state."""
    from .lifecycle import (
        _query_archive_identity,
        begin_transaction,
        finish_transaction,
        query_installed_versions,
        store_package_archive,
    )

    if transaction_action not in {"install", "upgrade", "rollback"}:
        raise BridgeError("Package transaction action must be 'install', 'upgrade' or 'rollback'.")
    paths = preflight_pacman_transaction(package_paths)
    if provenance is not None and len(provenance) != len(paths):
        raise BridgeError("Lifecycle provenance count does not match the package transaction.")
    lifecycle_packages: list[dict] = []
    if expected_archive_digests is not None and not isinstance(expected_archive_digests, dict):
        raise BridgeError("Expected rollback archive digests must be a package-to-SHA-256 mapping.")
    for index, path in enumerate(paths):
        name, version = _query_archive_identity(path)
        raw_source = provenance[index] if provenance is not None else {
            "source_type": "local-pacman-package",
        }
        if not isinstance(raw_source, dict):
            raise BridgeError("Lifecycle provenance entries must be objects.")
        allowed = {"debian_name", "debian_version", "debian_sha256", "source_type", "repository", "repository_uri"}
        source = {key: value for key, value in raw_source.items() if key in allowed}
        source_type = source.get("source_type", "local-pacman-package")
        if source_type not in {"local-deb", "apt-repository", "local-pacman-package"}:
            raise BridgeError(f"Unsupported lifecycle provenance source type: {source_type!r}")
        debian_digest = source.get("debian_sha256")
        if debian_digest is not None and (
            not isinstance(debian_digest, str) or not re.fullmatch(r"[0-9a-f]{64}", debian_digest)
        ):
            raise BridgeError("Lifecycle DEB SHA-256 provenance is malformed.")
        for field in ("debian_name", "debian_version", "repository", "repository_uri"):
            value = source.get(field)
            if value is not None and not isinstance(value, str):
                raise BridgeError(f"Lifecycle provenance field {field!r} must be text.")
        if source_type in {"local-deb", "apt-repository"} and not source.get("debian_name"):
            raise BridgeError("Debian-derived package provenance must include its Debian package name.")
        if source_type == "apt-repository":
            if not source.get("repository") or not isinstance(source.get("repository_uri"), str) or not source["repository_uri"].startswith("https://"):
                raise BridgeError("APT repository provenance must include the repository name and HTTPS URI.")
        source["source_type"] = source_type
        artifact_digest = _sha256_file(path)
        expected_digest = None
        if expected_archive_digests is not None:
            expected_digest = expected_archive_digests.get(name)
            if (not isinstance(expected_digest, str)
                    or not re.fullmatch(r"[0-9a-f]{64}", expected_digest)
                    or artifact_digest != expected_digest):
                raise BridgeError(f"Rollback archive SHA-256 changed for {name}; refusing stale rollback.")
        archive_metadata = store_package_archive(
            path, name, version, archive_lock_held=True,
        )
        if expected_digest is not None and archive_metadata["package_archive_sha256"] != expected_digest:
            raise BridgeError(f"Stored rollback archive SHA-256 changed for {name}; refusing stale rollback.")
        lifecycle_packages.append({
            **source,
            **archive_metadata,
            "pacman_name": name,
            "expected_version": version,
            "artifact_sha256": artifact_digest,
        })

    names = [item["pacman_name"] for item in lifecycle_packages]
    if expected_archive_digests is not None and set(expected_archive_digests) != set(names):
        raise BridgeError("Expected rollback archive digest set does not match the package transaction.")
    before = query_installed_versions(names)
    if expected_before is not None:
        if set(expected_before) != set(names):
            raise BridgeError("Expected pre-transaction package snapshot does not match the artifact set.")
        actual_snapshot = {name: before.get(name) for name in names}
        if actual_snapshot != expected_before:
            raise BridgeError(
                "Installed package versions changed after upgrade confirmation; refusing stale transaction."
            )
    transaction_id = begin_transaction(
        transaction_action, lifecycle_packages, before, metadata=transaction_metadata,
    )

    command = ["pacman", "-U"]
    if assume_yes:
        command.append("--noconfirm")
    command += ["--", *(str(path) for path in paths)]
    if os.geteuid() != 0:
        if not shutil.which("sudo"):
            finish_transaction(transaction_id, 1, before)
            raise BridgeError("Installing requires root privileges; install sudo or run through an authorized desktop helper.")
        command.insert(0, "sudo")
    print(f"Executing one Pacman transaction for {len(paths)} package(s).")
    try:
        result = subprocess.run(command, check=False)
    except OSError as exc:
        after = query_installed_versions(names)
        finish_transaction(transaction_id, 127, after)
        raise BridgeError(f"Could not execute Pacman; transaction recorded for recovery: {exc}") from exc
    after = query_installed_versions(names)
    record = finish_transaction(transaction_id, result.returncode, after)
    print(f"Lifecycle transaction {transaction_id}: {record['status']}")
    if transaction_action in {"upgrade", "rollback"} and record.get("status") != "succeeded":
        return result.returncode or 1
    return result.returncode


def install_pacman_package(package_path: str | Path, assume_yes: bool = False,
                           provenance: dict | None = None) -> int:
    """Backward-compatible single-package wrapper with lifecycle tracking."""
    items = [provenance] if provenance is not None else None
    return install_pacman_packages([package_path], assume_yes=assume_yes, provenance=items)



def inspect_summary(package: DebPackage) -> str:
    control = package.control
    fields = [
        f"Package: {package.name}",
        f"Version: {package.version}",
        f"Architecture: {package.architecture}",
        f"Description: {control.get('Description', '').splitlines()[0]}",
        f"Depends: {control.get('Pre-Depends', '')}{', ' if control.get('Pre-Depends') and control.get('Depends') else ''}{control.get('Depends', '')}",
        f"Conflicts: {control.get('Conflicts', '')}",
        f"Maintainer scripts: {', '.join(package.scripts) if package.scripts else 'none'}",
        f"Conffiles: {'present' if package.conffiles else 'none'}",
        f"Triggers: {'present' if package.triggers else 'none'}",
        f"Policy: {'not eligible' if package.scripts or package.conffiles or package.triggers or control.get('Essential', '').lower() == 'yes' else 'eligible for dependency/file preflight'}",
    ]
    return "\n".join(fields)

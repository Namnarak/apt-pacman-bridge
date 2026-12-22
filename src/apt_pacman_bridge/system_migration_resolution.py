# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
"""Read-only dependency resolution and install ordering for full-system migrations."""
from __future__ import annotations

import heapq
import re
import subprocess
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from .errors import BridgeError
from .system_migration import (
    _PACKAGE_NAME_RE,
    _REPO_NAME_RE,
    _canonical_digest,
    _collect_inventory,
    _parse_info,
    _query_sync_package_catalog,
    _query_target_architectures,
    _read_cpu_flags,
    _read_manifest,
    _run,
    _supported_target_architectures,
    _target_inventory_fingerprint,
)


@dataclass(frozen=True)
class SystemMigrationDependencyPlan:
    source_manifest: str
    source_sha256: str
    target_architecture: str
    target_os: str | None
    source_package_count: int
    target_package_count: int
    target_sync_package_count: int
    target_inventory_sha256: str
    sync_catalog_sha256: str
    pacman_architectures: list[str]
    supported_target_architectures: list[str]
    requested_roots: list[str]
    pacman_packages: list[dict]
    pacman_install_groups: list[dict]
    source_dependency_groups: list[dict]
    additional_dependencies: list[str]
    missing_explicit_unavailable: list[dict]
    missing_dependency_unavailable: list[dict]
    missing_foreign_packages: list[dict]
    incompatible_package_architectures: list[str]
    total_download_size_bytes: int
    blockers: list[str]
    warnings: list[str]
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
            "sync_packages": self.target_sync_package_count,
            "requested_roots": len(self.requested_roots),
            "pacman_packages": len(self.pacman_packages),
            "desired_explicit": sum(
                item.get("desired_install_reason") == "explicit"
                for item in self.pacman_packages
            ),
            "desired_dependency": sum(
                item.get("desired_install_reason") == "dependency"
                for item in self.pacman_packages
            ),
            "additional_dependencies": len(self.additional_dependencies),
            "manual_foreign_packages": len(self.missing_foreign_packages),
            "missing_explicit_unavailable": len(self.missing_explicit_unavailable),
            "missing_dependency_unavailable": len(self.missing_dependency_unavailable),
            "incompatible_architectures": len(self.incompatible_package_architectures),
            "download_size_bytes": self.total_download_size_bytes,
            "blockers": len(self.blockers),
            "warnings": len(self.warnings),
        }
        return data


def _parse_print_plan(output: str, sync_catalog: dict[str, list[dict[str, str]]]) -> list[dict]:
    packages: list[dict] = []
    seen: set[str] = set()
    for line in output.splitlines():
        if not line:
            continue
        fields = line.split("|")
        if len(fields) != 5:
            raise BridgeError(f"Unexpected pacman dry-run print-format line: {line!r}")
        name, version, repository, size_text, architecture = fields
        if (not _PACKAGE_NAME_RE.fullmatch(name)
                or not version
                or not _REPO_NAME_RE.fullmatch(repository)
                or not size_text.isdigit()
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}", architecture)):
            raise BridgeError(f"Invalid package data in pacman dry-run output: {line!r}")
        if name in seen:
            raise BridgeError(f"Duplicate package in pacman dry-run output: {name}")
        if not any(
            item["repository"] == repository and item["version"] == version
            for item in sync_catalog.get(name, [])
        ):
            raise BridgeError(
                f"Pacman dry-run selected {repository}/{name} {version}, "
                "which is not present in the scanned sync catalog."
            )
        seen.add(name)
        packages.append({
            "name": name,
            "version": version,
            "repository": repository,
            "download_size_bytes": int(size_text),
            "architecture": architecture,
        })
    return packages


def _query_pacman_package_metadata(
    packages: list[dict],
    *,
    runner: Callable,
    batch_size: int = 128,
) -> dict[str, dict[str, str]]:
    if batch_size < 1 or batch_size > 256:
        raise BridgeError("Pacman metadata batch size must be between 1 and 256.")
    metadata: dict[str, dict[str, str]] = {}
    for offset in range(0, len(packages), batch_size):
        batch = packages[offset:offset + batch_size]
        targets = [f"{item['repository']}/{item['name']}" for item in batch]
        info_output = _run(["pacman", "-Si", *targets], runner=runner)
        parsed = _parse_info(info_output)
        expected_names = {item["name"] for item in batch}
        if set(parsed) != expected_names:
            missing = sorted(expected_names - set(parsed))
            unexpected = sorted(set(parsed) - expected_names)
            raise BridgeError(
                "Pacman -Si metadata batch did not match the selected package set; "
                f"missing={missing[:20]}, unexpected={unexpected[:20]}."
            )
        for item in batch:
            fields = parsed[item["name"]]
            if (fields.get("Repository") != item["repository"]
                    or fields.get("Version") != item["version"]
                    or fields.get("Architecture") != item["architecture"]):
                raise BridgeError(
                    f"Pacman sync metadata changed while resolving "
                    f"{item['repository']}/{item['name']}."
                )
            metadata[item["name"]] = fields
    return metadata


def _canonical_package_plan(packages: list[dict]) -> list[dict]:
    return sorted(packages, key=lambda item: item["name"])


def _annotate_desired_install_reasons(
    packages: list[dict],
    source_packages: dict[str, dict],
) -> list[dict]:
    result = []
    for item in packages:
        annotated = dict(item)
        source = source_packages.get(item["name"])
        annotated["desired_install_reason"] = (
            source["install_reason"] if source is not None else "dependency"
        )
        result.append(annotated)
    return result


def _dependency_capability_name(value: str) -> str | None:
    token = value.strip()
    if not token or token in {"None", "(none)"}:
        return None
    name = re.split(r"(?:>=|<=|=|>|<)", token, maxsplit=1)[0]
    return name if _PACKAGE_NAME_RE.fullmatch(name) else None


def _split_dependency_alternatives(value: str) -> list[list[str]]:
    alternatives: list[list[str]] = []
    for token in value.replace("\n", " ").split():
        group = [item for item in token.split("|") if item]
        if group:
            alternatives.append(group)
    return alternatives


def _component_order(nodes: set[str], prerequisites: dict[str, set[str]]) -> list[dict]:
    """Topologically order SCCs; dependency cycles remain grouped, never guessed apart."""
    index = 0
    indices: dict[str, int] = {}
    lowlinks: dict[str, int] = {}
    stack: list[str] = []
    on_stack: set[str] = set()
    components: list[list[str]] = []

    def visit(node: str) -> None:
        nonlocal index
        indices[node] = index
        lowlinks[node] = index
        index += 1
        stack.append(node)
        on_stack.add(node)
        for dependency in sorted(prerequisites.get(node, set()) & nodes):
            if dependency not in indices:
                visit(dependency)
                lowlinks[node] = min(lowlinks[node], lowlinks[dependency])
            elif dependency in on_stack:
                lowlinks[node] = min(lowlinks[node], indices[dependency])
        if lowlinks[node] == indices[node]:
            component: list[str] = []
            while True:
                member = stack.pop()
                on_stack.remove(member)
                component.append(member)
                if member == node:
                    break
            components.append(sorted(component))

    for node in sorted(nodes):
        if node not in indices:
            visit(node)

    component_for = {
        package: component_index
        for component_index, component in enumerate(components)
        for package in component
    }
    component_prerequisites: dict[int, set[int]] = {
        component_index: set() for component_index in range(len(components))
    }
    component_dependents: dict[int, set[int]] = {
        component_index: set() for component_index in range(len(components))
    }
    self_edges: set[str] = set()
    for package, deps in prerequisites.items():
        if package not in nodes:
            continue
        for dependency in deps & nodes:
            left = component_for[package]
            right = component_for[dependency]
            if left == right:
                if package == dependency:
                    self_edges.add(package)
                continue
            component_prerequisites[left].add(right)
            component_dependents[right].add(left)

    ready: list[tuple[tuple[str, ...], int]] = []
    for component_index, deps in component_prerequisites.items():
        if not deps:
            heapq.heappush(ready, (tuple(components[component_index]), component_index))

    ordered: list[dict] = []
    while ready:
        _, component_index = heapq.heappop(ready)
        members = components[component_index]
        cyclic = len(members) > 1 or any(member in self_edges for member in members)
        ordered.append({"packages": members, "cyclic": cyclic})
        for dependent in sorted(component_dependents[component_index]):
            component_prerequisites[dependent].discard(component_index)
            if not component_prerequisites[dependent]:
                heapq.heappush(ready, (tuple(components[dependent]), dependent))

    if len(ordered) != len(components):
        raise BridgeError("Internal dependency component ordering failed.")
    return ordered


def _source_dependency_order(source_packages: dict[str, dict], missing_names: set[str]) -> list[dict]:
    prerequisites = {name: set() for name in missing_names}
    for name in missing_names:
        package = source_packages[name]
        for dependency in package.get("depends_on", []):
            if dependency in missing_names and dependency != name:
                prerequisites[name].add(dependency)
        for dependent in package.get("required_by", []):
            if dependent in missing_names and dependent != name:
                prerequisites[dependent].add(name)
    return _component_order(missing_names, prerequisites)


def _pacman_dependency_order(
    packages: list[dict],
    metadata: dict[str, dict[str, str]],
) -> tuple[list[dict], list[str]]:
    names = {item["name"] for item in packages}
    providers: dict[str, set[str]] = {}
    for name, fields in metadata.items():
        for token in fields.get("Provides", "").replace("\n", " ").split():
            capability = _dependency_capability_name(token)
            if capability:
                providers.setdefault(capability, set()).add(name)

    prerequisites = {name: set() for name in names}
    warnings: list[str] = []
    for name in sorted(names):
        fields = metadata.get(name, {})
        for alternatives in _split_dependency_alternatives(fields.get("Depends On", "")):
            matches: set[str] = set()
            for token in alternatives:
                capability = _dependency_capability_name(token)
                if not capability:
                    continue
                if capability in names:
                    matches.add(capability)
                else:
                    matches.update(providers.get(capability, set()))
            matches.discard(name)
            if len(matches) == 1:
                prerequisites[name].update(matches)
            elif len(matches) > 1:
                warnings.append(
                    f"Dependency ordering for {name} is ambiguous across selected providers: "
                    + ", ".join(sorted(matches))
                    + ". Pacman still resolves the complete transaction."
                )
    return _component_order(names, prerequisites), warnings


def resolve_system_manifest_dependencies(
    path: str | Path,
    *,
    runner: Callable = subprocess.run,
    lock_path: str | Path = "/var/lib/pacman/db.lck",
    cpuinfo_path: str | Path = "/proc/cpuinfo",
    max_root_packages: int = 4096,
) -> SystemMigrationDependencyPlan:
    """Build a read-only target-specific migration closure using Pacman's sync solver."""
    source, source_digest = _read_manifest(path)
    lock = Path(lock_path)
    if lock.exists():
        raise BridgeError(f"Pacman database lock exists at {lock}; wait for package operations to finish.")

    target = _collect_inventory(runner=runner, lock_path=lock)
    sync_catalog = _query_sync_package_catalog(runner=runner)
    target_architectures = _query_target_architectures(runner=runner)
    target_packages = {item["name"]: item for item in target["packages"]}
    source_packages = {item["name"]: item for item in source["packages"]}
    target_names = set(target_packages)

    supported_architectures = _supported_target_architectures(
        target_architectures,
        machine=target["source"]["architecture"],
        cpu_flags=_read_cpu_flags(cpuinfo_path),
    )
    incompatible_architectures = sorted(
        architecture
        for architecture in source["package_architectures"]
        if architecture != "any" and architecture not in supported_architectures
    )

    missing_explicit_unavailable: list[dict] = []
    missing_dependency_unavailable: list[dict] = []
    missing_foreign: list[dict] = []
    requested_roots: list[str] = []
    all_missing: set[str] = set()

    for name, package in source_packages.items():
        if name in target_names:
            continue
        all_missing.add(name)
        candidates = sync_catalog.get(name, [])
        entry = {
            "name": name,
            "source_version": package["version"],
            "install_reason": package["install_reason"],
            "origin": package["origin"],
            "source_repository": package.get("repository"),
            "sync_candidates": candidates,
        }
        if package["origin"] == "foreign":
            missing_foreign.append(entry)
        elif candidates:
            requested_roots.append(name)
        elif package["install_reason"] == "explicit":
            missing_explicit_unavailable.append(entry)
        else:
            missing_dependency_unavailable.append(entry)

    blockers: list[str] = []
    warnings: list[str] = []
    if source["source"]["architecture"] != target["source"]["architecture"]:
        blockers.append(
            "CPU architecture mismatch: source "
            f"{source['source']['architecture']}, target {target['source']['architecture']}."
        )
    if incompatible_architectures:
        blockers.append(
            "Target Pacman Architecture does not support source package architectures: "
            + ", ".join(incompatible_architectures)
            + "."
        )
    if missing_explicit_unavailable:
        blockers.append(
            f"{len(missing_explicit_unavailable)} missing explicit repository package(s) "
            "are not available by exact name in target sync databases."
        )
    if missing_dependency_unavailable:
        blockers.append(
            f"{len(missing_dependency_unavailable)} missing dependency package(s) "
            "are not available by exact name in target sync databases."
        )
    if missing_foreign:
        blockers.append(
            f"{len(missing_foreign)} missing foreign package(s) require a trusted-source "
            "rebuild/reinstall or an explicitly reviewed replacement."
        )

    if len(requested_roots) > max_root_packages:
        blockers.append(
            f"Migration plan has {len(requested_roots)} exact-name roots; limit is "
            f"{max_root_packages} to keep Pacman resolver arguments bounded."
        )
        requested_roots = []

    pacman_packages: list[dict] = []
    pacman_install_groups: list[dict] = []
    additional_dependencies: list[str] = []
    pacman_metadata: dict[str, dict[str, str]] = {}
    solver_command: list[str] | None = None
    total_download_size = 0

    if requested_roots and not any(
        item.startswith("Target Pacman Architecture") or item.startswith("CPU architecture mismatch")
        for item in blockers
    ):
        solver_command = [
            "pacman", "-Sp", "--needed", "--print-format",
            "%n|%v|%r|%s|%a", "--", *sorted(requested_roots),
        ]
        try:
            output = _run(solver_command, runner=runner)
        except BridgeError as exc:
            blockers.append(
                "Pacman could not resolve the complete destination dependency closure: "
                + str(exc).replace("\n", " ")[:1200]
            )
        else:
            pacman_packages = _annotate_desired_install_reasons(
                _parse_print_plan(output, sync_catalog),
                source_packages,
            )
            selected_names = {item["name"] for item in pacman_packages}
            missing_roots = sorted(set(requested_roots) - selected_names)
            if missing_roots:
                blockers.append(
                    "Pacman dry-run did not include requested package(s): "
                    + ", ".join(missing_roots[:30])
                    + "."
                )
            if not pacman_packages:
                blockers.append("Pacman returned an empty dry-run plan for non-empty migration roots.")

            if pacman_packages and not missing_roots:
                pacman_metadata = _query_pacman_package_metadata(
                    pacman_packages,
                    runner=runner,
                )
                pacman_install_groups, order_warnings = _pacman_dependency_order(
                    pacman_packages,
                    pacman_metadata,
                )
                warnings.extend(order_warnings)
                additional_dependencies = sorted(selected_names - set(source_packages))
                unsupported_plan_architectures = sorted({
                    item["architecture"]
                    for item in pacman_packages
                    if item["architecture"] != "any"
                    and item["architecture"] not in supported_architectures
                })
                if unsupported_plan_architectures:
                    blockers.append(
                        "Pacman selected packages with unsupported architecture(s): "
                        + ", ".join(unsupported_plan_architectures)
                        + "."
                    )
            total_download_size = sum(item["download_size_bytes"] for item in pacman_packages)

    source_dependency_groups = _source_dependency_order(source_packages, all_missing)
    if any(group["cyclic"] for group in source_dependency_groups):
        warnings.append(
            "The source snapshot contains dependency cycle(s); keep each reported cycle "
            "together rather than installing its members one at a time."
        )
    if any(group["cyclic"] for group in pacman_install_groups):
        warnings.append(
            "The target dependency graph contains cycle(s); Pacman must handle each cycle "
            "as part of one transaction."
        )

    if source["summary"]["repository_unknown_packages"]:
        warnings.append(
            f"Source has {source['summary']['repository_unknown_packages']} repository-backed "
            "package(s) without exact repository provenance."
        )
    if target["summary"]["repository_unknown_packages"]:
        warnings.append(
            f"Target has {target['summary']['repository_unknown_packages']} repository-backed "
            "package(s) without exact repository provenance."
        )
    if additional_dependencies:
        warnings.append(
            f"Target sync versions add {len(additional_dependencies)} dependency package(s) "
            "not present in the source inventory."
        )

    if lock.exists():
        raise BridgeError(f"Pacman database lock appeared during migration dependency resolution at {lock}.")
    final_target = _collect_inventory(runner=runner, lock_path=lock)
    final_sync_catalog = _query_sync_package_catalog(runner=runner)
    final_target_architectures = _query_target_architectures(runner=runner)
    final_pacman_packages = pacman_packages
    final_pacman_metadata = pacman_metadata
    if solver_command is not None and pacman_packages:
        final_solver_output = _run(solver_command, runner=runner)
        final_pacman_packages = _annotate_desired_install_reasons(
            _parse_print_plan(final_solver_output, final_sync_catalog),
            source_packages,
        )
        final_pacman_metadata = _query_pacman_package_metadata(
            final_pacman_packages,
            runner=runner,
        )
    if (
        _target_inventory_fingerprint(final_target) != _target_inventory_fingerprint(target)
        or final_sync_catalog != sync_catalog
        or final_target_architectures != target_architectures
        or _canonical_package_plan(final_pacman_packages) != _canonical_package_plan(pacman_packages)
        or final_pacman_metadata != pacman_metadata
    ):
        raise BridgeError(
            "Target package state, repository sync catalog or architecture configuration changed "
            "during dependency resolution; discard this plan and retry."
        )
    if lock.exists():
        raise BridgeError(f"Pacman database lock appeared after migration dependency resolution at {lock}.")

    return SystemMigrationDependencyPlan(
        source_manifest=str(Path(path).expanduser().resolve()),
        source_sha256=source_digest,
        target_architecture=target["source"]["architecture"],
        target_os=target["source"].get("os_pretty_name"),
        source_package_count=len(source_packages),
        target_package_count=len(target_packages),
        target_sync_package_count=len(sync_catalog),
        target_inventory_sha256=_target_inventory_fingerprint(target),
        sync_catalog_sha256=_canonical_digest(sync_catalog),
        pacman_architectures=list(target_architectures),
        supported_target_architectures=list(supported_architectures),
        requested_roots=sorted(requested_roots),
        pacman_packages=pacman_packages,
        pacman_install_groups=pacman_install_groups,
        source_dependency_groups=source_dependency_groups,
        additional_dependencies=additional_dependencies,
        missing_explicit_unavailable=missing_explicit_unavailable,
        missing_dependency_unavailable=missing_dependency_unavailable,
        missing_foreign_packages=missing_foreign,
        incompatible_package_architectures=incompatible_architectures,
        total_download_size_bytes=total_download_size,
        blockers=blockers,
        warnings=warnings,
        generated_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
    )


def render_system_migration_dependency_plan(plan: SystemMigrationDependencyPlan) -> None:
    print("System Migration Dependency Resolution")
    print(f"Status: {'READY' if plan.ready else 'BLOCKED'}")
    print(f"Source: {plan.source_manifest}")
    print(f"Target: {plan.target_os or 'unknown OS'} | {plan.target_architecture}")
    print(
        f"Packages: source {plan.source_package_count} | target {plan.target_package_count} "
        f"| sync catalog {plan.target_sync_package_count}"
    )
    print(
        f"Roots: {len(plan.requested_roots)} | Pacman transaction packages: "
        f"{len(plan.pacman_packages)} | additional dependencies: {len(plan.additional_dependencies)}"
    )
    print(
        "Desired install reasons: "
        f"{sum(item.get('desired_install_reason') == 'explicit' for item in plan.pacman_packages)} explicit, "
        f"{sum(item.get('desired_install_reason') == 'dependency' for item in plan.pacman_packages)} dependency"
    )
    print(f"Estimated download size: {plan.total_download_size_bytes} bytes")
    print(f"Missing foreign packages requiring manual rebuild/review: {len(plan.missing_foreign_packages)}")

    for title, packages in (
        ("Missing explicit packages unavailable by exact name", plan.missing_explicit_unavailable),
        ("Missing dependency packages unavailable by exact name", plan.missing_dependency_unavailable),
        ("Missing foreign packages requiring manual recovery", plan.missing_foreign_packages),
    ):
        if packages:
            print(f"\n{title}:")
            for item in packages[:30]:
                print(f"  - {item['name']} {item['source_version']}")
            if len(packages) > 30:
                print(f"  ... {len(packages) - 30} more; use --json for the complete report.")

    if plan.blockers:
        print("\nBlockers:")
        for item in plan.blockers:
            print(f"  - {item}")
    if plan.warnings:
        print("\nWarnings:")
        for item in plan.warnings:
            print(f"  - {item}")

    if plan.pacman_packages:
        print("\nResolved Pacman candidates:")
        for item in plan.pacman_packages[:40]:
            reason = item.get("desired_install_reason", "unknown")
            size_mib = item["download_size_bytes"] / (1024 * 1024)
            print(
                f"  - {item['repository']}/{item['name']} {item['version']} "
                f"[{item['architecture']}; {reason}; {size_mib:.2f} MiB]"
            )
        if len(plan.pacman_packages) > 40:
            print(f"  ... {len(plan.pacman_packages) - 40} more; use --json for the complete report.")

    if plan.pacman_install_groups:
        print("\nTarget transaction dependency order (informational; install as one Pacman transaction):")
        for index, group in enumerate(plan.pacman_install_groups, 1):
            suffix = " [cycle: keep together]" if group["cyclic"] else ""
            print(f"  {index:03d}. " + ", ".join(group["packages"]) + suffix)
    if plan.source_dependency_groups:
        print("\nSource dependency order for missing packages (review only):")
        for index, group in enumerate(plan.source_dependency_groups[:40], 1):
            suffix = " [cycle: keep together]" if group["cyclic"] else ""
            print(f"  {index:03d}. " + ", ".join(group["packages"]) + suffix)
        if len(plan.source_dependency_groups) > 40:
            print(f"  ... {len(plan.source_dependency_groups) - 40} more; use --json for the complete report.")
    if plan.additional_dependencies:
        print("\nAdditional target dependencies: " + ", ".join(plan.additional_dependencies[:50]))
        if len(plan.additional_dependencies) > 50:
            print(f"  ... {len(plan.additional_dependencies) - 50} more.")

    if plan.ready:
        if not plan.requested_roots:
            print("\nREADY: all source packages are already present on the destination; no repository transaction is needed.")
        else:
            print("\nREADY: Pacman resolved the complete repository package transaction.")
    print("Resolution is read-only: no sync refresh, package download, install, remove or upgrade was executed.")
    print("The listed order is informational. Execute repository packages as one Pacman transaction.")

def render_system_migration_dependency_plan_json(plan: SystemMigrationDependencyPlan) -> None:
    import json
    print(json.dumps(plan.to_dict(), ensure_ascii=False, sort_keys=True, indent=2))

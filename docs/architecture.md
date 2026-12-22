# Architecture

The executable has four layers:

1. `cli.py` identifies the invoked command and protects global operations from provider-specific interception.
2. `registry.py` dispatches only explicitly supported, package-scoped requests to registered providers.
3. `providers/` contains repository-specific and vendor-specific command handlers. The Anthropic Claude Desktop provider is evaluated before the generic APT repository provider.
4. `compatibility.py` owns the schema-versioned Debian-to-pacman alias database, legacy-map migration reads, candidate discovery and live Pacman target validation.

`apt.py` contains the Debian metadata parser and URL validation. `repository.py` owns TOML repository configuration, signing-key fingerprint pinning, Release verification, Packages index refresh and cached-index verification. `repository_install.py` selects package candidates from those authenticated indexes and verifies each downloaded `.deb` against its signed package record. `transactions.py` stages multiple inputs, checks their dependency/conflict/file relationships and builds one local Pacman transaction. `package_builder.py` performs safe conversion and asks Pacman to preflight and execute the combined package-file operation. `closure.py` resolves recursive Debian package dependencies from authenticated APT indexes, while `repository_install.py` downloads the completed closure and builds one combined transaction. `lifecycle.py` records bridge-managed ownership, immutable package archives and transaction state; `recovery.py` verifies rollback plans and restores prior package versions through one lifecycle-aware Pacman transaction. `lifecycle_cli.py` exposes safe removal, diagnostic recovery and explicit rollback commands.

## Universal APT repository engine (v0.2.0)

Each repository has a TOML source file under `sources.d/`. HTTPS only, a full pinned OpenPGP fingerprint, signed `InRelease` or detached `Release.gpg`, `Valid-Until`, SHA-256 index verification, same-origin redirects and bounded download/decompression are required. Search/show re-verifies the cached Release signature and index digest before reading metadata.

## Debian package path (v0.3.0)

`deb.py` reads the Debian ar archive and control metadata, rejects package types outside the installation policy, and extracts payload files into a temporary staging root with path, symlink, hardlink, file-type and size checks. It does not call `dpkg`, execute maintainer scripts, or run code from the package.

`dependencies.py` parses a conservative subset of Debian relationship fields, compares Debian versions, maps package names through an explicit user-owned TOML map, checks installed and sync-database dependencies, and checks known package conflicts. For a mapped package with a versioned relationship, the user must explicitly declare `[version_compatible] name = true` after verifying the two version schemes are comparable.

`package_builder.py` writes a controlled PKGBUILD, invokes `makepkg` as the normal user, and verifies the generated package name, version and architecture with Pacman and `.PKGINFO`. Only after that stage does the separate install path invoke `pacman -U`, allowing Pacman to own its transaction and prompt.

The converter deliberately rejects Debian maintainer scripts, conffiles, triggers, `Essential: yes`, `Multi-Arch` other than `no`, Pacman `.INSTALL` scriptlets and standard Pacman hook directories. It also scans the generated pacman package again immediately before install, and performs a `pacman -Up` transaction preview before exposing the build artifact. Recommends/Suggests, alternatives, multiarch, diversions, maintainer hooks and full Debian lifecycle semantics remain unsupported. Those are policy gaps, not silently ignored metadata.


## Compatibility database (v0.4.0)

`compatibility.py` stores explicit reviewed mappings in `compatibility.toml` under the user's XDG config directory. The database has a schema version, is written atomically with mode `0600`, validates package names and mapping fields, and records evidence/source with a per-mapping version-comparison mode. Existing `package-map.toml` files remain readable as legacy entries; new database entries take precedence without silently deleting legacy data.

`compat suggest` compares a Debian package name with package names from the local Pacman sync databases. It only emits candidates; it never auto-approves mappings. `compat add` requires an evidence note and verifies that the selected Pacman target exists in the enabled sync databases. `compat validate` rechecks targets against the current sync databases. Versioned Debian relationships on aliases remain blocked unless the mapping explicitly opts into comparable version schemes.


## Universal Package Transaction Engine (v0.5.0)

The transaction planner accepts up to 64 local `.deb` files or packages selected from configured, signature-verified repositories. It inspects and policy-checks every input before building. It rejects duplicate Debian package identities, staged `Conflicts`/`Breaks`, insufficient versions for dependencies supplied in the same transaction, and payload path collisions between packages (shared directories are allowed).

Dependencies satisfied by packages staged in the same transaction are compared using their original Debian versions and emitted as unversioned local package dependencies in generated PKGBUILDs; Pacman then validates the complete package set with one `pacman -Up` call. External dependencies must already be installed or resolvable from Pacman sync databases through identity names or explicit compatibility mappings. The bridge does not recursively download the full transitive Debian dependency closure.

For installation, every generated archive is revalidated, Pacman identifies each file and a combined `pacman -Up` preflight is repeated immediately before one `pacman -U` invocation. The bridge does not run Debian maintainer scripts and does not claim an automatic rollback journal. Live package installation is not part of the automated test suite.


## Package Lifecycle Manager (v0.6.0)

`lifecycle.py` stores one schema-versioned JSON state file under `$XDG_STATE_HOME/apt-pacman-bridge/`. It records bridge-managed package provenance, built-artifact/DEB checksums, installed version, transaction IDs and per-transaction before/after snapshots for affected packages. A private lock file serializes readers/writers and the combined registry/history state is updated through one fsynced atomic replacement.

Install flow writes a pending journal record before calling Pacman. It only claims package ownership when Pacman exits successfully and `pacman -Q` confirms every expected package version. If the process is interrupted or the observed state differs, the record remains pending/failed/incomplete for `lifecycle recover` to diagnose.

`lifecycle remove` accepts only a bridge-managed package whose current installed version still matches its recorded version, then invokes plain `pacman -R` without recursive dependency removal or cascade. `lifecycle forget` can clear stale ownership metadata only when Pacman confirms the package is already absent. Pre-existing packages are not automatically claimed. Recovery diagnostics never mutate package state; explicit rollback is implemented separately and requires a verified upgrade archive journal.


## Recursive Dependency Closure Resolver (v0.8.0)

`closure.py` constructs a repository catalog from verified Packages indexes and resolves root package dependencies recursively before downloading archives. It supports the implemented `Pre-Depends`/`Depends` subset, OR groups, simple Debian version operators, native/`all` architecture candidates and cycle detection. For an OR group it prefers an already-installed or Pacman sync-database provider across all alternatives before adding an APT-derived package. APT candidates are ordered by Debian version, and the resolver backtracks to older candidates when a newer candidate's own closure cannot be completed.

A closure is limited to 64 APT-derived packages, 8 GiB total archive size (2 GiB per archive), 64 dependency levels and 4,096 candidate-search steps. Unrestricted resolution requires usable, verified indexes for all enabled repositories that support the host architecture; `--repo` restricts the APT candidate catalog to that source. `preferences.py` applies the supported TOML pin subset: highest matching priority, then specificity, then declaration order. Pacman sync packages are recorded as external providers so Pacman can solve their own transitive dependency graph during the final transaction.

Before conversion, `repository_install.py` verifies each downloaded archive against the SHA-256 and size from the signed index and checks that package identity, architecture and relationship fields match the DEB control metadata. `Provides` records create a concrete-provider index. Versioned virtual constraints require a versioned `Provides: capability (= version)`; unversioned Provides cannot satisfy a versioned request. Conflict/Breaks checks run against installed direct Pacman mappings and the staged DEB set, including staged virtual providers. `transactions.py` forwards staged Provides to each package build so individual PKGBUILD preflight and the combined Pacman transaction agree. All APT-derived packages are then built and passed together to one Pacman transaction preflight.


## APT-style Preferences and Virtual Providers (v0.8.0)

`preferences.py` loads a strict schema-versioned TOML file from `$XDG_CONFIG_HOME/apt-pacman-bridge/preferences.toml`. A rule may match a concrete package pattern, repository name, configured suite and/or Debian version pattern. Negative priorities exclude candidates. The selection policy is highest matching priority, then specificity, then later declaration. This intentionally does not parse the system APT preferences file or model every release/origin selector.

`closure.py` indexes each valid `Provides` entry from the APT Packages catalog. Direct concrete package matches and virtual providers share the same Debian version/candidate selection pipeline. Versioned Provides accept only the Debian-supported equality form in this implementation. Explicit version selection is restricted to concrete roots. The graph checks Conflicts/Breaks against other selected concrete packages and their staged virtual Provides; `transactions.py` repeats staged virtual relationship validation for local DEB transactions and carries the provider map into the build-time dependency check.


## Read-only Upgrade Planner (v0.9.0)

`upgrade.py` consumes `lifecycle.load_managed_packages()` and the Pacman installed-version snapshot. Only records with a concrete Debian package name, original Debian version, eligible Bridge provenance and matching tracked Pacman installed version can become upgrade roots. Native/untracked Pacman packages are not inferred. The candidate catalog is loaded once from cached verified repository indexes and ranked using the v0.8.0 preference policy.

The planner compares Debian versions (not converted Pacman package versions), reports current/upgrade/held/unavailable/drifted/unknown/downgrade states, and resolves all selected upgrade roots as one dependency closure. `closure.py` accepts `replacing_packages` so the old installed version of a package being replaced does not create a false conflict; staged candidate relationships are still checked against one another. A separate blocked-candidate set prevents held, drifted, unknown-baseline and downgrade-selected packages from being silently pulled into the closure. Drifted/unknown installed packages are also removed from the dependency-provider view so an arbitrary Pacman version cannot satisfy a Debian constraint by numeric coincidence.

At v0.9.0, `upgrade_cli.py` required `--plan-only` and only printed root versions, pin priorities, dependency graph, additional APT package count and closure blockers. That original planner did not call the downloader, DEB transaction builder, package builder, lifecycle transaction writer or Pacman install commands. The confirmed executor was added in v0.10.0 below.


## Confirmed Upgrade Executor (v0.10.0)

`AptUpgradeExecutor` owns a fresh `PacmanDatabase`, lifecycle package snapshot and preferences object, then delegates candidate/closure construction to `AptUpgradePlanner`. Apply mode refuses root execution, requires a proceedable plan, verifies every root still resolves to the exact candidate version/repository/digest and rejects Debian/Pacman identity mismatches before downloading. Each archive is downloaded through the same signed-index SHA-256/size and DEB-control verifier used by repository install.

All closure DEBs are converted by `build_deb_transaction` into a temporary private cache directory. For packages being replaced, the build-time dependency/conflict view omits their old installed package records, while retaining the Pacman file-owner database; the final combined `pacman -Up` preflight always runs against the real Pacman database. The executor additionally verifies built artifact order, Debian metadata, repository URI, DEB digest, package name and exact `_makepkg_version` result before displaying the UPDATE/INSTALL diff.

The user must type `UPGRADE` unless `--yes` is explicitly present with `--apply`. Before downloading, the executor refuses to overwrite native/untracked Pacman packages, packages whose Lifecycle ownership has drifted, or dependencies for which the selected APT version would be a downgrade from the trusted Debian baseline. After consent, the executor re-reads the complete installed Pacman package map and Lifecycle ownership for all staged identities. The installer receives `expected_before`, repeats the local-file preflight, compares live installed versions to the snapshot again before recording a transaction, then invokes a single `pacman -U`. If Pacman exits successfully but Lifecycle cannot verify every expected installed version, the executor returns failure rather than reporting a successful upgrade. Lifecycle accepts action `upgrade` as an install-like transaction for expected-version verification and ownership refresh; failures remain recovery candidates without replacing existing package ownership metadata.

No rollback is claimed. Package databases may be partially changed by an interrupted external Pacman process; Lifecycle history remains diagnostic and the user must inspect `lifecycle recover`. The generic APT `upgrade` alias is unchanged and continues to route to its existing backend.


## Upgrade Archive Retention and Recovery (v0.11.0)

`lifecycle.store_package_archive` copies each package archive through an `O_NOFOLLOW` file descriptor into `$XDG_STATE_HOME/apt-pacman-bridge/archives/`. It accepts only non-empty regular files up to 2 GiB, computes SHA-256 while copying, verifies the copied bytes, and re-identifies the persisted Pacman archive before returning its relative reference. The state directory and archive directory are private (`0700`); stored package files are `0600`. Lifecycle package ownership stores the relative path, digest and size alongside the existing `artifact_sha256`.

Before an upgrade, `capture_upgrade_rollback_snapshot` builds a per-package restore map for every package already installed in the selected closure. It prefers the Lifecycle archive store. For older package entries without a stored archive it searches `pacman-conf CacheDir` and the Bridge's historical build cache, accepting a candidate only if Pacman identifies the exact package name/version and its bytes match the Lifecycle `artifact_sha256`. At most 8 GiB of previous archives are snapshotted for one upgrade. A missing/mismatched archive blocks the upgrade before user consent. The upgrade Lifecycle record stores `rollback_packages`, `restore_managed` and the retain-new-dependencies policy before calling Pacman.

`LifecycleRecoveryManager.plan_rollback` accepts only upgrade transactions with a valid journal, and handles `succeeded`, `pending`, `failed` and `incomplete` original statuses. For every package it compares live Pacman state with the recorded `before` and expected post-upgrade version. Packages already at the previous version are included again with their exact archive so Lifecycle ownership can be reconciled after an interrupted rollback; expected new versions or absent formerly-installed packages may also be restored; any unrelated current version blocks the entire operation. Newly installed packages with `before = null` are kept if still installed and are never cascade-removed.

Apply mode holds a private inter-process rollback-operation lock across planning, confirmation and the Pacman command, repeats the plan after consent, validates every archive path/hash/size/Pacman identity/script-free policy, preflights all local archives together and uses the lifecycle-aware installer with expected current versions and expected archive digests. A completed rollback updates Lifecycle ownership to the previous source/debian version, marks the original upgrade transaction `rolled-back`, and supersedes interrupted rollback attempts for that same upgrade. Failed/interrupted restore transactions remain visible in `lifecycle recover` and can be retried by planning against the original upgrade again.

This is package-version recovery, not a filesystem snapshot. Transactions created before v0.11.0 lack the rollback journal. Legacy installed packages can enter the new flow only if an exact archive whose digest matches their existing Lifecycle record is present in Pacman or Bridge cache. The archive store has no automatic garbage collector and may grow until the user manually removes unreferenced files.


## Lifecycle Archive Store Maintenance (v0.12.0)

`archive_store.py` walks the private archive directory without following symlinks and builds a reference graph from current Lifecycle package ownership, pending/failed/incomplete transactions, and unrolled-back upgrade journals that remain applicable to their recorded before/after versions. A later Bridge-managed version outside an older upgrade's before/expected pair makes the older rollback plan ineligible, allowing the older rollback archive to become an orphan while the newer upgrade's snapshot remains referenced.

`lifecycle archive list` reports archive age, size, reference sources and reclaimable bytes. `verify` checks the content SHA-256 against the filename digest prefix and every Lifecycle reference, validates Pacman package identity, and reports missing, malformed, conflicting or unsafe entries. Unknown filenames and symlinks are diagnostic blockers, not cleanup targets.

`prune` defaults to plan-only and accepts a 1–3650 day grace period (7 days by default). Only valid, regular, hash/identity-verified, unreferenced archive files older than the grace period can be candidates. Apply requires typing `PRUNE ARCHIVES N` for the exact candidate count or the explicit `--yes` bypass. Any integrity/reference/filesystem blocker aborts the whole prune. The candidate plan is recomputed after confirmation and compared by filename, SHA-256, size and mtime before unlink. The archive directory is fsynced after deletion.

Archive store writes, package installer operations, and upgrade/rollback transactions coordinate through `.archive-maintenance.lock`. Archive listing/pruning acquires this lock before the Lifecycle state lock; the state lock remains held during confirmation and deletion so a new transaction cannot introduce an archive reference between the final scan and unlink. The store is intentionally not automatically garbage-collected.


## Lifecycle Backup and Restore (v0.13.0)

`lifecycle_backup.py` creates a ZIP64 `.apb` bundle from one consistent Lifecycle snapshot. Creation acquires `.archive-maintenance.lock` before the Lifecycle state lock and retains both while reading `lifecycle.json`, verifying the archive store and copying members. It exports only archive paths in the Lifecycle reference graph: current managed ownership, applicable unrolled-back upgrade journals, and pending/failed/incomplete transaction recovery metadata. A manifest records format version, bridge/schema versions, package/transaction counts, paths, sizes and SHA-256 digests.

Verification opens the input with `O_NOFOLLOW`, bounds member counts, manifest/state/archive sizes and compression ratios, rejects duplicate names/JSON keys, encrypted/symlink/special ZIP entries and unsafe paths, and requires the ZIP member set to exactly match the manifest. The Lifecycle state is decoded with the same schema validator as the active registry. Every archive reference must be represented and agree on digest/size; Pacman package name and version must match the Lifecycle ownership/rollback metadata. The bundle is integrity-checked but not signed or encrypted.

Restore verifies and extracts to a private temporary directory before acquiring the archive/state locks. The target must have no `lifecycle.json` and no files in its archive directory; v0.13.0 does not merge or overwrite existing state. After a typed digest-prefix confirmation (or explicit `--yes` with `--apply`), archive files are staged with mode `0600`, the archive directory is published, and the registry is linked atomically last. If publication fails, newly installed files are removed and a previously empty archive directory is restored. Restore never calls Pacman install/remove/upgrade and does not modify the local package database.

The bundle is ZIP64 with an 8 GiB total uncompressed payload limit, 32 MiB state limit, 2 GiB per archive and 10,000 archive members. State directories are `0700`; backup files are `0600`. Backup destinations must be outside the active Lifecycle state directory and must not exist already.


## Lifecycle Audit and State Reconciliation (v0.14.0)

`lifecycle_audit.py` reads the complete `pacman -Q` local database, one Lifecycle registry snapshot and the archive-store verification report while holding `.archive-maintenance.lock` before the Lifecycle state lock. Findings classify managed version consistency, absent ownership, version drift, unresolved transaction before/expected/current state, history-only installed packages, safe ownership recovery candidates and archive integrity/orphan conditions. Native Pacman packages without Bridge history are normal and are not treated as untracked ownership errors. The audit CLI returns exit status `1` only when integrity/error findings are present; warnings and informational findings alone return success.

A missing ownership record is eligible only when the latest event for that package is a successful Bridge `install`, `upgrade` or `rollback`; the exact recorded version equals the currently installed Pacman version; no pending/failed/incomplete transaction exists for the package; supported Bridge source provenance is present; and any retained package archive reference is complete, hash/size verified and has matching Pacman name/version. A later `remove`/`forget` or a version mismatch prevents adoption. Rollback source records recover provenance from their `restore_managed` snapshot.

`lifecycle reconcile plan [PACKAGE]` is read-only. `apply PACKAGE --from-transaction ID` rechecks the full source transaction, current Pacman database and archive after exact-token confirmation, then writes only Lifecycle metadata and an explicit `reconcile` history record. The active registry is never overwritten, and the operation does not invoke Pacman install/remove/upgrade. `--yes` is available only alongside the required package and full source transaction ID. Drifted packages are not auto-refreshed because their current origin and rollback archive may be unknown; absent packages use the existing confirmed `forget` workflow. Transaction recovery and archive maintenance remain separate actions.


## Lifecycle Snapshot and Migration Readiness (v0.15.0)

New `.apb` manifests include optional `source_architecture` metadata. The verifier accepts older format-version-1 bundles without this field; migration readiness then emits a warning rather than rejecting the backup. A known architecture mismatch is a blocker because retained Pacman package archives may not be portable across CPU architectures.

`lifecycle_migration.py` verifies the bundle before capturing one lock-consistent live snapshot under `.archive-maintenance.lock` followed by the Lifecycle lock. It compares the complete managed-package dictionary and transaction history with the bundle, checks every backup-managed package against `pacman -Q`, verifies current archive references/integrity, flags pending/failed/incomplete transactions and checks `/var/lib/pacman/db.lck` to avoid validation during a Pacman transaction. The command works both before migration on the source and after Lifecycle restore on the destination.

Only archive errors on referenced rollback/ownership material block migration. Invalid or unsafe unreferenced leftovers are warnings because they are excluded from the bundle; they are never deleted by backup or migration-check. Backup creation similarly requires all references to be complete and valid, but does not fail because of unrelated unreferenced corrupt placeholders. The bundle still includes only verified referenced archives.

`migration-check` is read-only and requires an explicit backup path to reach READY. It validates the Lifecycle metadata/rollback layer only, not a full filesystem/system image or native Pacman package inventory. It does not invoke Pacman package mutation, restore, reconcile, or prune.


## Full-system Pacman Migration Manifest (v0.16.0)

system_migration.py collects a read-only Pacman local database inventory. It cross-checks pacman -Q against explicit/dependency (-Qqe/-Qqd) and native/foreign (-Qqn/-Qqm) partitions, records package metadata from pacman -Qi, group membership from pacman -Qg, orphan dependencies from pacman -Qdtq, and active repository names/server lists from pacman-conf. The collector repeats package/version/reason/origin queries after reading repository and package metadata, and aborts if the package state changes or /var/lib/pacman/db.lck appears.

The JSON manifest records name, version, per-package architecture, install reason, native/foreign origin, repository label when available, groups, Depends On, optional dependencies, Required By and Optional For. It records host OS/kernel/Pacman version, package architecture distribution, configured repository URLs after removal of URL userinfo/query/fragment, and unknown repository provenance rather than inferring a source. Orphan dependency names come from pacman -Qdtq; Required By: None alone is not enough because Optional For may still reference consumers.

The manifest uses format apt-pacman-bridge-system-migration version 1 and a canonical SHA-256 over the JSON payload excluding the digest field. Export is atomic, mode 0600, bounded to 64 MiB and non-overwriting unless --force is explicit. Verification rejects duplicate JSON keys, unsafe symlinks, invalid classifications and inconsistent group/repository/architecture cross-references. SHA-256 detects content changes but is not a digital signature.

system-migration plan is a report only: it emits an explicit native repository install root list, lists explicit foreign packages separately for trusted-source rebuild/reinstall, and leaves dependency-only packages to the package manager's dependency solver. It never executes Pacman. Architecture mismatch blocks the plan; architecture-specific variants such as x86_64_v3 are called out even if the host architecture string matches. The output is not a system image, and package inventory alone does not include user data, local configuration, service state, or package archives.


## Destination Migration Comparison (v0.17.0)

compare_system_manifest() verifies and loads a source manifest, then collects a stable target Pacman inventory using the same lock and before/after package-state checks as export. It reads the target's existing sync database with pacman -Sl (never refreshes it) and obtains the configured target architectures using pacman-conf Architecture. A final Pacman lock and installed-version recheck rejects target changes during the scan.

Package comparison is name-based and exact-version-aware. It separates installed version drift, install-reason drift, native/foreign origin drift, extra target packages, missing explicit repository roots, missing dependency-only packages, and missing foreign packages. Missing repository/dependency packages include same-name sync candidates (repository and version). Missing foreign packages remain manual-rebuild blockers, even when a same-name repository candidate exists, because package equivalence is not inferred. Repository comparison includes added/missing names and server URL differences. The report does not resolve virtual providers, dependency constraints or foreign build dependencies.

Architecture readiness intersects Pacman's configured Architecture values with CPU support. On x86-64, /proc/cpuinfo flags are intersected across all online processors before checking x86_64-v2/v3/v4 feature sets; Linux abm is accepted as the LZCNT alias. Pacman Architecture = auto is treated conservatively as the machine architecture rather than assumed to enable micro-architecture variants. Unsupported package architecture variants and source/target machine architecture differences are blockers.

The report is available as human-readable output or JSON and includes READY/BLOCKED status. OS ID/release and Pacman version differences are warnings, separate from package availability blockers. READY indicates that no inventory availability or package ISA blockers were detected at comparison time; installed package version, reason, origin and repository differences can still be warnings. Comparison never invokes pacman package transactions, sync refreshes, repository edits, reason changes or foreign builds. The sync catalogue is only as fresh as the last normal update on the destination.

## Migration Dependency Resolution (v0.18.0)

system_migration_resolution.py reads a verified v1 system manifest and the destination's current Pacman inventory, configured architecture and already-populated sync databases. Missing source repository packages available by exact name become resolver roots. Missing foreign packages are kept separate for manual trusted-source recovery; missing explicit/dependency repository packages unavailable by exact name and architecture mismatches remain blockers.

The resolver delegates target dependency semantics to Pacman through pacman -Sp --needed --print-format. This is a sync-database dry run: it returns the package candidates needed for one future transaction, including dependencies introduced by target repository versions that were not present in the source inventory. The selected repository/name candidates are then inspected with pacman -Si; package name, version, repository and architecture must match the dry-run selection. No sync refresh is performed, and pacman -S, -U, -R, -Sw or download operations are not invoked.

Dependency-first transaction groups are built from the selected target packages' Depends On and Provides metadata. Strongly connected dependency components are kept together and called out as cycles; ambiguous provider matches are warnings, not guessed edges. The verified source manifest's Required By and Depends On data also produces a separate source dependency grouping for review of missing/foreign packages. Pacman remains the transaction executor: the displayed order is informational, and repository candidates must be installed together as one transaction rather than by replaying the list one package at a time.

The report includes requested roots, every candidate selected by Pacman's dry run, additional target-only dependencies, architectures, desired explicit/dependency install reasons, per-package download sizes and their total, manual foreign packages, missing package blockers and cycle/ordering warnings. The estimated download size is metadata only; the resolver does not download anything.

Consistency checks re-read the complete target inventory, sync package catalogue, architecture configuration, Pacman dry-run package set and selected package metadata after resolution. A Pacman database lock or any change during the scan aborts the plan. It never installs/removes/upgrades packages, refreshes sync databases, changes install reasons or rebuilds foreign packages.

## Migration Transaction Manifest (v0.19.0)

system_migration_transaction.py converts a completed v0.18.0 dependency resolution into a reviewable transaction document. It stores the exact source manifest raw-file SHA-256, destination installed-inventory fingerprint, destination sync-catalog fingerprint, configured Pacman architecture list, detected CPU ISA support set, full resolver result, and canonical plan SHA-256. A separate document SHA-256 covers the transaction ID, creation timestamp, destination snapshot, resolution and review metadata.

Creation writes JSON atomically with mode 0600, fsyncs the file and containing directory, refuses overwrite by default, and rejects symlink destinations. --force is an explicit replacement operation. The reader uses O_NOFOLLOW, requires a regular file, rejects duplicate JSON keys, validates the schema and both canonical hashes, and caps the transaction file at 128 MiB.

Verification reopens the referenced source manifest (or an explicit --source-manifest override), checks its exact raw SHA-256, and performs a fresh destination dependency resolution and re-reads the source manifest hash after resolution to detect source-file races. The comparison intentionally excludes only volatile generation time and source file path; source hash, installed target fingerprint, sync-catalog fingerprint, Pacman architecture settings, package versions, repository selections, download sizes, blockers, warnings and dependency order remain bound by the plan hash. A changed source, destination or resolver result makes the transaction stale.

Approval requires a fresh verification, a READY plan, the exact reviewed plan SHA-256 and the literal confirmation APPROVE. The approval record stores reviewer text, timestamp, optional note and the approved plan hash; it cannot be repeated. This is a local audit marker protected by the document integrity hash, not a public-key signature, authenticated identity assertion or tamper-proof attestation. Anyone able to edit the file can recompute an unkeyed SHA-256, so distribute/retain it through a trusted channel.

Phase 19 does not execute the transaction. No package archive is downloaded, no Pacman install/remove/upgrade is invoked, no sync database is refreshed and no install reason is changed. Approval only records that a reviewer acknowledged the exact plan; a future apply phase must still re-verify every precondition and request its own execution confirmation.


## Approved Migration Transaction Executor (v0.20.0)

system_migration_executor.py executes only a v0.19.0 transaction whose review state is approved and whose approved plan hash matches the full document. Every preflight reopens the transaction, verifies its unkeyed integrity hashes, re-reads the source manifest, reruns destination dependency resolution and reruns the Pacman sync-only solver. Solver output is compared by package name, exact version, repository, architecture and download size.

Pacman target syntax accepts version comparators such as repo/pkg>=version, not the tempting repo/pkg=version form. The executor therefore treats the comparator only as a lower bound: the dry-run selection must match the approved exact version, and every downloaded archive is then independently checked for exact package name, version and architecture. A changed sync database that selects a newer/older build is rejected. Downloads use a private temporary cache; package signatures remain subject to Pacman's configured verification policy at the actual install.

After explicit full-plan-hash confirmation and the literal APPLY, Pacman downloads the candidate archives with -Sw. The destination is revalidated again after download, the complete local archive transaction is checked with -Up, the installed database is re-read, downgrade candidates are rejected with vercmp, each staged archive is rehashed after local preflight, and the Pacman lock is checked. Only then does the executor write its durable applying journal and invoke one pacman -U --needed transaction over the verified local archives. This makes the actual install use the exact archive bytes that were checked, rather than asking pacman -S to resolve a potentially changed sync candidate.

Once the package transaction succeeds, separate pacman -D --asdeps and pacman -D --asexplicit operations restore the source manifest's desired install reasons. The journal records each selected package's pre-state, expected result, staged archive filename/SHA-256, command results and final observed version/reason. The journal is written atomically with mode 0600 beneath XDG_STATE_HOME/apt-pacman-bridge/system-migrations (or the default XDG state directory); a private flock serializes Bridge migration executors.

The executor is deliberately capped at 64 packages per apply. It does not refresh repositories, use --noconfirm, automatically roll back or automatically retry. transaction recover EXECUTION_UUID only compares current Pacman versions/reasons to the durable journal and never mutates state. An interrupted applying journal or an incomplete result requires manual inspection and a newly reviewed plan before any further apply attempt.

## Migration Recovery and Rollback (v0.21.0)

The v0.21 executor journal is version 2. For every package whose installed version will be replaced, preflight resolves the exact old package archive by package name and version from the configured Pacman CacheDir paths. A missing or ambiguous archive is a blocker. Before the new transaction downloads/applies, the bridge copies each prior archive into system-migrations/snapshots/EXECUTION_UUID/ in a mode-0700 directory. Files are written atomically with mode 0600, fsynced and checked for SHA-256, size and Pacman archive name/version/architecture; the archive architecture must match the original installed package queried with pacman -Qi. A .sig sidecar is copied and hash-bound when present. The retained old archives are themselves passed through a Pacman -Up dry run before migration starts.

Rollback uses the execution UUID, exact recorded plan SHA-256 and literal ROLLBACK. The journal's rollback object has independently recorded states (prepared, restoring, removing, succeeded, incomplete), return codes, completed package names, reason-update results and an error. Recovery stays read-only and shows ROLLED_BACK only after every previously installed package again has its exact original version/reason and every package introduced by the migration is absent.

The rollback state machine first resolves all package pre-states against the current local DB. An already-restored package is skipped; a package at the exact migration result may be restored; any third version or unrelated install-reason state is a blocker. Every prior archive path is confined to the execution snapshot directory and revalidated for symlinks, SHA-256, size, Pacman package name/version and detached signature. Newly introduced packages are inspected with pacman -Qi; a reverse dependency outside the set of packages being restored/removed blocks rollback. Pacman's -Rp dry run is also required.

For a package update, rollback restores retained old archives in one pacman -U transaction, then resets original explicit/dependency reasons with pacman -D. Only after restoring dependent packages does it consider removal of new packages through a separate plain pacman -R transaction. It never uses -Rs, cascade, --nodeps or --noconfirm. The phase journal is atomically rewritten before and after each mutating step, and a subsequent rollback invocation recomputes actual package state before resuming. The multiple restore/reason/remove operations are not atomic as a whole; a partial rollback is journaled as incomplete.

v1 journals from v0.20.0 remain inspectable. They have no rollback snapshot references; an updated package cannot be downgraded from a v1 journal unless its old archive is independently supplied through a future explicitly reviewed recovery flow. This implementation deliberately does not fetch arbitrary historical versions during rollback.

## Migration Snapshot Lifecycle (v0.22.0)

Snapshot inventory is derived from two sources: all canonical execution journals under the migration state root and direct children of its snapshots/ directory. Journal reads validate the format/schema, private mode-0600 journal file permissions and the journal SHA-256 before any snapshot path is trusted. A valid snapshot reference is keyed to its execution UUID; list distinguishes referenced, orphan and unsafe directories and reports missing directories or unreadable journals.

Audit resolves every package snapshot only through its journal-confined snapshots/EXECUTION_UUID/FILENAME path. It rechecks file and directory privacy, no-symlink constraints, file size and SHA-256, Pacman archive package name/version/architecture, and detached signature hash when present. It also flags unexpected files inside a referenced execution directory. Pacman metadata queries are read-only.

Prune takes the same exclusive executor lock used by apply/rollback and scans every journal before selecting candidates. If any canonical journal is malformed, any journal filename is non-canonical, or any journal cannot be read, pruning aborts globally; the implementation does not guess which paths may be referenced. Every execution directory referenced by any valid journal is retained without regard to rollback state or age. Only an unreferenced, canonical-UUID directory older than the requested threshold and containing only direct regular files is a candidate. The default is a report-only dry run; deletion requires both --apply and literal PRUNE.

Deletion pins the snapshot root and candidate directory by device/inode identity, opens both with O_NOFOLLOW and directory flags, rechecks the age and private mode, refuses symlink/non-regular/nested entries, unlinks direct files by directory descriptor, fsyncs and removes only the candidate directory. Execution journals and referenced snapshots are never deleted by this command. Prune is manual and age is calculated from the orphan directory modification time; it is not automatic backup retention and should not replace external backups.

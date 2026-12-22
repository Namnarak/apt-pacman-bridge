# Changelog

## 0.22.0 - Migration Snapshot Lifecycle (experimental)

- Added system-migration transaction snapshots list to show journal references, orphan directories, age, size and inventory issues.
- Added system-migration transaction snapshots audit [EXECUTION_UUID] to validate every journal-referenced archive and detached signature: SHA-256, size, private permissions, Pacman package name/version/architecture and unexpected directory contents.
- Added system-migration transaction snapshots prune --older-than-days N; it is a dry-run by default and only removes old, unreferenced orphan directories after --apply --confirm PRUNE.
- Pruning never deletes a snapshot referenced by any valid journal, even after rollback succeeds. Any unreadable/invalid journal blocks all pruning so unknown references are never guessed away.
- Symlinked directories/files, non-regular entries, unexpected nested content and changed root/directory inodes are rejected. Deletion uses directory file descriptors, O_NOFOLLOW, direct regular-file unlink, fsync and directory removal.
- Pruning does not delete execution journals, referenced archives or run automatically. Use audit before prune and retain external backups for important migrations.

## 0.21.0 - Migration Recovery and Rollback (experimental)

- Added durable pre-migration archive snapshots for every package that will be replaced at a different version; apply is blocked unless the exact old archive exists in a configured Pacman CacheDir and passes Pacman's local archive preflight.
- Copies the old package archive and its detached .sig sidecar when present into a private mode-0700 per-execution snapshot directory; snapshot files use mode 0600 and are bound to SHA-256, size, exact package name/version/architecture and execution UUID.
- Upgraded execution journals to v2 with backward-compatible v1 recovery reads, per-package rollback snapshot references and a separately journaled rollback state machine.
- Added system-migration transaction rollback EXECUTION_UUID, requiring the full plan SHA-256 and literal ROLLBACK confirmation.
- Rollback refuses package version/install-reason drift, missing/tampered archives, changed signatures, a live Pacman lock, and external reverse dependencies of newly introduced packages.
- Restores prior package versions first, restores their original explicit/dependency install reasons, then removes newly introduced packages using Pacman's plain -R transaction after -Rp preflight; no cascade, recursive removal, nodeps or --noconfirm.
- Journals each rollback stage and supports resuming incomplete restore/removal operations after rechecking live state. Recovery reports ROLLED_BACK after verifying the exact original versions/reasons and absence of newly introduced packages.
- v1 journals created before retained snapshots can still be inspected; existing packages that need an older version cannot be rolled back from such a journal without a separately trusted old archive. Rollback is not atomic across its restore/reason/remove stages and does not auto-retry or auto-start.

## 0.20.0 - Approved Migration Transaction Executor (experimental)

- Added system-migration transaction preflight/apply/recover commands; apply requires an approved plan, the full plan SHA-256 and the literal APPLY confirmation, then retains Pacman's own interactive transaction prompt.
- Revalidates the source manifest, destination inventory, existing sync catalogue, architecture configuration and exact Pacman solver package set immediately before execution.
- Downloads the selected package archives into a private temporary cache using version lower-bound targets, then verifies every archive's exact name/version/architecture against the approved plan and preflights the complete local archive transaction with pacman -Up.
- Applies all verified archives in one pacman -U transaction; does not use pacman -S, does not refresh repositories and does not skip Pacman's signature policy.
- Restores desired explicit/dependency install reasons with Pacman database operations after a successful package transaction.
- Writes mode-0600 atomic execution journals before package changes, records before/after versions/reasons and archive SHA-256, and exposes read-only recovery inspection for succeeded/failed/incomplete/interrupted operations.
- Rejects installed-package downgrades with Pacman's version comparator and rehashes staged archives again immediately before apply; limits each execution to 64 packages. Recovery does not retry or roll back automatically; partial state requires inspection and a newly reviewed decision.

## 0.19.0 - Migration Transaction Planning and Approval (experimental)

- Added system-migration transaction create/verify/approve subcommands to persist a destination-specific migration transaction manifest for review before any future apply implementation.
- Transaction manifests bind the verified source manifest SHA-256, target installed-package inventory SHA-256, Pacman sync-catalog SHA-256, configured architectures and exact resolved package transaction to a canonical plan SHA-256 and document integrity SHA-256.
- Added mode-0600 atomic manifest creation with no-overwrite by default, explicit --force replacement, strict schema/duplicate-key/symlink validation and size limits.
- Added live verification that reloads the source manifest and reruns destination dependency resolution; any source, installed-package, sync-catalog, architecture or resolved-package drift makes the transaction stale.
- Added explicit approval metadata bound to the exact reviewed plan hash; approval requires the exact APPROVE confirmation and a fresh READY plan. The approval record is an audit marker, not a cryptographic signature or identity proof.
- No transaction apply, package download, install/remove/upgrade, repository refresh, or package reason changes are implemented in this phase.

## 0.18.0 - Migration Dependency Resolution (experimental)

- Added system-migration resolve MANIFEST [--json] to create a read-only, destination-specific dependency plan from a verified full-system source manifest.
- Uses the destination's existing Pacman sync databases and pacman -Sp --needed --print-format as the authoritative transaction/dependency solver; selected candidates are inspected with pacman -Si.
- Reports requested roots, the complete Pacman transaction package set, additional target-only dependencies, selected repository/version/architecture/download-size metadata and an estimated total download size.
- Builds dependency-first transaction groups from selected target package metadata, keeps strongly connected dependency cycles together and reports ambiguous provider ordering without guessing; exposes the intended explicit/dependency install reason for each selected package.
- Separates missing explicit/dependency repository packages, missing foreign packages requiring manual rebuild/review, incompatible architectures and Pacman resolver failures as blockers.
- Rechecks the target package inventory, sync catalogue, architecture configuration, dry-run package set and selected package metadata to reject concurrent target or sync-database changes.
- The resolver never refreshes repositories, downloads archives, installs/removes/upgrades packages, changes package reasons or rebuilds foreign packages. The displayed order is informational; repository packages must remain one Pacman transaction.

## 0.17.0 - Destination Migration Comparison (experimental)

- Added system-migration compare MANIFEST [--json] to compare a verified source manifest with the current destination machine's installed Pacman database, configured repositories and existing sync package databases.
- Reports exact installed matches, version drift, explicit/dependency reason drift, repository/foreign origin drift, extra destination packages, missing source packages and exact-name sync candidates.
- Separates missing explicit repository packages, dependency-only packages and foreign packages; unavailable repository packages and missing foreign packages require manual action/blockers.
- Compares repository names and sanitized server URLs; reports source repositories missing on destination, additional destination repositories and changed server lists.
- Reports OS ID/release and Pacman version drift as explicit warnings, separate from package availability blockers.
- Checks source/target CPU architecture, Pacman Architecture configuration, and x86-64-v2/v3/v4 feature support using the intersection of flags across all online processors; handles Linux abm as the LZCNT feature alias.
- Reads pacman -Sl without refreshing sync databases, and rechecks the destination package state and Pacman lock after scanning to reject a changing target.
- Added human-readable and JSON comparison reports with READY/BLOCKED exit status; comparison never installs, removes, upgrades, refreshes repositories, changes package reasons or rebuilds foreign packages.
- Added tests for exact match, missing/available/unavailable packages, foreign rebuild blockers, version/reason/origin drift, repository changes, CPU architecture/ISA capability, malformed sync catalogue, lock/race detection and CLI routing.
- Live comparison against the current 1,632-package CachyOS inventory reports READY: exact installed versions, package reasons and origins; zero missing/extra packages; all source package architectures supported.

## 0.16.0 - Full-system Pacman Migration Manifest (experimental)

- Added system-migration export/verify/plan for read-only inventory of the complete Pacman local package database, not only Bridge-managed packages.
- Captures installed package name/version/architecture, explicit/dependency reason, native/foreign origin, repository labels when recorded, package groups, dependencies, reverse dependencies (Required By/Optional For), orphan dependencies, configured repositories and sanitized server URLs.
- Uses pacman -Qdtq as the authoritative orphan-dependency query; dependency packages with empty Required By but populated Optional For are not misclassified as orphan.
- Records package architecture distribution, host OS/kernel/Pacman versions, repository-unknown package count and explicit provenance uncertainty instead of guessing missing repository origins.
- Generates a review-only install plan from explicit repository packages and lists foreign packages separately for trusted-source rebuild/reinstall; no package command is executed by plan.
- Removes repository URL userinfo, query strings and fragments from exports; writes manifests atomically with mode 0600 and refuses overwrite unless --force is explicit.
- Verifies format/schema, classification partitions, repository/group/architecture cross-references and canonical SHA-256; checks Pacman DB lock and re-reads package classification to detect concurrent package changes.
- Added unit and CLI routing coverage for inventory partitions, repo sanitization, parser variations, no-orphan exit codes, concurrent DB changes, integrity/tamper detection, permissions and architecture planning.
- Live read-only export/verify/plan smoke-tested against the current 1,632-package Pacman database; no package install/removal/upgrade was run.

## 0.15.0 - Lifecycle Snapshot and Migration Readiness (experimental)

- Added `lifecycle migration-check [--backup FILE] [--json]` for read-only source pre-migration and destination post-restore validation.
- Added one lock-consistent audit snapshot builder shared by regular audit and migration readiness.
- Migration readiness verifies the backup bundle, exact managed ownership/transaction-history equality, and every backup-owned package's installed version against the target Pacman local database.
- Added optional `source_architecture` metadata to new backup manifests while retaining compatibility with older format-version-1 bundles; known architecture mismatch blocks migration, missing legacy metadata warns.
- Added a Pacman database lock (`/var/lib/pacman/db.lck`) blocker so checks do not mark the system ready during an active package transaction.
- Backup creation now ignores unrelated unreferenced corrupt/unknown archive leftovers because they are excluded from the bundle; missing, invalid or corrupt referenced rollback archives still block backup creation.
- Unreferenced corrupt/unsafe files are warnings in migration readiness and remain untouched; referenced archive failures remain blockers.
- Added migration-readiness coverage for snapshot equality, transaction history, managed version matching, archive integrity, architecture checks, Pacman lock, legacy bundles, orphan exclusion and no-mutation behavior.
- No live restore, package installation/removal/upgrade, reconciliation or archive deletion was performed while developing this release.

## 0.14.0 - Lifecycle Audit and State Reconciliation (experimental)

- Added `lifecycle audit` and `lifecycle audit --json`, reading the complete Pacman local package database and comparing it with managed ownership, transaction recovery state and archive integrity/reference findings.
- Added findings for consistent/missing/drifted managed packages, history-only installed packages, pending/failed/incomplete transaction before/expected/current versions, archive integrity/reference failures and reclaimable orphan archive files.
- Native Pacman packages without Bridge transaction history are treated as normal, not as erroneous untracked ownership.
- Added `lifecycle reconcile plan [PACKAGE]` and `apply PACKAGE --from-transaction ID [--yes]` to restore missing ownership only from the latest successful Bridge install/upgrade/rollback transaction when exact installed version and supported provenance match.
- Reconciliation verifies any referenced archive SHA-256/size and Pacman package identity/version, requires the full source transaction ID, uses an explicit `RECONCILE PACKAGE TRANSACTION_PREFIX` confirmation, then rechecks Pacman and history before writing.
- Added explicit `reconcile` lifecycle history records; reconciliation only restores metadata and never invokes Pacman install/remove/upgrade. Existing registry entries cannot be overwritten.
- Version-drifted packages are deliberately not auto-refreshed; absent packages continue to use the existing `lifecycle forget` operation after verifying absence. Pending/failed/incomplete transactions remain recovery blockers.
- Added 24 audit/reconciliation tests plus CLI coverage for the full Pacman DB parser, consistent/absent/drifted state, install/upgrade/rollback recovery candidates, pending/history supersession, missing/corrupt archive metadata, confirmation/cancellation, stale source IDs and CLI JSON/routing.
- No live package changes, archive pruning or ownership reconciliation were performed while developing this release.

## 0.13.0 - Lifecycle Backup and Restore (experimental)

- Added portable `.apb` ZIP64 Lifecycle backup bundles containing `lifecycle.json` and exactly the rollback/package archives still referenced by current ownership, eligible upgrade journals or pending/failed/incomplete transactions.
- Added a versioned manifest with bridge/schema version, creation timestamp, package/transaction counts and per-member path, size and SHA-256.
- Added `lifecycle backup create`, `verify` and `restore`; restore supports mandatory `--plan-only`/`--apply` modes and requires typing `RESTORE BACKUP` plus the first eight characters of the backup SHA-256, or explicit `--yes` with apply.
- Added strict bundle verification: no-follow regular input, ZIP64 member/path limits, duplicate member/JSON-key rejection, no traversal/symlink/special/encrypted entries, exact member-to-manifest/reference closure, Lifecycle schema validation and SHA-256/size/Pacman package name/version checks.
- Restore refuses to overwrite an existing Lifecycle registry or merge a non-empty archive store. It stages verified files privately, publishes archives first and the registry last, and removes newly published files if commit fails.
- Backup and restore coordinate archive-maintenance and Lifecycle locks; backup takes a consistent snapshot while package transactions are serialized. Restore only changes Lifecycle metadata/archive storage and never invokes Pacman install/remove/upgrade.
- Added 22 backup tests plus CLI routing coverage for state/archive round-trip, empty state, orphan exclusion, missing references, archive/version mismatch, corruption, unsafe paths, duplicate members, symlink rejection, confirmation/cancellation and target conflicts.
- Bundles are not encrypted or cryptographically signed; documentation warns to protect them as sensitive package/provenance data. SHA-256 is integrity checking, not authenticity.
- No live package install, upgrade, rollback or system restore was performed while developing this release.

## 0.12.0 - Lifecycle Archive Store Maintenance (experimental)

- Added `lifecycle archive list`, `verify` and `prune` commands with archive inventory, age, reference sources, disk usage and reclaimable-byte reporting.
- Added an archive reference graph covering current managed package ownership, pending/failed/incomplete transactions, rollback transactions and applicable unrolled-back upgrade journals.
- Older upgrade journals stop pinning archives when a later Bridge-managed version makes the old rollback plan ineligible; the latest upgrade's own previous-version snapshot remains retained.
- Added archive verification of full SHA-256 against Lifecycle digests, filename digest prefix, Pacman package identity, archive size and missing/malformed/conflicting references.
- Pruning defaults to dry-run with a seven-day grace period (configurable from 1 to 3650 days); only regular files with recognized names, valid hash/identity and no Lifecycle references can be deleted.
- Apply requires typing `PRUNE ARCHIVES N` for the exact candidate count or explicit `--yes`; the candidate set is re-scanned and compared by filename/hash/size/mtime immediately before deletion.
- Corrupt/missing archives, conflicting references, symlinks, directories and unknown filenames block pruning rather than being treated as disposable.
- Added inter-process `.archive-maintenance.lock`; install/upgrade/rollback archive writes and transactions coordinate with pruning. Upgrade holds it continuously through snapshot, user confirmation and Pacman execution, including with the minimum one-day grace period. Inventory/pruning also hold Lifecycle state lock throughout scan/confirmation/delete to prevent new references racing with unlink.
- Added unit tests for active rollback journal retention, superseded journals, recovery transaction references, orphan grace periods, dry-run/cancellation/apply, changed candidates, archive corruption, missing references, symlink/unknown entries and CLI routing.
- No live package install, upgrade, rollback or production archive deletion was performed while developing this release.

## 0.11.0 - Upgrade Recovery and Rollback Manager (experimental)

- Added a private Lifecycle archive store under `$XDG_STATE_HOME/apt-pacman-bridge/archives/`; all package installs performed through the Lifecycle-aware installer now retain exact package archive bytes, relative path, SHA-256 and size.
- Archive retention uses `O_NOFOLLOW`, regular-file/size checks, atomic private copies, copy digest verification and a final Pacman archive identity check; state/archive directories use `0700` and archive files use `0600`.
- Added legacy archive discovery from configured Pacman CacheDir and the historical Bridge build cache; candidates are accepted only when Pacman package name/version and bytes match the pre-existing Lifecycle `artifact_sha256`.
- Upgrade execution now requires a verified previous archive for every already-installed member of the selected closure, stores `rollback_packages` and `restore_managed` in the pending Lifecycle upgrade record, and blocks upgrades that cannot be rolled back safely.
- Added `LifecycleRecoveryManager` with rollback planning for successful, pending, failed and incomplete upgrade transactions; it checks current versions, archive path/hash/size/identity and script-free package policy.
- Added `lifecycle rollback <id> --plan-only` and `--apply [--yes]`; interactive apply requires typing `ROLLBACK` plus the first eight characters of the transaction ID.
- Rollback restores only packages that existed before the upgrade. Newly installed dependencies are intentionally retained; no recursive/cascade package removal is attempted.
- Rollback rechecks live Pacman state after confirmation and passes expected-before versions plus expected archive digests into the lifecycle-aware installer; a private inter-process lock serializes confirmation and execution for rollback operations. Successful restoration restores previous Lifecycle provenance and marks the original upgrade transaction `rolled-back`.
- Interrupted rollback attempts superseded by a successful retry are marked `superseded` so they do not remain as stale recovery candidates. Failed attempts remain visible and can be retried against the original upgrade transaction.
- Legacy installed package archives are usable only when their bytes match the artifact digest already recorded by Lifecycle. Upgrade transactions created before v0.11.0 do not have the new rollback journal and cannot be rolled back by this manager. The archive store is not automatically garbage-collected.
- Added tests for archive retention/tamper rejection, cache fallback hash match/mismatch, rollback planning and apply cancellation/confirmation, state drift, absent packages, newly-added dependency retention, interrupted retries and Lifecycle ownership restoration.
- No live upgrade, rollback or package mutation was performed while developing this release; the transaction path was tested with mocked Pacman/repository operations and isolated Lifecycle state.

## 0.10.0 - Confirmed Upgrade Transaction Executor (experimental)

- Added `AptUpgradeExecutor` and explicit `upgrade --apply` / `repo upgrade --apply` modes alongside the existing mandatory `--plan-only` mode.
- Apply mode replans from current signed APT indexes, Pacman installed state, preferences and Lifecycle ownership; old/stale plan data is not applied.
- Downloads the exact selected dependency closure through the existing SHA-256/size and DEB-control metadata verifier; no candidate re-selection occurs during download.
- Builds all closure packages in a private temporary cache directory, uses replacement-aware build-time installed-package views, and runs a combined Pacman `-Up` preflight against the real package database.
- Verifies artifact order, Debian version/repository/URI/SHA-256, converted Pacman package name and exact Debian-to-Pacman version mapping before showing the transaction diff.
- Added a confirmation gate requiring the exact word `UPGRADE`; explicit `--yes` is the only non-interactive bypass and is valid only with `--apply`.
- Rechecks the full Pacman installed package snapshot and Lifecycle ownership after consent; the Lifecycle-aware installer receives and verifies an `expected_before` package snapshot before starting the transaction.
- Added Lifecycle transaction action `upgrade`; successful upgrades refresh Debian version and repository provenance, while failed/incomplete transactions preserve prior ownership metadata and appear in recovery diagnostics.
- Executes the full closure using one Pacman `-U` transaction and one lifecycle history record; Debian maintainer scripts remain excluded by the existing converter policy.
- Added executor/CLI/Lifecycle/installer regression tests for cancellation, explicit consent, stale DB/metadata, candidate identity, artifact hash/version, expected-before snapshots and action history.
- No live upgrade or package mutation was performed while developing this release; execution path tests use mocked Pacman and repository I/O.
- Native/untracked Pacman packages, automatic rollback, `apt-mark hold` synchronization and generic system upgrades remain out of scope.

## 0.9.0 - Read-only Upgrade Planner and Dependency Impact (experimental)

- Added `AptUpgradePlanner` over Lifecycle Registry Debian identities and cached, verified APT package indexes.
- Added read-only `upgrade --plan-only` and `repo upgrade --plan-only` commands, optional package/repository scope, and structured plan rendering.
- Added status reporting for current, upgrade, held, unavailable, pinned, absent, drifted, unknown-baseline, invalid-candidate and downgrade-blocked packages.
- Added upgrade dependency closure impact: staged dependency graph, additional APT archives, repository/pin priority and dependency resolution blockers.
- Added Bridge-local `held_packages` preferences; held dependencies can be reused only when already installed and satisfying the constraint, otherwise the closure is blocked.
- Added installed-version drift protection so arbitrary Pacman versions are not trusted as Debian dependency providers and are not silently replaced.
- Added replacement-aware conflict checks: old installed versions of roots being replaced do not create false conflicts, while selected staged package conflicts remain enforced.
- Refuses to overwrite native/untracked Pacman packages or replace staged dependencies with drifted ownership or a lower Debian baseline.
- Upgrade CLI returns a failure status if Pacman returns success but Lifecycle cannot verify all expected post-upgrade versions.
- Kept generic system `apt upgrade` delegated; the dedicated Bridge planner is explicit and requires `--plan-only`. Existing Claude Desktop package-specific provider behavior is unchanged.
- Added planner/CLI/pinning/hold/drift/conflict regression tests. No package archives downloaded, no packages built or installed by planner, no live upgrade performed.
- Upgrade execution, `apt-mark hold` synchronization, untracked/native Pacman package planning and full APT upgrade semantics remain out of scope.

## 0.8.0 - APT Pinning, Virtual Provides and Conflict-Aware Selection (experimental)

- Added strict `preferences.toml` schema with package/repository/suite/version selectors, priority range validation, negative candidate exclusion and `preferences show/validate` commands.
- Candidate selection now applies the highest matching APT-style priority before Debian version ordering, then specificity and declaration order for ties.
- Added APT `Provides` catalog for concrete provider packages, including versioned `Provides: name (= version)` and explicit virtual-package roots.
- Versioned virtual dependencies require a versioned Provides; exact `--version` remains scoped to real Debian package roots.
- Added candidate conflict-aware backtracking and bidirectional staged `Conflicts`/`Breaks` checks, including virtual providers.
- Added staged virtual provider propagation through transaction builder, package-builder dependency preflight and combined Pacman preflight.
- Prevented an installed Pacman version that will be replaced by a staged package from being reused to satisfy a dependency constraint.
- Added pin, Provides, staged-provider, virtual conflict and regression tests; real two-DEB versioned-Provides build/preflight integration passed. No live install/remove performed.
- Full system APT preferences parsing, Pacman virtual Provides discovery, Recommends/Suggests and complete dpkg lifecycle ordering remain unsupported.

## 0.7.0 - Recursive Dependency Closure Resolver (experimental)

- Added a repository catalog and recursive resolver for Debian `Pre-Depends`/`Depends` closure.
- Added OR-alternative search that prefers installed/staged/Pacman sync providers before downloading APT archives.
- Added Debian version-constrained candidate selection, newest-first ordering and backtracking to older candidates when a newer candidate's dependency graph cannot be resolved.
- Added cycle detection, shared dependency de-duplication, multi-root closure planning and repository-scoped resolution.
- Added limits of 64 APT-derived packages, 2 GiB per DEB and 8 GiB total closure archive size.
- Added same-origin Filename validation and checks that downloaded DEB relationship fields match the signed Packages index stanza.
- Fixed installed `Conflicts`/`Breaks` checking to fail safely on unverified mapped-version comparisons.
- Added resolver, candidate fallback, alias, architecture, graph and security tests, plus a real two-package DEB-to-makepkg/Pacman-preflight closure integration test. No live package installation performed.
- APT pin priorities, virtual `Provides`, Recommends/Suggests and full dpkg lifecycle semantics remain unsupported.

## 0.6.0 - Package Lifecycle Manager (experimental)

- Added private XDG state for bridge-managed package ownership and transaction history.
- Added one schema-versioned lifecycle JSON file with advisory locking, `0600` file permissions, `0700` directory permissions and fsynced atomic updates.
- Recorded package provenance, DEB/repository details, SHA-256 digests, Pacman versions and per-transaction before/after snapshots.
- Install flow now writes a pending journal record before Pacman and claims ownership only after a successful return code plus matching installed versions.
- Added `lifecycle list/show/history/recover/remove/forget` commands.
- Added version-drift protection and non-recursive `pacman -R` removal for packages installed by the bridge.
- Added stale metadata reconciliation that is permitted only after Pacman confirms the package is absent.
- Recovery remains diagnostic; automatic rollback, restore and pre-v0.6 retroactive ownership are not implemented.
- Added lifecycle store, provenance, removal policy and CLI tests; no live system install/removal performed.

## 0.5.0 - Universal Package Transaction Engine (experimental)

- Added a transaction planner for up to 64 local DEB archives or selected repository packages.
- Added staged-package dependency resolution using original Debian versions.
- Added pre-build checks for duplicate package identities, staged Conflicts/Breaks and cross-package payload path collisions.
- Added one combined Pacman `-Up` preflight and one multi-file `pacman -U` install invocation.
- Extended `deb build/install`, `repo install` and eligible `apt install` requests to multiple packages.
- Repository multi-install resolves every requested candidate before downloading any package, preventing partial transactions when a requested target is absent.
- Kept transitive Debian dependency fetching, removal/purge semantics and rollback journals out of scope.
- Added transaction unit tests and a real two-package makepkg/Pacman-preflight integration test; no live system install performed.

## 0.4.0 - Debian-to-pacman Compatibility Database (experimental)

- Added a schema-versioned user compatibility database with atomic writes and owner-only file permissions.
- Added `compat list/show/suggest/add/remove/validate` commands.
- Added candidate discovery from local Pacman sync package names; candidates are never auto-approved.
- Added required evidence notes, explicit replacement controls and Pacman target availability checks.
- Added legacy `package-map.toml` read compatibility with new-database precedence.
- Kept version comparability separate and opt-in on each mapping.
- Added regression coverage for migration, serialization, CLI operations and database validation.

## 0.3.0 - Restricted Debian package conversion (experimental)

- Added Debian ar/control parsing and bounded safe payload extraction.
- Added strict rejection of maintainer scripts, conffiles, triggers and Essential packages.
- Added Debian relationship parsing, Debian version comparison and conservative pacman dependency/conflict preflight.
- Added explicit package-name aliases and opt-in version compatibility for mapped dependencies.
- Added a controlled PKGBUILD builder, real makepkg/pacman package metadata verification and `pacman -Up` transaction preflight.
- Rejected Pacman `.INSTALL` scriptlets and standard hook directories in the payload and generated package; added a final archive scan before installation.
- Added `deb inspect/build/install`, `repo install` and a generic single-package APT repository provider.
- Added build-only integration tests; test packages are built and inspected but not installed.

## 0.2.0 - Universal APT repository metadata (experimental)

- Added per-repository TOML configuration and repo add/list/remove/update/search/show commands.
- Added strict HTTPS repository configuration and full signing-key fingerprint pinning.
- Added InRelease verification and detached Release.gpg support only when InRelease is absent.
- Added SHA-256 verification for Packages.xz, Packages.gz and plain Packages indexes.
- Added Valid-Until expiry checks, redirect restrictions, download limits and decompression limits.
- Added a real GPG integration test and expanded repository-engine regression coverage.
- Added GitHub Actions CI across Python 3.11–3.14 and wheel build verification.

## 0.1.0 - Initial development snapshot

- Split Debian metadata parsing into a dependency-free core module.
- Added a provider registry and isolated the Anthropic Claude Desktop provider.
- Added same-origin HTTPS validation for package filenames and repository redirects.
- Prevented bare `apt upgrade` from being intercepted as a Claude-only upgrade.
- Made repository refresh explicit through `apt-pacman-bridge repo update claude-desktop`.
- Added metadata and CLI routing regression tests.

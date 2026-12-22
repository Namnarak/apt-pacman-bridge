<div align="center">
<h1>APT-Pacman Bridge</h1>
<p><strong>Bring selected APT workflows to pacman-based Linux — without pretending Debian and Arch are the same.</strong></p>
<p>
  <a href="https://github.com/Namnarak/apt-pacman-bridge/releases/latest"><img src="https://img.shields.io/github/v/release/Namnarak/apt-pacman-bridge?display_name=tag&style=for-the-badge" alt="Latest release"></a>
  <a href="https://github.com/Namnarak/apt-pacman-bridge/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/Namnarak/apt-pacman-bridge/ci.yml?branch=main&style=for-the-badge&label=CI" alt="CI status"></a>
  <a href="https://github.com/Namnarak/apt-pacman-bridge/blob/main/LICENSE"><img src="https://img.shields.io/github/license/Namnarak/apt-pacman-bridge?style=for-the-badge" alt="GPL-3.0-only"></a>
  <img src="https://img.shields.io/badge/python-3.11%2B-3776ab?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.11 or newer">
  <img src="https://img.shields.io/badge/status-experimental-f59e0b?style=for-the-badge" alt="Experimental">
</p>
<p>
  <a href="#documentation">Documentation</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#full-system-migration">Migration</a> ·
  <a href="#current-limitations">Limitations</a> ·
  <a href="https://github.com/Namnarak/apt-pacman-bridge/releases">Releases</a>
</p>
</div>

---

## What is APT-Pacman Bridge?

APT-Pacman Bridge is a compatibility and package-management toolkit for Arch-based systems. It connects selected Debian package workflows to native Pacman operations through verified metadata, controlled package conversion, dependency planning and explicit transactions.

It is **not a complete APT or DPKG replacement**. Debian and Arch use different package formats, dependency rules and lifecycle hooks, so unsupported or unsafe cases are rejected or delegated rather than silently treated as equivalent.

## What it can do

| Package delivery | Package lifecycle | Full-system migration |
|---|---|---|
| Configure and verify HTTPS APT repositories | Track Bridge-managed package ownership and provenance | Export complete Pacman package inventories |
| Resolve recursive Debian dependencies | Inspect history, drift and archive integrity | Compare source and destination machines |
| Convert eligible .deb files into Pacman packages | Plan and execute supported upgrades | Resolve destination dependency closures |
| Apply package aliases, pins and virtual providers | Backup, restore and rollback managed state | Approve, apply, recover and roll back migrations |

### Package installation flow

~~~mermaid
flowchart LR
    A["Signed APT repository"] --> B["Dependency resolver"]
    B --> C["DEB verification"]
    C --> D["Pacman package build"]
    D --> E["Combined Pacman preflight"]
    E --> F["Confirmed transaction"]
    F --> G["Lifecycle journal"]
~~~

## Quick start

The Bridge uses a reviewed repository key. Obtain it from the vendor and verify its complete fingerprint through an independent trusted channel before configuring the source.

~~~bash
# Add a verified HTTPS APT source
apt-pacman-bridge repo add \
  --name vendor \
  --uri https://packages.example/linux/ \
  --suite stable \
  --component main \
  --keyring /absolute/path/vendor-archive-keyring.asc \
  --fingerprint FULL_40_OR_64_CHARACTER_FINGERPRINT

# Refresh and inspect its package index
apt-pacman-bridge repo update vendor
apt-pacman-bridge repo search demo-app
apt-pacman-bridge repo show demo-app --repo vendor

# Resolve dependencies and build without installing
apt-pacman-bridge repo install demo-app --repo vendor --build-only
~~~

For local Debian packages:

~~~bash
apt-pacman-bridge deb inspect ./application.deb
apt-pacman-bridge deb build ./application.deb --output-dir ./dist
apt-pacman-bridge deb install ./application.deb
~~~

The repository and DEB installation paths verify package metadata and preflight the complete Pacman package set before installation. The converter rejects unsupported Debian lifecycle features instead of executing or silently discarding them.

## Documentation

- [Repository and package installation](#repository-and-package-installation)
- [Package lifecycle and upgrades](#package-lifecycle-and-upgrades)
- [Full-system migration](#full-system-migration)
- [Current limitations](#current-limitations)
- [Development and tests](#development-and-tests)
- [Third-party integration](#third-party-integration)
- [License](#license)

---

## Repository and package installation

Configure signed HTTPS sources, resolve Debian dependencies, convert eligible DEB archives and maintain reviewed package-name mappings.

### 1. Configure an APT repository

Obtain the repository public key from the vendor's official instructions. Verify its full fingerprint through an independent trusted channel before adding it. The bridge never downloads and automatically trusts an unknown key.

```bash
apt-pacman-bridge repo add \
  --name vendor \
  --uri https://packages.example/linux/ \
  --suite stable \
  --component main \
  --keyring /absolute/path/vendor-archive-keyring.asc \
  --fingerprint FULL_40_OR_64_CHARACTER_FINGERPRINT

apt-pacman-bridge repo list
apt-pacman-bridge repo update
apt-pacman-bridge repo update vendor
apt-pacman-bridge repo search package-name
apt-pacman-bridge repo show package-name --repo vendor
```

The repository engine accepts HTTPS sources only, pins a complete OpenPGP fingerprint, verifies `InRelease` (or detached `Release.gpg` only when `InRelease` is absent with HTTP 404/410), checks `Valid-Until` when published, verifies Packages indexes by SHA-256 and size, restricts redirects to the configured HTTPS origin, and limits download/decompression sizes. Cached indexes are re-verified before search, show or install reads them.

Repository configuration is stored under `$XDG_CONFIG_HOME/apt-pacman-bridge/sources.d/` (default `~/.config/apt-pacman-bridge/sources.d/`). Cached metadata and downloaded `.deb` archives are stored under `$XDG_CACHE_HOME/apt-pacman-bridge/repositories/` (default `~/.cache/apt-pacman-bridge/repositories/`).

### 2. Install from a configured APT repository

Refresh the source first, then install one or more packages:

```bash
apt-pacman-bridge repo update vendor
apt install demo-app demo-theme
```

`apt install` is intercepted when every requested root package exists in enabled, refreshed, signature-verified bridge repositories and the command flags are supported. The bridge resolves `Pre-Depends` and `Depends` recursively from the signed Packages indexes before downloading anything. Packages already installed or available from Pacman's sync databases are reused; remaining Debian packages are downloaded, checked against the index SHA-256/size and control metadata, converted and passed to one Pacman transaction. If a root package is absent, the provider falls through without starting a partial transaction. If a transitive dependency cannot be resolved, the whole operation stops before package downloads/builds. Other unsupported flags continue to the normal compatibility backend.

For an explicit source or build-only operation:

```bash
# Resolve root packages and all missing Debian dependencies
apt-pacman-bridge repo install demo-app demo-theme --repo vendor --build-only

# Pin an exact Debian version for one root package
apt-pacman-bridge repo install demo-app --repo vendor --version 1.2.3-1ubuntu1 --build-only
```

With `--repo vendor`, all APT-derived dependencies are resolved from that repository only. Without `--repo`, the resolver searches all enabled repositories whose cached indexes are refreshed and verified. The default resolver chooses the newest Debian version satisfying each constraint, preferring the requesting repository when versions tie. It tries already-installed/sync-database Pacman providers before adding APT archives, and backtracks to older APT versions when a candidate's own dependency closure cannot be completed.

The resolver plans the entire closure before downloading. It is limited to 64 APT-derived packages, 8 GiB of total archive size (2 GiB per archive), 64 dependency levels and 4,096 candidate-search steps. Every downloaded DEB must match its signed Packages stanza, including `Pre-Depends`, `Depends`, `Conflicts`, `Breaks`, `Provides` and `Replaces` relationship fields. The build and final `pacman -Up` preflight still cover the complete local package set.

Omit `--build-only` to pass the generated package set to Pacman for its normal transaction prompt. `--yes` requests Pacman's `--noconfirm` behavior; use it only when the complete closure is understood.

### 3. Inspect or convert a local .deb

```bash
apt-pacman-bridge deb inspect ./application.deb
apt-pacman-bridge deb build ./application.deb ./theme.deb --output-dir ./dist
apt-pacman-bridge deb install ./application.deb ./theme.deb
```

The converter reads the Debian control metadata and extracts each payload into a temporary staging directory. It creates controlled PKGBUILDs and invokes `makepkg`; it does not run commands supplied by the `.deb`. For multiple inputs it checks duplicate package identities, staged Debian dependency versions, package conflicts and cross-package file collisions, then asks Pacman to preflight all generated archives together. `deb install` rechecks the combined transaction and invokes one `pacman -U` command. The current transaction limit is 64 input packages.

### Installation policy (intentionally strict)

The current converter rejects packages that contain Debian `preinst`, `postinst`, `prerm`, `postrm` or `config` maintainer scripts; declare `conffiles` or `triggers`; set `Multi-Arch` to anything other than `no`; or are marked `Essential: yes`. It also rejects payloads that try to supply Pacman `.INSTALL` scriptlets or the standard Pacman hook directories. These features have no safe, equivalent Arch lifecycle implementation yet. The converter never silently drops those requirements and never executes Debian maintainer scripts or Pacman scriptlets supplied by the DEB.

It also rejects unsafe `ar` member names, unsafe archive paths, writes through earlier symlinks, unsupported special files, oversized archives, unresolved dependencies, installed package conflicts, file collisions and implicit parent directories that would traverse an existing symlink. Each final pacman package is checked for its name, mapped version and architecture, and scanned for scriptlets/hooks. The combined package set is passed through one `pacman -Up` transaction preflight before artifacts are published or returned.

### 4. Debian-to-pacman package names

Package names are mapped by identity by default. If a Debian dependency has a different Arch package name, create `~/.config/apt-pacman-bridge/package-map.toml`:

```toml
[packages]
libgtk-3-0 = "gtk3"

# Only set true after checking that the Debian and Arch version schemes
# are comparable for this exact package mapping.
[version_compatible]
libgtk-3-0 = true
```

A mapped dependency with a Debian version constraint is rejected unless its name is explicitly listed as version-compatible. This avoids assuming that an Arch package's version is numerically equivalent to the Debian package version. Review package names, versions and license implications before adding mappings.

The resolver supports common `Pre-Depends`/`Depends` relations, simple version constraints, alternatives, architecture restrictions, APT `Provides` virtual package matching, and repository package pins. Dependencies available in pacman's sync databases are recorded in the generated package so Pacman can include them in its own transaction. Build-profile restrictions, general Debian multiarch and full Debian dependency semantics are not implemented.

Debian epochs and revisions are mapped into a pacman version string (for example, a Debian `1.2.3-1ubuntu1` becomes a pacman `1.2.3+deb1ubuntu1-1`). This preserves common numeric and tilde ordering cases, but is not a universal replacement for `dpkg` version semantics.

### 5. Compatibility Database

Use the compatibility database to keep reviewed Debian-to-pacman aliases in one place instead of manually editing `package-map.toml`:

```bash
# Find possible names in the enabled Pacman sync databases (suggestions only)
apt-pacman-bridge compat suggest libgtk-3-0

# Add a reviewed name mapping; the Pacman target must exist in sync databases
apt-pacman-bridge compat add libgtk-3-0 gtk3 \
  --evidence "Upstream documentation confirms gtk3 is the GTK 3 runtime package."

# Inspect and validate mappings
apt-pacman-bridge compat list
apt-pacman-bridge compat show libgtk-3-0
apt-pacman-bridge compat validate

# Remove or explicitly replace a mapping
apt-pacman-bridge compat remove libgtk-3-0
```

The database lives at `~/.config/apt-pacman-bridge/compatibility.toml` (or under `$XDG_CONFIG_HOME`). It is schema-versioned, written atomically and stored with owner-only permissions. Existing `package-map.toml` files remain readable; entries in `compatibility.toml` take precedence. Removing a new entry does not delete a legacy entry.

Name suggestions use only local Pacman sync database package names and fuzzy string similarity. They are discovery hints, not evidence that two packages contain the same files, ABI or runtime. The bridge never turns a suggestion into an active mapping automatically. `compat add` checks that the target exists in enabled Pacman sync databases and requires an evidence note. Existing mappings require `--replace` before they can be changed.

Version comparison remains separate from name mapping. By default, a mapping only establishes a package-name alias; Debian version constraints are not applied to the mapped Pacman package. Enable `--version-compatible` only when the evidence specifically documents that the two package version schemes can be compared. This setting is stored per Debian package mapping.

---

## Package lifecycle and upgrades

Track packages managed by the Bridge, inspect transaction history, maintain verified archives, and plan or execute supported upgrades with recovery options.

### 6. Package Lifecycle Manager

Every install performed through the bridge's generic DEB/repository path now records package ownership and provenance after Pacman confirms the expected package version is installed. The local state file is `$XDG_STATE_HOME/apt-pacman-bridge/lifecycle.json` (default `~/.local/state/apt-pacman-bridge/lifecycle.json`). The directory is mode `0700`, the state file is mode `0600`, writes are atomic, and updates are serialized with an advisory lock.

```bash
# List bridge-managed packages and detect missing/version-drifted packages
apt-pacman-bridge lifecycle list

# Inspect source, Debian version, installed Pacman version and checksums
apt-pacman-bridge lifecycle show demo-app

# Review transactions
apt-pacman-bridge lifecycle history --limit 30

# Diagnose interrupted, failed or incomplete operations
apt-pacman-bridge lifecycle recover

# Inspect retained package archives and disk usage
apt-pacman-bridge lifecycle archive list
apt-pacman-bridge lifecycle archive verify

# Preview orphan cleanup (7-day grace period by default)
apt-pacman-bridge lifecycle archive prune --plan-only

# Delete only verified, unreferenced archives older than 14 days
apt-pacman-bridge lifecycle archive prune --older-than-days 14 --apply

# Audit Lifecycle ownership, Pacman installed state and archive references
apt-pacman-bridge lifecycle audit
apt-pacman-bridge lifecycle audit --json

# Preview safe ownership recovery from a matching successful Bridge transaction
apt-pacman-bridge lifecycle reconcile plan

# Apply one exact, reviewed ownership recovery (metadata only)
apt-pacman-bridge lifecycle reconcile apply demo-app --from-transaction FULL_TRANSACTION_ID

# Create and verify a portable Lifecycle backup
apt-pacman-bridge lifecycle backup create ~/Backups/cytech-lifecycle.apb
apt-pacman-bridge lifecycle backup verify ~/Backups/cytech-lifecycle.apb

# Validate before migration and after restoring on the target
apt-pacman-bridge lifecycle migration-check --backup ~/Backups/cytech-lifecycle.apb
apt-pacman-bridge lifecycle migration-check --backup ~/Backups/cytech-lifecycle.apb --json
apt-pacman-bridge lifecycle backup verify ~/Backups/cytech-lifecycle.apb

# Preview / restore into an empty Lifecycle state directory
apt-pacman-bridge lifecycle backup restore ~/Backups/cytech-lifecycle.apb --plan-only
apt-pacman-bridge lifecycle backup restore ~/Backups/cytech-lifecycle.apb --apply

# Preview / execute a verified rollback for a prior upgrade transaction
apt-pacman-bridge lifecycle rollback FULL_TRANSACTION_ID --plan-only
apt-pacman-bridge lifecycle rollback FULL_TRANSACTION_ID --apply

# Remove one package only if bridge ownership/version still matches
apt-pacman-bridge lifecycle remove demo-app

# Clear tracking after the package was removed manually outside the bridge
apt-pacman-bridge lifecycle forget demo-app
```

Removal is intentionally non-recursive: it invokes `pacman -R`, not `-Rns` or cascade flags. Pacman retains responsibility for dependency checks and prompts. The bridge refuses removal for packages it did not record, packages that are already absent, or packages whose installed version changed outside the bridge. `forget` only removes stale metadata after Pacman confirms the package is absent.

Transaction records include package identities, DEB/repository provenance, source and built-artifact SHA-256 values, timestamps, return code, before/after installed versions and optional rollback metadata. Each package installed through the lifecycle-aware installer is copied into the private `$XDG_STATE_HOME/apt-pacman-bridge/archives/` store (directories `0700`, archives `0600`) and its relative path, SHA-256 and size are recorded. Pending/failed/incomplete operations are diagnosed by `lifecycle recover`; successful upgrades also carry verified previous-version archive references for explicit rollback. `recover` itself remains diagnostic and never changes packages.

Only installations performed through the lifecycle-enabled bridge code are tracked. Packages already installed before this version are not retroactively claimed or eligible for lifecycle removal. `apt remove`/`apt purge` semantics remain delegated; use the explicit `lifecycle remove` command for bridge-managed packages.

### 7. Recursive Dependency Closure Resolver

The repository installer now builds a closure from signed APT Packages metadata before downloading any DEB:

```text
root package
  ├── Depends: runtime-a >= 1.0
  │     └── Depends: runtime-b
  └── Depends: runtime-c | pacman-provider
```

The resolver checks the host architecture and Debian version constraints, reuses installed/sync-database Pacman providers first, then searches exact Debian package names in the enabled APT indexes. For OR groups, existing Pacman providers are considered before APT archive alternatives. Candidate Debian versions are tried newest-first; an older candidate is considered if the newer candidate's own dependency closure cannot be solved. Circular dependencies are tracked and included once. Multiple explicitly requested roots share one closure and duplicate dependencies are included only once.

Every chosen archive is downloaded only after the complete graph resolves. The bridge verifies its size and SHA-256 against the signed index, checks the DEB control identity and relationship fields against that index, then builds all APT-derived packages and submits them to one combined Pacman transaction preflight. Pacman remains responsible for packages selected from its own sync repositories and their dependencies.

All enabled repositories that support the host architecture must have usable, verified cached indexes for an unrestricted closure. `--repo NAME` narrows APT dependency candidates to that repository. The resolver applies the optional APT-style pin preferences described below. Without matching rules it uses default priority 500, then the newest satisfying Debian version and stable repository order for equal versions, preferring the requesting package's repository on a tie.

### 8. APT-style Pinning and Virtual Packages

The bridge accepts a deliberately small, explicit APT-style pin file at `~/.config/apt-pacman-bridge/preferences.toml` (or `$XDG_CONFIG_HOME/apt-pacman-bridge/preferences.toml`). When the file is absent, repository candidates use default priority `500`.

```toml
schema_version = 1
default_priority = 500

# Prefer packages from the stable vendor repository.
[[pins]]
package = "demo-*"
repository = "vendor"
suite = "stable"
priority = 990

# Exclude an experimental package build from this source.
[[pins]]
package = "demo-app"
repository = "testing"
version = "9.*"
priority = -1
```

Selectors support concrete package-name patterns, repository name, configured APT suite and Debian version patterns. The highest matching priority wins; ties use the most specific rule, then the last matching declaration. A negative priority excludes that candidate. Priorities range from `-1000` through `1001`, except zero. Values above `1000` can prefer an older version; Pacman still handles its own downgrade prompt and transaction checks. APT pin rules match the concrete package that provides a virtual capability, not the virtual name itself. This is a scoped TOML policy, not a parser for `/etc/apt/preferences` or every APT release/origin pin syntax.

Inspect and validate the configuration without changing it:

```bash
apt-pacman-bridge preferences show
apt-pacman-bridge preferences validate
```

`held_packages` is a Bridge-local Debian package-name list; it is not synchronized with `apt-mark hold` or dpkg selections. A held package can still satisfy another upgrade's dependency when its installed version already satisfies the constraint, but the planner will not select a new archive for it.

The resolver indexes `Provides` from refreshed APT Packages records. It can satisfy a dependency or explicit root with a concrete provider package, including versioned forms such as `Provides: virtual-runtime (= 2.1-1)`. An unversioned `Provides` satisfies only an unversioned dependency; versioned dependencies require a versioned `Provides` with `=`. Exact `--version` pins apply only to a real Debian package name, not to a virtual capability. Candidate `Conflicts` and `Breaks` are checked against installed direct Pacman names and staged APT package names/virtual providers in both directions; conflicting candidates are skipped so the solver can backtrack.

The implemented virtual-provider index is built from APT metadata. It does not enumerate arbitrary `Provides` fields from installed or sync-database Pacman packages; use a reviewed compatibility mapping or a concrete Pacman package name for those providers.

### 9. Upgrade Planner and Dependency Impact

The planner compares the original Debian version saved in the Bridge Lifecycle Registry with candidates from cached, signature-verified APT indexes. It only evaluates packages installed through Bridge-managed Debian identities (`apt-repository` or `local-deb` provenance). Native Pacman packages, untracked packages, missing identities, and package names that cannot be matched safely are never guessed.

Refresh repository metadata first, then request a plan:

```bash
apt-pacman-bridge repo update
apt-pacman-bridge upgrade --plan-only

# Limit the plan to one Debian package, or one configured APT repository.
apt-pacman-bridge upgrade --plan-only demo-app
apt-pacman-bridge repo upgrade --plan-only --repo vendor
```

The plan reports current, upgrade, held, unavailable, drifted and downgrade-blocked packages; candidate versions, repository and pin priority; dependency edges; additional APT archives required; and resolution blockers. It also checks `Conflicts`/`Breaks` across the selected replacement set. Packages whose Pacman installed version differs from the Lifecycle Registry are treated as drifted and are not used as dependency providers or silently replaced. Pin-selected downgrades are reported but are never added to the upgrade closure.

Choose exactly one mode: `--plan-only` reads installed Pacman metadata and cached signed APT indexes without downloads/builds/package changes; `--apply` downloads, verifies, builds and preflights the closure, snapshots the exact previous package archives, then requests confirmation before one Pacman transaction. The generic system `apt upgrade` command remains delegated to its existing backend; use the explicit Bridge command above for Bridge-managed Debian package identities.

The optional `held_packages` array in `preferences.toml` marks exact Debian package names as held for this planner. It is a Bridge-local policy, not an implementation of `apt-mark hold`. A held package may satisfy a dependency if its currently installed version already meets the constraint; if a newer held archive would be required, the entire plan is blocked instead of bypassing the hold.

### 10. Confirmed Upgrade Transaction Executor

The planner can now execute a selected upgrade closure through one lifecycle-aware Pacman transaction. The executor always replans against the current Pacman database and current Lifecycle Registry at the start of the command; it never applies an old saved plan.

```bash
# Build a fresh plan and show it without downloads or package changes.
apt-pacman-bridge upgrade --plan-only

# Download/verify DEBs, build all Pacman artifacts, run combined -Up preflight,
# display UPDATE/INSTALL versions, then require typing UPGRADE.
apt-pacman-bridge upgrade --apply

# Explicit non-interactive consent: skips the UPGRADE prompt and passes --noconfirm
# only after all archive/build/preflight checks have succeeded.
apt-pacman-bridge upgrade --apply --yes

# Limit the transaction to selected roots or one configured APT repository.
apt-pacman-bridge upgrade --apply demo-app
apt-pacman-bridge repo upgrade --apply --repo vendor
```

Apply order: select the exact signed-index candidates and dependency closure; download or reuse each DEB only after SHA-256/size verification and DEB control metadata comparison; build the whole closure with the transaction builder; validate every generated package and its Pacman name/version against the Debian candidate mapping; run one combined `pacman -Up` preflight; show the complete Pacman package diff; request explicit confirmation; re-read the full installed Pacman package snapshot and Lifecycle ownership; repeat Pacman preflight; verify the expected pre-transaction versions again inside the lifecycle-aware installer; then execute one `pacman -U` operation.

The executor refuses to run package builds as root, refuses stale installed-state or provenance snapshots, blocks downgrades/conflicts/held dependency gaps, and requires the converted Pacman package name to match its tracked Debian identity for replacement. It also refuses to overwrite native/untracked Pacman packages or replace Lifecycle-managed dependencies whose current version has drifted or whose Debian baseline would be downgraded. New dependency packages and updated packages share the same atomic Pacman command. Successful operations are recorded with Lifecycle action `upgrade`, and update each package's Debian version, source repository and artifact digests. Failed or interrupted operations remain visible to `lifecycle recover`.

The explicit `--apply` flag permits package changes only after the user confirms. `--yes` is a separate, explicit non-interactive consent flag and is valid only with `--apply`. If confirmation is declined, temporary Pacman build artifacts are discarded and no package transaction or Lifecycle upgrade record is started; verified DEB archives may remain in the repository cache, and the already-verified previous-version archive copies may remain in the private Lifecycle archive store. `--plan-only` remains the default workflow to inspect impact. This executor uses the existing script-free DEB converter and does not run Debian maintainer scripts. It is not a general system upgrade command and does not upgrade native Pacman packages or untracked packages.

### 11. Upgrade Recovery and Rollback Manager

Every newly installed Bridge package now has a verified archive copy in the private Lifecycle archive store. Before an upgrade can proceed, the executor must preserve the exact previous archive for every already-installed package in the closure. It first uses the stored archive; for older managed entries without one, it searches the configured Pacman cache and the historical Bridge build cache and imports a candidate only when its Pacman name/version and SHA-256 match Lifecycle metadata. If no exact previous artifact exists, the upgrade is blocked before confirmation rather than creating a rollback journal that cannot be honored.

After an upgrade is journaled, preview a rollback with the original 32-character Lifecycle transaction ID:

```bash
apt-pacman-bridge lifecycle history --limit 30
apt-pacman-bridge lifecycle recover
apt-pacman-bridge lifecycle rollback FULL_TRANSACTION_ID --plan-only

# Apply after typing ROLLBACK plus the first eight characters of the ID.
apt-pacman-bridge lifecycle rollback FULL_TRANSACTION_ID --apply

# Explicit non-interactive consent.
apt-pacman-bridge lifecycle rollback FULL_TRANSACTION_ID --apply --yes
```

The manager supports completed upgrades and pending/failed/incomplete upgrade transactions. It rechecks current installed versions, validates the archive path, SHA-256, size, Pacman identity and script-free package policy, and refuses to overwrite a package whose current version matches neither the recorded pre-upgrade nor expected post-upgrade state. A package already at its previous version is still included with its exact archive so Pacman can reapply it and Lifecycle can reconcile ownership after an interrupted rollback. A previously installed package that is now absent can also be restored from its verified archive.

Rollback restores only packages that were installed before the upgrade. Newly introduced dependencies are intentionally retained; the manager does not run `pacman -R`, `-Rns` or dependency cascade removal because new consumers may have appeared since the original upgrade. The previous Lifecycle ownership/provenance is restored only after Pacman confirms every requested previous version. A successful rollback marks the original transaction `rolled-back`; interrupted rollback attempts superseded by a successful retry are marked `superseded`.

Upgrades created by v0.10.0 or earlier do not contain the new rollback journal and cannot be rolled back by this manager. Existing installed packages from before archive retention was added can be upgraded only when their old archive can be found and its bytes match the previously recorded Lifecycle artifact digest. Rollback is package-version restoration, not a filesystem snapshot or a general system rollback. Packages changed outside the Bridge after the upgrade cause a hard blocker. No live rollback or package mutation was performed while building this release.

### 12. Lifecycle Archive Store Maintenance

The archive store can now be inspected and maintained without guessing which files are disposable:

```bash
# List retained archive files, age, references and disk usage.
apt-pacman-bridge lifecycle archive list

# Verify content SHA-256, Pacman package identity and every Lifecycle reference.
apt-pacman-bridge lifecycle archive verify

# Default is a dry run. Only unreferenced archives older than seven days qualify.
apt-pacman-bridge lifecycle archive prune --plan-only

# Change the grace period, then explicitly apply after reviewing the candidates.
apt-pacman-bridge lifecycle archive prune --older-than-days 14 --apply

# Explicit non-interactive deletion (bypasses the confirmation prompt).
apt-pacman-bridge lifecycle archive prune --older-than-days 14 --apply --yes
```

Archive list/verify report total bytes, bytes referenced by current packages, unreferenced bytes, file age, and the transaction/package records that retain each archive. References include currently managed package versions, pending/failed/incomplete transaction archives, and previous-version archives held by an upgrade rollback journal that is still applicable. An older upgrade journal stops pinning its archive once a later Bridge-managed version makes that rollback plan ineligible; the newer upgrade's own rollback journal remains protected.

Pruning is conservative. It only considers regular files with the Bridge archive filename format, a matching SHA-256 filename prefix, valid Pacman package identity, no Lifecycle references, and an age greater than or equal to the selected grace period (default 7 days; allowed range 1–3650). Symlinks, directories, unknown filenames, missing references, conflicting metadata, unreadable files or hash/identity mismatches block the entire prune operation rather than being deleted. Apply requires typing `PRUNE ARCHIVES N`, where `N` is the exact candidate count; `--yes` is a separate explicit non-interactive consent.

The archive-maintenance lock serializes retention writes and package install/upgrade/rollback transactions against pruning. Pruning also holds the Lifecycle state lock while scanning, confirming and deleting, then rechecks candidate names, hashes, sizes and modification times immediately before unlinking. No archive is removed if the candidate set changed after confirmation. The archive store is not automatically garbage-collected: run `archive list` and `archive prune --plan-only` when disk cleanup is needed.

### 13. Lifecycle Backup and Restore

Create a portable `.apb` ZIP bundle containing the Lifecycle registry and every package archive still referenced by managed package ownership, an eligible upgrade rollback journal, or a pending/failed/incomplete transaction:

```bash
# Create a private backup; the destination directory must exist and the file must not.
mkdir -p ~/Backups
apt-pacman-bridge lifecycle backup create ~/Backups/cytech-lifecycle.apb

# Verify the manifest, registry, archive set, SHA-256 and Pacman package identities.
apt-pacman-bridge lifecycle backup verify ~/Backups/cytech-lifecycle.apb

# Preview restore to the current XDG state directory; writes nothing.
apt-pacman-bridge lifecycle backup restore ~/Backups/cytech-lifecycle.apb --plan-only

# Apply after typing RESTORE BACKUP plus the first eight characters of the backup SHA-256.
apt-pacman-bridge lifecycle backup restore ~/Backups/cytech-lifecycle.apb --apply

# Explicit non-interactive consent.
apt-pacman-bridge lifecycle backup restore ~/Backups/cytech-lifecycle.apb --apply --yes
```

The bundle contains `lifecycle.json`, a manifest with format/schema/version metadata, and only the `archives/` files referenced by the exported registry. The verifier checks every member path, rejects duplicate entries, traversal, symlinks and unsupported ZIP entries, validates Lifecycle schema/history, confirms that the archive list exactly matches registry references, and verifies full SHA-256, size, Pacman package name and referenced package version. The bundle has an 8 GiB total payload limit, a 32 MiB registry limit and a 2 GiB per-archive limit.

Restore is deliberately non-merging and non-overwriting in v0.13.0. The target must not already have `lifecycle.json`, and its archive directory must be absent or empty. Move any existing Lifecycle state aside yourself before restoring to that location; this command will not replace it. Restore stages and re-verifies files, writes archive files first and publishes the Lifecycle registry last. On a failed write, newly staged files are removed. The state directory remains private (`0700`); registry and archive files use `0600`.

Backup creation and restore coordinate with the archive-maintenance and Lifecycle locks to obtain a consistent view while package operations are serialized. Restore changes only Lifecycle metadata and retained package archive files. It does not install/remove/upgrade packages, alter the Pacman local database, restore `/usr` files, or act as a system snapshot. After migrating to another machine, use `lifecycle list`, `lifecycle archive verify` and rollback `--plan-only` before relying on the restored ownership and rollback records.

The `.apb` bundle is **not encrypted**. It contains local package archives and package/repository provenance history; protect the destination with user-only filesystem permissions and use encrypted storage/transfer when necessary. The SHA-256 manifest detects corruption and mismatch, but it is not a cryptographic signature or proof of who created the backup. Store backups outside `$XDG_STATE_HOME/apt-pacman-bridge/`.

### 14. Lifecycle Audit and State Reconciliation

Run a read-only audit across the complete Pacman local package database, Lifecycle ownership registry, pending/failed/incomplete transaction history and private rollback archive store:

```bash
# Human-readable findings
apt-pacman-bridge lifecycle audit

# Machine-readable JSON for scripts/monitoring
apt-pacman-bridge lifecycle audit --json

# List only packages whose missing ownership can be restored from an exact successful Bridge transaction
apt-pacman-bridge lifecycle reconcile plan

# Restrict the preview to one package
apt-pacman-bridge lifecycle reconcile plan demo-app

# Restore one ownership record after typing RECONCILE plus package and transaction prefix
apt-pacman-bridge lifecycle reconcile apply demo-app --from-transaction FULL_TRANSACTION_ID

# Explicit non-interactive consent; still names the exact source transaction
apt-pacman-bridge lifecycle reconcile apply demo-app --from-transaction FULL_TRANSACTION_ID --yes
```

The audit compares every currently managed package's tracked version with `pacman -Q`, reports missing packages and version drift, diagnoses pending/failed/incomplete transaction state against before/expected versions, and incorporates archive reference, integrity and orphan findings from the archive store verifier. Native/untracked Pacman packages are normal and are not automatically treated as Bridge ownership errors; the audit reports the installed-package total and only surfaces untracked packages that appear in Bridge transaction history. The command returns exit status `1` when integrity errors are present; warnings and informational findings alone do not fail the audit.

Reconciliation is intentionally narrow. It only offers a candidate when the package is absent from the active registry, the latest relevant successful Bridge transaction is an install/upgrade/rollback, its recorded package version exactly matches Pacman's current version, no unresolved transaction exists for that package, provenance is a supported Bridge source, and any historical archive reference still passes SHA-256/size/package-identity checks. Apply requires the full source transaction ID, rechecks the installed database and history after confirmation, records a `reconcile` audit transaction, and restores ownership metadata only. It never installs, removes, upgrades or changes package files.

Packages with version drift are not automatically repaired because the current package's origin and rollback archive may no longer match the recorded provenance. Managed packages that are absent can be cleared with the existing `lifecycle forget` command after verifying the package is intentionally removed. Pending/failed/incomplete operations must be examined with `lifecycle recover` before any reconciliation. Archive integrity errors, missing references and unsafe entries remain diagnostic blockers; audit does not prune, rewrite or restore archives.

### 15. Lifecycle Snapshot and Migration Readiness

Create a Lifecycle snapshot, verify it, and run the same readiness command on the source before moving and on the destination after restoring the registry and installing the intended managed package versions:

```bash
mkdir -p ~/Backups
apt-pacman-bridge lifecycle backup create ~/Backups/cytech-lifecycle.apb
apt-pacman-bridge lifecycle backup verify ~/Backups/cytech-lifecycle.apb

# Source pre-migration check
apt-pacman-bridge lifecycle migration-check --backup ~/Backups/cytech-lifecycle.apb

# Restore Lifecycle metadata on the destination (does not install packages)
apt-pacman-bridge lifecycle backup restore ~/Backups/cytech-lifecycle.apb --plan-only
apt-pacman-bridge lifecycle backup restore ~/Backups/cytech-lifecycle.apb --apply

# Destination post-restore validation
apt-pacman-bridge lifecycle migration-check --backup ~/Backups/cytech-lifecycle.apb

# Machine-readable report
apt-pacman-bridge lifecycle migration-check --backup ~/Backups/cytech-lifecycle.apb --json
```

Readiness requires a valid backup bundle, exact managed-package ownership and transaction-history equality between the bundle and live registry, and every package owned by the bundle to be installed at its recorded version in the current Pacman database. Referenced rollback archives are rechecked for existence, SHA-256, package identity and reference consistency. Pending/failed/incomplete transactions, ownership drift, missing referenced archives, a Pacman database lock, or a different source/target CPU architecture are blockers. A backup created by an older Bridge without architecture metadata remains readable but emits an architecture-unknown warning.

Unreferenced orphan or invalid archive files are not copied into a Lifecycle backup. They are reported as warnings and left untouched; a corrupt/missing archive still referenced by ownership or a rollback journal remains a blocker. Backup creation checks the completeness of referenced rollback material, not unrelated orphan files. Migration-check never prunes archives.

The command is read-only: it does not install, remove, upgrade, restore, reconcile or prune anything. A missing `--backup` always produces a blocker because package/registry consistency alone is not proof that a portable snapshot exists. `READY` means only that the Lifecycle metadata/rollback layer matches the selected backup and current Pacman package versions; it is not a full OS image, user-data backup, service migration plan or guarantee that unrelated applications/configuration will work on the target. Native Pacman packages outside Lifecycle ownership are not included in the backup.

---

## Full-system migration

Export a Pacman system inventory, compare the destination, resolve a reviewed package plan, then execute with explicit approval, journaling and rollback support.

### 16. Full-system Pacman Inventory and Migration Manifest

Export a complete, read-only inventory of the current Pacman installation. This is separate from the Lifecycle .apb backup: the system manifest describes package state and configured repository context, but does not contain package archives, application data, user files or service configuration.

~~~bash
# Export the full inventory (private mode 0600; refuses to overwrite)
mkdir -p ~/Backups
apt-pacman-bridge system-migration export ~/Backups/system-migration.json

# Verify the schema, package classifications and canonical inventory SHA-256
apt-pacman-bridge system-migration verify ~/Backups/system-migration.json

# Generate a non-executing install/rebuild plan for this or another CPU architecture
apt-pacman-bridge system-migration plan ~/Backups/system-migration.json
apt-pacman-bridge system-migration plan ~/Backups/system-migration.json --target-architecture aarch64

# Explicitly replace a previous manifest only after reviewing the destination
apt-pacman-bridge system-migration export ~/Backups/system-migration.json --force
~~~

The manifest includes every installed package's name/version/architecture, explicit-versus-dependency reason, native-versus-foreign classification, configured repository label when Pacman records one, package groups, dependency/reverse-dependency metadata (Required By and Optional For), configured repository names and sanitized server URLs. It also records host OS/kernel/Pacman information, repository-unknown provenance, architecture variants and summary counts. pacman -Qdtq is used for orphan dependencies so a dependency with no Required By but a non-empty Optional For is not incorrectly marked orphan.

The install plan lists explicit repository-backed packages as the roots for pacman -S --needed; Pacman resolves their dependencies. Explicit foreign packages are listed separately with their recorded versions and are never appended to that command: review and rebuild/reinstall them from a trusted source. Dependency-only packages are not forced into explicit roots. The plan prints commands for review only and does not execute them. A target architecture mismatch returns a blocker; even when the host labels match, architecture-specific variants such as x86_64_v3 require a CPU that supports those builds.

Repository server URLs are sanitized before export: URL usernames/passwords, query strings and fragments are removed. Installed native packages whose local database has no Installed From value remain explicitly marked as having unknown exact repository provenance; the tool does not guess their original repository. Repository labels no longer present in the current config are retained as unknown labels rather than silently remapped.

Export checks /var/lib/pacman/db.lck before and after collection and re-reads package/version classifications to detect a changing package database. A concurrent Pacman transaction aborts export. The manifest is written atomically with permissions 0600, is SHA-256 protected against accidental/tampered content changes, and refuses overwrite unless --force is provided. This checksum is an integrity check, not a cryptographic signature or proof of who created the file; transfer the manifest through a trusted channel.

No package install, removal, upgrade, reason change, repository modification or package database write occurs during export, verification or planning. This manifest is an inventory and planning input, not a complete system image or an automated migration executor.

### 17. Destination Migration Comparison

Copy the source system manifest to the destination machine, then run comparison on that destination. The command compares the verified source snapshot with the destination's installed Pacman packages, current sync database and effective package architectures.

~~~bash
# Run on the destination machine
apt-pacman-bridge system-migration compare ~/Backups/system-migration.json

# Machine-readable JSON for migration tooling
apt-pacman-bridge system-migration compare ~/Backups/system-migration.json --json
~~~

The report checks exact installed package versions, explicit/dependency install reasons, native/foreign origin, source/target repository names and sanitized server URLs, missing package names in the target sync databases, foreign packages requiring manual rebuild/reinstall, extra destination packages, and OS/CPU architecture differences. It also checks x86-64-v2/v3/v4 CPU feature support using the intersection of feature flags across online processors and compares that result with Pacman's configured Architecture list.

Missing explicit repository packages and dependencies that exist by exact package name in the target sync databases are listed as available candidates. Missing packages absent from those databases are blockers. Missing foreign packages remain manual-action blockers even if a same-name repository package exists; the tool does not assume that package is an equivalent replacement. Installed version, install-reason, origin and repository URL differences are reported separately.

The command exits 0 when no blockers are detected (READY) and 1 when migration blockers remain (BLOCKED). Warnings can remain in a READY report, including repository configuration differences, version/reason drift and packages without exact source repository provenance. Review all warnings before migrating.

Comparison reads the sync databases already present on the destination. It does not run pacman -Sy, add repositories, install/remove/upgrade packages, change install reasons, or rebuild foreign packages. Refresh the destination's sync databases through its normal supported system update workflow before comparison when a fresher catalogue is required. Availability is a package-name lookup, not a full dependency solver or version-constraint proof. Run the command on the actual destination: it does not remotely inspect another host.

READY means the current target state has no detected missing package/architecture blockers for the inventory comparison. It is not a completed migration, a guarantee that foreign build recipes still work, a full application/service/data backup, or an automatic migration executor.


### 18. Migration Dependency Resolution

After comparing a source manifest with the actual destination, produce a read-only dependency plan using the destination's current Pacman repositories and sync databases:

~~~bash
# Human-readable dependency plan
apt-pacman-bridge system-migration resolve ~/Backups/system-migration.json

# Machine-readable plan for review/automation
apt-pacman-bridge system-migration resolve ~/Backups/system-migration.json --json
~~~

The resolver passes missing repository-backed source packages to Pacman's sync-only dry-run solver (pacman -Sp --needed). It reports the selected package versions/repositories/architectures, additional dependencies required by the destination's package versions, estimated download size, desired explicit/dependency install reasons, and dependency-first transaction groups. Cycles are kept together. Pacman metadata for each selected package is checked against the dry-run selection.

Missing foreign packages remain manual rebuild/reinstall blockers. Missing exact-name source packages unavailable in the destination sync databases and incompatible package architectures also block the plan. The resolver does not guess that a similarly named repository package is a safe replacement for a foreign package.

The command exits 0 when no blockers remain (READY) and 1 when manual or package-resolution blockers remain (BLOCKED). A READY plan is not an instruction to install packages one by one: use a single reviewed Pacman transaction so Pacman can preserve dependency and conflict semantics. The reported ordering is for audit/review only.

Resolution uses the sync databases already present on the destination and never runs pacman -Sy. It does not download package archives, install/remove/upgrade packages, change install reasons, or rebuild foreign packages. Target inventory, sync catalogue, architecture configuration, dry-run package set and selected package metadata are rechecked after planning; a concurrent change aborts the result.


### 19. Migration Transaction Manifest and Review

Once the destination dependency resolver reports READY, create a separate transaction manifest for inspection and approval:

~~~bash
# Create a private, hash-bound transaction manifest (does not apply it)
apt-pacman-bridge system-migration transaction create ~/Backups/system-migration.json --output ~/Backups/migration-transaction.apmtx

# Verify source manifest, destination inventory, sync databases and resolver output
apt-pacman-bridge system-migration transaction verify ~/Backups/migration-transaction.apmtx

# Review the plan hash shown by create/verify, then record explicit approval
apt-pacman-bridge system-migration transaction approve ~/Backups/migration-transaction.apmtx --approver "Release Reviewer" --expected-plan-sha256 REPLACE_WITH_REVIEWED_PLAN_SHA256 --confirm APPROVE --note "Reviewed package versions, repositories and destination snapshot."
~~~

The transaction document binds the raw source manifest SHA-256, target installed-package inventory, sync-catalog fingerprint, Pacman Architecture configuration, complete selected package set, dependency order and download-size estimates. It is written atomically with mode 0600 and refuses overwrite unless --force is explicitly supplied.

Verification is live and destination-specific: it re-reads the source manifest and reruns Pacman's sync-only dependency resolution on the current destination. A source file change, installed package change, sync database refresh/change, architecture setting change or altered resolver result makes the transaction stale. Use --source-manifest PATH when the source manifest has been copied to a different location.

Approval is possible only for a fresh READY plan and only when the exact plan SHA-256 is supplied with the literal confirmation APPROVE. The approval record is a local human-review marker tied to the plan hash; it is not a cryptographic signature or proof of reviewer identity. Keep the file in a trusted channel.

This phase intentionally stops before execution. It does not download packages, invoke pacman -S/-U/-R, refresh repositories, change install reasons or rebuild foreign packages. Approval is not permission for a future executor to skip its own final revalidation and execution confirmation.

### 20. Approved Migration Transaction Executor

After Phase 19 has created and approved a transaction manifest, run a fresh preflight on the destination:

~~~bash
apt-pacman-bridge system-migration transaction preflight ~/Backups/migration-transaction.apmtx
~~~

The preflight reopens the source manifest, rechecks the current destination inventory and sync catalogue, checks the approval marker, and reruns Pacman's exact package/version solver. It does not download archives or change packages.

To apply, copy the full plan SHA-256 from the approved transaction report and provide both explicit confirmations:

~~~bash
apt-pacman-bridge system-migration transaction apply \
  ~/Backups/migration-transaction.apmtx \
  --confirm-plan-sha256 FULL_64_CHARACTER_PLAN_SHA256 \
  --confirm APPLY
~~~

The executor stages archives in a temporary cache using Pacman's sync/download operation, verifies each archive's package name, exact version and architecture against the approved plan, and runs a complete local-archive preflight. It then revalidates the destination again, rejects downgrades using Pacman's version comparator, rechecks each staged archive SHA-256 after local preflight, and sends every staged archive to one pacman -U transaction. Pacman performs its normal package-signature checks and displays its own interactive confirmation; the bridge does not pass --noconfirm.

After a successful package transaction, the executor sets each package's explicit/dependency install reason to the value recorded in the source manifest. Each execution is limited to 64 packages. Repositories are not refreshed by the executor. If sync databases change, the solver selects a different package/version, any archive metadata differs, the installed package state changes during staging, or Pacman reports a lock, apply is aborted before the package transaction.

The bridge writes a mode-0600 execution journal before invoking Pacman. It records the approved plan hash, before/after package versions and install reasons, staged archive SHA-256 values, command results and one of the states applying, succeeded, failed or incomplete. Inspect a journal after interruption or partial execution using its execution UUID:

~~~bash
apt-pacman-bridge system-migration transaction recover EXECUTION_UUID
~~~

The recover command is read-only: it compares actual versions/reasons with the journal and does not mutate packages or replay a transaction. Phase 21 adds a separate, explicitly confirmed rollback command for v2 journals; see the next section. Do not blindly rerun an incomplete transaction.

### 21. Migration Recovery and Rollback

Phase 21 preserves exact pre-migration package archives before a Phase 20 apply can replace an installed package version. Run preflight first:

~~~bash
apt-pacman-bridge system-migration transaction preflight ~/Backups/migration-transaction.apmtx
~~~

For every package that is already installed and will change version, preflight requires the exact old package archive in one of Pacman's configured CacheDir locations. Apply copies that archive into a private per-execution snapshot directory, validates its package identity, exact installed architecture and SHA-256, copies a detached .sig sidecar when present, and runs Pacman's local archive preflight against the retained old archive before beginning the migration. If the old archive is missing or ambiguous, migration apply is blocked before downloading or installing the new package set. Keep Pacman's normal signature verification configured.

After an apply, inspect its execution UUID:

~~~bash
apt-pacman-bridge system-migration transaction recover EXECUTION_UUID
~~~

To roll back, use the full plan SHA-256 printed by apply/recover and provide the literal confirmation:

~~~bash
apt-pacman-bridge system-migration transaction rollback EXECUTION_UUID \
  --confirm-plan-sha256 FULL_64_CHARACTER_PLAN_SHA256 \
  --confirm ROLLBACK
~~~

Rollback rechecks the live package versions and install reasons. Packages that existed before migration are restored from their exact retained archives, then their original explicit/dependency reasons are restored. Packages newly introduced by the migration are removed only after reverse-dependency checks and Pacman's -Rp dry run pass; the actual removal is a plain pacman -R transaction. Rollback never uses cascade, recursive removal, --nodeps or --noconfirm. Any package that has drifted since migration, any external package now requiring a newly introduced package, a missing/tampered snapshot, or a live Pacman lock blocks the affected rollback before it overwrites unrelated state.

A rollback spans distinct Pacman restore, reason-update and removal operations, so it is journaled as phases rather than claimed to be one atomic transaction. The recover command reports the rollback stage; rerunning rollback rechecks live state and resumes only work that is still necessary. It never blindly replays a completed step. Do not run other package managers during recovery.

Execution journals created by v0.20.0 use format v1 and remain readable. They do not contain retained old archives, so changed-version packages in those older journals cannot be restored by this rollback command. Newly introduced packages may be removable only after the same live-state and reverse-dependency checks. A missing pre-migration archive must be sourced separately and trusted; this bridge will not guess or download an arbitrary old version.

No live package apply or rollback was run as part of this release; apply/rollback flows are tested with Pacman fixtures. The live-host validation is read-only.

### 22. Migration Snapshot Lifecycle

Phase 22 adds explicit inventory, integrity audit and orphan cleanup for rollback snapshots stored below the migration execution state directory. These commands do not install, remove, download or refresh packages.

List the execution directories and show which ones are still referenced by a valid journal:

~~~bash
apt-pacman-bridge system-migration transaction snapshots list --json
~~~

Audit all journal-referenced archives and signatures, or one execution UUID:

~~~bash
apt-pacman-bridge system-migration transaction snapshots audit
apt-pacman-bridge system-migration transaction snapshots audit EXECUTION_UUID
~~~

The audit checks the journal integrity hash, snapshot path confinement, file/directory permissions, archive SHA-256 and size, Pacman package name/version/architecture, detached signature hash when recorded, and unexpected files inside referenced snapshot directories. It uses Pacman's read-only local archive metadata query; it does not change the package database.

Prune first runs in dry-run mode and reports only directories older than the retention threshold that are not referenced by any valid execution journal:

~~~bash
apt-pacman-bridge system-migration transaction snapshots prune --older-than-days 30
~~~

To perform the listed deletion, explicitly confirm it:

~~~bash
apt-pacman-bridge system-migration transaction snapshots prune \
  --older-than-days 30 --apply --confirm PRUNE
~~~

Retention safety rules:

- A snapshot referenced by any valid journal is never pruned, even if that migration was rolled back successfully. Its journal remains auditable and the archive may be needed to investigate the historical execution.
- If any discovered execution journal is malformed, unreadable, has non-private permissions or fails its integrity check, prune is blocked globally because the reference set cannot be trusted.
- Only old orphan directories with canonical UUID names and direct regular-file contents are eligible. Symlinks, nested directories, unknown names and changed paths/inodes are skipped or rejected.
- The prune command does not delete execution journals, never runs automatically, and defaults to dry-run. Actual removal requires both --apply and the literal --confirm PRUNE.
- The age threshold is based on the orphan snapshot directory modification time. Keep a separate backup for migration recovery; this lifecycle command is cleanup for abandoned, unreferenced snapshots, not backup rotation for referenced rollback archives.

Audit before pruning. No live migration or rollback is initiated by any Phase 22 command.

---

## Current limitations

- Recursive closure supports the documented APT pin subset and APT `Provides` virtual-package subset. It does not implement every `/etc/apt/preferences` selector, Pacman virtual-provider enumeration, Recommends/Suggests, build profiles, or every Debian relationship semantic. APT-derived packages are limited to 64 and 8 GiB total archive size.
- Upgrade planning/execution is limited to Bridge-managed Debian identities. It does not synchronize `held_packages` with `apt-mark hold`, infer untracked package origins, or plan native Pacman package upgrades. Run the ordinary Pacman/system package update workflow separately. A failed/interrupted Pacman transaction can be rolled back only when its upgrade journal and exact prior package archives are available; new dependencies are retained and native/untracked packages are never rolled back.
- Debian maintainer scripts, conffiles, triggers, Essential packages, alternatives, Multi-Arch, diversions, statoverride and package lifecycle hooks are not supported by the converter.
- Recommends/Suggests, alternative/versioned `Provides` forms other than `Provides: name (= version)`, conflicts against virtual providers already installed in Pacman, and full dpkg unpack/configure ordering are incomplete. `Pre-Depends` packages are staged together; maintainer scripts and conffiles remain rejected.
- Traditional APT `.list` and deb822 `.sources` files are not parsed; use the bridge's TOML repository configuration.
- Lifecycle rollback restores verified previous Pacman package versions for Bridge-managed upgrade members only. It is not a filesystem snapshot, does not remove newly introduced dependencies, and cannot reverse unrelated file/configuration changes. Older upgrades without the v0.11.0 rollback journal are not eligible. The archive store is not automatically pruned; use `lifecycle archive list` and the explicit, grace-period-based `lifecycle archive prune` workflow to reclaim unreferenced files.
- Global `apt update` and `apt upgrade`, remove/purge, and other unimplemented commands are delegated to `big-pkg-installer`; exact APT equivalence is not guaranteed.
- The Claude Desktop provider remains vendor-specific.

## Development and tests

Requires Python 3.11+. The Debian conversion path requires `ar`, `makepkg`, `fakeroot`, `pacman`, `bsdtar` and the relevant decompression tools. GPG/GPGv are used by repository verification.

```bash
PYTHONPATH=src python -m apt_pacman_bridge --version
PYTHONPATH=src python -m apt_pacman_bridge repo --help
PYTHONPATH=src python -m apt_pacman_bridge deb --help
PYTHONPATH=src python -m apt_pacman_bridge compat --help
PYTHONPATH=src python -m apt_pacman_bridge lifecycle --help
PYTHONPATH=src python -m apt_pacman_bridge preferences --help
PYTHONPATH=src python -m apt_pacman_bridge repo install --help
PYTHONPATH=src python -m unittest discover -s tests -v
```

The development tree does not replace `/usr/local/bin/apt` or the currently installed bridge. Package installation instructions should be published only after the command ownership and system integration design are reviewed.

## Third-party integration

`big-pkg-installer` is a separate BigLinux project. The locally installed package metadata reports `GPL-2.0-or-later`. Its source is not vendored here; this project invokes its installed runtime module for compatibility paths not yet implemented natively. Re-check upstream notices, APIs and dependency licensing before redistributing a combined installer or binary image. See [THIRD_PARTY.md](THIRD_PARTY.md).

## License

GPL-3.0-only. See [LICENSE](LICENSE).

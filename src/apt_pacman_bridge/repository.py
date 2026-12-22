# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
"""Configurable, signature-verified APT repository metadata support."""
from __future__ import annotations

import gzip
import hashlib
import lzma
import os
import re
import shutil
import subprocess
import tempfile
import time
import tomllib
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Iterable
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from .apt import parse_control_stanzas, parse_release_sha256, repository_url
from .errors import BridgeError

_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_FINGERPRINT_RE = re.compile(r"^(?:[0-9A-F]{40}|[0-9A-F]{64})$")
_COMPONENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._/-]{0,127}$")
_ARCH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$")


def config_root() -> Path:
    base = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
    return base / "apt-pacman-bridge" / "sources.d"


def cache_root() -> Path:
    base = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache"))
    return base / "apt-pacman-bridge" / "repositories"


@dataclass(frozen=True)
class RepositoryConfig:
    name: str
    uri: str
    suite: str
    components: tuple[str, ...]
    keyring: Path
    fingerprint: str
    architectures: tuple[str, ...]
    enabled: bool = True

    @classmethod
    def from_mapping(cls, data: dict) -> "RepositoryConfig":
        try:
            required_strings = ("name", "uri", "suite", "keyring", "fingerprint")
            if any(not isinstance(data.get(field), str) for field in required_strings):
                raise BridgeError("Repository name, URI, suite, keyring and fingerprint must be strings.")
            raw_components = data["components"]
            raw_architectures = data.get("architectures")
            if not isinstance(raw_components, (list, tuple)):
                raise BridgeError("Repository components must be an array of strings.")
            if raw_architectures is not None and not isinstance(raw_architectures, (list, tuple)):
                raise BridgeError("Repository architectures must be an array of strings.")
            if any(not isinstance(item, str) for item in raw_components):
                raise BridgeError("Repository components must be strings.")
            if raw_architectures is not None and any(not isinstance(item, str) for item in raw_architectures):
                raise BridgeError("Repository architectures must be strings.")
            enabled_value = data.get("enabled", True)
            if not isinstance(enabled_value, bool):
                raise BridgeError("Repository enabled flag must be a TOML boolean.")
            name = data["name"].strip()
            uri = data["uri"].strip()
            suite = data["suite"].strip()
            components = tuple(raw_components)
            keyring = Path(data["keyring"]).expanduser()
            fingerprint = data["fingerprint"].replace(" ", "").upper()
            architectures = tuple(raw_architectures or (native_architecture(),))
            enabled = enabled_value
        except (KeyError, TypeError) as exc:
            raise BridgeError(f"Repository config missing or invalid field: {exc}") from exc
        config = cls(name, uri, suite, components, keyring, fingerprint, architectures, enabled)
        config.validate()
        return config

    def validate(self) -> None:
        if not _NAME_RE.fullmatch(self.name):
            raise BridgeError("Repository name must contain only lowercase letters, digits, '.', '_' or '-'.")
        parsed = urlsplit(self.uri)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            raise BridgeError("Repository URI must be an HTTPS URL without embedded credentials.")
        if any(ord(char) < 0x20 for char in self.uri):
            raise BridgeError("Repository URI must not contain control characters.")
        if parsed.query or parsed.fragment:
            raise BridgeError("Repository URI must not contain a query string or fragment.")
        if (not self.suite or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9+._/-]{0,127}", self.suite)
                or self.suite.startswith("/") or any(x in ("", ".", "..") for x in self.suite.split("/"))):
            raise BridgeError("Invalid APT suite path.")
        if (not self.components or len(set(self.components)) != len(self.components)
                or any(not _COMPONENT_RE.fullmatch(x) or x.startswith("/")
                       or any(part in ("", ".", "..") for part in x.split("/"))
                       for x in self.components)):
            raise BridgeError("Repository must have safe, unique component names.")
        if not _FINGERPRINT_RE.fullmatch(self.fingerprint):
            raise BridgeError("Signing-key fingerprint must be a full 40- or 64-character fingerprint.")
        if (not self.keyring.is_absolute() or not self.keyring.is_file()
                or any(ord(char) < 0x20 for char in str(self.keyring))):
            raise BridgeError(f"Signing key file does not exist, is not absolute, or has an invalid path: {self.keyring}")
        if (not self.architectures or len(set(self.architectures)) != len(self.architectures)
                or any(not _ARCH_RE.fullmatch(x) for x in self.architectures)):
            raise BridgeError("Repository architectures are missing, duplicated or invalid.")

    def to_toml(self) -> str:
        def q(value: str) -> str:
            return '"' + value.replace("\\", "\\\\").replace('"', '\"') + '"'
        components = ", ".join(q(x) for x in self.components)
        architectures = ", ".join(q(x) for x in self.architectures)
        return (
            f"name = {q(self.name)}\nuri = {q(self.uri)}\nsuite = {q(self.suite)}\n"
            f"components = [{components}]\nkeyring = {q(str(self.keyring))}\n"
            f"fingerprint = {q(self.fingerprint)}\narchitectures = [{architectures}]\n"
            f"enabled = {'true' if self.enabled else 'false'}\n"
        )


def native_architecture(machine: str | None = None) -> str:
    machine = machine or os.uname().machine
    mapping = {"x86_64": "amd64", "aarch64": "arm64", "i686": "i386", "i386": "i386"}
    try:
        return mapping[machine]
    except KeyError as exc:
        raise BridgeError(f"Unsupported Debian repository architecture: {machine}") from exc


def save_repository(config: RepositoryConfig) -> Path:
    config.validate()
    root = config_root()
    root.mkdir(parents=True, exist_ok=True)
    target = root / f"{config.name}.toml"
    if target.exists():
        raise BridgeError(f"Repository already exists: {config.name}")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{config.name}.", suffix=".tmp", dir=root)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(config.to_toml())
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(tmp_name, 0o600)
        try:
            os.link(tmp_name, target)
        except FileExistsError as exc:
            raise BridgeError(f"Repository already exists: {config.name}") from exc
        Path(tmp_name).unlink(missing_ok=True)
        directory_fd = os.open(root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    except Exception:
        Path(tmp_name).unlink(missing_ok=True)
        raise
    return target


def load_repository(path: Path) -> RepositoryConfig:
    try:
        with path.open("rb") as stream:
            data = tomllib.load(stream)
        return RepositoryConfig.from_mapping(data)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise BridgeError(f"Cannot load repository config {path.name}: {exc}") from exc


def list_repositories() -> list[RepositoryConfig]:
    root = config_root()
    if not root.exists():
        return []
    repos = [load_repository(path) for path in sorted(root.glob("*.toml"))]
    names = [repo.name for repo in repos]
    if len(names) != len(set(names)):
        raise BridgeError("Duplicate repository names found in config directory.")
    return repos


def get_repository(name: str) -> RepositoryConfig:
    if not _NAME_RE.fullmatch(name):
        raise BridgeError("Invalid repository name.")
    path = config_root() / f"{name}.toml"
    if not path.is_file():
        raise BridgeError(f"Unknown repository: {name}")
    config = load_repository(path)
    if config.name != name:
        raise BridgeError("Repository config filename/name mismatch.")
    return config


def remove_repository(name: str) -> None:
    if not _NAME_RE.fullmatch(name):
        raise BridgeError("Invalid repository name.")
    path = config_root() / f"{name}.toml"
    if not path.is_file():
        raise BridgeError(f"Unknown repository: {name}")
    path.unlink()


def fetch_https(url: str, destination: Path, *, max_bytes: int = 512 * 1024 * 1024) -> None:
    parsed = urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise BridgeError("Refusing non-HTTPS repository request.")
    destination.parent.mkdir(parents=True, exist_ok=True)
    request = Request(url, headers={"User-Agent": "apt-pacman-bridge/0.17.0"})
    temporary = destination.with_name(destination.name + ".part")
    total = 0
    try:
        with urlopen(request, timeout=45) as response, temporary.open("wb") as output:
            final = urlsplit(response.geturl())
            if final.scheme != "https" or final.netloc != parsed.netloc:
                raise BridgeError("Repository redirected outside its configured HTTPS origin.")
            while True:
                chunk = response.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise BridgeError(f"Download exceeds size limit ({max_bytes} bytes): {url}")
                output.write(chunk)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, destination)
    except Exception:
        temporary.unlink(missing_ok=True)
        raise


def _verified_keyring(config: RepositoryConfig, destination: Path) -> Path:
    config.validate()
    proc = subprocess.run(
        ["gpg", "--show-keys", "--with-colons", str(config.keyring)],
        text=True, capture_output=True, check=False,
    )
    fingerprints = re.findall(r"^fpr:::::::::([0-9A-F]+):$", proc.stdout, re.M)
    if proc.returncode or config.fingerprint not in fingerprints:
        raise BridgeError(f"Signing-key fingerprint mismatch for repository {config.name}.")
    destination.parent.mkdir(parents=True, exist_ok=True)
    temp = destination.with_suffix(destination.suffix + ".tmp")
    try:
        with config.keyring.open("rb") as source:
            armored = source.read(64).startswith(b"-----BEGIN PGP PUBLIC KEY BLOCK-----")
        if armored:
            proc = subprocess.run(
                ["gpg", "--batch", "--yes", "--dearmor", "--output", str(temp), str(config.keyring)],
                text=True, capture_output=True, check=False,
            )
            if proc.returncode:
                raise BridgeError(f"Cannot dearmor signing key for {config.name}: {proc.stderr.strip()}")
        else:
            shutil.copyfile(config.keyring, temp)
    except BridgeError:
        temp.unlink(missing_ok=True)
        raise
    except OSError as exc:
        temp.unlink(missing_ok=True)
        raise BridgeError(f"Cannot prepare signing key for {config.name}: {exc}") from exc
    os.chmod(temp, 0o600)
    os.replace(temp, destination)
    return destination


def _verify_gpg(config: RepositoryConfig, keyring: Path, signature: Path, data: Path,
                output: Path | None = None) -> str:
    command = ["gpgv", "--status-fd", "1", "--keyring", str(keyring)]
    if output is not None:
        command += ["--output", str(output)]
    command += [str(signature)] if data == signature else [str(signature), str(data)]
    proc = subprocess.run(command, text=True, capture_output=True, check=False)
    valid = False
    for line in proc.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[0] == "[GNUPG:]" and parts[1] == "VALIDSIG":
            signing_fingerprint = parts[2].upper()
            primary_fingerprint = parts[-1].upper()
            if config.fingerprint in (signing_fingerprint, primary_fingerprint):
                valid = True
                break
    if proc.returncode or not valid:
        raise BridgeError(f"APT Release signature verification failed for {config.name}.")
    return proc.stdout


def verify_release(config: RepositoryConfig, cache: Path) -> str:
    key = _verified_keyring(config, cache / "trusted-keyring.gpg")
    suite_base = config.uri.rstrip("/") + "/"
    suite_url = repository_url(suite_base, f"dists/{config.suite}/InRelease")
    inrelease = cache / "InRelease"
    cleartext = cache / "Release.verified"
    try:
        fetch_https(suite_url, inrelease, max_bytes=16 * 1024 * 1024)
    except HTTPError as exc:
        exc.close()
        if exc.code not in (404, 410):
            raise BridgeError(f"Cannot fetch InRelease for {config.name}: HTTP {exc.code}") from exc
        # Detached Release.gpg is supported only when InRelease is absent, not invalid.
        inrelease.unlink(missing_ok=True)
        cleartext.unlink(missing_ok=True)
        release_url = repository_url(suite_base, f"dists/{config.suite}/Release")
        signature_url = repository_url(suite_base, f"dists/{config.suite}/Release.gpg")
        release_path, signature_path = cache / "Release", cache / "Release.gpg"
        fetch_https(release_url, release_path, max_bytes=16 * 1024 * 1024)
        fetch_https(signature_url, signature_path, max_bytes=4 * 1024 * 1024)
        _verify_gpg(config, key, signature_path, release_path)
        return release_path.read_text(encoding="utf-8")
    _verify_gpg(config, key, inrelease, inrelease, output=cleartext)
    if not cleartext.is_file():
        raise BridgeError(f"gpgv verified InRelease but did not produce cleartext metadata for {config.name}.")
    (cache / "Release").unlink(missing_ok=True)
    (cache / "Release.gpg").unlink(missing_ok=True)
    return cleartext.read_text(encoding="utf-8")


def _check_digest(path: Path, digest: str, size: int) -> None:
    if path.stat().st_size != size:
        raise BridgeError(f"APT index size mismatch: {path.name}")
    hasher = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            hasher.update(chunk)
    if hasher.hexdigest() != digest:
        raise BridgeError(f"APT index SHA-256 mismatch: {path.name}")


def _index_candidates(release: str, component: str, architecture: str) -> list[tuple[str, str, int, str]]:
    hashes = parse_release_sha256(release)
    stem = f"{component}/binary-{architecture}/Packages"
    candidates = []
    for suffix, encoding in ((".xz", "xz"), (".gz", "gz"), ("", "plain")):
        relative = stem + suffix
        if relative in hashes:
            digest, size = hashes[relative]
            candidates.append((relative, digest, size, encoding))
    return candidates


def _check_valid_until(release: str, *, now: float | None = None) -> None:
    fields = parse_control_stanzas(release)
    if not fields:
        raise BridgeError("APT Release metadata is empty.")
    expiry = fields[0].get("Valid-Until")
    if not expiry:
        return
    try:
        expires_at = parsedate_to_datetime(expiry).timestamp()
    except (TypeError, ValueError, OverflowError) as exc:
        raise BridgeError("APT Release Valid-Until field is malformed.") from exc
    if expires_at < (time.time() if now is None else now):
        raise BridgeError("APT Release metadata has expired (Valid-Until).")


def _decompress_index(source: Path, encoding: str, destination: Path,
                      *, max_output_bytes: int = 1024 * 1024 * 1024) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    try:
        if encoding == "xz":
            compressed_stream = lzma.open(source, "rb")
        elif encoding == "gz":
            compressed_stream = gzip.open(source, "rb")
        else:
            compressed_stream = source.open("rb")
        total = 0
        with compressed_stream as compressed, destination.open("wb") as output:
            while True:
                chunk = compressed.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_output_bytes:
                    raise BridgeError(f"Decompressed APT index exceeds {max_output_bytes} bytes.")
                output.write(chunk)
    except (OSError, EOFError, lzma.LZMAError) as exc:
        destination.unlink(missing_ok=True)
        raise BridgeError(f"Cannot decompress APT index {source.name}: {exc}") from exc
    except BridgeError:
        destination.unlink(missing_ok=True)
        raise


def update_repository(config: RepositoryConfig, *, machine: str | None = None) -> int:
    config.validate()
    if not config.enabled:
        raise BridgeError(f"Repository is disabled: {config.name}")
    native = native_architecture(machine)
    if native not in config.architectures:
        raise BridgeError(f"Repository {config.name} does not list architecture {native}.")
    cache = cache_root() / config.name
    cache.mkdir(parents=True, exist_ok=True)
    release = verify_release(config, cache)
    _check_valid_until(release)
    updated = 0
    for component in config.components:
        for architecture in (native,):
            candidates = _index_candidates(release, component, architecture)
            if not candidates:
                continue
            last_error = None
            for relative, digest, size, encoding in candidates:
                try:
                    source = repository_url(config.uri.rstrip("/") + "/", f"dists/{config.suite}/{relative}")
                    compressed = cache / "indexes" / (relative.replace("/", "_"))
                    fetch_https(source, compressed, max_bytes=min(max(size + 1024, 1024 * 1024), 512 * 1024 * 1024))
                    _check_digest(compressed, digest, size)
                    output = cache / "indexes" / (relative.replace("/", "_") + ".plain")
                    _decompress_index(compressed, encoding, output)
                    updated += 1
                    last_error = None
                    break
                except (BridgeError, OSError) as exc:
                    last_error = exc
            if last_error:
                raise last_error
    if updated == 0:
        raise BridgeError(f"No supported Packages index found for {config.name} ({native}).")
    marker = cache / "updated-at"
    marker.write_text(f"{time.time():.0f}\n", encoding="ascii")
    return updated


def _read_cached_release(config: RepositoryConfig, cache: Path) -> str:
    key = _verified_keyring(config, cache / "trusted-keyring.gpg")
    inrelease = cache / "InRelease"
    if inrelease.is_file():
        cleartext = cache / "Release.verified"
        _verify_gpg(config, key, inrelease, inrelease, output=cleartext)
        if not cleartext.is_file():
            raise BridgeError(f"Verified InRelease cache is missing cleartext for {config.name}.")
        return cleartext.read_text(encoding="utf-8")
    release = cache / "Release"
    signature = cache / "Release.gpg"
    if not release.is_file() or not signature.is_file():
        raise BridgeError(f"Repository {config.name} has not been updated or its signed Release cache is missing.")
    _verify_gpg(config, key, signature, release)
    return release.read_text(encoding="utf-8")


def package_records(config: RepositoryConfig) -> list[dict[str, str]]:
    cache = cache_root() / config.name
    if not cache.is_dir():
        raise BridgeError(f"Repository {config.name} has not been updated yet.")
    native = native_architecture()
    if native not in config.architectures:
        raise BridgeError(f"Repository {config.name} does not list architecture {native}.")
    release = _read_cached_release(config, cache)
    _check_valid_until(release)
    records: list[dict[str, str]] = []
    for component in config.components:
        candidates = _index_candidates(release, component, native)
        last_error = None
        for relative, digest, size, encoding in candidates:
            compressed = cache / "indexes" / relative.replace("/", "_")
            if not compressed.is_file():
                continue
            try:
                _check_digest(compressed, digest, size)
                plain = cache / "indexes" / (compressed.name + ".verified.plain")
                _decompress_index(compressed, encoding, plain)
                records.extend(parse_control_stanzas(plain.read_text(encoding="utf-8", errors="replace")))
                last_error = None
                break
            except (BridgeError, OSError) as exc:
                last_error = exc
        if last_error:
            raise last_error
    if not records:
        raise BridgeError(f"No verified package records are available for {config.name}.")
    return records


def search_packages(query: str, repositories: Iterable[RepositoryConfig] | None = None) -> list[tuple[str, dict[str, str]]]:
    query = query.strip().casefold()
    if not query:
        raise BridgeError("Search query must not be empty.")
    repos = list(repositories if repositories is not None else list_repositories())
    matches: list[tuple[str, dict[str, str]]] = []
    for config in repos:
        if not config.enabled:
            continue
        records = package_records(config)
        for record in records:
            text = " ".join(record.get(field, "") for field in ("Package", "Description", "Section"))
            if query in text.casefold():
                matches.append((config.name, record))
    return matches

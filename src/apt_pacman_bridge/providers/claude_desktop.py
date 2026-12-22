#!/usr/bin/python3
# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
"""Anthropic Claude Desktop APT repository provider."""
from __future__ import annotations
import gzip
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from ..apt import parse_control_stanzas, parse_release_sha256, repository_url
from urllib.parse import urljoin, urlsplit
from urllib.request import Request, urlopen

BASE = "https://downloads.claude.ai/claude-desktop/apt/stable/"
KEY = Path("/usr/share/keyrings/claude-desktop-archive-keyring.asc")
SOURCE = Path("/etc/apt/sources.list.d/claude-desktop.list")
FINGERPRINT = "31DDDE24DDFAB679F42D7BD2BAA929FF1A7ECACE"
name = "anthropic-claude-desktop"
PACKAGE = "claude-desktop"
ARCH = {"x86_64": "amd64", "aarch64": "arm64"}.get(os.uname().machine, "")
HOME = Path.home()
CACHE = HOME / ".cache/apt-pacman-bridge/claude-desktop"
STATE = HOME / ".local/state/apt-pacman-bridge.json"

from ..errors import BridgeError

def fetch(url: str, dest: Path, expected_size: int | None = None) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    req = Request(url, headers={"User-Agent": "apt-pacman-bridge/0.2.0"})
    tmp = dest.with_suffix(dest.suffix + ".part")
    total = 0
    try:
        with urlopen(req, timeout=60) as response, tmp.open("wb") as out:
            requested_origin = urlsplit(url)
            final_origin = urlsplit(response.geturl())
            if final_origin.scheme != "https" or final_origin.netloc != requested_origin.netloc:
                raise BridgeError("Repository redirect ออกจาก HTTPS trusted host")
            while True:
                chunk = response.read(1024 * 1024)
                if not chunk:
                    break
                out.write(chunk)
                total += len(chunk)
        if expected_size is not None and total != expected_size:
            raise BridgeError(f"ขนาดไฟล์ไม่ตรงกับ index: {total} != {expected_size}")
        tmp.replace(dest)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise

def keyring() -> Path:
    if not KEY.is_file():
        raise BridgeError(f"ไม่พบ signing key: {KEY}")
    proc = subprocess.run(["gpg", "--show-keys", "--with-colons", str(KEY)],
                          text=True, capture_output=True)
    fingerprints = re.findall(r"^fpr:::::::::([0-9A-F]+):$", proc.stdout, re.M)
    if proc.returncode or FINGERPRINT not in fingerprints:
        raise BridgeError("Anthropic signing key fingerprint ไม่ตรงกับค่าที่ pin ไว้")
    out = CACHE / "anthropic-key.gpg"
    proc = subprocess.run(["gpg", "--batch", "--yes", "--dearmor", "-o", str(out), str(KEY)],
                          text=True, capture_output=True)
    if proc.returncode:
        raise BridgeError("แปลง signing key ไม่สำเร็จ: " + proc.stderr.strip())
    return out

def verify_release() -> str:
    rel, sig = CACHE / "Release", CACHE / "Release.gpg"
    if not rel.is_file() or not sig.is_file():
        raise BridgeError("ไม่มี Release metadata ใน cache; ให้รัน apt update")
    proc = subprocess.run(["gpgv", "--status-fd", "1", "--keyring", str(keyring()),
                           str(sig), str(rel)], text=True, capture_output=True)
    valid = any(line.startswith("[GNUPG:] VALIDSIG " + FINGERPRINT + " ")
                for line in proc.stdout.splitlines())
    if proc.returncode or not valid:
        raise BridgeError("Release.gpg signature verification ล้มเหลว; ปฏิเสธ metadata")
    return rel.read_text(encoding="utf-8")

def sha256_records(release: str) -> dict[str, tuple[str, int]]:
    return parse_release_sha256(release)

def check_hash(path: Path, expected: str, size: int | None = None) -> None:
    if size is not None and path.stat().st_size != size:
        raise BridgeError(f"ขนาดไฟล์ไม่ตรง: {path.name}")
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    if h.hexdigest() != expected.lower():
        raise BridgeError(f"SHA256 ไม่ตรง: {path.name}")

def source_enabled() -> bool:
    return SOURCE.is_file() and BASE.rstrip("/") in SOURCE.read_text(errors="replace")

def records_for(name: str) -> list[dict[str, str]]:
    path = CACHE / "Packages"
    if not path.is_file():
        return []
    return [item for item in parse_control_stanzas(path.read_text(encoding="utf-8", errors="replace"))
            if item.get("Package") == name and item.get("Architecture") in (ARCH, "all")]

def version_key(value: str) -> tuple:
    # Anthropic's desktop versions are numeric dotted versions.
    return tuple((1, int(x)) if x.isdigit() else (0, x.lower())
                 for x in re.findall(r"\d+|[^\d]+", value))

def update() -> None:
    if not source_enabled():
        raise BridgeError("ยังไม่ได้เปิด Anthropic Claude Desktop APT source")
    if not ARCH:
        raise BridgeError(f"สถาปัตยกรรมนี้ไม่รองรับ: {os.uname().machine}")
    CACHE.mkdir(parents=True, exist_ok=True)
    keyring()
    for name in ("Release", "Release.gpg"):
        fetch(urljoin(BASE, f"dists/stable/{name}"), CACHE / name)
    release = verify_release()
    relative = f"main/binary-{ARCH}/Packages.gz"
    entries = sha256_records(release)
    if relative not in entries:
        raise BridgeError(f"Release ไม่มี checksum ของ {relative}")
    digest, size = entries[relative]
    index_gz = CACHE / "Packages.gz"
    fetch(urljoin(BASE, f"dists/stable/{relative}"), index_gz, size)
    check_hash(index_gz, digest, size)
    (CACHE / "Packages").write_bytes(gzip.decompress(index_gz.read_bytes()))
    packages = records_for(PACKAGE)
    if not packages:
        raise BridgeError("ไม่พบ claude-desktop ใน Anthropic APT repository")
    latest = max(packages, key=lambda x: version_key(x["Version"]))
    print(f"Get: Anthropic Claude Desktop stable ({ARCH}) [Release.gpg signature OK]")
    print(f"Fetched {size:,} bytes; candidate {PACKAGE} {latest['Version']}")

def load_verified_index() -> list[dict[str, str]]:
    release = verify_release()
    relative = f"main/binary-{ARCH}/Packages.gz"
    entries = sha256_records(release)
    if relative not in entries or not (CACHE / "Packages.gz").is_file():
        raise BridgeError("APT index ไม่พร้อม; ให้รัน apt update")
    digest, size = entries[relative]
    check_hash(CACHE / "Packages.gz", digest, size)
    return records_for(PACKAGE)

def ensure_index() -> list[dict[str, str]]:
    try:
        records = load_verified_index()
        if records and time.time() - (CACHE / "Packages.gz").stat().st_mtime < 6 * 3600:
            return records
    except (BridgeError, OSError):
        pass
    update()
    return load_verified_index()

def read_installed() -> str | None:
    proc = subprocess.run(["pacman", "-Q", PACKAGE], text=True, capture_output=True)
    if proc.returncode:
        return None
    parts = proc.stdout.strip().split()
    return parts[1] if len(parts) == 2 else None

def package_url(record: dict[str, str]) -> str:
    return repository_url(BASE, record.get("Filename", ""))

def download_deb(record: dict[str, str]) -> Path:
    digest = record.get("SHA256", "")
    if not re.fullmatch(r"[0-9a-fA-F]{64}", digest):
        raise BridgeError("ไม่มี SHA256 ที่ถูกต้องใน package index")
    size = int(record.get("Size", "0"))
    if size <= 0 or size > 2_000_000_000:
        raise BridgeError("ขนาด .deb ใน index ไม่สมเหตุสมผล")
    archive = CACHE / "archives" / Path(record["Filename"]).name
    if archive.is_file():
        try:
            check_hash(archive, digest, size)
            return archive
        except BridgeError:
            archive.unlink(missing_ok=True)
    print(f"Downloading {PACKAGE} {record['Version']} ({size / 1024 / 1024:.1f} MiB)")
    fetch(package_url(record), archive, size)
    check_hash(archive, digest, size)
    print("SHA256: OK")
    return archive

def build_package(record: dict[str, str]) -> Path:
    deb = download_deb(record)
    out = CACHE / "build"
    out.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run([sys.executable, str(Path(__file__).with_name("build.py")), str(out), str(deb)])
    if proc.returncode:
        raise BridgeError("แปลง .deb เป็น Pacman package ไม่สำเร็จ")
    expected_version = record["Version"] + "-1"
    pacman_arch = {"amd64": "x86_64", "arm64": "aarch64"}.get(ARCH, ARCH)
    for pkg in sorted(out.glob(f"claude-desktop-*-{pacman_arch}.pkg.tar.*"),
                      key=lambda p: p.stat().st_mtime, reverse=True):
        meta = subprocess.run(["bsdtar", "-xOf", str(pkg), ".PKGINFO"], text=True, capture_output=True)
        if (meta.returncode == 0
            and re.search(r"^pkgname = claude-desktop$", meta.stdout, re.M)
            and re.search(r"^pkgver = " + re.escape(expected_version) + r"$", meta.stdout, re.M)):
            dry = subprocess.run(["pacman", "-Up", "--print-format", "%n|%v|%s|%r", str(pkg)],
                                 text=True, capture_output=True)
            if dry.returncode:
                raise BridgeError("Pacman dry-run ไม่ผ่าน: " + (dry.stderr or dry.stdout).strip())
            return pkg
    raise BridgeError("แพ็กเกจ Pacman ที่ build แล้วมีชื่อหรือเวอร์ชันไม่ตรงกับ upstream")

def save_state(version: str) -> None:
    STATE.parent.mkdir(parents=True, exist_ok=True)
    try:
        data = json.loads(STATE.read_text()) if STATE.exists() else {"packages": {}}
    except (ValueError, OSError):
        data = {"packages": {}}
    data.setdefault("packages", {})[PACKAGE] = {
        "version": version, "source": BASE, "pacman_name": PACKAGE
    }
    tmp = STATE.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n")
    tmp.replace(STATE)

def install_record(record: dict[str, str], assume_yes: bool = False,
                   force_reinstall: bool = False) -> int:
    current = read_installed()
    wanted = record["Version"] + "-1"
    if current == wanted and not force_reinstall:
        print(f"{PACKAGE} is already current ({current}); source: Anthropic stable")
        save_state(record["Version"])
        return 0
    if current and version_key(current) > version_key(wanted) and not force_reinstall:
        print(f"Installed version {current} is newer than source {wanted}; not downgrading.")
        return 0
    pkg = build_package(record)
    cmd = ["pacman", "-U"]
    if assume_yes:
        cmd.append("--noconfirm")
    cmd += ["--", str(pkg)]
    if os.geteuid() != 0:
        if sys.stdin.isatty() and shutil.which("sudo"):
            cmd.insert(0, "sudo")
        elif shutil.which("pkexec"):
            cmd.insert(0, "pkexec")
        else:
            raise BridgeError("ต้องใช้ sudo หรือ pkexec เพื่อติดตั้งแพ็กเกจ")
    print(f"Installing Official {PACKAGE} {record['Version']} through Pacman…")
    result = subprocess.run(cmd)
    if result.returncode:
        return result.returncode
    actual = read_installed()
    if actual != wanted:
        raise BridgeError(f"ติดตั้งแล้วแต่เวอร์ชันใน Pacman ไม่ตรง: {actual} (คาด {wanted})")
    save_state(record["Version"])
    print(f"Installed: {PACKAGE} {actual} [Anthropic APT → Pacman]")
    return 0


def handle(command: str, args: list[str]) -> int | None:
    """Handle only Claude Desktop-specific requests; return None for generic APT commands."""
    commands = {"install", "reinstall", "upgrade", "search", "show", "policy"}
    if command == "repo-update":
        if args != [PACKAGE] or not source_enabled():
            return None
        update()
        return 0
    if command not in commands or not source_enabled():
        return None

    supported_flags = {"-y", "--yes", "--assume-yes"}
    if any(item.startswith("-") and item not in supported_flags for item in args):
        return None
    targets = [item for item in args if not item.startswith("-")]
    assume_yes = any(item in supported_flags for item in args)

    if command in ("install", "reinstall"):
        if len(targets) != 1 or targets[0].split("=", 1)[0] != PACKAGE:
            return None
        requested = targets[0].split("=", 1)[1] if "=" in targets[0] else None
        entries = ensure_index()
        record = max(entries, key=lambda item: version_key(item["Version"]))
        if requested:
            matches = [item for item in entries if item["Version"] == requested]
            if not matches:
                raise BridgeError(f"ไม่มี {PACKAGE} เวอร์ชัน {requested} ใน upstream")
            record = matches[0]
        return install_record(record, assume_yes, force_reinstall=(command == "reinstall"))

    if command == "upgrade":
        # Never hijack bare `apt upgrade`: that must be handled by the general backend.
        if len(targets) != 1 or targets[0].split("=", 1)[0] != PACKAGE:
            return None
        entries = ensure_index()
        record = max(entries, key=lambda item: version_key(item["Version"]))
        return install_record(record, assume_yes)

    if command in ("search", "show", "policy"):
        if len(targets) != 1 or targets[0].lower() != PACKAGE:
            return None
        entries = ensure_index()
        if not entries:
            raise BridgeError(f"ไม่พบ {PACKAGE} ใน Anthropic APT repository")
        record = max(entries, key=lambda item: version_key(item["Version"]))
        print(f"{PACKAGE} | {record['Version']} | Anthropic stable | {record.get('Architecture','')} | {record.get('Size','')} bytes")
        print(" Official Claude Desktop application from Anthropic.")
        print(" APT source: " + BASE)
        return 0
    return None

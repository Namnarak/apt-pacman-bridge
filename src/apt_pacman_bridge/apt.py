# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
"""Small, dependency-free parsers for Debian APT metadata."""
from __future__ import annotations

import email
import re
from urllib.parse import unquote, urljoin, urlsplit

from .errors import BridgeError


def parse_control_stanzas(data: str) -> list[dict[str, str]]:
    """Parse Debian control-file paragraphs into plain string dictionaries."""
    entries: list[dict[str, str]] = []
    for block in re.split(r"\n\s*\n", data.strip()):
        if not block.strip():
            continue
        message = email.message_from_string(block)
        entries.append({key: str(value) for key, value in message.items()})
    return entries


def parse_release_sha256(release: str) -> dict[str, tuple[str, int]]:
    """Return path -> (lowercase SHA-256, size) from a Release SHA256 section."""
    result: dict[str, tuple[str, int]] = {}
    in_sha = False
    for line in release.splitlines():
        if line.strip() == "SHA256:":
            in_sha = True
            continue
        if in_sha and line and not line[0].isspace():
            break
        if in_sha:
            parts = line.split()
            if len(parts) == 3 and re.fullmatch(r"[0-9a-fA-F]{64}", parts[0]) and parts[1].isdigit():
                result[parts[2]] = (parts[0].lower(), int(parts[1]))
    return result


def repository_url(base: str, filename: str) -> str:
    """Resolve an APT index filename without allowing absolute or cross-host URLs."""
    parsed_base = urlsplit(base)
    parsed_name = urlsplit(filename)
    normalized = filename.replace("\\", "/")
    parts = normalized.split("/")
    decoded_parts = unquote(filename).replace("\\", "/").split("/")
    if (
        parsed_base.scheme != "https"
        or not parsed_base.hostname
        or parsed_base.username
        or parsed_base.password
        or parsed_base.query
        or parsed_base.fragment
        or not filename
        or parsed_name.scheme
        or parsed_name.netloc
        or parsed_name.query
        or parsed_name.fragment
        or filename.startswith(("/", "\\"))
        or any(part in ("", ".", "..") for part in parts)
        or any(part in ("", ".", "..") for part in decoded_parts)
        or any(ord(char) < 0x20 for char in unquote(filename))
    ):
        raise BridgeError("Filename ใน Packages index ไม่ปลอดภัย")
    resolved = urljoin(base, filename)
    target = urlsplit(resolved)
    if target.scheme != "https" or target.netloc != parsed_base.netloc:
        raise BridgeError("Package URL ออกจาก trusted repository host")
    return resolved

# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
"""Ordered registry for optional APT repository providers."""
from __future__ import annotations

from .providers import claude_desktop
from .providers import apt_repository
from .providers.base import CommandProvider

PROVIDERS: tuple[CommandProvider, ...] = (claude_desktop, apt_repository)


def dispatch(command: str, args: list[str]) -> int | None:
    for provider in PROVIDERS:
        result = provider.handle(command, args)
        if result is not None:
            return result
    return None

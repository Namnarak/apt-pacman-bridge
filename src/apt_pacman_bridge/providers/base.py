# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
"""Provider interface for repository-specific command handling."""
from __future__ import annotations
from typing import Protocol


class CommandProvider(Protocol):
    name: str

    def handle(self, command: str, args: list[str]) -> int | None:
        """Return an exit status when handled, or None to pass to another backend."""

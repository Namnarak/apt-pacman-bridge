#!/usr/bin/python3
# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
"""Build Anthropic's Claude Desktop .deb as a native package with safe local quirks."""
import sys

if len(sys.argv) != 3:
    raise SystemExit("usage: build.py OUTPUT_DIR PACKAGE.deb")

output_dir, deb_file = sys.argv[1:]
sys.path.insert(0, "/usr/share/big-pkg-installer")

import big_pkg_installer.converter as converter
from big_pkg_installer.quirks import SCRIPT_NAMES

_original_quirk_for = converter.quirk_for

def _bridge_quirk_for(package_name, quirks=None):
    quirk = _original_quirk_for(package_name, quirks)
    if package_name.lower() == "claude-desktop":
        quirk.name = "claude-desktop"
        quirk.skip_scripts = list(SCRIPT_NAMES)
        quirk.note = "Anthropic APT repository registration scripts are managed by apt-pacman-bridge."
    return quirk

converter.quirk_for = _bridge_quirk_for

from big_pkg_installer.cli import main

sys.argv = [
    "big-pkg-installer",
    "--no-install",
    "--output", output_dir,
    deb_file,
]
raise SystemExit(main())

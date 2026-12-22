# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
"""CLI routing: provider-specific requests first, generic compatibility backend second."""
from __future__ import annotations

import os
import pwd
import sys

from . import __version__
from .errors import BridgeError
from .registry import dispatch
from . import repo_cli, deb_cli, compat_cli, lifecycle_cli, preferences_cli, upgrade_cli, system_migration_cli


def _run_as_login_user(argv: list[str]) -> None:
    if os.geteuid() != 0:
        return
    user = os.environ.get("SUDO_USER")
    if not user or user == "root":
        return
    home = pwd.getpwnam(user).pw_dir
    os.execvp("runuser", ["runuser", "-u", user, "--", "env", f"HOME={home}",
                           f"APT_PACMAN_BRIDGE_EXECUTABLE={os.path.basename(sys.argv[0])}",
                           sys.executable, "-m", "apt_pacman_bridge", *argv])


def _fallback(tool: str, args: list[str]) -> int:
    module_root = "/usr/share/big-pkg-installer"
    if not os.path.isdir(os.path.join(module_root, "big_pkg_installer")):
        raise BridgeError(
            "คำสั่งนี้ยังไม่มี backend ใน APT-Pacman Bridge; ติดตั้ง big-pkg-installer "
            "หรือใช้ pacman โดยตรง"
        )
    env = os.environ.copy()
    old = env.get("PYTHONPATH")
    env["PYTHONPATH"] = module_root + ((":" + old) if old else "")
    os.execvpe("python3", ["python3", "-m", "big_pkg_installer.pkgcompat", tool, *args], env)
    return 127


def _main() -> int:
    argv = list(sys.argv[1:])
    executable = os.environ.get("APT_PACMAN_BRIDGE_EXECUTABLE", os.path.basename(sys.argv[0]))
    if executable in {"apt", "apt-get", "apt-cache", "apt-mark", "dpkg"}:
        tool = executable
    else:
        tool = "apt"

    if argv and argv[0] in {"--version", "version"}:
        print(f"apt-pacman-bridge {__version__}")
        return 0

    _run_as_login_user([*argv] if executable in {"apt-pacman-bridge", "__main__.py"} else [tool, *argv])

    if executable in {"apt-pacman-bridge", "__main__.py"} and argv and argv[0] == "repo":
        if len(argv) >= 2 and argv[1] == "update" and len(argv) == 3 and argv[2] == "claude-desktop":
            result = dispatch("repo-update", ["claude-desktop"])
            if result is not None:
                return result
        return repo_cli.main(argv[1:])
    if executable in {"apt-pacman-bridge", "__main__.py"} and argv and argv[0] == "deb":
        return deb_cli.main(argv[1:])
    if executable in {"apt-pacman-bridge", "__main__.py"} and argv and argv[0] == "compat":
        return compat_cli.main(argv[1:])
    if executable in {"apt-pacman-bridge", "__main__.py"} and argv and argv[0] == "lifecycle":
        return lifecycle_cli.main(argv[1:])
    if executable in {"apt-pacman-bridge", "__main__.py"} and argv and argv[0] == "preferences":
        return preferences_cli.main(argv[1:])
    if executable in {"apt-pacman-bridge", "__main__.py"} and argv and argv[0] == "upgrade":
        return upgrade_cli.main(argv[1:])
    if executable in {"apt-pacman-bridge", "__main__.py"} and argv and argv[0] == "system-migration":
        return system_migration_cli.main(argv[1:])

    if not argv:
        return _fallback(tool, argv)

    # Only package-scoped operations are intercepted. Multi-package installs
    # are handled transactionally when every target exists in a verified source;
    # global update/upgrade and unsupported flags still fall through.
    command = next((item for item in argv if item in {
        "install", "reinstall", "upgrade", "search", "show", "policy"
    }), None)
    if command is not None:
        index = argv.index(command)
        result = dispatch(command, argv[index + 1:])
        if result is not None:
            return result

    return _fallback(tool, argv)


def main() -> int:
    try:
        return _main()
    except (BridgeError, OSError, ValueError, KeyError) as exc:
        print(f"apt-pacman-bridge: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

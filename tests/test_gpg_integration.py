# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from apt_pacman_bridge.errors import BridgeError
from apt_pacman_bridge.repository import RepositoryConfig, _verified_keyring, _verify_gpg


@unittest.skipUnless(shutil.which("gpg") and shutil.which("gpgv"), "gpg/gpgv are required")
class GpgIntegrationTests(unittest.TestCase):
    def test_real_inrelease_signature_and_pinned_fingerprint(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            gnupg = root / "gnupg"
            gnupg.mkdir(mode=0o700)
            env = os.environ.copy()
            env["GNUPGHOME"] = str(gnupg)

            subprocess.run(
                ["gpg", "--batch", "--passphrase", "", "--quick-generate-key",
                 "APT Bridge Test <apt-bridge@example.invalid>", "ed25519", "sign", "1d"],
                env=env, check=True, capture_output=True, text=True,
            )
            listed = subprocess.run(
                ["gpg", "--with-colons", "--list-keys"],
                env=env, check=True, capture_output=True, text=True,
            )
            fingerprint = next(
                line.split(":")[9]
                for line in listed.stdout.splitlines()
                if line.startswith("fpr:")
            )
            key_file = root / "archive-key.asc"
            exported = subprocess.run(
                ["gpg", "--armor", "--export", fingerprint],
                env=env, check=True, capture_output=True,
            )
            key_file.write_bytes(exported.stdout)

            release = root / "Release"
            release.write_text("Origin: APT Bridge Test\nSuite: stable\n")
            inrelease = root / "InRelease"
            subprocess.run(
                ["gpg", "--batch", "--yes", "--clearsign", "--output", str(inrelease), str(release)],
                env=env, check=True, capture_output=True,
            )
            config = RepositoryConfig(
                "gpg-test", "https://repo.example/", "stable", ("main",),
                key_file, fingerprint, ("amd64",),
            )
            with patch.dict(os.environ, {"GNUPGHOME": str(gnupg)}):
                keyring = _verified_keyring(config, root / "cache" / "trusted.gpg")
                cleartext = root / "Release.verified"
                _verify_gpg(config, keyring, inrelease, inrelease, output=cleartext)
                self.assertIn("Origin: APT Bridge Test", cleartext.read_text())

                # A modified clear-signed file must fail even when the public key is correct.
                tampered = root / "Tampered.InRelease"
                tampered.write_text(inrelease.read_text().replace(
                    "Origin: APT Bridge Test", "Origin: Altered Publisher", 1
                ))
                with self.assertRaises(BridgeError):
                    _verify_gpg(config, keyring, tampered, tampered, output=root / "tampered.out")


if __name__ == "__main__":
    unittest.main()

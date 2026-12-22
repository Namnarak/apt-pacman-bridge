# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
import gzip
import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError

from apt_pacman_bridge.errors import BridgeError
from apt_pacman_bridge.repository import (
    RepositoryConfig,
    _check_valid_until,
    _index_candidates,
    get_repository,
    list_repositories,
    native_architecture,
    remove_repository,
    save_repository,
    search_packages,
    update_repository,
    package_records,
    verify_release,
)


class RepositoryEngineTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.key = self.root / "repo.asc"
        self.key.write_text("test public key placeholder")
        self.config = RepositoryConfig(
            name="example",
            uri="https://packages.example/linux/",
            suite="stable",
            components=("main", "contrib"),
            keyring=self.key,
            fingerprint="A" * 40,
            architectures=("amd64",),
        )

    def tearDown(self):
        self.temp.cleanup()

    def test_config_round_trip_and_mode(self):
        with patch("apt_pacman_bridge.repository.config_root", return_value=self.root / "sources"):
            path = save_repository(self.config)
            loaded = get_repository("example")
            self.assertEqual(loaded, self.config)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(len(list_repositories()), 1)
            remove_repository("example")
            self.assertEqual(list_repositories(), [])

    def test_add_does_not_overwrite_existing_config(self):
        with patch("apt_pacman_bridge.repository.config_root", return_value=self.root / "sources"):
            save_repository(self.config)
            with self.assertRaises(BridgeError):
                save_repository(self.config)
            self.assertEqual(len(list_repositories()), 1)

    def test_rejects_http_uri(self):
        config = RepositoryConfig(**{**self.config.__dict__, "uri": "http://packages.example/linux/"})
        with self.assertRaises(BridgeError):
            config.validate()

    def test_rejects_short_fingerprint(self):
        config = RepositoryConfig(**{**self.config.__dict__, "fingerprint": "ABCD"})
        with self.assertRaises(BridgeError):
            config.validate()

    def test_rejects_suite_traversal(self):
        config = RepositoryConfig(**{**self.config.__dict__, "suite": "../stable"})
        with self.assertRaises(BridgeError):
            config.validate()

    def test_config_rejects_string_components_and_non_boolean_enabled(self):
        base = {
            "name": "example", "uri": self.config.uri, "suite": "stable",
            "components": "main", "keyring": str(self.key),
            "fingerprint": "A" * 40, "architectures": ["amd64"],
        }
        with self.assertRaises(BridgeError):
            RepositoryConfig.from_mapping(base)
        base["components"] = ["main"]
        base["enabled"] = "false"
        with self.assertRaises(BridgeError):
            RepositoryConfig.from_mapping(base)

    def test_config_rejects_duplicate_components(self):
        config = RepositoryConfig(**{**self.config.__dict__, "components": ("main", "main")})
        with self.assertRaises(BridgeError):
            config.validate()

    def test_native_architecture_mapping(self):
        self.assertEqual(native_architecture("x86_64"), "amd64")
        self.assertEqual(native_architecture("aarch64"), "arm64")
        with self.assertRaises(BridgeError):
            native_architecture("mips64")

    def test_index_prefers_xz_then_gz(self):
        release = "SHA256:\n" + "\n".join(
            f" {'a' * 64} 10 main/binary-amd64/Packages{suffix}"
            for suffix in ("", ".gz", ".xz")
        ) + "\n"
        candidates = _index_candidates(release, "main", "amd64")
        self.assertEqual([x[3] for x in candidates], ["xz", "gz", "plain"])

    def test_valid_until_rejects_expired_metadata(self):
        with self.assertRaises(BridgeError):
            _check_valid_until("Origin: Example\nValid-Until: Thu, 01 Jan 1970 00:00:00 UTC\n")

    @patch("apt_pacman_bridge.repository._verified_keyring", return_value=Path("/tmp/key.gpg"))
    @patch("apt_pacman_bridge.repository.fetch_https")
    def test_invalid_or_forbidden_inrelease_does_not_fallback(self, fetch, _key):
        fetch.side_effect = HTTPError("https://packages.example/linux/dists/stable/InRelease", 403, "Forbidden", {}, None)
        with self.assertRaises(BridgeError):
            verify_release(self.config, self.root / "cache")
        self.assertEqual(fetch.call_count, 1)
        self.assertIn("InRelease", fetch.call_args.args[0])

    @patch("apt_pacman_bridge.repository._verified_keyring", return_value=Path("/tmp/key.gpg"))
    @patch("apt_pacman_bridge.repository._verify_gpg")
    def test_bad_inrelease_signature_never_tries_detached_release(self, verify, _key):
        verify.side_effect = BridgeError("bad signature")

        def write_inrelease(url, destination, **kwargs):
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_text("invalid")

        with patch("apt_pacman_bridge.repository.fetch_https", side_effect=write_inrelease) as fetch:
            with self.assertRaises(BridgeError):
                verify_release(self.config, self.root / "cache")
        fetch.assert_called_once()
        self.assertIn("InRelease", fetch.call_args.args[0])
        verify.assert_called_once()

    @patch("apt_pacman_bridge.repository._verified_keyring", return_value=Path("/tmp/key.gpg"))
    @patch("apt_pacman_bridge.repository.fetch_https")
    @patch("apt_pacman_bridge.repository._verify_gpg")
    def test_missing_inrelease_uses_signed_detached_release(self, verify, fetch, _key):
        def fake_fetch(url, destination, **kwargs):
            destination.parent.mkdir(parents=True, exist_ok=True)
            if url.endswith("/InRelease"):
                raise HTTPError(url, 404, "Not Found", {}, None)
            destination.write_text("Origin: example\nSHA256:\n")
        fetch.side_effect = fake_fetch
        with patch("apt_pacman_bridge.repository.cache_root", return_value=self.root / "cache"):
            release = verify_release(self.config, self.root / "cache" / "example")
        self.assertIn("Origin: example", release)
        self.assertEqual(fetch.call_count, 3)
        verify.assert_called_once()

    @patch("apt_pacman_bridge.repository._read_cached_release")
    @patch("apt_pacman_bridge.repository.verify_release")
    def test_update_downloads_hash_verified_index_and_can_search_it(self, verify, cached_release):
        package_text = "Package: hello-demo\nVersion: 1.2.3\nArchitecture: amd64\nDescription: Example package\n"
        compressed = gzip.compress(package_text.encode())
        digest = hashlib.sha256(compressed).hexdigest()
        release = f"Origin: example\nSHA256:\n {digest} {len(compressed)} main/binary-amd64/Packages.gz\n"
        verify.return_value = release
        cached_release.return_value = release
        with patch("apt_pacman_bridge.repository.cache_root", return_value=self.root / "cache"):
            with patch("apt_pacman_bridge.repository.fetch_https") as fetch:
                def write_index(url, destination, **kwargs):
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    destination.write_bytes(compressed)
                fetch.side_effect = write_index
                self.assertEqual(update_repository(self.config, machine="x86_64"), 1)
                records = package_records(self.config)
                self.assertEqual(records[0]["Package"], "hello-demo")
                self.assertEqual(search_packages("example", [self.config])[0][1]["Version"], "1.2.3")

    @patch("apt_pacman_bridge.repository._read_cached_release")
    def test_package_records_falls_back_to_valid_gzip_when_xz_cache_is_stale(self, cached_release):
        package_text = "Package: fallback-demo\nVersion: 1.0\nArchitecture: amd64\nDescription: fallback\n"
        compressed = gzip.compress(package_text.encode())
        digest = hashlib.sha256(compressed).hexdigest()
        release = "SHA256:\n" + "\n".join([
            f" {'0' * 64} 5 main/binary-amd64/Packages.xz",
            f" {digest} {len(compressed)} main/binary-amd64/Packages.gz",
        ]) + "\n"
        cached_release.return_value = release
        with patch("apt_pacman_bridge.repository.cache_root", return_value=self.root / "cache"):
            index_dir = self.root / "cache" / "example" / "indexes"
            index_dir.mkdir(parents=True)
            (index_dir / "main_binary-amd64_Packages.xz").write_bytes(b"old stale xz")
            (index_dir / "main_binary-amd64_Packages.gz").write_bytes(compressed)
            records = package_records(self.config)
        self.assertEqual(records[0]["Package"], "fallback-demo")


if __name__ == "__main__":
    unittest.main()

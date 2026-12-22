# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
import unittest

from apt_pacman_bridge.apt import parse_control_stanzas, parse_release_sha256, repository_url
from apt_pacman_bridge.errors import BridgeError


class AptMetadataTests(unittest.TestCase):
    def test_parse_control_stanzas(self):
        data = """Package: demo
Version: 1.2.3
Architecture: amd64

Package: other
Version: 2
Architecture: all
"""
        records = parse_control_stanzas(data)
        self.assertEqual(len(records), 2)
        self.assertEqual(records[0]["Package"], "demo")
        self.assertEqual(records[1]["Architecture"], "all")

    def test_parse_release_sha256(self):
        digest = "a" * 64
        release = f"""Origin: example
SHA256:
 {digest} 1234 main/binary-amd64/Packages.gz
MD5Sum:
 abc 12 ignored
"""
        self.assertEqual(parse_release_sha256(release), {"main/binary-amd64/Packages.gz": (digest, 1234)})

    def test_ignores_malformed_hash_lines(self):
        release = "\n".join([
            "SHA256:",
            " not-a-hash 10 file",
            " " + ("b" * 64) + " nope file2",
        ])
        self.assertEqual(parse_release_sha256(release), {})


    def test_repository_url_stays_on_https_origin(self):
        self.assertEqual(
            repository_url("https://packages.example/repo/", "pool/main/demo.deb"),
            "https://packages.example/repo/pool/main/demo.deb",
        )

    def test_repository_url_rejects_traversal_and_external_hosts(self):
        for filename in ("../outside.deb", "/absolute.deb", "https://evil.example/payload.deb", "//evil.example/payload.deb", "a\\..\\b.deb"):
            with self.subTest(filename=filename):
                with self.assertRaises(BridgeError):
                    repository_url("https://packages.example/repo/", filename)

    def test_repository_url_rejects_encoded_traversal_and_query(self):
        for filename in ("%2e%2e/outside.deb", "sub%2f..%2foutside.deb", "file.deb?redirect=1", "file.deb#fragment"):
            with self.subTest(filename=filename):
                with self.assertRaises(BridgeError):
                    repository_url("https://packages.example/repo/", filename)


if __name__ == "__main__":
    unittest.main()

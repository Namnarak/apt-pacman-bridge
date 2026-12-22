# Copyright (C) 2026 Cytech Team
# SPDX-License-Identifier: GPL-3.0-only
import copy
import hashlib
import json
import os
import stat
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

from apt_pacman_bridge.errors import BridgeError
from apt_pacman_bridge.system_migration import export_system_manifest
from test_system_migration import PacmanFixtureRunner
from apt_pacman_bridge.system_migration_transaction import (
    approve_system_migration_transaction,
    create_system_migration_transaction,
    verify_system_migration_transaction,
    _transaction_digest,
)


class FakePlan:
    def __init__(self, source_manifest: Path, *, ready=True, target_digest=None, source_sha=None):
        raw = source_manifest.read_bytes()
        self.payload = {
            "source_manifest": str(source_manifest.resolve()),
            "source_sha256": source_sha or hashlib.sha256(raw).hexdigest(),
            "target_architecture": "x86_64",
            "target_os": "CachyOS",
            "source_package_count": 12,
            "target_package_count": 10,
            "target_sync_package_count": 100,
            "target_inventory_sha256": target_digest or "1" * 64,
            "sync_catalog_sha256": "2" * 64,
            "pacman_architectures": ["x86_64", "x86_64_v3"],
            "supported_target_architectures": ["x86_64", "x86_64_v2", "x86_64_v3"],
            "requested_roots": ["alpha"] if ready else [],
            "pacman_packages": [
                {
                    "name": "alpha",
                    "version": "1.2-1",
                    "repository": "core",
                    "architecture": "x86_64",
                    "download_size_bytes": 1024,
                    "desired_install_reason": "explicit",
                }
            ] if ready else [],
            "pacman_install_groups": [{"packages": ["alpha"], "cyclic": False}] if ready else [],
            "source_dependency_groups": [],
            "additional_dependencies": [],
            "missing_explicit_unavailable": [],
            "missing_dependency_unavailable": [],
            "missing_foreign_packages": [],
            "incompatible_package_architectures": [],
            "total_download_size_bytes": 1024 if ready else 0,
            "blockers": [] if ready else ["manual foreign package recovery required"],
            "warnings": [],
            "ready": ready,
            "status": "READY" if ready else "BLOCKED",
            "summary": {"source_packages": 12, "target_packages": 10},
            "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }

    def to_dict(self):
        return copy.deepcopy(self.payload)


class FakeResolver:
    def __init__(self, *, ready=True, target_digest=None, source_sha=None):
        self.ready = ready
        self.target_digest = target_digest
        self.source_sha = source_sha
        self.calls = []

    def __call__(self, source_manifest):
        source_manifest = Path(source_manifest)
        self.calls.append(source_manifest)
        return FakePlan(
            source_manifest,
            ready=self.ready,
            target_digest=self.target_digest,
            source_sha=self.source_sha,
        )


class SystemMigrationTransactionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / "source-manifest.json"
        export_system_manifest(
            self.source,
            runner=PacmanFixtureRunner(),
            lock_path=self.root / "source-db.lck",
        )
        self.transaction = self.root / "migration.apmtx"

    def _create(self, resolver=None, *, ready=True):
        resolver = resolver or FakeResolver(ready=ready)
        report = create_system_migration_transaction(
            self.source,
            self.transaction,
            resolver=resolver,
        )
        return report, resolver

    def test_create_writes_hash_bound_private_transaction(self):
        report, resolver = self._create()
        self.assertEqual(report["status"], "READY")
        self.assertEqual(report["review_state"], "pending")
        self.assertEqual(report["mode"], "0600")
        self.assertEqual(len(resolver.calls), 1)
        self.assertEqual(stat.S_IMODE(self.transaction.stat().st_mode), 0o600)
        document = json.loads(self.transaction.read_text())
        self.assertEqual(document["review"]["state"], "pending")
        self.assertEqual(document["plan_sha256"], report["plan_sha256"])
        self.assertEqual(document["source_manifest"]["sha256"], hashlib.sha256(self.source.read_bytes()).hexdigest())
        self.assertEqual(document["destination"]["target_inventory_sha256"], "1" * 64)

    def test_create_refuses_overwrite_without_force(self):
        self._create()
        with self.assertRaisesRegex(BridgeError, "exists"):
            create_system_migration_transaction(
                self.source,
                self.transaction,
                resolver=FakeResolver(),
            )

    def test_create_force_replaces_transaction_atomically(self):
        first, _ = self._create()
        second = create_system_migration_transaction(
            self.source,
            self.transaction,
            force=True,
            resolver=FakeResolver(target_digest="3" * 64),
        )
        self.assertNotEqual(first["transaction_id"], second["transaction_id"])
        self.assertEqual(json.loads(self.transaction.read_text())["destination"]["target_inventory_sha256"], "3" * 64)
        self.assertEqual(stat.S_IMODE(self.transaction.stat().st_mode), 0o600)

    def test_verify_accepts_fresh_resolution_even_when_generation_time_changes(self):
        created, _ = self._create()
        report = verify_system_migration_transaction(
            self.transaction,
            resolver=FakeResolver(),
        )
        self.assertTrue(report["integrity_valid"])
        self.assertTrue(report["destination_current"])
        self.assertTrue(report["plan_ready"])
        self.assertTrue(report["approvable"])
        self.assertEqual(report["plan_sha256"], created["plan_sha256"])

    def test_verify_detects_destination_inventory_drift(self):
        self._create()
        report = verify_system_migration_transaction(
            self.transaction,
            resolver=FakeResolver(target_digest="9" * 64),
        )
        self.assertTrue(report["integrity_valid"])
        self.assertFalse(report["destination_current"])
        self.assertFalse(report["approvable"])
        self.assertIn("changed since", report["freshness_error"])

    def test_create_detects_source_file_race_after_resolution(self):
        def racing_resolver(path):
            plan = FakePlan(Path(path))
            Path(path).write_bytes(Path(path).read_bytes() + b"\n")
            return plan

        with self.assertRaisesRegex(BridgeError, "changed while creating"):
            create_system_migration_transaction(
                self.source,
                self.transaction,
                resolver=racing_resolver,
            )
        self.assertFalse(self.transaction.exists())

    def test_verify_detects_source_file_race_during_resolution(self):
        self._create()

        def racing_resolver(path):
            plan = FakePlan(Path(path))
            Path(path).write_bytes(Path(path).read_bytes() + b"\n")
            return plan

        report = verify_system_migration_transaction(
            self.transaction,
            resolver=racing_resolver,
        )
        self.assertFalse(report["destination_current"])
        self.assertIn("changed during destination verification", report["freshness_error"])

    def test_plan_hash_covers_resolution_summary_even_if_document_checksum_is_recomputed(self):
        self._create()
        document = json.loads(self.transaction.read_text())
        document["resolution"]["summary"]["source_packages"] = 999
        document["integrity_sha256"] = _transaction_digest(document)
        self.transaction.write_text(json.dumps(document))
        with self.assertRaisesRegex(BridgeError, "plan SHA-256"):
            verify_system_migration_transaction(self.transaction, resolver=FakeResolver())

    def test_verify_detects_source_manifest_change(self):
        self._create()
        self.source.write_bytes(self.source.read_bytes() + b"\n")
        report = verify_system_migration_transaction(self.transaction, resolver=FakeResolver())
        self.assertFalse(report["destination_current"])
        self.assertIn("Source manifest content changed", report["freshness_error"])

    def test_verify_detects_integrity_tampering(self):
        self._create()
        document = json.loads(self.transaction.read_text())
        document["created_at"] = "2026-12-21T00:00:00+00:00"
        self.transaction.write_text(json.dumps(document))
        with self.assertRaisesRegex(BridgeError, "integrity SHA-256"):
            verify_system_migration_transaction(self.transaction, resolver=FakeResolver())

    def test_verify_rejects_duplicate_json_keys(self):
        self.transaction.write_text('{"format":"a","format":"b"}')
        with self.assertRaisesRegex(BridgeError, "Duplicate JSON key"):
            verify_system_migration_transaction(self.transaction, resolver=FakeResolver())

    def test_verify_rejects_symlink_transaction(self):
        self._create()
        link = self.root / "transaction-link"
        link.symlink_to(self.transaction)
        with self.assertRaisesRegex(BridgeError, "Cannot safely open"):
            verify_system_migration_transaction(link, resolver=FakeResolver())

    def test_approval_requires_exact_plan_hash_and_confirmation(self):
        created, _ = self._create()
        with self.assertRaisesRegex(BridgeError, "Expected plan SHA-256"):
            approve_system_migration_transaction(
                self.transaction,
                approver="Nam",
                expected_plan_sha256="0" * 64,
                confirm="APPROVE",
                resolver=FakeResolver(),
            )
        with self.assertRaisesRegex(BridgeError, "exact confirmation"):
            approve_system_migration_transaction(
                self.transaction,
                approver="Nam",
                expected_plan_sha256=created["plan_sha256"],
                confirm="YES",
                resolver=FakeResolver(),
            )

    def test_approval_records_review_bound_to_plan_hash(self):
        created, _ = self._create()
        result = approve_system_migration_transaction(
            self.transaction,
            approver="Release Reviewer",
            expected_plan_sha256=created["plan_sha256"],
            confirm="APPROVE",
            note="Reviewed package versions and target snapshot.",
            resolver=FakeResolver(),
        )
        self.assertEqual(result["review_state"], "approved")
        self.assertEqual(result["approved_by"], "Release Reviewer")
        self.assertFalse(result["digital_signature"])
        document = json.loads(self.transaction.read_text())
        self.assertEqual(document["review"]["approved_plan_sha256"], created["plan_sha256"])
        self.assertEqual(document["review"]["state"], "approved")
        self.assertEqual(stat.S_IMODE(self.transaction.stat().st_mode), 0o600)
        report = verify_system_migration_transaction(self.transaction, resolver=FakeResolver())
        self.assertTrue(report["destination_current"])
        self.assertEqual(report["review_state"], "approved")
        self.assertFalse(report["approvable"])

    def test_approval_refuses_blocked_transaction(self):
        self._create(ready=False)
        report = verify_system_migration_transaction(
            self.transaction,
            resolver=FakeResolver(ready=False),
        )
        self.assertTrue(report["destination_current"])
        self.assertFalse(report["plan_ready"])
        with self.assertRaisesRegex(BridgeError, "blocked"):
            approve_system_migration_transaction(
                self.transaction,
                approver="Reviewer",
                expected_plan_sha256=json.loads(self.transaction.read_text())["plan_sha256"],
                confirm="APPROVE",
                resolver=FakeResolver(ready=False),
            )

    def test_approval_refuses_stale_destination(self):
        created, _ = self._create()
        with self.assertRaisesRegex(BridgeError, "stale"):
            approve_system_migration_transaction(
                self.transaction,
                approver="Reviewer",
                expected_plan_sha256=created["plan_sha256"],
                confirm="APPROVE",
                resolver=FakeResolver(target_digest="8" * 64),
            )
        self.assertEqual(json.loads(self.transaction.read_text())["review"]["state"], "pending")

    def test_approval_cannot_be_repeated(self):
        created, _ = self._create()
        approve_system_migration_transaction(
            self.transaction,
            approver="Reviewer",
            expected_plan_sha256=created["plan_sha256"],
            confirm="APPROVE",
            resolver=FakeResolver(),
        )
        with self.assertRaisesRegex(BridgeError, "not pending"):
            approve_system_migration_transaction(
                self.transaction,
                approver="Reviewer 2",
                expected_plan_sha256=created["plan_sha256"],
                confirm="APPROVE",
                resolver=FakeResolver(),
            )

    def test_invalid_approver_and_note_are_rejected(self):
        created, _ = self._create()
        with self.assertRaisesRegex(BridgeError, "Approver"):
            approve_system_migration_transaction(
                self.transaction,
                approver="\n",
                expected_plan_sha256=created["plan_sha256"],
                confirm="APPROVE",
                resolver=FakeResolver(),
            )
        with self.assertRaisesRegex(BridgeError, "Approval note"):
            approve_system_migration_transaction(
                self.transaction,
                approver="Reviewer",
                expected_plan_sha256=created["plan_sha256"],
                confirm="APPROVE",
                note="bad\nline",
                resolver=FakeResolver(),
            )


if __name__ == "__main__":
    unittest.main()

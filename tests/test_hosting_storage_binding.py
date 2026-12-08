"""Immutable customer storage intent; no filesystem or backend provisioning."""
import os
import pathlib
import sqlite3
import tempfile
import threading
import unittest
from unittest.mock import patch

from assets.tools import hosting
from assets.tools.hosting_storage import MIN_SIZE, StorageSpec


@unittest.skipIf(os.name == "nt", "HostingStore enforces POSIX permissions")
class HostingStorageBindingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="hosting-binding-")
        self.root = pathlib.Path(self.tmp.name)
        self.store = hosting.HostingStore(self.root / "state/hosting.sqlite")
        self.store.initialize()
        self.customer = self.store.create_customer("A")
        self.intent = "prepare_customer_a"

    def tearDown(self):
        self.tmp.cleanup()

    def prepare(self, **changes):
        values = dict(customer_id=self.customer["id"], size_bytes=MIN_SIZE,
                      inode_limit=4096, intent_id=self.intent, expected_customer_revision=1)
        values.update(changes)
        return self.store.prepare_customer_storage(**values)

    def test_persisted_spec_has_separate_identity_and_retry_returns_original(self):
        site = self.store.reserve_resource(self.customer["id"], "site")
        result = self.prepare()
        self.assertNotEqual(result["storage_id"], site["id"])
        StorageSpec(result["storage_id"], result["filesystem_uuid"],
                    result["size_bytes"], result["inode_limit"])
        self.assertEqual(set(result), {"customer_id", "storage_id", "filesystem_uuid",
                                      "size_bytes", "inode_limit", "intent_id", "customer_revision"})
        reopened = hosting.HostingStore(self.store.path)
        self.assertEqual(reopened.get_customer_storage(self.customer["id"]), result)
        self.assertEqual(reopened.prepare_customer_storage(
            self.customer["id"], MIN_SIZE, 4096, self.intent, 1), result)
        self.assertEqual(self.store.list_customers(), [self.customer])
        self.assertEqual(list(self.root.iterdir()), [self.root / "state"])

    def test_exact_retry_survives_later_customer_revision_changes(self):
        result = self.prepare()
        # Future unrelated customer metadata changes must not invalidate old retries.
        with sqlite3.connect(self.store.path) as con:
            con.execute("UPDATE customers SET revision=revision+1 WHERE id=?", (self.customer["id"],))
        self.assertEqual(self.prepare(), result)
        with self.assertRaises(hosting.ConflictError):
            self.prepare(expected_customer_revision=2)

    def test_changed_payload_or_new_key_never_rebinds_customer(self):
        original = self.prepare()
        for changes in ({"size_bytes": MIN_SIZE * 2}, {"inode_limit": 8192},
                        {"intent_id": "a_new_customer_key"}, {"expected_customer_revision": 2}):
            with self.subTest(changes=changes), self.assertRaises(hosting.ConflictError):
                self.prepare(**changes)
        self.assertEqual(self.store.get_customer_storage(self.customer["id"]), original)

    def test_infeasible_geometry_is_refused_before_reservation_and_existing_receipts_still_replay(self):
        for size, limit in ((MIN_SIZE, 16777216), (2**40, 1024)):
            with self.subTest(size=size), self.assertRaisesRegex(ValueError, "Inode limit"):
                self.prepare(size_bytes=size, inode_limit=limit)
        self.assertEqual(self.store.capacity_usage()["reserved_storage_mib"], 0)
        original = self.prepare(inode_limit=4097)
        with patch.object(StorageSpec, "format_options", side_effect=AssertionError("revalidated old reservation")):
            self.assertEqual(self.prepare(inode_limit=4097), original)

    def test_cross_customer_key_reuse_is_rejected_without_binding_second_customer(self):
        self.prepare()
        other = self.store.create_customer("B")
        with self.assertRaises(hosting.ConflictError):
            self.prepare(customer_id=other["id"])
        with self.assertRaises(hosting.NotFoundError):
            self.store.get_customer_storage(other["id"])
        other_storage = self.prepare(customer_id=other["id"], intent_id="prepare_customer_b")
        self.assertNotEqual(other_storage["storage_id"], self.prepare()["storage_id"])

    def test_first_prepare_requires_current_suspended_customer(self):
        with self.assertRaises(hosting.NotFoundError):
            self.prepare(customer_id="f" * 32)
        with self.assertRaises(hosting.ConflictError):
            self.prepare(expected_customer_revision=2)
        active = self.store.set_customer_status(self.customer["id"], "active", 1)
        with self.assertRaises(hosting.ConflictError):
            self.prepare(expected_customer_revision=active["revision"])
        with self.assertRaises(hosting.NotFoundError):
            self.store.get_customer_storage(self.customer["id"])

    def test_bound_activation_refused_and_unbound_activation_unchanged(self):
        self.prepare()
        with self.assertRaises(hosting.ConflictError):
            self.store.set_customer_status(self.customer["id"], "active", 1)
        suspended = self.store.set_customer_status(self.customer["id"], "suspended", 1)
        self.assertEqual(suspended["status"], "suspended")
        self.assertEqual(suspended["revision"], 2)
        self.assertEqual(self.store.get_managed_lifecycle_intent(self.customer["id"])["state"], "pending")
        other = self.store.create_customer("B")
        self.assertEqual(self.store.set_customer_status(other["id"], "active", 1)["status"], "active")

    def test_validation_uses_shared_storage_spec_and_bounded_ascii_intent(self):
        for changes in ({"size_bytes": True}, {"size_bytes": MIN_SIZE + 1},
                        {"inode_limit": False}, {"inode_limit": 1023},
                        {"intent_id": "short"}, {"intent_id": "x" * 129},
                        {"intent_id": chr(233) * 16}, {"intent_id": "x" * 16 + "\n"},
                        {"expected_customer_revision": True}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.prepare(**changes)
        with patch("assets.tools.hosting_storage.StorageSpec", side_effect=ValueError("shared validator")):
            with self.assertRaisesRegex(ValueError, "shared validator"):
                self.prepare()

    def test_concurrent_same_intent_allocates_one_definition(self):
        barrier = threading.Barrier(3)
        results, errors = [], []
        def prepare():
            barrier.wait(timeout=5)
            try:
                results.append(self.prepare())
            except BaseException as exc:
                errors.append(exc)
        threads = [threading.Thread(target=prepare) for _ in range(2)]
        for thread in threads:
            thread.start()
        barrier.wait(timeout=5)
        for thread in threads:
            thread.join(timeout=10)
            self.assertFalse(thread.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(len(results), 2)
        self.assertEqual(results[0], results[1])
        with sqlite3.connect(self.store.path) as con:
            self.assertEqual(con.execute("SELECT count(*) FROM customer_storage").fetchone()[0], 1)

    def downgrade_v3(self):
        principal = self.store.create_principal(self.customer["id"], "alice")
        (self.root / "apache/vhosts").mkdir(parents=True)
        (self.root / ".env").write_text("MEOWHOME_CUSTOMER_DOMAINS_ENABLED=1\n")
        site = self.store.create_site(self.customer["id"], ["binding.example"])
        self.store.set_customer_status(self.customer["id"], "active", 1)
        token = self.store.issue_session(principal["id"])["token"]
        with sqlite3.connect(self.store.path) as con:
            con.execute("DROP TABLE customer_ftp_endpoints")
            con.execute("DROP TABLE customer_lifecycle")
            con.execute("DROP TABLE customer_runtime")
            con.execute("DROP TABLE customer_storage")
            con.execute("PRAGMA user_version=3")
        return site, token

    def snapshot(self):
        with sqlite3.connect(self.store.path) as con:
            names = [row[0] for row in con.execute("SELECT name FROM sqlite_master WHERE type='table'")]
            return {name: con.execute('SELECT * FROM "' + name + '" ORDER BY rowid').fetchall()
                    for name in names}

    def test_v3_migration_explicit_preserves_rows_and_sessions(self):
        site, token = self.downgrade_v3()
        before = self.snapshot()
        disk = self.store.path.read_bytes()
        for method in (self.store.initialize, self.store.list_customers):
            with self.assertRaises(hosting.SchemaError):
                method()
            self.assertEqual(self.store.path.read_bytes(), disk)
        self.assertEqual(self.store.migrate(), {"from_version": 3, "schema_version": 8, "migrated": True})
        after = self.snapshot()
        self.assertEqual(after.pop("customer_storage"), [])
        self.assertEqual(after.pop("customer_runtime"), [])
        self.assertEqual(after.pop("customer_ftp_endpoints"), [])
        self.assertEqual(after.pop("customer_lifecycle"), [])
        self.assertEqual(after, before)
        with self.store.customer_operation(token, "site.read", site["id"]):
            pass
        self.assertEqual(self.store.migrate(), {"from_version": 8, "schema_version": 8, "migrated": False})

    def test_v3_failed_migration_rolls_back_schema_and_bytes(self):
        self.downgrade_v3()
        before = self.store.path.read_bytes()
        rows = self.snapshot()
        original = hosting.HostingStore._create_storage_schema
        def fail(con):
            original(con)
            raise RuntimeError("injected storage DDL failure")
        with patch.object(hosting.HostingStore, "_create_storage_schema", side_effect=fail):
            with self.assertRaisesRegex(RuntimeError, "injected storage DDL"):
                self.store.migrate()
        self.assertEqual(self.snapshot(), rows)
        self.assertEqual(self.store.path.read_bytes(), before)
        with sqlite3.connect(self.store.path) as con:
            self.assertEqual(con.execute("PRAGMA user_version").fetchone()[0], 3)

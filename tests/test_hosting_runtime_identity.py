"""Runtime identity reservation only; no OS allocation or service activation."""
import os
import pathlib
import sqlite3
import tempfile
import threading
import unittest
from unittest.mock import patch

from assets.tools import hosting
from assets.tools.hosting_storage import MIN_SIZE


@unittest.skipIf(os.name == "nt", "HostingStore enforces POSIX permissions")
class HostingRuntimeIdentityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="hosting-identity-")
        self.root = pathlib.Path(self.tmp.name)
        self.store = hosting.HostingStore(self.root / "state/hosting.sqlite")
        self.store.initialize()
        self.customer = self.customer_with_storage("A")

    def tearDown(self):
        self.tmp.cleanup()

    def customer_with_storage(self, name):
        customer = self.store.create_customer(name)
        self.store.prepare_customer_storage(customer["id"], MIN_SIZE, 4096,
                                            "storage_" + customer["id"], 1)
        return customer

    def reserve(self, **changes):
        values = dict(customer_id=self.customer["id"], intent_id="runtime_customer_a",
                      expected_customer_revision=1, uid_min=23000, uid_max=23002,
                      unavailable_ids=set())
        values.update(changes)
        return self.store.reserve_customer_runtime(**values)

    def test_persisted_pair_skips_occupied_and_is_not_recycled(self):
        first = self.reserve(unavailable_ids={0, 1000, 23000})
        self.assertEqual((first["uid"], first["gid"], first["profile_id"]),
                         (23001, 23001, "isolated-v1"))
        reopened = hosting.HostingStore(self.store.path)
        self.assertEqual(reopened.get_customer_runtime(self.customer["id"]), first)
        other = self.customer_with_storage("B")
        second = self.reserve(customer_id=other["id"], intent_id="runtime_customer_b",
                              unavailable_ids={23000})
        self.assertEqual(second["uid"], 23002)
        with self.assertRaises(hosting.ConflictError):
            self.store.set_customer_status(self.customer["id"], "active", 1)
        self.assertEqual(self.store.list_customers()[0]["status"], "suspended")

    def test_retry_survives_new_observations_and_customer_revision(self):
        first = self.reserve()
        with sqlite3.connect(self.store.path) as con:
            con.execute("UPDATE customers SET revision=revision+1 WHERE id=?", (self.customer["id"],))
        self.assertEqual(self.reserve(unavailable_ids={first["uid"]}), first)
        for changes in ({"expected_customer_revision": 2}, {"uid_min": 23001},
                        {"uid_max": 23003}, {"profile_id": "isolated-v2"}, {"intent_id": "new_runtime_intent"}):
            with self.subTest(changes=changes), self.assertRaises(hosting.ConflictError):
                self.reserve(**changes)
        self.assertEqual(self.store.get_customer_runtime(self.customer["id"]), first)

    def test_v2_reservation_and_profile_are_immutable_on_retry(self):
        first = self.reserve(profile_id="isolated-v2")
        self.assertEqual(first["profile_id"], "isolated-v2")
        self.assertEqual(self.reserve(profile_id="isolated-v2"), first)
        with self.assertRaises(hosting.ConflictError):
            self.reserve()
        self.assertEqual(self.store.get_customer_runtime(self.customer["id"]), first)

    def test_invalid_profile_is_rejected_before_database_access(self):
        for profile in (None, True, 2, [], "isolated-v3", "isolated-v1\n", "ISOLATED-V2"):
            with self.subTest(profile=profile), patch.object(self.store, "_connect") as connect:
                with self.assertRaises(ValueError):
                    self.reserve(profile_id=profile)
                connect.assert_not_called()

    def test_cross_customer_intent_collision_has_no_partial_row(self):
        first = self.reserve()
        other = self.customer_with_storage("B")
        with self.assertRaises(hosting.ConflictError):
            self.reserve(customer_id=other["id"])
        with self.assertRaises(hosting.NotFoundError):
            self.store.get_customer_runtime(other["id"])
        self.assertEqual(self.store.get_customer_runtime(self.customer["id"]), first)

    def test_exhaustion_is_atomic_and_retry_after_observation_change_works(self):
        with self.assertRaises(hosting.ConflictError):
            self.reserve(unavailable_ids={23000, 23001, 23002})
        with self.assertRaises(hosting.NotFoundError):
            self.store.get_customer_runtime(self.customer["id"])
        self.assertEqual(self.reserve()["uid"], 23000)

    def test_requires_current_suspended_customer_and_storage(self):
        other = self.store.create_customer("No storage")
        with self.assertRaises(hosting.ConflictError):
            self.reserve(customer_id=other["id"])
        active = self.store.set_customer_status(other["id"], "active", 1)
        with self.assertRaises(hosting.ConflictError):
            self.reserve(customer_id=other["id"], expected_customer_revision=active["revision"])
        with self.assertRaises(hosting.ConflictError):
            self.reserve(expected_customer_revision=2)
        with self.assertRaises(hosting.NotFoundError):
            self.reserve(customer_id="f" * 32)
        with self.assertRaises(hosting.NotFoundError):
            self.store.get_customer_runtime(self.customer["id"])

    def test_strict_bounded_values(self):
        invalid = ({"uid_min": True}, {"uid_max": False}, {"uid_min": 0},
                   {"uid_min": 9999}, {"uid_max": 60001}, {"uid_min": 23003},
                   {"expected_customer_revision": True}, {"intent_id": "short"},
                   {"intent_id": "x" * 129}, {"intent_id": chr(233) * 16},
                   {"intent_id": "x" * 16 + "\n"}, {"unavailable_ids": [23000]},
                   {"unavailable_ids": {True}}, {"unavailable_ids": {-1}},
                   {"unavailable_ids": {2147483648}}, {"unavailable_ids": set(range(100001))})
        for changes in invalid:
            with self.subTest(fields=list(changes)), self.assertRaises(ValueError):
                self.reserve(**changes)
        self.assertEqual(self.reserve(uid_min=10000, uid_max=60000,
                                      unavailable_ids={0, 2147483647})["uid"], 10000)

    def concurrent(self, requests):
        barrier = threading.Barrier(len(requests) + 1)
        results, errors = [], []
        def run(changes):
            barrier.wait(timeout=5)
            try:
                results.append(self.reserve(**changes))
            except BaseException as error:
                errors.append(error)
        threads = [threading.Thread(target=run, args=(changes,)) for changes in requests]
        for thread in threads:
            thread.start()
        barrier.wait(timeout=5)
        for thread in threads:
            thread.join(timeout=10)
            self.assertFalse(thread.is_alive())
        self.assertEqual(errors, [])
        return results

    def test_concurrent_customers_get_distinct_pairs(self):
        other = self.customer_with_storage("B")
        results = self.concurrent([{}, {"customer_id": other["id"], "intent_id": "runtime_customer_b"}])
        self.assertEqual({row["uid"] for row in results}, {23000, 23001})
        self.assertTrue(all(row["uid"] == row["gid"] for row in results))

    def test_concurrent_same_intent_returns_one_reservation(self):
        results = self.concurrent([{}, {}])
        self.assertEqual(len(results), 2)
        self.assertEqual(results[0], results[1])
        with sqlite3.connect(self.store.path) as con:
            self.assertEqual(con.execute("SELECT count(*) FROM customer_runtime").fetchone()[0], 1)

    def test_database_rejects_unbound_or_unpaired_identity(self):
        other = self.store.create_customer("Unbound")
        with self.store._connect() as con:
            with self.assertRaises(sqlite3.IntegrityError):
                con.execute("INSERT INTO customer_runtime VALUES (?,?,?,?,?,?,?,?)",
                            (other["id"], 23000, 23000, "isolated-v1",
                             "unbound_runtime_key", 1, 23000, 23002))
            with self.assertRaises(sqlite3.IntegrityError):
                con.execute("INSERT INTO customer_runtime VALUES (?,?,?,?,?,?,?,?)",
                            (self.customer["id"], 23000, 23001, "isolated-v1",
                             "unpaired_runtime_key", 1, 23000, 23002))
        with self.assertRaises(hosting.NotFoundError):
            self.store.get_customer_runtime(self.customer["id"])

    def snapshot(self):
        with sqlite3.connect(self.store.path) as con:
            names = [row[0] for row in con.execute("SELECT name FROM sqlite_master WHERE type='table'")]
            return {name: con.execute('SELECT * FROM "' + name + '" ORDER BY rowid').fetchall()
                    for name in names}

    def downgrade_v4(self):
        (self.root / "apache/vhosts").mkdir(parents=True)
        (self.root / ".env").write_text("MEOWHOME_CUSTOMER_DOMAINS_ENABLED=1\n")
        site = self.store.create_site(self.customer["id"], ["identity.example"])
        other = self.store.create_customer("Active")
        principal = self.store.create_principal(other["id"], "alice")
        resource = self.store.reserve_resource(other["id"], "site")
        self.store.set_customer_status(other["id"], "active", 1)
        token = self.store.issue_session(principal["id"])["token"]
        with sqlite3.connect(self.store.path) as con:
            con.execute("DROP TABLE customer_ftp_endpoints")
            con.execute("DROP TABLE customer_lifecycle")
            con.execute("DROP TABLE customer_runtime")
            con.execute("PRAGMA user_version=4")
            con.execute("INSERT INTO passwords VALUES (?,?)", (principal["id"], "fixture-password-hash"))
            con.execute("INSERT INTO login_attempts VALUES (?,?,?)", ("alice", 1, 2))
        return token, resource

    def test_v4_migration_is_explicit_and_preserves_all_existing_rows_and_session(self):
        token, resource = self.downgrade_v4()
        before = self.snapshot()
        disk = self.store.path.read_bytes()
        for method in (self.store.initialize, self.store.list_customers):
            with self.assertRaises(hosting.SchemaError):
                method()
            self.assertEqual(self.store.path.read_bytes(), disk)
        self.assertEqual(self.store.migrate(), {"from_version": 4, "schema_version": 8, "migrated": True})
        after = self.snapshot()
        self.assertEqual(after.pop("customer_runtime"), [])
        self.assertEqual(after.pop("customer_ftp_endpoints"), [])
        self.assertEqual(after.pop("customer_lifecycle"), [])
        self.assertEqual(after, before)
        with self.store.customer_operation(token, "site.read", resource["id"]):
            pass
        self.assertEqual(self.store.migrate(), {"from_version": 8, "schema_version": 8, "migrated": False})
        self.assertEqual(self.reserve()["uid"], 23000)

    def test_v4_failed_migration_rolls_back_ddl_and_database_bytes(self):
        self.downgrade_v4()
        before = self.snapshot()
        disk = self.store.path.read_bytes()
        original = hosting.HostingStore._create_runtime_schema
        def fail(con):
            original(con)
            raise RuntimeError("injected runtime DDL failure")
        with patch.object(hosting.HostingStore, "_create_runtime_schema", side_effect=fail):
            with self.assertRaisesRegex(RuntimeError, "injected runtime DDL"):
                self.store.migrate()
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.store.path.read_bytes(), disk)
        with sqlite3.connect(self.store.path) as con:
            self.assertEqual(con.execute("PRAGMA user_version").fetchone()[0], 4)

    def downgrade_v5(self):
        token, resource = self.downgrade_v4()
        self.store.migrate()
        self.reserve(unavailable_ids={23000})
        other = self.customer_with_storage("Second runtime")
        self.reserve(customer_id=other["id"], intent_id="runtime_customer_b")
        with sqlite3.connect(self.store.path) as con:
            con.execute("DROP TABLE customer_ftp_endpoints")
            con.execute("DROP TABLE customer_lifecycle")
            con.execute("ALTER TABLE customer_runtime RENAME TO runtime_fixture")
            schema = con.execute("SELECT sql FROM sqlite_master WHERE name='runtime_fixture'").fetchone()[0]
            schema = schema.replace('"runtime_fixture"', 'customer_runtime').replace(
                "CHECK(profile_id IN ('isolated-v1','isolated-v2'))", "CHECK(profile_id='isolated-v1')")
            con.execute(schema)
            con.execute("INSERT INTO customer_runtime SELECT * FROM runtime_fixture")
            con.execute("DROP TABLE runtime_fixture")
            con.execute("PRAGMA user_version=5")
        return token, resource

    def test_v5_migration_preserves_rows_sessions_and_foreign_keys(self):
        token, resource = self.downgrade_v5()
        before = self.snapshot()
        disk = self.store.path.read_bytes()
        for method in (self.store.initialize, self.store.list_customers):
            with self.assertRaises(hosting.SchemaError):
                method()
            self.assertEqual(self.store.path.read_bytes(), disk)
        self.assertEqual(self.store.migrate(), {"from_version": 5, "schema_version": 8, "migrated": True})
        after = self.snapshot()
        self.assertEqual(after.pop("customer_ftp_endpoints"), [])
        self.assertEqual(after.pop("customer_lifecycle"), [])
        self.assertEqual(after, before)
        with self.store.customer_operation(token, "site.read", resource["id"]):
            pass
        with self.store._connect() as con:
            self.assertEqual(con.execute("PRAGMA foreign_key_check").fetchall(), [])
            with self.assertRaises(sqlite3.IntegrityError):
                con.execute("DELETE FROM customer_storage WHERE customer_id=?", (self.customer["id"],))
            with self.assertRaises(sqlite3.IntegrityError):
                con.execute("UPDATE customer_runtime SET profile_id='isolated-v3'")
        self.assertEqual(self.reserve(), self.store.get_customer_runtime(self.customer["id"]))
        with self.assertRaises(hosting.ConflictError):
            self.reserve(profile_id="isolated-v2")
        other = self.customer_with_storage("New v2")
        self.assertEqual(self.reserve(customer_id=other["id"], intent_id="runtime_customer_c",
                                      profile_id="isolated-v2")["profile_id"], "isolated-v2")

    def test_v5_failed_migration_preserves_schema_rows_and_bytes(self):
        self.downgrade_v5()
        before = self.snapshot()
        disk = self.store.path.read_bytes()
        original = hosting.HostingStore._create_runtime_schema
        def fail(con):
            original(con)
            raise RuntimeError("injected runtime DDL failure")
        with patch.object(hosting.HostingStore, "_create_runtime_schema", side_effect=fail):
            with self.assertRaisesRegex(RuntimeError, "injected runtime DDL"):
                self.store.migrate()
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.store.path.read_bytes(), disk)
        with sqlite3.connect(self.store.path) as con:
            self.assertEqual(con.execute("PRAGMA user_version").fetchone()[0], 5)

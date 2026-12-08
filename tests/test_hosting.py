import os
import pathlib
import sqlite3
import stat
import tempfile
import threading
import unittest

from assets.tools import hosting

EXPECTED_ACTIONS = {
    "site": frozenset({"site.read", "file.read", "file.write"}),
    "ftp": frozenset({"ftp.read", "ftp.password", "ftp.assign"}),
    "database": frozenset({"database.read"}),
    "backup": frozenset({"backup.read", "backup.download"}),
    "log": frozenset({"log.read"}),
}
@unittest.skipIf(os.name == "nt", "HostingStore enforces POSIX permissions")
class HostingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="meowhome-hosting-")
        self.root = pathlib.Path(self.tmp.name)
        self.path = self.root / "state" / "hosting.sqlite"
        self.now = [1000.0]
        self.store = hosting.HostingStore(self.path, clock=lambda: self.now[0])

    def tearDown(self):
        self.tmp.cleanup()

    def init(self):
        result = self.store.initialize()
        self.assertEqual(result["schema_version"], 8)
        self.assertIsInstance(result["created"], bool)
        return result

    def customer(self, name="Example customer"):
        return self.store.create_customer(name)

    def active_principal(self, login="alice-test_1"):
        customer = self.customer()
        customer = self.store.set_customer_status(customer["id"], "active", customer["revision"])
        principal = self.store.create_principal(customer["id"], login)
        return customer, principal

    def token(self, principal):
        return self.store.issue_session(principal["id"])["token"]

    def test_public_action_mapping_matches_original_contract(self):
        self.assertEqual(hosting.RESOURCE_ACTIONS, EXPECTED_ACTIONS)

    def test_operator_resource_query_uses_existing_immutable_owner(self):
        self.init()
        customer = self.customer()
        resource = self.store.reserve_resource(customer["id"], "ftp")
        before = self.path.read_bytes()
        self.assertEqual(self.store.get_resource(resource["id"]), resource)
        with self.assertRaises(hosting.NotFoundError):
            self.store.get_resource("f" * 32)
        with self.assertRaises(ValueError):
            self.store.get_resource("../other")
        self.assertEqual(self.path.read_bytes(), before)

    def test_concurrent_initialize_publishes_exactly_one_complete_database(self):
        self.path.parent.mkdir(parents=True, mode=0o700)
        barrier = threading.Barrier(3)
        results = []
        errors = []
        lock = threading.Lock()

        def initialize():
            barrier.wait(timeout=5)
            try:
                result = self.store.initialize()
                with lock:
                    results.append(result)
            except BaseException as exc:
                with lock:
                    errors.append(exc)

        threads = [threading.Thread(target=initialize) for _ in range(2)]
        for thread in threads:
            thread.start()
        barrier.wait(timeout=5)
        for thread in threads:
            thread.join(timeout=5)
            self.assertFalse(thread.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(sorted(item["created"] for item in results), [False, True])
        self.assertEqual(self.store.list_customers(), [])
        self.assertEqual(list(self.path.parent.glob(".hosting-*.sqlite")), [])

    def test_initialize_preserves_existing_parent_permissions(self):
        self.path.parent.mkdir(parents=True, mode=0o750)
        self.path.parent.chmod(0o750)
        before = stat.S_IMODE(self.path.parent.stat().st_mode)
        self.init()
        self.assertEqual(stat.S_IMODE(self.path.parent.stat().st_mode), before)

    def test_read_before_init_does_not_create_directory_or_database(self):
        with self.assertRaises(hosting.UninitializedStore):
            self.store.list_customers()
        self.assertFalse(self.path.parent.exists())

    def test_initialize_creates_explicit_empty_store_and_is_idempotent(self):
        first = self.init()
        self.assertTrue(first["created"])
        self.assertEqual(self.store.list_customers(), [])
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
        second = self.store.initialize()
        self.assertEqual(second, {"schema_version": 8, "created": False})
        self.assertEqual(self.store.list_customers(), [])

    def test_failed_atomic_publication_leaves_no_partial_database(self):
        from unittest.mock import patch

        self.path.parent.mkdir(parents=True, mode=0o700)
        with patch.object(hosting.os, "link", side_effect=OSError("publication failed")):
            with self.assertRaises(OSError):
                self.store.initialize()
        self.assertFalse(self.path.exists())
        self.assertEqual(list(self.path.parent.glob(".hosting-*.sqlite")), [])
    def test_future_database_is_unchanged_and_refused(self):
        self.path.parent.mkdir(parents=True)
        con = sqlite3.connect(self.path)
        con.execute("PRAGMA application_id=1296586579")
        con.execute("PRAGMA user_version=99")
        con.execute("CREATE TABLE marker (value TEXT)")
        con.execute("INSERT INTO marker VALUES ('preserve')")
        con.commit()
        con.close()
        self.path.chmod(0o600)
        before = self.path.read_bytes()
        with self.assertRaises(hosting.SchemaError):
            self.store.initialize()
        self.assertEqual(self.path.read_bytes(), before)

    def test_foreign_database_is_unchanged_and_refused(self):
        self.path.parent.mkdir(parents=True)
        con = sqlite3.connect(self.path)
        con.execute("CREATE TABLE marker (value TEXT)")
        con.execute("INSERT INTO marker VALUES ('preserve')")
        con.commit()
        con.close()
        self.path.chmod(0o600)
        before = self.path.read_bytes()
        with self.assertRaises(hosting.SchemaError):
            self.store.initialize()
        self.assertEqual(self.path.read_bytes(), before)

    def test_database_and_parent_symlinks_are_refused(self):
        self.path.parent.mkdir(parents=True)
        target = self.root / "target.sqlite"
        target.write_bytes(b"keep")
        self.path.symlink_to(target)
        with self.assertRaises(hosting.StoreError):
            self.store.initialize()
        self.assertEqual(target.read_bytes(), b"keep")

        other = self.root / "other"
        other.mkdir()
        parent_link = self.root / "linked-state"
        parent_link.symlink_to(other, target_is_directory=True)
        linked_store = hosting.HostingStore(parent_link / "hosting.sqlite")
        with self.assertRaises(hosting.StoreError):
            linked_store.initialize()
        self.assertFalse((other / "hosting.sqlite").exists())

    def test_broad_database_and_group_or_world_writable_parent_permissions_refused(self):
        self.init()
        self.path.chmod(0o644)
        with self.assertRaises(hosting.StoreError):
            self.store.list_customers()
        self.path.chmod(0o600)
        before = self.path.read_bytes()
        for mode in (0o770, 0o777):
            with self.subTest(mode=oct(mode)):
                self.path.parent.chmod(mode)
                with self.assertRaises(hosting.StoreError):
                    self.store.list_customers()
                with self.assertRaises(hosting.StoreError):
                    self.store.initialize()
                self.assertEqual(self.path.read_bytes(), before)
                self.assertEqual(stat.S_IMODE(self.path.parent.stat().st_mode), mode)
        absent = hosting.HostingStore(self.path.parent / "absent.sqlite")
        self.path.parent.chmod(0o770)
        with self.assertRaises(hosting.StoreError):
            absent.initialize()
        self.assertFalse(absent.path.exists())

    def test_create_reopen_and_normalized_unique_ascii_login(self):
        self.init()
        customer = self.customer()
        self.assertEqual(customer["status"], "suspended")
        self.store.set_customer_status(customer["id"], "active", customer["revision"])
        principal = self.store.create_principal(customer["id"], "Alice-Test_1")
        self.assertEqual(principal["login"], "alice-test_1")
        with self.assertRaises(hosting.ConflictError):
            self.store.create_principal(customer["id"], "ALICE-TEST_1")
        reopened = hosting.HostingStore(self.path, clock=lambda: self.now[0])
        self.assertEqual(reopened.list_customers()[0]["id"], customer["id"])

    def test_stale_revisions_do_not_change_customer_or_principal(self):
        self.init()
        customer, principal = self.active_principal()
        current = self.store.set_customer_status(customer["id"], "suspended", customer["revision"])
        with self.assertRaises(hosting.ConflictError):
            self.store.set_customer_status(customer["id"], "active", customer["revision"])
        self.assertEqual(self.store.list_customers()[0], current)
        principal_current = self.store.set_principal_enabled(principal["id"], False, principal["revision"])
        with self.assertRaises(hosting.ConflictError):
            self.store.set_principal_enabled(principal["id"], True, principal["revision"])
        con = self.store._connect()
        try:
            row = con.execute("SELECT enabled,revision FROM principals WHERE id=?", (principal["id"],)).fetchone()
            self.assertEqual(dict(row), {"enabled": principal_current["enabled"], "revision": principal_current["revision"]})
        finally:
            con.close()

    def test_parallel_stale_revision_allows_exactly_one_update(self):
        self.init()
        customer = self.customer()
        barrier = threading.Barrier(3)
        outcomes = []
        lock = threading.Lock()

        def update(status):
            barrier.wait(timeout=5)
            try:
                value = self.store.set_customer_status(customer["id"], status, customer["revision"])
                result = ("ok", value["status"])
            except hosting.ConflictError:
                result = ("conflict", status)
            with lock:
                outcomes.append(result)

        threads = [threading.Thread(target=update, args=(status,)) for status in ("active", "active")]
        for thread in threads:
            thread.start()
        barrier.wait(timeout=5)
        for thread in threads:
            thread.join(timeout=5)
            self.assertFalse(thread.is_alive())
        self.assertEqual(sum(kind == "ok" for kind, _ in outcomes), 1, outcomes)
        self.assertEqual(sum(kind == "conflict" for kind, _ in outcomes), 1, outcomes)

    def test_owner_can_use_every_declared_action_and_cross_customer_is_denied(self):
        self.init()
        ca, pa = self.active_principal("alice")
        cb, pb = self.active_principal("bob")
        ta, tb = self.token(pa), self.token(pb)
        self.assertEqual(hosting.RESOURCE_ACTIONS, EXPECTED_ACTIONS)
        resources_a = [self.store.reserve_resource(ca["id"], kind) for kind in EXPECTED_ACTIONS]
        resources_b = [self.store.reserve_resource(cb["id"], kind) for kind in EXPECTED_ACTIONS]
        for resource in resources_a:
            for action in EXPECTED_ACTIONS[resource["kind"]]:
                with self.store.customer_operation(ta, action, resource["id"]) as permit:
                    self.assertEqual((permit.customer_id, permit.principal_id, permit.resource_id, permit.kind, permit.action),
                                     (ca["id"], pa["id"], resource["id"], resource["kind"], action))
        for resource in resources_a:
            actions = set(hosting.RESOURCE_ACTIONS[resource["kind"]]) | {"private", "unknown"}
            for action in actions:
                with self.subTest(customer="A", action=action, resource=resource["kind"]):
                    with self.assertRaises(hosting.AccessDeniedError):
                        with self.store.customer_operation(tb, action, resource["id"]):
                            self.fail("cross-customer permit yielded")
        for resource in resources_b:
            for action in EXPECTED_ACTIONS[resource["kind"]]:
                with self.store.customer_operation(tb, action, resource["id"]) as permit:
                    self.assertEqual(permit.customer_id, cb["id"])
                with self.assertRaises(hosting.AccessDeniedError):
                    with self.store.customer_operation(ta, action, resource["id"]):
                        self.fail("cross-customer permit yielded")

    def test_unknown_or_type_mismatched_actions_are_denied(self):
        self.init()
        customer, principal = self.active_principal()
        token = self.token(principal)
        self.assertEqual(hosting.RESOURCE_ACTIONS, EXPECTED_ACTIONS)
        for kind, actions in EXPECTED_ACTIONS.items():
            resource = self.store.reserve_resource(customer["id"], kind)
            all_known = set().union(*EXPECTED_ACTIONS.values())
            for action in (all_known - set(actions)) | {"private", "unknown"}:
                with self.subTest(kind=kind, action=action):
                    with self.assertRaises(hosting.AccessDeniedError):
                        with self.store.customer_operation(token, action, resource["id"]):
                            self.fail("invalid action yielded")

    def test_raw_token_is_not_stored_and_invalid_inputs_are_denied(self):
        self.init()
        customer, principal = self.active_principal()
        self.store.reserve_resource(customer["id"], "site")
        token = self.token(principal)
        self.assertNotIn(token.encode(), self.path.read_bytes())
        for value in (None, "", "invalid", "x" * 43, 123, object()):
            with self.subTest(token_type=type(value).__name__):
                with self.assertRaises(hosting.AccessDeniedError):
                    with self.store.customer_operation(value, "site.read", self.store.reserve_resource(customer["id"], "site")["id"]):
                        self.fail("bad token yielded")
        for resource_id in ("private-resource", "0" * 32):
            with self.assertRaises(hosting.AccessDeniedError) as caught:
                with self.store.customer_operation(token, "site.read", resource_id):
                    self.fail("unknown resource yielded")
            self.assertEqual(str(caught.exception), "Access denied")

    def test_expiry_revoke_suspend_resume_and_disable_enable_do_not_revive_sessions(self):
        self.init()
        customer, principal = self.active_principal()
        resource = self.store.reserve_resource(customer["id"], "site")
        token = self.token(principal)
        self.now[0] += 3600
        with self.assertRaises(hosting.AccessDeniedError):
            with self.store.customer_operation(token, "site.read", resource["id"]):
                self.fail("expired token yielded")

        token = self.token(principal)
        suspended = self.store.set_customer_status(customer["id"], "suspended", 2)
        with self.assertRaises(hosting.AccessDeniedError):
            self.store.issue_session(principal["id"])
        self.store.set_customer_status(customer["id"], "active", suspended["revision"])
        with self.assertRaises(hosting.AccessDeniedError):
            with self.store.customer_operation(token, "site.read", resource["id"]):
                self.fail("old customer session revived")
        fresh_customer_token = self.token(principal)
        with self.store.customer_operation(fresh_customer_token, "site.read", resource["id"]):
            pass

        disabled = self.store.set_principal_enabled(principal["id"], False, principal["revision"])
        with self.assertRaises(hosting.AccessDeniedError):
            self.store.issue_session(principal["id"])
        self.store.set_principal_enabled(principal["id"], True, disabled["revision"])
        with self.assertRaises(hosting.AccessDeniedError):
            with self.store.customer_operation(fresh_customer_token, "site.read", resource["id"]):
                self.fail("old principal session revived")
        fresh_principal_token = self.token(principal)
        with self.store.customer_operation(fresh_principal_token, "site.read", resource["id"]):
            pass

        token = self.token(principal)
        self.store.revoke_session(token)
        with self.assertRaises(hosting.AccessDeniedError):
            with self.store.customer_operation(token, "site.read", resource["id"]):
                self.fail("revoked token yielded")

    def test_invalid_revision_types_and_ttl_bounds_are_rejected(self):
        self.init()
        customer, principal = self.active_principal()
        for expected in (True, "1", None):
            with self.subTest(customer_revision=expected):
                with self.assertRaises((TypeError, ValueError)):
                    self.store.set_customer_status(customer["id"], "suspended", expected)
        for expected in (True, "1", None):
            with self.subTest(principal_revision=expected):
                with self.assertRaises((TypeError, ValueError)):
                    self.store.set_principal_enabled(principal["id"], False, expected)
        for ttl in (0, 86401, True, "3600"):
            with self.subTest(ttl=ttl):
                with self.assertRaises((TypeError, ValueError)):
                    self.store.issue_session(principal["id"], ttl=ttl)

    def test_active_operation_holds_lock_until_exit(self):
        self.init()
        customer, principal = self.active_principal()
        resource = self.store.reserve_resource(customer["id"], "site")
        token = self.token(principal)
        entered = threading.Event()
        release = threading.Event()
        finished = threading.Event()

        def operation():
            with self.store.customer_operation(token, "site.read", resource["id"]):
                entered.set()
                if not release.wait(timeout=5):
                    raise RuntimeError("test release timed out")

        def suspend():
            entered.wait(timeout=5)
            self.store.set_customer_status(customer["id"], "suspended", 2)
            finished.set()

        worker = threading.Thread(target=operation)
        mutator = threading.Thread(target=suspend)
        worker.start()
        self.assertTrue(entered.wait(timeout=5))
        mutator.start()
        try:
            self.assertFalse(finished.wait(timeout=0.2), "suspension passed an active operation")
        finally:
            release.set()
        worker.join(timeout=5)
        mutator.join(timeout=5)
        self.assertFalse(worker.is_alive())
        self.assertFalse(mutator.is_alive())
        self.assertTrue(finished.is_set())

    def test_operation_exception_rolls_back_and_releases_transaction(self):
        self.init()
        customer, principal = self.active_principal()
        resource = self.store.reserve_resource(customer["id"], "site")
        token = self.token(principal)
        with self.assertRaisesRegex(RuntimeError, "caller failed"):
            with self.store.customer_operation(token, "site.read", resource["id"]):
                raise RuntimeError("caller failed")
        self.store.set_customer_status(customer["id"], "suspended", 2)
        self.assertEqual(self.store.list_customers()[0]["status"], "suspended")


if __name__ == "__main__":
    unittest.main()

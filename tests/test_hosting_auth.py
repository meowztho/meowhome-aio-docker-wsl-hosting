"""Password authentication and explicit schema migration contract tests."""
import hashlib
import os
import pathlib
import sqlite3
import tempfile
import threading
import unittest
from unittest.mock import patch

from assets.tools import hosting

@unittest.skipIf(os.name == "nt", "HostingStore enforces POSIX permissions")
class HostingAuthTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="meowhome-hosting-auth-")
        self.root = pathlib.Path(self.tmp.name)
        self.path = self.root / "state" / "hosting.sqlite"
        self.now = [1000.0]
        self.store = hosting.HostingStore(self.path, clock=lambda: self.now[0])
        result = self.store.initialize()
        self.assertEqual(result["schema_version"], 8)

    def tearDown(self):
        self.tmp.cleanup()

    def _db(self):
        con = self.store._connect()
        con.row_factory = sqlite3.Row
        return con

    def _active_principal(self, login="alice-test_1"):
        customer = self.store.create_customer("Example customer")
        customer = self.store.set_customer_status(customer["id"], "active", customer["revision"])
        principal = self.store.create_principal(customer["id"], login)
        return customer, principal

    def _set_password(self, principal, password="a sufficiently long password"):
        con = self._db()
        try:
            revision = con.execute("SELECT revision FROM principals WHERE id=?", (principal["id"],)).fetchone()[0]
        finally:
            con.close()
        setup = self.store.issue_password_setup(principal["id"], revision)
        self.store.complete_password_setup(setup["token"], password)
        return setup

    def _authenticated_session(self, principal, password="a sufficiently long password"):
        return self.store.authenticate(principal["login"], password)

    def _assert_session_rejected(self, token, resource_id):
        with self.assertRaises(hosting.AccessDeniedError):
            with self.store.customer_operation(token, "site.read", resource_id):
                self.fail("revoked session authorized an operation")

    def _make_v2_fixture(self):
        customer, principal = self._active_principal()
        resource = self.store.reserve_resource(customer["id"], "site")
        self._set_password(principal)
        session = self._authenticated_session(principal)
        con = self._db()
        try:
            generations = con.execute(
                "SELECT p.session_generation,c.session_generation FROM principals p "
                "JOIN customers c ON c.id=p.customer_id WHERE p.id=?", (principal["id"],)).fetchone()
            con.execute("INSERT INTO password_setups VALUES (?,?,?,?,?)",
                        (principal["id"], "e" * 64, self.now[0] + 300,
                         generations[0], generations[1]))
            con.execute("INSERT INTO login_attempts VALUES (?,?,?)", ("fixture-bucket", self.now[0], 2))
            con.execute("DROP TABLE customer_ftp_endpoints")
            con.execute("DROP TABLE customer_lifecycle")
            con.execute("DROP TABLE customer_runtime")
            con.execute("DROP TABLE customer_storage")
            con.execute("DROP TABLE site_domains")
            con.execute("PRAGMA user_version=2")
            con.commit()
        finally:
            con.close()
        self.path.chmod(0o600)
        return customer, principal, resource, session

    def _v2_rows(self):
        con = sqlite3.connect(self.path)
        try:
            tables = {row[0] for row in con.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
            return {
                table: con.execute(f'SELECT * FROM "{table}" ORDER BY rowid').fetchall()
                for table in sorted(tables)
            }
        finally:
            con.close()

    def test_fresh_schema_and_operator_apis_remain_separate(self):
        self.assertEqual(self.store.initialize(), {"schema_version": 8, "created": False})
        customer = self.store.create_customer("Tenant")
        principal = self.store.create_principal(customer["id"], "Alice")
        for method in ("issue_password_setup", "complete_password_setup", "authenticate", "change_password"):
            self.assertTrue(callable(getattr(self.store, method)))
        with self.assertRaises(hosting.AccessDeniedError):
            self.store.authenticate("ALICE", "not a valid password")
        self.assertEqual(principal["login"], "alice")

    def test_v1_migration_is_explicit_preserves_records_and_revokes_sessions(self):
        # A compact frozen-format v1 fixture; no Git history or checkout required.
        self.path.unlink()
        self.path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        customer_id, principal_id, resource_id = "a" * 32, "b" * 32, "c" * 32
        con = sqlite3.connect(self.path)
        con.executescript(f"""
            CREATE TABLE customers (id TEXT PRIMARY KEY CHECK(length(id)=32), display_name TEXT NOT NULL CHECK(length(trim(display_name)) BETWEEN 1 AND 120), status TEXT NOT NULL DEFAULT 'suspended' CHECK(status IN ('active','suspended')), revision INTEGER NOT NULL DEFAULT 1 CHECK(revision>=1), session_generation INTEGER NOT NULL DEFAULT 1 CHECK(session_generation>=1));
            CREATE TABLE principals (id TEXT PRIMARY KEY CHECK(length(id)=32), customer_id TEXT NOT NULL REFERENCES customers(id), login TEXT NOT NULL UNIQUE CHECK(length(login) BETWEEN 1 AND 64), enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)), revision INTEGER NOT NULL DEFAULT 1 CHECK(revision>=1), session_generation INTEGER NOT NULL DEFAULT 1 CHECK(session_generation>=1));
            CREATE TABLE resources (id TEXT PRIMARY KEY CHECK(length(id)=32), customer_id TEXT NOT NULL REFERENCES customers(id), kind TEXT NOT NULL CHECK(kind IN ('site','ftp','database','backup','log')), revision INTEGER NOT NULL DEFAULT 1 CHECK(revision>=1));
            CREATE TABLE sessions (token_hash TEXT PRIMARY KEY CHECK(length(token_hash)=64), principal_id TEXT NOT NULL REFERENCES principals(id), principal_generation INTEGER NOT NULL, customer_generation INTEGER NOT NULL, expires_at REAL NOT NULL);
            PRAGMA application_id={hosting.APPLICATION_ID};
            PRAGMA user_version=1;
        """)
        con.execute("INSERT INTO customers VALUES (?,?, 'active',1,1)", (customer_id, "Legacy tenant"))
        con.execute("INSERT INTO principals VALUES (?,?,?,1,1,1)", (principal_id, customer_id, "legacy_user"))
        con.execute("INSERT INTO resources VALUES (?,?, 'site',1)", (resource_id, customer_id))
        old_token = "A" * 43
        old_hash = hashlib.sha256(old_token.encode("ascii")).hexdigest()
        con.execute("INSERT INTO sessions VALUES (?,?,1,1,?)", (old_hash, principal_id, self.now[0] + 3600))
        con.commit()
        con.close()
        self.path.chmod(0o600)
        customer = {"id": customer_id, "display_name": "Legacy tenant", "status": "active", "revision": 1, "session_generation": 1}
        principal = {"id": principal_id, "customer_id": customer_id, "login": "legacy_user", "enabled": 1, "revision": 1, "session_generation": 1}
        resource = {"id": resource_id, "customer_id": customer_id, "kind": "site", "revision": 1}
        session = {"token": old_token}
        before_customer, before_principal = dict(customer), dict(principal)
        with self.assertRaises(hosting.SchemaError):
            self.store.list_customers()
        self.assertEqual(self.path.read_bytes()[0:16], b"SQLite format 3\x00")

        result = self.store.migrate()
        self.assertEqual(result, {"from_version": 1, "schema_version": 8, "migrated": True})
        migrated_customer = next(x for x in self.store.list_customers() if x["id"] == customer["id"])
        self.assertEqual({k: migrated_customer[k] for k in before_customer}, before_customer)
        con = self._db()
        try:
            migrated_principal = dict(con.execute("SELECT * FROM principals WHERE id=?", (principal["id"],)).fetchone())
            self.assertEqual({k: migrated_principal[k] for k in before_principal if k not in ("revision", "session_generation")},
                             {k: v for k, v in before_principal.items() if k not in ("revision", "session_generation")})
            self.assertEqual(migrated_principal["revision"], before_principal["revision"] + 1)
            self.assertEqual(migrated_principal["session_generation"], before_principal["session_generation"] + 1)
            self.assertEqual(con.execute("SELECT id,customer_id,kind,revision FROM resources WHERE id=?", (resource["id"],)).fetchone()["id"], resource["id"])
        finally:
            con.close()
        self.assertEqual(self.store.migrate(), {"from_version": 8, "schema_version": 8, "migrated": False})
        self.assertEqual(self.store.issue_session(principal["id"])["principal_id"], principal["id"])
        with self.assertRaises(hosting.AccessDeniedError):
            with self.store.customer_operation(session["token"], "site.read", resource["id"]):
                self.fail("pre-migration session remained valid")

    def test_v2_migration_is_explicit_preserves_credentials_and_live_sessions(self):
        customer, principal, resource, session = self._make_v2_fixture()
        before = self._v2_rows()
        disk_before = self.path.read_bytes()
        with self.assertRaises(hosting.SchemaError):
            self.store.list_customers()
        self.assertEqual(self.path.read_bytes(), disk_before)
        with self.assertRaises(hosting.SchemaError):
            self.store.initialize()
        self.assertEqual(self.path.read_bytes(), disk_before)

        self.assertEqual(self.store.migrate(),
                         {"from_version": 2, "schema_version": 8, "migrated": True})
        after = self._v2_rows()
        self.assertEqual(after.pop("customer_ftp_endpoints"), [])
        self.assertEqual(after.pop("customer_lifecycle"), [])
        self.assertEqual({table: rows for table, rows in after.items() if table not in {"site_domains", "customer_storage", "customer_runtime"}}, before)
        con = self._db()
        try:
            self.assertEqual(con.execute("PRAGMA user_version").fetchone()[0], 8)
            self.assertEqual(con.execute("SELECT hostname,resource_id FROM site_domains").fetchall(), [])
            self.assertEqual(con.execute("SELECT * FROM customer_storage").fetchall(), [])
        finally:
            con.close()
        with self.store.customer_operation(session["token"], "site.read", resource["id"]) as permit:
            self.assertEqual((permit.customer_id, permit.principal_id), (customer["id"], principal["id"]))

        once = self._v2_rows()
        self.assertEqual(self.store.migrate(),
                         {"from_version": 8, "schema_version": 8, "migrated": False})
        self.assertEqual(self._v2_rows(), once)
        with self.store.customer_operation(session["token"], "site.read", resource["id"]):
            pass

    def test_v2_migration_ddl_failure_rolls_back_every_change(self):
        self._make_v2_fixture()
        before_rows = self._v2_rows()
        before_bytes = self.path.read_bytes()

        def fail_after_domain_ddl(con):
            con.execute("CREATE TABLE migration_probe (value TEXT)")
            raise RuntimeError("injected schema 3 migration failure")

        with patch.object(hosting.HostingStore, "_create_domain_schema", side_effect=fail_after_domain_ddl):
            with self.assertRaisesRegex(RuntimeError, "injected schema 3 migration failure"):
                self.store.migrate()
        self.assertEqual(self._v2_rows(), before_rows)
        self.assertEqual(self.path.read_bytes(), before_bytes)

    def test_future_and_foreign_databases_are_preserved_by_initialize_and_migrate(self):
        for app_id, version, foreign in ((hosting.APPLICATION_ID, 99, False), (0, 0, True)):
            with self.subTest(version=version, foreign=foreign):
                path = self.root / ("foreign.sqlite" if foreign else "future.sqlite")
                con = sqlite3.connect(path)
                if not foreign:
                    con.execute(f"PRAGMA application_id={app_id}")
                    con.execute(f"PRAGMA user_version={version}")
                con.execute("CREATE TABLE marker (value TEXT)")
                con.execute("INSERT INTO marker VALUES ('preserve')")
                con.commit()
                con.close()
                path.chmod(0o600)
                before = path.read_bytes()
                store = hosting.HostingStore(path, clock=lambda: self.now[0])
                for method in (store.initialize, store.migrate):
                    with self.assertRaises(hosting.SchemaError):
                        method()
                    self.assertEqual(path.read_bytes(), before)

    def test_setup_erases_previous_password_and_setups_and_bumps_revocation_state(self):
        customer, principal = self._active_principal()
        self._set_password(principal)
        session = self._authenticated_session(principal)
        con = self._db()
        try:
            before = con.execute("SELECT revision FROM principals WHERE id=?", (principal["id"],)).fetchone()[0]
        finally:
            con.close()
        setup = self.store.issue_password_setup(principal["id"], before, ttl=900)
        self.assertEqual(set(setup), {"principal_id", "expires_at", "token", "revision"})
        self.assertEqual(setup["revision"], before + 1)
        self.assertEqual(setup["expires_at"], self.now[0] + 900)
        self.assertNotEqual(setup["token"], session["token"])
        con = self._db()
        try:
            self.assertEqual(con.execute("SELECT COUNT(*) FROM passwords WHERE principal_id=?", (principal["id"],)).fetchone()[0], 0)
            row = con.execute("SELECT token_hash,expires_at,principal_generation,customer_generation FROM password_setups WHERE principal_id=?", (principal["id"],)).fetchone()
            self.assertIsNotNone(row)
            self.assertNotEqual(row["token_hash"], setup["token"])
            self.assertEqual(hashlib.sha256(setup["token"].encode()).hexdigest(), row["token_hash"])
            self.assertNotIn(setup["token"].encode(), self.path.read_bytes())
        finally:
            con.close()
        resource = self.store.reserve_resource(customer["id"], "site")
        self._assert_session_rejected(session["token"], resource["id"])

    def test_setup_revision_ttl_validation_and_single_use(self):
        _, principal = self._active_principal()
        for ttl in (0, 3601, True, "900"):
            with self.subTest(ttl=ttl), self.assertRaises((TypeError, ValueError)):
                self.store.issue_password_setup(principal["id"], principal["revision"], ttl)
        with self.assertRaises(hosting.ConflictError):
            self.store.issue_password_setup(principal["id"], 999)
        setup = self.store.issue_password_setup(principal["id"], principal["revision"])
        self.assertIsNone(self.store.complete_password_setup(setup["token"], "a sufficiently long password"))
        with self.assertRaises(hosting.AccessDeniedError):
            self.store.complete_password_setup(setup["token"], "another sufficiently long password")

    def test_setup_expiry_customer_or_principal_state_change_denies_completion(self):
        customer, principal = self._active_principal()
        setup = self.store.issue_password_setup(principal["id"], principal["revision"], ttl=1)
        self.now[0] += 1
        with self.assertRaises(hosting.AccessDeniedError):
            self.store.complete_password_setup(setup["token"], "a sufficiently long password")
        current = self.store.issue_password_setup(principal["id"], setup["revision"])
        self.store.set_customer_status(customer["id"], "suspended", customer["revision"])
        with self.assertRaises(hosting.AccessDeniedError):
            self.store.complete_password_setup(current["token"], "a sufficiently long password")
        self.store.set_customer_status(customer["id"], "active", customer["revision"] + 1)
        current = self.store.issue_password_setup(principal["id"], current["revision"])
        self.store.set_principal_enabled(principal["id"], False, current["revision"])
        with self.assertRaises(hosting.AccessDeniedError):
            self.store.complete_password_setup(current["token"], "a sufficiently long password")

    def test_concurrent_setup_completion_is_single_use(self):
        _, principal = self._active_principal()
        setup = self.store.issue_password_setup(principal["id"], principal["revision"])
        gate = threading.Barrier(3)
        outcomes = []
        lock = threading.Lock()
        def complete():
            gate.wait(timeout=5)
            try:
                self.store.complete_password_setup(setup["token"], "a sufficiently long password")
                outcome = "ok"
            except hosting.AccessDeniedError:
                outcome = "denied"
            with lock:
                outcomes.append(outcome)
        threads = [threading.Thread(target=complete) for _ in range(2)]
        for thread in threads:
            thread.start()
        gate.wait(timeout=5)
        for thread in threads:
            thread.join(timeout=10)
            self.assertFalse(thread.is_alive())
        self.assertCountEqual(outcomes, ["ok", "denied"])

    def test_real_scrypt_authentication_casefold_and_raw_password_bytes(self):
        _, principal = self._active_principal("Alice")
        password = "  password with surrounding spaces  "
        self._set_password(principal, password)
        _, second = self._active_principal("Bob")
        self._set_password(second, password)
        session = self.store.authenticate("ALICE", password)
        self.assertEqual(session["principal_id"], principal["id"])
        self.assertIn("token", session)
        self.assertEqual(set(session), {"principal_id", "expires_at", "token"})
        with self.assertRaises(hosting.AccessDeniedError):
            self.store.authenticate("alice", password.strip())
        con = self._db()
        try:
            encoded = con.execute("SELECT encoded FROM passwords WHERE principal_id=?", (principal["id"],)).fetchone()[0]
            second_encoded = con.execute("SELECT encoded FROM passwords WHERE principal_id=?", (second["id"],)).fetchone()[0]
            self.assertRegex(encoded, r"^scrypt\$131072\$8\$1\$[0-9a-f]{32}\$[0-9a-f]{64}$")
            self.assertRegex(second_encoded, r"^scrypt\$131072\$8\$1\$[0-9a-f]{32}\$[0-9a-f]{64}$")
            self.assertNotEqual(encoded.split("$")[4], second_encoded.split("$")[4])
            self.assertNotIn(password, encoded)
            self.assertNotIn(password.encode(), self.path.read_bytes())
        finally:
            con.close()

    def test_migration_ddl_failure_rolls_back_schema_version_and_session_revocation(self):
        # Reuse the exact frozen-format fixture without relying on Git history.
        self.path.unlink()
        self.path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        con = sqlite3.connect(self.path)
        con.executescript(f"""
            CREATE TABLE customers (id TEXT PRIMARY KEY CHECK(length(id)=32), display_name TEXT NOT NULL CHECK(length(trim(display_name)) BETWEEN 1 AND 120), status TEXT NOT NULL DEFAULT 'suspended' CHECK(status IN ('active','suspended')), revision INTEGER NOT NULL DEFAULT 1 CHECK(revision>=1), session_generation INTEGER NOT NULL DEFAULT 1 CHECK(session_generation>=1));
            CREATE TABLE principals (id TEXT PRIMARY KEY CHECK(length(id)=32), customer_id TEXT NOT NULL REFERENCES customers(id), login TEXT NOT NULL UNIQUE CHECK(length(login) BETWEEN 1 AND 64), enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)), revision INTEGER NOT NULL DEFAULT 1 CHECK(revision>=1), session_generation INTEGER NOT NULL DEFAULT 1 CHECK(session_generation>=1));
            CREATE TABLE resources (id TEXT PRIMARY KEY CHECK(length(id)=32), customer_id TEXT NOT NULL REFERENCES customers(id), kind TEXT NOT NULL CHECK(kind IN ('site','ftp','database','backup','log')), revision INTEGER NOT NULL DEFAULT 1 CHECK(revision>=1));
            CREATE TABLE sessions (token_hash TEXT PRIMARY KEY CHECK(length(token_hash)=64), principal_id TEXT NOT NULL REFERENCES principals(id), principal_generation INTEGER NOT NULL, customer_generation INTEGER NOT NULL, expires_at REAL NOT NULL);
            PRAGMA application_id={hosting.APPLICATION_ID}; PRAGMA user_version=1;
        """)
        con.execute("INSERT INTO customers VALUES ('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','Legacy','active',1,1)")
        con.execute("INSERT INTO principals VALUES ('bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','legacy',1,1,1)")
        con.execute("INSERT INTO sessions VALUES (?,?,1,1,?)", ("d" * 64, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", self.now[0] + 100))
        con.commit()
        con.close()
        self.path.chmod(0o600)
        def fail_after_ddl(con):
            con.execute("CREATE TABLE migration_probe (value TEXT)")
            raise RuntimeError("injected migration failure")
        with patch.object(hosting.HostingStore, "_create_auth_schema", side_effect=fail_after_ddl):
            with self.assertRaisesRegex(RuntimeError, "injected migration failure"):
                self.store.migrate()
        con = sqlite3.connect(self.path)
        try:
            self.assertEqual(con.execute("PRAGMA user_version").fetchone()[0], 1)
            self.assertEqual(con.execute("SELECT COUNT(*) FROM sessions").fetchone()[0], 1)
            tables = {row[0] for row in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            self.assertNotIn("migration_probe", tables)
            self.assertNotIn("passwords", tables)
        finally:
            con.close()

    def test_password_policy_and_generic_authentication_denial(self):
        _, principal = self._active_principal()
        setup = self.store.issue_password_setup(principal["id"], principal["revision"])
        for password in ("short", "x" * 1025, "é" * 513):
            with self.subTest(length=len(password)), self.assertRaises(ValueError):
                self.store.complete_password_setup(setup["token"], password)
        for login, password in (("missing", "not a password"), ("alice-test_1", "wrong password")):
            with self.subTest(login=login), self.assertRaises(hosting.AccessDeniedError) as caught:
                self.store.authenticate(login, password)
            self.assertEqual(str(caught.exception), "Access denied")
        suspended = self.store.create_customer("Suspended")
        disabled = self.store.create_principal(suspended["id"], "disabled-user")
        with self.assertRaises(hosting.AccessDeniedError) as caught:
            self.store.authenticate(disabled["login"], "wrong password")
        self.assertEqual(str(caught.exception), "Access denied")

    def test_change_password_requires_current_password_and_revokes_sessions(self):
        customer, principal = self._active_principal()
        old = "the original correct password"
        self._set_password(principal, old)
        session = self.store.authenticate(principal["login"], old)
        resource = self.store.reserve_resource(customer["id"], "site")
        with self.assertRaises(hosting.AccessDeniedError):
            self.store.change_password(session["token"], "wrong current password", "the replacement correct password")
        self.assertIsNone(self.store.change_password(session["token"], old, "the replacement correct password"))
        self._assert_session_rejected(session["token"], resource["id"])
        with self.assertRaises(hosting.AccessDeniedError):
            self.store.authenticate(principal["login"], old)
        self.assertEqual(self.store.authenticate(principal["login"], "the replacement correct password")["principal_id"], principal["id"])

    def test_correct_password_is_denied_while_suspended_or_disabled_and_old_sessions_stay_revoked(self):
        customer, principal = self._active_principal("stateful-user")
        password = "the configured correct password"
        self._set_password(principal, password)
        session = self.store.authenticate(principal["login"], password)
        resource = self.store.reserve_resource(customer["id"], "site")

        suspended = self.store.set_customer_status(customer["id"], "suspended", customer["revision"])
        self.now[0] += 61
        with self.assertRaises(hosting.AccessDeniedError):
            self.store.authenticate(principal["login"], password)
        self.store.set_customer_status(customer["id"], "active", suspended["revision"])
        self._assert_session_rejected(session["token"], resource["id"])
        renewed = self.store.authenticate(principal["login"], password)

        disabled = self.store.set_principal_enabled(principal["id"], False, principal["revision"] + 2)
        self.now[0] += 61
        with self.assertRaises(hosting.AccessDeniedError):
            self.store.authenticate(principal["login"], password)
        self.store.set_principal_enabled(principal["id"], True, disabled["revision"])
        self._assert_session_rejected(renewed["token"], resource["id"])
        self.assertEqual(self.store.authenticate(principal["login"], password)["principal_id"], principal["id"])

    def test_expired_sessions_are_pruned_on_issuance_and_scope_is_enforced(self):
        customer, alice = self._active_principal("alice")
        _, bob = self._active_principal("bob")
        self._set_password(alice)
        self._set_password(bob)
        expired = self.store.authenticate("alice", "a sufficiently long password", ttl=1)
        self.now[0] += 1
        fresh = self.store.authenticate("alice", "a sufficiently long password")
        con = self._db()
        try:
            old_hash = hashlib.sha256(expired["token"].encode()).hexdigest()
            self.assertIsNone(con.execute("SELECT 1 FROM sessions WHERE token_hash=?", (old_hash,)).fetchone())
        finally:
            con.close()
        resource = self.store.reserve_resource(customer["id"], "site")
        self._assert_session_rejected(expired["token"], resource["id"])
        with self.store.customer_operation(fresh["token"], "site.read", resource["id"]):
            pass
        bob_session = self.store.authenticate("bob", "a sufficiently long password")
        self._assert_session_rejected(bob_session["token"], resource["id"])

    def test_authentication_rate_limit_is_persistent_and_login_bucket_is_normalized(self):
        # Patch only the expensive KDF here; real positive and negative KDF paths are covered above.
        _, principal = self._active_principal("Alice-Test_1")
        self._set_password(principal)
        _, bob = self._active_principal("Bob")
        self._set_password(bob)
        with patch.object(hosting.HostingStore, "_verify_password", return_value=False) as verify:
            for _ in range(5):
                with self.assertRaises(hosting.AccessDeniedError):
                    self.store.authenticate("Alice-Test_1", "bad password")
            with self.assertRaises(hosting.AccessDeniedError):
                self.store.authenticate("alice-test_1", "bad password")
            self.assertEqual(verify.call_count, 5)
        reopened = hosting.HostingStore(self.path, clock=lambda: self.now[0])
        with patch.object(hosting.HostingStore, "_verify_password", return_value=False) as verify:
            with self.assertRaises(hosting.AccessDeniedError):
                reopened.authenticate(principal["login"], "bad password")
            self.assertEqual(verify.call_count, 0)
        con = self._db()
        try:
            rows = con.execute("SELECT bucket,attempts FROM login_attempts").fetchall()
            alice_bucket = "login:" + hashlib.sha256(principal["login"].encode("ascii")).hexdigest()
            self.assertIn((alice_bucket, 5), {(r["bucket"], r["attempts"]) for r in rows})
        finally:
            con.close()

        # Invented login names do not create persistent buckets or consume Alice's budget.
        with patch.object(hosting.HostingStore, "_verify_password", return_value=False) as verify:
            for i in range(35):
                with self.assertRaises(hosting.AccessDeniedError):
                    reopened.authenticate(f"unknown-{i}", "bad password")
            self.assertEqual(verify.call_count, 35)
        with patch.object(hosting.HostingStore, "_verify_password", return_value=True):
            self.assertEqual(reopened.authenticate("BOB", "a sufficiently long password")["principal_id"], bob["id"])
        con = self._db()
        try:
            rows = {r["bucket"]: r["attempts"] for r in con.execute("SELECT bucket,attempts FROM login_attempts")}
            self.assertNotIn("global", rows)
            self.assertEqual(rows[alice_bucket], 5)
            bob_bucket = "login:" + hashlib.sha256(bob["login"].encode("ascii")).hexdigest()
            self.assertEqual(rows[bob_bucket], 1)
            self.assertEqual(len(rows), 2)
        finally:
            con.close()

        # The known account bucket persists across store instances, then expires after 60 seconds.
        self.now[0] += hosting.LOGIN_WINDOW + 1
        with patch.object(hosting.HostingStore, "_verify_password", return_value=True) as verify:
            self.assertEqual(reopened.authenticate("alice-test_1", "a sufficiently long password")["principal_id"], principal["id"])
            self.assertEqual(verify.call_count, 1)


if __name__ == "__main__":
    unittest.main()

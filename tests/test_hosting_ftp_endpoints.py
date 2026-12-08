from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest

from assets.tools import hosting
from assets.tools.hosting_provision import _docker_tcp_conflicts
from assets.tools.hosting_storage import MIN_SIZE


class DockerFTPSPortTests(unittest.TestCase):
    def test_tcp_ranges_random_assignments_and_protocols(self):
        requested = {3011, 3012, 3013, 3014}
        bindings = {"21/tcp": [{"HostPort": "3012-3013"}, {"HostPort": ""}, {"HostPort": "0"}],
                    "3011/tcp": None, "3011/udp": [{"HostPort": "3011"}],
                    "990/tcp": [{"HostPort": "3014", "HostIp": "::1"}]}
        self.assertEqual(_docker_tcp_conflicts(bindings, requested), {3012, 3013, 3014})
        self.assertEqual(_docker_tcp_conflicts(None, requested), set())

    def test_malformed_tcp_inventory_does_not_report_free_ports(self):
        for bindings in ([], {"invalid": []}, {"21/tcp": {}}, {"21/tcp": [{}]},
                         {"21/tcp": [{"HostPort": "65536"}]}, {"21/tcp": [{"HostPort": "3014-3011"}]}):
            with self.subTest(bindings=bindings), self.assertRaises(ValueError):
                _docker_tcp_conflicts(bindings, {3012})


@unittest.skipUnless(os.name == "posix", "HostingStore requires POSIX permissions")
class FTPEndpointTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="hosting-ftp-endpoints-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.env = self.root / ".env"
        (self.root / "apache/vhosts").mkdir(parents=True)
        self.store = hosting.HostingStore(self.root / "state/hosting.sqlite", lambda: 100.0)
        self.store.initialize()
        self.alice = self.store.create_customer("Alice")["id"]
        self.bob = self.store.create_customer("Bob")["id"]
        self.ports = (22443, 22500, 22519)

    def test_revision_tombstone_retries_and_aba(self):
        bytes_before = self.store.path.read_bytes()
        empty = dict(customer_id=self.alice, revision=0, control_port=None,
                     passive_min=None, passive_max=None)
        self.assertEqual(self.store.get_ftp_endpoint(self.alice), empty)
        self.assertEqual(self.store.clear_ftp_endpoint(self.alice, 0), empty)
        self.assertEqual(self.store.path.read_bytes(), bytes_before)
        customers = self.store.list_customers()
        first = self.store.set_ftp_endpoint(self.alice, 0, *self.ports)
        self.assertEqual(first, dict(customer_id=self.alice, revision=1, control_port=22443,
                                     passive_min=22500, passive_max=22519))
        bytes_after = self.store.path.read_bytes()
        reopened = hosting.HostingStore(self.store.path)
        self.assertEqual(reopened.set_ftp_endpoint(self.alice, 0, *self.ports), first)
        self.assertEqual(reopened.set_ftp_endpoint(self.alice, 1, *self.ports), first)
        self.assertEqual(self.store.path.read_bytes(), bytes_after)
        tombstone = self.store.clear_ftp_endpoint(self.alice, 1)
        self.assertEqual(tombstone, dict(empty, revision=2))
        self.assertEqual(reopened.clear_ftp_endpoint(self.alice, 1), tombstone)
        self.assertEqual(self.store.set_ftp_endpoint(self.bob, 0, *self.ports)["revision"], 1)
        self.store.clear_ftp_endpoint(self.bob, 1)
        latest = self.store.set_ftp_endpoint(self.alice, 2, *self.ports)
        self.assertEqual(latest, dict(first, revision=3))
        for revision in (0, 1, 4):
            with self.assertRaisesRegex(hosting.ConflictError, "revision conflict"):
                self.store.set_ftp_endpoint(self.alice, revision, *self.ports)
        self.assertEqual(self.store.list_customers(), customers)

    def test_rejects_invalid_ports_and_all_overlap_orientations(self):
        for ports in ((True, 24000, 24001), (0, 24000, 24001), (65536, 24000, 24001),
                      (23000, 1000, 24001), (23000, 24002, 24001), (23000, 24000, 24100),
                      (23000, 65535, 65536), (23000, True, 24001)):
            with self.subTest(ports=ports), self.assertRaises(ValueError):
                self.store.set_ftp_endpoint(self.alice, 0, *ports)
        self.store.set_ftp_endpoint(self.alice, 0, *self.ports)
        for ports in ((22443, 24000, 24009), (22519, 24000, 24009),
                      (24000, 22440, 22443), (24000, 22519, 22522),
                      (24000, 22499, 22520), (24000, 23990, 24000)):
            with self.subTest(ports=ports), self.assertRaisesRegex(hosting.ConflictError, "overlaps"):
                self.store.set_ftp_endpoint(self.bob, 0, *ports)
        self.assertEqual(self.store.set_ftp_endpoint(self.bob, 0, 65535, 22520, 22619)["revision"], 1)

    def test_uses_strict_project_private_ports_and_fallbacks(self):
        for port in (21, 80, 443, 8080, 9090, 21000, 21010):
            with self.subTest(port=port), self.assertRaisesRegex(hosting.ConflictError, "private ports"):
                self.store.set_ftp_endpoint(self.alice, 0, port, 24000, 24001)
        self.env.write_text("HTTP_PORT='24000' # custom\nHTTPS_PORT=24001\n"
                            "PHPMYADMIN_PORT=24002\nMEOWHOME_UI_PORT=24003\nFTP_PORT=24004\n"
                            "FTP_PASV_MIN=25000\nFTP_PASV_MAX=25999\n", encoding="utf-8")
        for port in (24000, 24001, 24002, 24003, 24004, 25500):
            with self.subTest(port=port), self.assertRaisesRegex(hosting.ConflictError, "private ports"):
                self.store.set_ftp_endpoint(self.alice, 0, port, 24100, 24101)
        with self.assertRaisesRegex(hosting.ConflictError, "private ports"):
            self.store.set_ftp_endpoint(self.alice, 0, 24100, 24999, 25000)
        self.assertEqual(self.store.set_ftp_endpoint(self.alice, 0, 21, 21000, 21010)["revision"], 1)
        for config in ("HTTP_PORT=80\nHTTP_PORT=81\n", "export FTP_PORT=21\n",
                       "MEOWHOME_UI_PORT:9090\n", "HTTPS_PORT=${ALT_PORT}\n",
                       "FTP_PASV_MIN=25000\nFTP_PASV_MAX=24000\n", "FTP_PASV_MIN=abc\n"):
            with self.subTest(config=config):
                self.env.write_text(config, encoding="utf-8")
                with self.assertRaises(hosting.StoreError):
                    self.store.set_ftp_endpoint(self.bob, 0, *self.ports)
        self.assertEqual(self.store.clear_ftp_endpoint(self.alice, 1)["revision"], 2)

    def test_revalidate_desired_ports_against_current_private_configuration(self):
        self.env.write_text("FTP_PASV_MIN=\n", encoding="utf-8")
        with self.assertRaisesRegex(hosting.ConflictError, "private ports"):
            self.store.set_ftp_endpoint(self.alice, 0, 21010, 22500, 22519)
        original = self.store.set_ftp_endpoint(self.alice, 0, *self.ports)
        self.env.write_text("FTP_PORT=22501\n", encoding="utf-8")
        with self.assertRaisesRegex(hosting.ConflictError, "private ports"):
            self.store.get_ftp_endpoint(self.alice, require_available=True)
        self.assertEqual(self.store.get_ftp_endpoint(self.alice), original)

    def test_requires_suspended_existing_customer_without_pending_work(self):
        for operation, args in ((self.store.get_ftp_endpoint, ()),
                                (self.store.set_ftp_endpoint, (0, *self.ports)),
                                (self.store.clear_ftp_endpoint, (0,))):
            with self.assertRaises(hosting.NotFoundError):
                operation("unknown", *args)
        self.store.set_customer_status(self.alice, "active", 1)
        with self.assertRaisesRegex(hosting.ConflictError, "suspended"):
            self.store.set_ftp_endpoint(self.alice, 0, *self.ports)
        with self.assertRaisesRegex(hosting.ConflictError, "suspended"):
            self.store.clear_ftp_endpoint(self.alice, 0)
        self.prepare_pending_activation()
        with self.assertRaisesRegex(hosting.ConflictError, "pending lifecycle work"):
            self.store.set_ftp_endpoint(self.bob, 0, *self.ports)
        with self.assertRaisesRegex(hosting.ConflictError, "pending lifecycle work"):
            self.store.clear_ftp_endpoint(self.bob, 0)

    def prepare_pending_activation(self):
        self.env.write_text("MEOWHOME_CUSTOMER_DOMAINS_ENABLED=1\n", encoding="utf-8")
        self.store.prepare_customer_storage(self.bob, MIN_SIZE, 4096, "storage-intent-bob", 1)
        self.store.reserve_customer_runtime(self.bob, "runtime-intent-bob", 1, uid_min=23000,
                                            uid_max=23002, unavailable_ids=set(), profile_id="isolated-v2")
        self.store.create_site(self.bob, ["bob.example"])
        return self.store.begin_managed_activation(self.bob, "activate-customer-bob", 1,
                                                   source_sha256="a" * 64, manifest_sha256="b" * 64)

    def test_schema_seven_requires_explicit_migration_and_preserves_rows(self):
        pending = self.prepare_pending_activation()
        customers = self.store.list_customers()
        principal = self.store.create_principal(self.alice, "alice")
        storage = self.store.get_customer_storage(self.bob)
        runtime = self.store.get_customer_runtime(self.bob)
        with sqlite3.connect(self.store.path) as con:
            con.execute("DROP TABLE customer_ftp_endpoints")
            con.execute("PRAGMA user_version=7")
        before = self.store.path.read_bytes()
        with self.assertRaises(hosting.SchemaError):
            self.store.get_ftp_endpoint(self.alice)
        with self.assertRaises(hosting.SchemaError):
            self.store.initialize()
        self.assertEqual(self.store.path.read_bytes(), before)
        self.assertEqual(self.store.migrate(), {"from_version": 7, "schema_version": 8, "migrated": True})
        self.assertEqual(self.store.list_customers(), customers)
        with sqlite3.connect(self.store.path) as con:
            con.row_factory = sqlite3.Row
            persisted = con.execute("SELECT * FROM principals WHERE id=?", (principal["id"],)).fetchone()
            self.assertEqual(dict(persisted), principal)
        self.assertEqual(self.store.get_customer_storage(self.bob), storage)
        self.assertEqual(self.store.get_customer_runtime(self.bob), runtime)
        self.assertEqual(self.store.get_managed_lifecycle_intent(self.bob), pending)
        self.assertEqual(self.store.get_ftp_endpoint(self.alice)["revision"], 0)
        self.assertEqual(self.store.get_ftp_endpoint(self.bob)["revision"], 0)
        self.assertEqual(self.store.migrate(), {"from_version": 8, "schema_version": 8, "migrated": False})

    def test_concurrent_collisions_and_stale_revisions(self):
        def concurrently(candidates):
            barrier = threading.Barrier(len(candidates))

            def write(candidate):
                store = hosting.HostingStore(self.store.path)
                barrier.wait(timeout=5)
                try:
                    return store.set_ftp_endpoint(*candidate)
                except hosting.ConflictError as exc:
                    return str(exc)

            with ThreadPoolExecutor(max_workers=len(candidates)) as pool:
                return list(pool.map(write, candidates))

        results = concurrently([(self.alice, 0, *self.ports), (self.bob, 0, 22519, 24000, 24009)])
        winner, = [result for result in results if isinstance(result, dict)]
        self.assertIn("FTP endpoint overlaps another customer assignment", results)
        cid = winner["customer_id"]
        results = concurrently([(cid, 1, 24443, 24500, 24519), (cid, 1, 25443, 25500, 25519)])
        updated, = [result for result in results if isinstance(result, dict)]
        self.assertIn("FTP endpoint revision conflict", results)
        self.assertEqual(self.store.get_ftp_endpoint(cid), updated)

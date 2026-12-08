import os
from pathlib import Path
import sqlite3
import tempfile
import unittest

from assets.tools import hosting
from assets.tools.hosting_storage import MIN_SIZE


@unittest.skipUnless(os.name == "posix", "HostingStore requires POSIX permissions")
class ManagedLifecycleTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="hosting-lifecycle-")
        self.addCleanup(temporary.cleanup)
        self.project = Path(temporary.name)
        (self.project / "apache/vhosts").mkdir(parents=True)
        (self.project / ".env").write_text("MEOWHOME_CUSTOMER_DOMAINS_ENABLED=1\n", encoding="utf-8")
        self.store = hosting.HostingStore(self.project / "state/hosting.sqlite")
        self.assertEqual(self.store.initialize()["schema_version"], 8)
        self.customer = self.make_customer("A")
        self.cid = self.customer["id"]
        self.site = self.store.create_site(self.cid, ["a.example"])
        self.activation = "activate-customer-a"
        self.suspension = "suspend-customer-a"

    def make_customer(self, name, profile="isolated-v2"):
        customer = self.store.create_customer(name)
        cid = customer["id"]
        self.store.prepare_customer_storage(cid, MIN_SIZE, 4096, "storage_" + cid, 1)
        self.store.reserve_customer_runtime(cid, "runtime_" + cid, 1, uid_min=23000,
                                            uid_max=23002, unavailable_ids=set(), profile_id=profile)
        return customer

    def begin_activation(self, store=None, **changes):
        values = dict(customer_id=self.cid, request_id=self.activation, expected_revision=1,
                      source_sha256="a" * 64, manifest_sha256="b" * 64, ftp_generation_sha256="c" * 64)
        values.update(changes)
        return (store or self.store).begin_managed_activation(**values)

    def test_activation_resumes_and_completes_with_exact_retry(self):
        intent = self.begin_activation()
        self.assertEqual((intent["state"], intent["reserved_revision"]), ("pending", 2))
        self.assertEqual(intent["customer"]["status"], "suspended")
        reopened = hosting.HostingStore(self.store.path)
        self.assertEqual(reopened.get_managed_lifecycle_intent(self.cid), intent)
        self.assertEqual(self.begin_activation(reopened), intent)
        candidate = reopened.get_managed_activation_candidate(self.cid, self.activation)
        self.assertEqual(candidate["customer"], intent["customer"])
        self.assertEqual(candidate["target_status"], "active")
        self.assertEqual(candidate["sites"], [self.site])
        self.assertEqual(candidate["identity"], reopened.get_customer_runtime(self.cid))
        self.assertEqual(candidate["storage"], reopened.get_customer_storage(self.cid))
        completed = reopened.complete_managed_activation(self.cid, self.activation)
        self.assertEqual((completed["state"], completed["customer"]["status"],
                          completed["customer"]["revision"]), ("completed", "active", 3))
        self.assertEqual(self.begin_activation(), completed)
        self.assertEqual(self.store.complete_managed_activation(self.cid, self.activation), completed)
        with self.assertRaises(hosting.ConflictError):
            self.store.get_managed_activation_candidate(self.cid, self.activation)

    def test_site_change_and_change_back_invalidate_candidate(self):
        self.begin_activation()
        changed = self.store.set_site_domains(self.site["id"], ["new.example"], self.site["revision"])
        self.store.set_site_domains(self.site["id"], self.site["hostnames"], changed["revision"])
        for operation in (self.store.get_managed_activation_candidate, self.store.complete_managed_activation):
            with self.assertRaisesRegex(hosting.ConflictError, "registry source changed"):
                operation(self.cid, self.activation)
        intent = self.store.get_managed_lifecycle_intent(self.cid)
        self.assertEqual((intent["state"], intent["customer"]["status"]), ("pending", "suspended"))

    def test_suspension_supersedes_pending_activation_and_fences_stale_completions(self):
        activation = self.begin_activation()
        suspended = self.store.begin_managed_suspension(self.cid, self.suspension, 2)
        self.assertEqual((suspended["state"], suspended["customer"]["status"]), ("pending", "suspended"))
        self.assertEqual(suspended["customer"]["revision"], 3)
        self.assertGreater(suspended["customer"]["session_generation"], activation["customer"]["session_generation"])
        reopened = hosting.HostingStore(self.store.path)
        self.assertEqual(reopened.begin_managed_suspension(self.cid, self.suspension, 2), suspended)
        self.assertEqual(reopened.get_managed_lifecycle_intent(self.cid, self.activation)["state"], "superseded")
        with self.assertRaises(hosting.ConflictError):
            reopened.complete_managed_activation(self.cid, self.activation)
        with self.assertRaises(hosting.ConflictError):
            self.begin_activation(request_id="new-customer-activation", expected_revision=3)
        completed = reopened.complete_managed_suspension(self.cid, self.suspension)
        self.assertEqual(completed["customer"], suspended["customer"])
        self.assertEqual(reopened.complete_managed_suspension(self.cid, self.suspension), completed)
        self.begin_activation(request_id="new-customer-activation", expected_revision=3)
        with self.assertRaises(hosting.ConflictError):
            reopened.complete_managed_suspension(self.cid, self.suspension)
        with self.assertRaises(hosting.ConflictError):
            reopened.begin_managed_suspension(self.cid, self.suspension, 2)

    def test_legacy_suspension_commits_revocation_and_stop_intent(self):
        self.begin_activation()
        active = self.store.complete_managed_activation(self.cid, self.activation)["customer"]
        principal = self.store.create_principal(self.cid, "alice")
        token = self.store.issue_session(principal["id"])["token"]
        with self.store.customer_operation(token, "site.read", self.site["id"]):
            pass
        suspended = self.store.set_customer_status(self.cid, "suspended", active["revision"])
        self.assertEqual(suspended["status"], "suspended")
        intent = self.store.get_managed_lifecycle_intent(self.cid)
        self.assertEqual((intent["action"], intent["state"], intent["customer"]), ("suspend", "pending", suspended))
        self.assertEqual(self.store.set_customer_status(self.cid, "suspended", active["revision"]), suspended)
        self.assertEqual(self.store.begin_managed_suspension(self.cid, None, active["revision"]), intent)
        with self.assertRaises(hosting.AccessDeniedError), self.store.customer_operation(token, "site.read", self.site["id"]):
            pass
        self.store.complete_managed_suspension(self.cid, intent["request_id"])
        with self.assertRaises(hosting.ConflictError):
            self.store.complete_managed_activation(self.cid, self.activation)
        with self.assertRaises(hosting.ConflictError):
            self.begin_activation()
        reactivation = self.begin_activation(request_id="reactivate-customer-a",
                                             expected_revision=suspended["revision"])
        self.store.complete_managed_activation(self.cid, reactivation["request_id"])
        with self.assertRaises(hosting.AccessDeniedError), self.store.customer_operation(token, "site.read", self.site["id"]):
            pass
        with self.assertRaises(hosting.ConflictError):
            self.store.begin_managed_suspension(self.cid, None, active["revision"])

    def test_request_scope_stale_revision_and_profile_guards(self):
        other = self.make_customer("B", "isolated-v1")
        with self.assertRaises(hosting.ConflictError):
            self.store.set_customer_status(self.cid, "active", 1)
        with self.assertRaisesRegex(hosting.ConflictError, "isolated-v2"):
            self.begin_activation(customer_id=other["id"])
        self.begin_activation()
        for changes in ({"customer_id": other["id"]}, {"source_sha256": "d" * 64},
                        {"manifest_sha256": "d" * 64}, {"ftp_generation_sha256": None},
                        {"request_id": "new-customer-activation"}, {"expected_revision": 2}):
            with self.subTest(changes=changes), self.assertRaises(hosting.ConflictError):
                self.begin_activation(**changes)
        with self.assertRaises(hosting.ConflictError):
            self.store.begin_managed_suspension(self.cid, self.activation, 2)
        with self.assertRaises(hosting.NotFoundError):
            self.store.complete_managed_activation(other["id"], self.activation)
        with self.assertRaises(ValueError):
            self.store.complete_managed_activation(self.cid, None)
        self.assertEqual(self.store.get_managed_lifecycle_intent(self.cid)["state"], "pending")

    def test_schema_6_upgrade_preserves_registry_and_requires_explicit_migration(self):
        identity = self.store.get_customer_runtime(self.cid)
        storage = self.store.get_customer_storage(self.cid)
        with sqlite3.connect(self.store.path) as con:
            con.execute("DROP TABLE customer_ftp_endpoints")
            con.execute("DROP TABLE customer_lifecycle")
            con.execute("PRAGMA user_version=6")
        with self.assertRaises(hosting.SchemaError):
            self.store.initialize()
        with self.assertRaises(hosting.SchemaError):
            self.store.list_customers()
        self.assertEqual(self.store.migrate(), {"from_version": 6, "schema_version": 8, "migrated": True})
        self.assertEqual(self.store.list_customers(), [self.customer])
        self.assertEqual(self.store.list_site_domains(), [self.site])
        self.assertEqual(self.store.get_customer_runtime(self.cid), identity)
        self.assertEqual(self.store.get_customer_storage(self.cid), storage)
        with self.assertRaises(hosting.NotFoundError):
            self.store.get_managed_lifecycle_intent(self.cid)
        self.assertEqual(self.begin_activation()["state"], "pending")

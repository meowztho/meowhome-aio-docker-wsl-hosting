import hashlib
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from assets.tools import hosting
from assets.tools.hosting_storage import MIN_SIZE


@unittest.skipUnless(os.name == "posix", "HostingStore requires POSIX permissions")
class FtpResourceTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.store = hosting.HostingStore(Path(temporary.name) / "state/hosting.sqlite")
        self.store.initialize()
        self.cid = self.store.create_customer("Example")["id"]
        self.request = "reserve-ftp-0001"

    def activate(self, store=None):
        return (store or self.store).begin_managed_activation(
            self.cid, "activate-ftp-0001", 1, "a" * 64, "b" * 64)

    def managed_runtime(self):
        self.store.prepare_customer_storage(self.cid, MIN_SIZE, 4096, "reserve-storage-0001", 1)
        self.store.reserve_customer_runtime(self.cid, "reserve-runtime-0001", 1, uid_min=23000,
                                            uid_max=23001, unavailable_ids=set(), profile_id="isolated-v2")

    def test_reservation_retry_survives_reopening_and_refuses_other_owner(self):
        resource = self.store.reserve_ftp_resource(self.cid, self.request)
        reopened = hosting.HostingStore(self.store.path)
        self.assertRegex(resource["id"], r"^[0-9a-f]{32}$")
        self.assertNotEqual(resource["id"], hashlib.sha256(self.request.encode()).hexdigest()[:32])
        self.assertEqual(resource, {"id": resource["id"], "customer_id": self.cid,
                                    "kind": "ftp", "revision": 1})
        self.assertEqual(reopened.reserve_ftp_resource(self.cid, self.request), resource)
        other = reopened.create_customer("Other")["id"]
        with self.assertRaisesRegex(hosting.ConflictError, "request conflict"):
            reopened.reserve_ftp_resource(other, self.request)
        self.assertEqual(reopened.get_resource(resource["id"]), resource)

    def test_invalid_requests_missing_customer_and_wrong_kind(self):
        for request in (None, "a" * 15, "a" * 129, "ä" * 16, "a" * 16 + "\n"):
            with self.subTest(request=request), self.assertRaises(ValueError):
                self.store.reserve_ftp_resource(self.cid, request)
        with self.assertRaises(hosting.NotFoundError):
            self.store.reserve_ftp_resource("f" * 32, self.request)
        colliding_id = hashlib.sha256(b"meowhome:hosting:ftp-resource:v1\x00" +
                                      self.request.encode("ascii")).hexdigest()[:32]
        with patch.object(self.store, "_id", return_value=colliding_id):
            other = self.store.reserve_resource(self.cid, "site")
        with self.assertRaisesRegex(hosting.ConflictError, "request conflict"):
            self.store.reserve_ftp_resource(self.cid, self.request)
        with self.assertRaisesRegex(hosting.ConflictError, "not an FTP"):
            with self.store.suspended_ftp_resource(other["id"]):
                self.fail("Wrong-kind grant")
        with self.assertRaises(hosting.NotFoundError):
            with self.store.suspended_ftp_resource("f" * 32):
                self.fail("Unknown resource grant")
        self.assertEqual(self.store.get_resource(colliding_id), other)

    def test_guard_supports_older_ids_and_releases_lock_on_error(self):
        resource = self.store.reserve_resource(self.cid, "ftp")
        with self.assertRaisesRegex(RuntimeError, "FTP write failed"):
            with self.store.suspended_ftp_resource(resource["id"]) as permitted:
                self.assertEqual(permitted, resource)
                raise RuntimeError("FTP write failed")
        active = self.store.set_customer_status(self.cid, "active", 1)
        self.assertEqual(active["status"], "active")
        with self.assertRaisesRegex(hosting.ConflictError, "suspended customer"):
            self.store.reserve_ftp_resource(self.cid, self.request)
        with self.assertRaisesRegex(hosting.ConflictError, "suspended customer"):
            with self.store.suspended_ftp_resource(resource["id"]):
                self.fail("Active customer grant")
        # The generic API preserves its existing behavior for active customers.
        self.assertEqual(self.store.reserve_resource(self.cid, "ftp")["kind"], "ftp")

    def test_guard_serializes_managed_activation_and_then_refuses_pending_intent(self):
        resource = self.store.reserve_ftp_resource(self.cid, self.request)
        self.managed_runtime()
        competitor = hosting.HostingStore(self.store.path)
        attempted, finished = threading.Event(), threading.Event()
        outcome = []
        connect = competitor._connect

        def traced_connect(**kwargs):
            con = connect(**kwargs)
            con.set_trace_callback(lambda sql: attempted.set() if sql == "BEGIN IMMEDIATE" else None)
            return con

        def activation():
            try:
                outcome.append(self.activate(competitor))
            except Exception as exc:
                outcome.append(exc)
            finally:
                finished.set()

        with patch.object(competitor, "_connect", side_effect=traced_connect):
            with self.store.suspended_ftp_resource(resource["id"]) as permitted:
                self.assertEqual(permitted, resource)
                thread = threading.Thread(target=activation, daemon=True)
                thread.start()
                self.assertTrue(attempted.wait(2), outcome)
                self.assertFalse(finished.wait(0.1), outcome)
            thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertEqual(len(outcome), 1)
        self.assertIsInstance(outcome[0], dict, outcome)
        self.assertEqual(outcome[0]["state"], "pending")
        with self.assertRaisesRegex(hosting.ConflictError, "pending lifecycle"):
            self.store.reserve_ftp_resource(self.cid, self.request)
        with self.assertRaisesRegex(hosting.ConflictError, "pending lifecycle"):
            with self.store.suspended_ftp_resource(resource["id"]):
                self.fail("Pending lifecycle grant")


if __name__ == "__main__":
    unittest.main()

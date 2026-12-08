from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import tempfile
from threading import Barrier
import unittest

from assets.tools.hosting import ConflictError, HostingStore, StoreError
from assets.tools.hosting_storage import MIN_SIZE


@unittest.skipUnless(os.name == "posix", "HostingStore requires POSIX permissions")
class HostingAdmissionTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="hosting-admission-")
        self.addCleanup(directory.cleanup)
        self.project = Path(directory.name)
        (self.project / "apache/vhosts").mkdir(parents=True)
        self.env = self.project / ".env"
        self.store = HostingStore(self.project / "state/hosting.sqlite")
        self.store.initialize()
        self.customers = [self.store.create_customer(name)["id"] for name in ("A", "B")]

    def set_caps(self, *, storage="", slots=""):
        self.env.write_text(
            f"MEOWHOME_CUSTOMER_STORAGE_BUDGET_MIB={storage}\nMEOWHOME_CUSTOMER_RUNTIME_SLOTS={slots}\n",
            encoding="utf-8",
        )

    def reserve(self, cid, store=None):
        return (store or self.store).prepare_customer_storage(cid, MIN_SIZE, 4096, "storage_" + cid, 1)

    def prepare_identities(self):
        for cid in self.customers:
            self.reserve(cid)
            self.store.reserve_customer_runtime(cid, "runtime_" + cid, 1, uid_min=23000,
                                                uid_max=23002, unavailable_ids=set(),
                                                profile_id="isolated-v2")

    def activate(self, cid, store=None):
        return (store or self.store).begin_managed_activation(cid, "activate_" + cid, 1, "a" * 64, "b" * 64)

    def compete(self, operation, error):
        barrier = Barrier(len(self.customers))

        def attempt(cid):
            store = HostingStore(self.store.path)
            barrier.wait(timeout=5)
            try:
                operation(cid, store)
            except ConflictError as exc:
                self.assertIn(error, str(exc))
                return False
            return True

        with ThreadPoolExecutor(max_workers=len(self.customers)) as executor:
            self.assertCountEqual(list(executor.map(attempt, self.customers)), [True, False])

    def test_concurrent_storage_reservations_obey_aggregate_cap(self):
        self.set_caps(storage=64)
        self.compete(self.reserve, "storage reservation budget")
        self.assertEqual(self.store.get_capacity(), {
            "storage_budget_mib": 64, "reserved_storage_mib": 64,
            "runtime_slots": None, "occupied_runtime_slots": 0,
        })

    def test_concurrent_activation_reservations_obey_slot_cap(self):
        self.set_caps(slots=1)
        self.prepare_identities()
        self.compete(self.activate, "runtime slots")
        self.assertEqual(self.store.get_capacity()["occupied_runtime_slots"], 1)

    def test_pending_shutdown_holds_slot_and_retries_survive_policy_changes(self):
        a, b = self.customers
        self.prepare_identities()
        self.set_caps(storage=1, slots=1)
        self.assertEqual(self.reserve(a)["size_bytes"], MIN_SIZE)
        intent = self.activate(a)
        self.set_caps(storage="bad", slots="bad")
        self.assertEqual(self.reserve(a)["size_bytes"], MIN_SIZE)
        self.assertEqual(self.activate(a), intent)
        completed = self.store.complete_managed_activation(a, intent["request_id"])
        self.assertEqual(self.activate(a), completed)
        stop = self.store.begin_managed_suspension(a, None, completed["customer"]["revision"])
        self.set_caps(slots=1)
        self.assertEqual(self.store.get_capacity()["occupied_runtime_slots"], 1)
        with self.assertRaisesRegex(ConflictError, "runtime slots"):
            self.activate(b)
        self.set_caps(slots="bad")
        self.store.complete_managed_suspension(a, stop["request_id"])
        self.set_caps(slots=1)
        self.assertEqual(self.store.get_capacity()["occupied_runtime_slots"], 0)
        self.assertEqual(self.activate(b)["state"], "pending")

    def test_malformed_admission_setting_refuses_new_reservation(self):
        key = "MEOWHOME_CUSTOMER_STORAGE_BUDGET_MIB"
        for declaration in (f"{key}=0", f"{key}=+64", f"{key}=64.0", f"{key}=9999999999999999999",
                            key, f"export {key}=64", f"{key}=64\n{key}=128"):
            with self.subTest(declaration=declaration), self.assertRaisesRegex(StoreError, key):
                self.env.write_text(declaration + "\n", encoding="utf-8")
                self.reserve(self.customers[0])
        self.set_caps()
        self.assertEqual(self.reserve(self.customers[0])["size_bytes"], MIN_SIZE)

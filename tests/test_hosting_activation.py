from contextlib import ExitStack
from pathlib import Path
import os
import shutil
import tempfile
import unittest
from unittest.mock import patch

from assets.tools import hosting, hosting_activation as activation
from assets.tools.hosting_runtime import render_runtime, runtime_project_name
from assets.tools.hosting_runtime_files import publish_runtime
from assets.tools.hosting_storage import MIN_SIZE, StorageSpec
from tests.test_hosting_storage import make_image


@unittest.skipUnless(os.name == "posix" and os.geteuid() == 0, "full profile: activation files require POSIX root")
class WebActivationPlanTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.project = Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        (self.project / "apache/vhosts").mkdir(parents=True)
        self.images = {role: "sha256:" + str(i) * 64 for i, role in enumerate(("web", "php", "db"))}
        self.env = self.project / ".env"
        self.settings = {
            "MEOWHOME_HOSTING_MODE": "multi", "MEOWHOME_ENGINE_ID": "test-engine-id",
            "MEOWHOME_HOST_PROJECT_DIR": str(self.project), "MEOWHOME_CUSTOMER_DOMAINS_ENABLED": "1",
            "PUID": "1000", "PGID": "1001", "MEOWHOME_CUSTOMER_FTP_IMAGE": "sha256:" + "f" * 64,
            **{"MEOWHOME_CUSTOMER_" + role.upper() + "_IMAGE": image for role, image in self.images.items()},
        }
        self.write_env()
        self.store = hosting.HostingStore(self.project / "state/hosting.sqlite")
        self.store.initialize()
        self.customer = self.store.create_customer("Customer A")
        self.cid = self.customer["id"]
        self.site = self.store.create_site(self.cid, ["a.example"])
        self.storage = self.store.prepare_customer_storage(self.cid, MIN_SIZE, 4096, "storage_" + self.cid, 1)
        self.identity = self.store.reserve_customer_runtime(self.cid, "runtime_" + self.cid, 1,
            uid_min=23000, uid_max=23001, unavailable_ids=set(), profile_id="isolated-v2")
        self.bundle = render_runtime(self.customer, self.identity, self.storage, [self.site],
                                     self.images, str(self.project))
        with activation.provision._preparation_lock(self.project / ".hosting-storage"):
            pass
        self.storage_root = self.project / ".hosting-storage"
        self.storage_lock = self.storage_root / ".hosting-storage.lock"
        self.storage_lock.touch(mode=0o600)
        self.spec = StorageSpec(self.storage["storage_id"], self.storage["filesystem_uuid"],
                                self.storage["size_bytes"], self.storage["inode_limit"])
        self.image = make_image(self.storage_root, self.spec)
        self.engine = stack.enter_context(patch.object(activation.provision, "assert_engine",
            return_value={"id": self.settings["MEOWHOME_ENGINE_ID"], "pinned": True}))
        self.ids = stack.enter_context(patch.object(activation.lifecycle, "_container_ids", return_value=[]))
        self.network = stack.enter_context(patch.object(activation, "require_idle_web_network", return_value=None))
        self.binding = stack.enter_context(patch.object(activation.provision, "observe_storage_binding",
            return_value={"volume": "meowhome-" + self.spec.resource_id, "device": "/dev/loop9",
                          "helper_image": "sha256:" + "f" * 64}))
        self.idle = stack.enter_context(patch.object(activation.provision, "_require_idle_runtime"))
        self.unavailable = stack.enter_context(patch.object(activation.provision, "collect_unavailable_ids",
                                                          return_value=set()))

    def write_env(self, suffix=""):
        self.env.write_text("".join(f"{key}={value}\n" for key, value in self.settings.items()) + suffix,
                            encoding="utf-8")

    def publish(self):
        publish_runtime(self.project, self.cid, self.identity["uid"], self.identity["gid"], self.bundle)

    def plan(self, **kwargs):
        return activation.plan_web_activation(self.project, self.store, self.cid, 1, **kwargs)

    def reserve(self, plan, **kwargs):
        return self.store.begin_managed_activation(self.cid, "activate-test-" + self.cid, 1,
            plan["source_sha256"], plan["manifest_sha256"], **kwargs)

    def test_plan_matches_real_pending_intent_without_changing_policy(self):
        self.publish()
        plan = self.plan()
        self.assertEqual(plan.keys(), {"customer_id", "expected_revision", "compose_project",
                                       "source_sha256", "manifest_sha256"})
        self.assertEqual(plan["compose_project"], runtime_project_name(self.cid, str(self.project)))
        self.assertEqual(self.store.list_customers(), [self.customer])
        with self.assertRaises(hosting.NotFoundError):
            self.store.get_managed_lifecycle_intent(self.cid)
        intent = self.reserve(plan)
        self.assertEqual(self.plan(request_id=intent["request_id"]), plan)
        self.assertEqual(self.store.get_managed_lifecycle_intent(self.cid), intent)
        self.assertEqual(intent["customer"]["status"], "suspended")
        self.assertEqual(self.idle.call_args.args[1].resource_id, self.storage["storage_id"])

    def test_invalid_or_ambiguous_ftp_setting_refuses_before_docker(self):
        for suffix in ("MEOWHOME_CUSTOMER_FTP_ENABLED=yes\n", "export MEOWHOME_CUSTOMER_FTP_ENABLED=1\n",
                       "MEOWHOME_CUSTOMER_FTP_ENABLED=0\nMEOWHOME_CUSTOMER_FTP_ENABLED=1\n"):
            with self.subTest(suffix=suffix):
                self.write_env(suffix)
                with self.assertRaises(ValueError):
                    self.plan()
        self.engine.assert_not_called()

    def test_web_plan_uses_the_same_ids_as_suspended_account_preparation(self):
        source = self.env.read_text().replace("PUID=1000", "PUID='1000' # operator")
        self.env.write_text(source + '\nNOTES="worker settings\nPUID=12345\n"\n')
        self.assertEqual(activation._config(self.project)[1]["PUID"], "1000")
        self.publish()
        self.assertEqual(self.plan()["customer_id"], self.cid)

    def test_rejects_ftp_bundle_and_ftp_intent(self):
        self.write_env("MEOWHOME_CUSTOMER_FTP_ENABLED=1\n")
        self.publish()
        with patch.object(activation, "read_runtime_snapshot", return_value={"manifest": {"version": 2}}):
            with self.assertRaisesRegex(ValueError, "web-only runtime bundle"):
                self.plan()
        plan = self.plan()
        intent = self.reserve(plan, ftp_generation_sha256="f" * 64)
        with self.assertRaisesRegex(hosting.ConflictError, "differs from the web activation request"):
            self.plan(request_id=intent["request_id"])

    def test_exact_render_comparison_refuses_new_port_even_in_valid_manifest(self):
        self.bundle["compose"]["services"][f"c{self.cid}_web"]["ports"] = ["8080:8080"]
        self.publish()
        with self.assertRaisesRegex(hosting.ConflictError, "differs from current web definitions"):
            self.plan()
        self.ids.assert_not_called()

    def test_stale_render_and_pending_replacement_refuse_before_inventory(self):
        self.publish()
        with patch.object(activation, "replacement_pending", return_value=True):
            with self.assertRaisesRegex(hosting.ConflictError, "pending bundle replacement"):
                self.plan()
        self.store.set_site_domains(self.site["id"], ["new.example"], self.site["revision"])
        with self.assertRaisesRegex(hosting.ConflictError, "differs from current web definitions"):
            self.plan()
        self.ids.assert_not_called()

    def test_pending_intent_revalidates_bound_settings_and_registry(self):
        self.publish()
        intent = self.reserve(self.plan())
        self.write_env("MEOWHOME_CUSTOMER_UID_MIN=23001\n")
        with self.assertRaisesRegex(hosting.ConflictError, "sources changed"):
            self.plan(request_id=intent["request_id"])
        self.write_env()
        self.store.set_site_domains(self.site["id"], ["new.example"], self.site["revision"])
        with self.assertRaisesRegex(hosting.ConflictError, "registry source changed"):
            self.plan(request_id=intent["request_id"])
        self.assertEqual(self.store.get_managed_lifecycle_intent(self.cid), intent)

    def test_nonempty_compose_scope_refuses_even_without_mount_matches(self):
        self.publish()
        self.ids.return_value = ["a" * 64]
        with self.assertRaisesRegex(ValueError, "already contains containers"):
            self.plan()
        self.idle.assert_not_called()

    def test_new_plan_refuses_during_pending_suspension(self):
        self.publish()
        intent = self.store.begin_managed_suspension(self.cid, "suspend-test-" + self.cid, 1)
        with self.assertRaisesRegex(hosting.ConflictError, "pending lifecycle work"):
            activation.plan_web_activation(self.project, self.store, self.cid, intent["reserved_revision"])
        self.ids.assert_not_called()

    def test_rechecks_sources_after_idle_inventory(self):
        self.publish()
        self.idle.side_effect = lambda *args, **kwargs: self.write_env("MEOWHOME_CUSTOMER_UID_MIN=23001\n")
        with self.assertRaisesRegex(hosting.ConflictError, "inputs changed"):
            self.plan()

    def test_reserved_account_collision_refuses_without_changing_policy_or_scope(self):
        self.publish()
        plan = self.plan()
        self.unavailable.return_value = {self.identity["uid"]}
        with self.assertRaisesRegex(ValueError, "Reserved customer identity now conflicts"):
            self.plan()
        self.unavailable.assert_called_with(self.project,
            {**self.images, "ftp": self.settings["MEOWHOME_CUSTOMER_FTP_IMAGE"]},
            1000, 1001, host_project=str(self.project))
        self.assertEqual(self.store.list_customers(), [self.customer])
        with self.assertRaises(hosting.NotFoundError):
            self.store.get_managed_lifecycle_intent(self.cid)
        self.unavailable.return_value = set()
        self.assertEqual(self.plan(), plan)

    def test_storage_requires_existing_lock_and_matching_filesystem_uuid(self):
        self.publish()
        self.storage_lock.unlink()
        with self.assertRaisesRegex(ValueError, "storage image geometry could not be verified"):
            self.plan()
        self.assertFalse(self.storage_lock.exists())
        self.storage_lock.touch(mode=0o600)
        make_image(self.storage_root, self.spec, fs_uuid="bbbbbbbb-cccc-dddd-eeee-ffffffffffff")
        with self.assertRaisesRegex(ValueError, "storage image geometry could not be verified"):
            self.plan()
        self.image.unlink()
        with self.assertRaisesRegex(ValueError, "storage image geometry could not be verified"):
            self.plan()
        self.assertFalse(self.image.exists())
        self.ids.assert_not_called()

    def test_verified_storage_geometry_is_rechecked_and_bound_to_intent(self):
        self.publish()
        self.idle.side_effect = lambda *args, **kwargs: make_image(self.storage_root, self.spec, inodes=100)
        with self.assertRaisesRegex(hosting.ConflictError, "inputs changed"):
            self.plan()
        self.idle.side_effect = None
        intent = self.reserve(self.plan())
        make_image(self.storage_root, self.spec, inodes=200)
        with self.assertRaisesRegex(hosting.ConflictError, "sources changed"):
            self.plan(request_id=intent["request_id"])

    def test_existing_volume_and_loop_must_remain_stable(self):
        self.publish()
        first = self.binding.return_value
        second = {**first, "device": "/dev/loop12"}
        self.binding.side_effect = [first, second]
        with self.assertRaisesRegex(hosting.ConflictError, "inputs changed"):
            self.plan()
        self.binding.side_effect = None
        intent = self.reserve(self.plan())
        self.binding.return_value = second
        with self.assertRaisesRegex(hosting.ConflictError, "sources changed"):
            self.plan(request_id=intent["request_id"])

    def test_pending_intent_rejects_an_identical_image_replacement(self):
        self.publish()
        intent = self.reserve(self.plan())
        old_inode = self.image.stat().st_ino
        replacement = self.storage_root / ".replacement-image"
        shutil.copyfile(self.image, replacement)
        replacement.chmod(0o600)
        replacement.replace(self.image)
        self.assertNotEqual(self.image.stat().st_ino, old_inode)
        with self.assertRaisesRegex(hosting.ConflictError, "sources changed"):
            self.plan(request_id=intent["request_id"])

    def test_network_must_remain_idle_and_its_identity_is_bound_to_intent(self):
        self.publish()
        self.network.side_effect = [None, "a" * 64]
        with self.assertRaisesRegex(hosting.ConflictError, "inputs changed"):
            self.plan()
        self.network.side_effect = None
        intent = self.reserve(self.plan())
        self.network.return_value = "a" * 64
        with self.assertRaisesRegex(hosting.ConflictError, "sources changed"):
            self.plan(request_id=intent["request_id"])


if __name__ == "__main__":
    unittest.main()

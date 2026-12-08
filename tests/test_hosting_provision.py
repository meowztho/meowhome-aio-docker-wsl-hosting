import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

from assets.tools import hosting_provision as provision
from assets.tools.hosting_storage import MIN_SIZE, StorageSpec


@unittest.skipUnless(os.name == "posix" and os.geteuid() == 0, "full profile: requires disposable POSIX root metadata")
class ProvisionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.project = Path(temporary.name)
        self.cid = "a" * 32
        self.spec = StorageSpec("b" * 32, "12345678-1234-5678-1234-567812345678", MIN_SIZE, 4096)
        self.customer = {"id": self.cid, "status": "suspended"}
        self.identity = {"uid": 23000, "gid": 23000, "profile_id": "isolated-v1"}
        self.values = {"MEOWHOME_HOST_PROJECT_DIR": str(self.project), "PUID": "1000", "PGID": "1000"}
        self.store = Mock()
        self.store.get_managed_lifecycle_intent.side_effect = provision.NotFoundError("No lifecycle intent")
        self.store.list_customers.return_value = [self.customer]
        self.store.list_site_domains.return_value = []
        self.store.get_customer_storage.return_value = dict(storage_id=self.spec.resource_id,
            filesystem_uuid=self.spec.filesystem_uuid, size_bytes=self.spec.size_bytes, inode_limit=self.spec.inode_limit)
        self.store.reserve_customer_runtime.return_value = self.identity
        self.store.get_customer_runtime.return_value = self.identity
        self.mocks = {}
        for name in ("engine_policy", "assert_engine", "collect_unavailable_ids", "render_runtime", "publish_runtime",
                     "_helper", "_volume", "_require_idle_runtime"):
            patcher = patch.object(provision, name)
            self.mocks[name] = patcher.start()
            self.addCleanup(patcher.stop)
        for name in ("read_env", "prepare_storage_image", "require_compose"):
            patcher = patch.object(provision.core, name)
            self.mocks[name] = patcher.start()
            self.addCleanup(patcher.stop)
        self.mocks["engine_policy"].return_value = {"mode": "multi"}
        self.mocks["read_env"].return_value = self.values
        self.mocks["collect_unavailable_ids"].return_value = set()
        self.mocks["require_compose"].return_value = ["docker", "compose"]
        self.mocks["publish_runtime"].return_value = self.project / "configuration"
        self.mocks["_volume"].return_value = "meowhome-" + self.spec.resource_id
        self.mocks["_helper"].side_effect = ["/dev/loop7", dict(ready=True, resource_id=self.spec.resource_id,
            uid=23000, gid=23000, profile_id="isolated-v1")]

    def prepare(self):
        return provision.prepare_runtime(self.project, self.store, self.cid, "intent", 3)

    def test_success_stays_suspended_and_uses_fixed_helpers(self):
        result = self.prepare()
        self.assertEqual((result["customer_status"], result["services_started"], result["prepared"]), ("suspended", False, True))
        self.assertEqual(self.customer["status"], "suspended")
        self.assertEqual([c.args[3] for c in self.mocks["_helper"].call_args_list], ["attach", "layout"])
        self.assertEqual(self.mocks["_helper"].call_args.kwargs, {"identity": self.identity, "volume": "meowhome-" + self.spec.resource_id})
        self.assertEqual([c[0] for c in self.store.method_calls], ["list_customers", "get_managed_lifecycle_intent", "get_customer_storage", "get_customer_runtime", "reserve_customer_runtime", "list_site_domains", "list_customers", "list_site_domains"])
        self.assertEqual(self.store.reserve_customer_runtime.call_args.kwargs["profile_id"], "isolated-v1")

    def test_pending_lifecycle_blocks_preparation_before_reservation_or_helpers(self):
        self.store.get_managed_lifecycle_intent.side_effect = None
        self.store.get_managed_lifecycle_intent.return_value = {"state": "pending"}
        with self.assertRaisesRegex(ValueError, "pending lifecycle"):
            self.prepare()
        self.store.reserve_customer_runtime.assert_not_called()
        self.mocks["_helper"].assert_not_called()
        self.mocks["publish_runtime"].assert_not_called()

    def test_wrong_engine_before_mutation(self):
        self.mocks["assert_engine"].side_effect = ValueError("wrong engine")
        with self.assertRaisesRegex(ValueError, "wrong engine"):
            self.prepare()
        self.assertEqual(self.store.method_calls, [])
        self.mocks["publish_runtime"].assert_not_called()
        self.assertFalse((self.project / ".hosting-storage").exists())

    def test_nonroot_and_single_refused(self):
        with patch.object(provision.os, "geteuid", return_value=1000), self.assertRaisesRegex(ValueError, "root"):
            self.prepare()
        self.mocks["engine_policy"].return_value = {"mode": "single"}
        with self.assertRaisesRegex(ValueError, "multi"):
            self.prepare()
        self.assertEqual(self.store.method_calls, [])

    def test_bad_configuration_before_reservation(self):
        for update in ({"MEOWHOME_HOST_PROJECT_DIR": "/wrong"}, {"PUID": "true"},
                       {"MEOWHOME_CUSTOMER_UID_MIN": "9999"}, {"MEOWHOME_CUSTOMER_UID_MAX": "60001"},
                       {"MEOWHOME_CUSTOMER_UID_MIN": "30000", "MEOWHOME_CUSTOMER_UID_MAX": "20000"}):
            with self.subTest(update=update):
                self.mocks["read_env"].return_value = dict(self.values, **update)
                with self.assertRaises(ValueError):
                    self.prepare()
        self.mocks["read_env"].return_value = self.values
        self.mocks["read_env"].side_effect = ValueError("PUID must be declared once using a direct assignment")
        with self.assertRaisesRegex(ValueError, "declared once"):
            self.prepare()
        self.assertIn("PUID", self.mocks["read_env"].call_args.kwargs["strict_keys"])
        self.store.reserve_customer_runtime.assert_not_called()

    def test_active_and_collision_retry_refused_without_publication(self):
        self.store.list_customers.return_value = [dict(self.customer, status="active")]
        with self.assertRaisesRegex(ValueError, "suspended"):
            self.prepare()
        self.store.reserve_customer_runtime.assert_not_called()
        self.store.list_customers.return_value = [self.customer]
        self.mocks["collect_unavailable_ids"].return_value = {23000}
        for _ in range(2):
            with self.assertRaisesRegex(ValueError, "reassignment refused"):
                self.prepare()
        self.mocks["publish_runtime"].assert_not_called()
        self.mocks["prepare_storage_image"].assert_not_called()

    def test_changed_source_before_final_refused(self):
        self.store.list_customers.side_effect = [[self.customer], [dict(self.customer, status="active")]]
        with self.assertRaisesRegex(ValueError, "changed during preparation"):
            self.prepare()

    def test_changed_sites_before_final_refused(self):
        self.store.list_site_domains.side_effect = [[], [{"customer_id": self.cid, "id": "new"}]]
        with self.assertRaisesRegex(ValueError, "changed during preparation"):
            self.prepare()

    def test_second_collision_preflight_refuses_layout_after_storage_preparation(self):
        self.mocks["collect_unavailable_ids"].side_effect = [set(), {23000}]
        with self.assertRaisesRegex(ValueError, "layout initialization refused"):
            self.prepare()
        self.mocks["prepare_storage_image"].assert_called_once_with(self.project, self.store, self.cid)
        self.mocks["_helper"].assert_not_called()
        self.mocks["_volume"].assert_not_called()

    def test_unverified_layout_result_refused(self):
        self.mocks["_helper"].side_effect = ["/dev/loop7", {"ready": True}]
        with self.assertRaisesRegex(ValueError, "layout response"):
            self.prepare()

    def recover(self):
        storage = self.project / ".hosting-storage"
        storage.mkdir(mode=0o700, exist_ok=True)
        lock = storage / ".runtime-prepare.lock"
        lock.touch(mode=0o600)
        self.store.get_customer_runtime.return_value = self.identity
        return provision.recover_runtime(self.project, self.store, self.cid)

    def test_recovery_uses_existing_identity_bundle_and_image_only(self):
        with patch.object(provision, "StorageAdapter") as adapter:
            result = self.recover()
        self.assertTrue(result["recovered"])
        self.assertFalse(result["services_started"])
        self.store.reserve_customer_runtime.assert_not_called()
        self.store.get_customer_runtime.assert_called_once_with(self.cid)
        self.mocks["prepare_storage_image"].assert_not_called()
        adapter.assert_called_once_with(self.project / ".hosting-storage")
        self.assertEqual(adapter.return_value.method_calls, [unittest.mock.call.inspect(self.spec)])
        self.assertEqual(self.mocks["publish_runtime"].call_args.kwargs, {"require_existing": True})
        self.assertEqual(self.mocks["_volume"].call_args.kwargs, {"recover": True})
        self.assertEqual([c.args[3] for c in self.mocks["_helper"].call_args_list], ["attach", "verify-layout"])

    def test_recovery_refuses_missing_existing_bundle_or_image_before_attach(self):
        for owner in ("bundle", "image"):
            with self.subTest(owner=owner), patch.object(provision, "StorageAdapter") as adapter:
                self.mocks["publish_runtime"].side_effect = ValueError("missing bundle") if owner == "bundle" else None
                adapter.return_value.inspect.side_effect = ValueError("missing image")
                with self.assertRaisesRegex(ValueError, "missing"):
                    self.recover()
                self.mocks["_helper"].assert_not_called()
                self.mocks["prepare_storage_image"].assert_not_called()
                self.store.reserve_customer_runtime.assert_not_called()

    def test_web_recovery_refuses_new_references_before_volume_rebind(self):
        self.mocks["_require_idle_runtime"].side_effect = [None, None, ValueError("referenced")]
        with patch.object(provision, "StorageAdapter"), self.assertRaisesRegex(ValueError, "referenced"):
            self.recover()
        self.assertEqual([call.args[3] for call in self.mocks["_helper"].call_args_list], ["attach"])
        self.mocks["_volume"].assert_not_called()

    def test_recovery_requires_preexisting_lock_and_refuses_identity_collision(self):
        with self.assertRaises(FileNotFoundError):
            provision.recover_runtime(self.project, self.store, self.cid)
        self.assertFalse((self.project / ".hosting-storage").exists())
        self.mocks["collect_unavailable_ids"].return_value = {23000}
        with self.assertRaisesRegex(ValueError, "reassignment refused"):
            self.recover()
        self.mocks["publish_runtime"].assert_not_called()
        self.mocks["_helper"].assert_not_called()

    def test_recovery_refuses_nonroot_and_wrong_engine_before_existing_state_changes(self):
        with patch.object(provision.os, "geteuid", return_value=1000), self.assertRaisesRegex(ValueError, "root"):
            provision.recover_runtime(self.project, self.store, self.cid)
        self.mocks["assert_engine"].side_effect = ValueError("wrong engine")
        with self.assertRaisesRegex(ValueError, "wrong engine"):
            provision.recover_runtime(self.project, self.store, self.cid)
        self.assertEqual(self.store.method_calls, [])
        self.assertFalse((self.project / ".hosting-storage").exists())

    def v2_sites(self, *, response_ids=None):
        self.identity["profile_id"] = "isolated-v2"
        ids = ["c" * 32, "d" * 32]
        self.store.list_site_domains.return_value = [
            {"customer_id": self.cid, "id": sid} for sid in reversed(ids)]
        layout = dict(ready=True, resource_id=self.spec.resource_id,
                      uid=23000, gid=23000, profile_id="isolated-v2")
        self.mocks["_helper"].side_effect = ["/dev/loop7", layout,
            dict(layout, site_ids=ids if response_ids is None else response_ids)]
        return ids

    def test_new_identity_selects_v2_and_initializes_exact_sites(self):
        ids = self.v2_sites()
        self.store.get_customer_runtime.side_effect = provision.NotFoundError("unallocated")
        result = self.prepare()
        self.assertFalse(result["services_started"])
        self.assertEqual(self.store.reserve_customer_runtime.call_args.kwargs["profile_id"], "isolated-v2")
        self.assertEqual([c.args[3] for c in self.mocks["_helper"].call_args_list], ["attach", "layout", "sites"])
        self.assertEqual(self.mocks["_helper"].call_args.kwargs["site_ids"], ids)

    def test_v2_recovery_verifies_sites_without_identity_allocation(self):
        ids = self.v2_sites()
        with patch.object(provision, "StorageAdapter"):
            result = self.recover()
        self.assertTrue(result["recovered"])
        self.store.reserve_customer_runtime.assert_not_called()
        self.mocks["prepare_storage_image"].assert_not_called()
        self.assertEqual([c.args[3] for c in self.mocks["_helper"].call_args_list], ["attach", "verify-layout", "verify-sites"])
        self.assertEqual(self.mocks["_helper"].call_args.kwargs["site_ids"], ids)
        self.assertTrue(self.mocks["publish_runtime"].call_args.kwargs["require_existing"])

    def test_site_response_must_match_all_expected_ids(self):
        for ids in ([], ["c" * 32], ["c" * 32, "e" * 32], ["c" * 32, "d" * 32, "e" * 32]):
            with self.subTest(ids=ids):
                self.v2_sites(response_ids=ids)
                with self.assertRaisesRegex(ValueError, "site layout response"):
                    self.prepare()

    def test_v1_retry_retains_profile_and_skips_site_initialization(self):
        self.store.list_site_domains.return_value = [{"customer_id": self.cid, "id": "c" * 32}]
        self.prepare()
        self.assertEqual(self.store.reserve_customer_runtime.call_args.kwargs["profile_id"], "isolated-v1")
        self.assertEqual([c.args[3] for c in self.mocks["_helper"].call_args_list], ["attach", "layout"])


class ProvisionCommandTests(unittest.TestCase):
    def setUp(self):
        self.project = Path("/srv/meowhome")
        self.spec = StorageSpec("b" * 32, "12345678-1234-5678-1234-567812345678", MIN_SIZE, 4096)

    def test_binding_observer_uses_only_readonly_storage_and_readonly_loop_access(self):
        image = "sha256:" + "d" * 64
        row = dict(id=image, entrypoint=["python", "/app/helper.py"], project="fixture", service="storage")
        file_id = {"device": 7, "inode": 123}
        with patch.object(provision.core, "compose_command", return_value=["docker", "compose"]), patch.object(
                provision, "runtime_compose_environment", return_value={}), patch.object(
                provision, "_run", side_effect=["fixture-storage", json.dumps(row),
                    '{"ok":true,"result":"/dev/loop9"}']) as run, patch.object(
                provision, "verify_existing_customer_volume", return_value="owned") as verify:
            self.assertEqual(provision.observe_storage_binding(self.project, self.spec, file_id, str(self.project)),
                             {"volume": "owned", "device": "/dev/loop9", "helper_image": image})
            call = run.call_args
            command = call.args[1]
            self.assertEqual(json.loads(call.kwargs["input"])["file_identity"], file_id)
            self.assertEqual([command[i + 1] for i, arg in enumerate(command) if arg == "--cap-add"], ["MKNOD"])
            self.assertEqual(command[command.index("--device-cgroup-rule") + 1], "b 7:* rm")
            self.assertNotIn("--device", command)
            self.assertNotIn("--privileged", command)
            mounts = [command[i + 1] for i, arg in enumerate(command) if arg == "--mount"]
            self.assertEqual(len(mounts), 1)
            self.assertIn("target=/storage,readonly,", mounts[0])
            self.assertIn(image, command)
            verify.assert_called_once_with(self.project, self.spec, "/dev/loop9", host_project=str(self.project))

    def test_binding_observer_rejects_unverified_helper_before_execution(self):
        row = dict(id="sha256:" + "d" * 64, entrypoint=["python", "/app/helper.py"],
                   project="another-project", service="storage")
        with patch.object(provision.core, "compose_command", return_value=["docker", "compose"]), patch.object(
                provision, "runtime_compose_environment", return_value={}), patch.object(provision, "_run",
                side_effect=["fixture-storage", json.dumps(row)]) as run:
            with self.assertRaisesRegex(ValueError, "image identity differs"):
                provision.observe_storage_binding(self.project, self.spec, {}, str(self.project))
            self.assertFalse(any("run" in call.args[1] for call in run.call_args_list))

    def test_existing_volume_conflicts_never_remove_or_overwrite(self):
        name = "meowhome-" + self.spec.resource_id
        expected = dict(Name=name, Driver="local", Scope="local", Options={"type": "ext4", "device": "/dev/loop7", "o": "nosuid,nodev,noexec"},
            Labels={"io.meowhome.storage": self.spec.resource_id, "io.meowhome.project": hashlib.sha256(str(self.project).encode()).hexdigest()})
        for field, value in (("Name", "other"), ("Driver", "other"), ("Labels", {}), ("Options", dict(expected["Options"], device="/dev/loop8"))):
            with self.subTest(field=field), patch.object(provision, "_run", side_effect=[name + "\n", json.dumps([dict(expected, **{field: value})])]) as run:
                with self.assertRaisesRegex(ValueError, "replacement refused"):
                    provision._volume(self.project, self.spec, "/dev/loop7")
                self.assertEqual([c.args[1][2] for c in run.call_args_list], ["ls", "inspect"])
        with patch.object(provision, "_run") as run:
            with self.assertRaisesRegex(ValueError, "loop device"):
                provision._volume(self.project, self.spec, "/tmp/path")
            run.assert_not_called()

    def test_read_only_volume_check_requires_exact_existing_binding(self):
        host = "/host/meowhome"
        device = "/dev/loop7"
        name = "meowhome-" + self.spec.resource_id
        labels = {"io.meowhome.storage": self.spec.resource_id,
                  "io.meowhome.project": hashlib.sha256(host.encode()).hexdigest()}
        options = {"type": "ext4", "device": device, "o": "nosuid,nodev,noexec"}
        row = dict(Name=name, Driver="local", Scope="local", Labels=labels, Options=options)
        with patch.object(provision, "_run", return_value=json.dumps([row])) as run:
            self.assertEqual(provision.verify_existing_customer_volume(
                self.project, self.spec, device, host_project=host), name)
            run.assert_called_once_with(self.project, ["docker", "volume", "inspect", name])
        for observed in ([], [row, row], [dict(row, Name="foreign")], [dict(row, Driver="foreign")],
                         [dict(row, Scope="global")], [dict(row, Labels=dict(labels, unexpected="label"))],
                         [dict(row, Labels={**labels, "io.meowhome.storage": "foreign"})],
                         [dict(row, Labels={**labels, "io.meowhome.project": "foreign"})],
                         [dict(row, Options=dict(options, device="/dev/loop8"))],
                         [dict(row, Options=dict(options, type="xfs"))],
                         [dict(row, Options=dict(options, o="nosuid,nodev"))],
                         [dict(row, Options=dict(options, unexpected="option"))]):
            with self.subTest(observed=observed), patch.object(provision, "_run", return_value=json.dumps(observed)) as run:
                with self.assertRaises(ValueError):
                    provision.verify_existing_customer_volume(self.project, self.spec, device, host_project=host)
                run.assert_called_once_with(self.project, ["docker", "volume", "inspect", name])
        with patch.object(provision, "_run", side_effect=ValueError("Volume inspect refused")) as run:
            with self.assertRaisesRegex(ValueError, "Volume inspect refused"):
                provision.verify_existing_customer_volume(self.project, self.spec, device, host_project=host)
            run.assert_called_once_with(self.project, ["docker", "volume", "inspect", name])

    def test_command_errors_sanitized_and_engine_checked_first(self):
        with patch.object(provision, "assert_engine", side_effect=ValueError("wrong engine")), patch.object(provision.subprocess, "run") as run:
            with self.assertRaisesRegex(ValueError, "wrong engine"):
                provision._run(self.project, ["docker", "volume", "create"])
            run.assert_not_called()
        for outcome in (subprocess.CompletedProcess([], 1, stdout="secret", stderr="secret"), OSError("secret")):
            with patch.object(provision, "assert_engine") as engine, patch.object(provision.subprocess, "run") as run:
                if isinstance(outcome, Exception):
                    run.side_effect = outcome
                else:
                    run.return_value = outcome
                with self.assertRaises(ValueError) as error:
                    provision._run(self.project, ["docker", "volume", "ls"])
                self.assertNotIn("secret", str(error.exception))
                engine.assert_called_once_with(self.project, required=True)

    def test_layout_override_is_fixed_and_short_lived(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory)
            (project / ".hosting-storage").mkdir(mode=0o700)
            captured = {}
            def run(project_arg, command, **kwargs):
                files = [command[i + 1] for i, item in enumerate(command) if item == "--file"]
                captured["path"] = Path(files[1])
                captured["override"] = json.loads(captured["path"].read_text())
                captured["command"] = command
                captured["request"] = json.loads(kwargs["input"])
                return '{"ok":true,"result":{"ready":true}}'
            with patch.object(provision, "_run", side_effect=run):
                provision._helper(project, ["docker", "compose"], self.spec, "layout", identity={"uid": 23000, "gid": 23000, "profile_id": "isolated-v1"}, volume="exact-volume")
            override = captured["override"]
            self.assertEqual(override["volumes"], {"customer_layout": {"external": True, "name": "exact-volume"}})
            self.assertEqual(override["services"]["storage"], {"cap_add": ["CHOWN", "FOWNER", "FSETID", "DAC_READ_SEARCH"], "volumes": [{"type": "volume", "source": "customer_layout", "target": "/customer", "volume": {"nocopy": True}}]})
            self.assertFalse(captured["path"].exists())
            self.assertEqual(set(captured["request"]), {"resource_id", "filesystem_uuid", "size_bytes", "inode_limit", "uid", "gid", "profile_id"})
            self.assertNotIn("up", captured["command"])
            self.assertEqual(captured["command"][-3:], ["-T", "storage", "layout"])


if __name__ == "__main__":
    unittest.main()

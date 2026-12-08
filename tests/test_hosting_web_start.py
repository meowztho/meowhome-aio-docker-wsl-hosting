from contextlib import ExitStack, nullcontext
from pathlib import Path
import json
import os
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from assets.tools import hosting, hosting_activation as activation
from assets.tools.hosting_runtime import render_runtime, runtime_project_name
from assets.tools.hosting_storage import MIN_SIZE


@unittest.skipUnless(os.name == "posix" and os.geteuid() == 0, "full profile: Managed activation requires POSIX root")
class ManagedWebStartTests(unittest.TestCase):
    request = "activate-web-fixture"
    stop_request = "suspend-web-fixture"
    host = "/srv/meowhome-start-fixture"

    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.project = Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        (self.project / "apache/vhosts").mkdir(parents=True)
        images = {role: "sha256:" + str(i) * 64 for i, role in enumerate(("web", "php", "db", "ftp"))}
        values = {"MEOWHOME_HOSTING_MODE": "multi", "MEOWHOME_ENGINE_ID": "test-engine-id",
                  "MEOWHOME_HOST_PROJECT_DIR": self.host, "MEOWHOME_CUSTOMER_DOMAINS_ENABLED": "1",
                  "PUID": "1000", "PGID": "1001", **{
                      f"MEOWHOME_CUSTOMER_{role.upper()}_IMAGE": digest for role, digest in images.items()}}
        (self.project / ".env").write_text("".join(f"{key}={value}\n" for key, value in values.items()),
                                           encoding="utf-8")
        self.store = hosting.HostingStore(self.project / "state/hosting.sqlite")
        self.store.initialize()
        customer = self.store.create_customer("Customer A")
        self.cid = customer["id"]
        self.scope = runtime_project_name(self.cid, self.host)
        site = self.store.create_site(self.cid, ["a.example"])
        self.storage = self.store.prepare_customer_storage(self.cid, MIN_SIZE, 4096, "storage_" + self.cid, 1)
        identity = self.store.reserve_customer_runtime(self.cid, "runtime_" + self.cid, 1,
            uid_min=23000, uid_max=23001, unavailable_ids=set(), profile_id="isolated-v2")
        bundle = render_runtime(customer, identity, self.storage, [site],
                                {role: images[role] for role in ("web", "php", "db")}, self.host)
        self.snapshot = {"compose": bundle["compose"], "manifest": {"version": 1}, "manifest_sha256": "a" * 64,
                         "files": {name: data.encode() for name, data in bundle["files"].items()}}
        self.services = sorted(self.snapshot["compose"]["services"])
        self.containers = {}
        self.network = None
        self.commands = []
        self.phases = []
        self.during_start = None
        self.ready_failure = False
        self.cleanup_failure = False
        self.timed_out_action = None

        def mock(owner, name, **kwargs):
            return stack.enter_context(patch.object(owner, name, **kwargs))

        mock(activation, "_operator_project", side_effect=lambda project, _: project)
        mock(activation.lifecycle, "os", new=SimpleNamespace(name="posix", geteuid=lambda: 0, environ=os.environ))
        mock(activation.provision, "assert_engine", return_value={"id": "test-engine-id"})
        mock(activation.provision, "configured_host_project", return_value=self.host)
        mock(activation.provision, "_preparation_lock", side_effect=lambda *args, **kwargs: nullcontext())
        mock(activation.provision, "collect_unavailable_ids", return_value=set())
        mock(activation.provision, "observe_storage_binding", return_value={"volume": "meowhome-" +
             self.storage["storage_id"], "device": "/dev/loop9", "helper_image": images["ftp"]})
        mock(activation.provision, "_require_idle_runtime", side_effect=self.verify_references)
        mock(activation.provision, "_run", side_effect=self.compose_command)
        mock(activation.provision.core, "compose_command", return_value=["docker", "compose"])
        mock(activation, "_inspect_storage", return_value={"file_identity": {"device": 2, "inode": 3}})
        mock(activation, "read_runtime_snapshot", return_value=self.snapshot)
        mock(activation.lifecycle, "read_runtime_snapshot", return_value=self.snapshot)
        mock(activation, "replacement_pending", return_value=False)
        self.engine = mock(activation.provision, "engine_policy", return_value={
            "mode": "multi", "engine_id": "test-engine-id"})
        mock(activation.lifecycle, "_container_ids", side_effect=lambda *args: [c["id"] for c in self.containers.values()])
        mock(activation.lifecycle, "_owned_containers", side_effect=lambda *args, **kwargs: {
            name: row.copy() for name, row in self.containers.items()})
        mock(activation, "require_idle_web_network", side_effect=lambda *args: self.network)
        mock(activation, "_verify_layout", side_effect=lambda *args: self.assert_pending("site-layout"))
        mock(activation, "verify_web_boundary", side_effect=self.verify_boundary)
        mock(activation, "verify_web_mounts", side_effect=lambda *args: self.assert_pending("effective-mounts"))
        mock(activation, "verify_web_readiness", side_effect=self.verify_readiness)

    def assert_pending(self, phase):
        receipt = self.store.get_managed_lifecycle_intent(self.cid, self.request)
        state = "superseded" if self.during_start and "start" in self.phases else "pending"
        self.assertEqual((receipt["state"], receipt["customer"]["status"]), (state, "suspended"))
        self.phases.append(phase)

    def verify_boundary(self, project, cid, host, snapshot, owned, *, running):
        self.assertEqual(set(owned), set(self.services))
        self.assertEqual({value["state"] for value in owned.values()}, {"running" if running else "created"})
        self.assert_pending("running-boundaries" if running else "created-boundaries")
        return self.network

    def verify_readiness(self, *args):
        self.assert_pending("service-readiness")
        if self.ready_failure:
            raise ValueError("private fixture failure")

    def verify_references(self, *args, verified_ids=(), **kwargs):
        if set(verified_ids) != {value["id"] for value in self.containers.values()}:
            raise ValueError("Unexpected container references")

    def compose_command(self, project, command, *, env, timeout, scoped_mutation=False):
        self.assertEqual(command[:6], ["docker", "compose", "--project-name", self.scope, "--project-directory",
                                      str(self.project / ".hosting-runtime" / self.cid)])
        self.assertEqual(command[6:10], ["--env-file", "/dev/null", "--file",
                                        str(self.project / ".hosting-runtime" / self.cid / "compose.json")])
        action = command[10]
        self.assertEqual(scoped_mutation, action in {"create", "start"})
        self.commands.append(action)
        self.assertEqual(command[-3:], self.services)
        if action == self.timed_out_action:
            raise activation.provision.ScopedMutationTimeout("private timeout fixture")
        if action == "create":
            self.assert_pending("create")
            self.assertEqual(command[11:-3], ["--no-build", "--pull", "never", "--no-recreate"])
            self.network = "e" * 64
            self.containers = {name: {"id": str(i) * 64, "state": "created"}
                               for i, name in enumerate(self.services, 1)}
        elif action == "start":
            self.assert_pending("start")
            for row in self.containers.values():
                row["state"] = "running"
                row["started_at"] = "2026-11-19T12:23:45Z"
            if self.during_start:
                self.during_start()
        elif action == "stop":
            self.assertEqual(self.store.get_managed_lifecycle_intent(self.cid)["customer"]["status"], "suspended")
            if self.cleanup_failure:
                raise ValueError("Docker unavailable")
            for row in self.containers.values():
                row["state"] = "exited"
        elif action == "rm":
            self.containers.clear()
        else:
            self.fail(f"Unexpected Compose action {action}")
        return ""

    def start(self, revision=1):
        return activation.start_web_runtime(self.project, self.store, self.cid, self.request, revision)

    def test_activation_waits_for_every_phase_and_current_replay_uses_no_engine(self):
        result = self.start()
        self.assertEqual((result["customer_status"], result["revision"], result["readiness_verified"]),
                         ("active", 3, True))
        self.assertEqual(self.phases, ["site-layout", "create", "created-boundaries", "start",
                                      "running-boundaries", "effective-mounts", "service-readiness",
                                      "running-boundaries"])
        self.assertEqual(self.commands, ["create", "start"])
        self.engine.side_effect = AssertionError("Completed replay must be registry-only")
        replay = self.start()
        self.assertTrue(replay["already_completed"])
        self.assertIsNone(replay["readiness_verified"])
        self.assertEqual(self.commands, ["create", "start"])
        with self.assertRaises(hosting.ConflictError):
            self.start(3)
        self.store.begin_managed_suspension(self.cid, self.stop_request, 3)
        with self.assertRaises(hosting.ConflictError):
            self.start()

    def test_readiness_failure_supersedes_activation_and_scopes_cleanup(self):
        self.ready_failure = True
        result = self.start()
        self.assertEqual((result["failed_phase"], result["customer_status"], result["stop_pending"],
                          result["services_stopped"]), ("service-readiness", "suspended", False, True))
        self.assertNotIn("private fixture failure", json.dumps(result))
        self.assertEqual(self.commands, ["create", "start", "stop", "rm"])
        self.assertFalse(self.containers)
        self.assertEqual(self.store.get_managed_lifecycle_intent(self.cid, self.request)["state"], "superseded")
        self.assertEqual(self.store.get_managed_lifecycle_intent(self.cid)["state"], "completed")

    def test_same_container_restarted_after_readiness_does_not_activate(self):
        def restarted(*args):
            self.containers[self.services[0]]["started_at"] = "2026-11-19T12:24:01Z"
        with patch.object(activation, "verify_web_readiness", side_effect=restarted):
            result = self.start()
        self.assertEqual((result["failed_phase"], result["customer_status"], result["services_stopped"]),
                         ("final-verification", "suspended", True))

    def test_failed_cleanup_keeps_durable_suspension_and_retry_key(self):
        self.ready_failure = self.cleanup_failure = True
        result = self.start()
        latest = self.store.get_managed_lifecycle_intent(self.cid)
        self.assertEqual((latest["action"], latest["state"], latest["customer"]["status"]),
                         ("suspend", "pending", "suspended"))
        self.assertEqual(result["retry_suspend_revision"], latest["expected_revision"])
        self.assertEqual(result["retry_suspend_command"], "suspend")
        self.assertNotIn("retry_suspend_request_id", result)
        self.cleanup_failure = False
        stopped = activation.lifecycle.stop_runtime(self.project, self.store, self.cid, None,
                                                    result["retry_suspend_revision"])
        self.assertTrue(stopped["services_stopped"])

    def test_create_timeout_keeps_stop_pending_until_late_containers_are_removed(self):
        self.timed_out_action = "create"
        result = self.start()
        latest = self.store.get_managed_lifecycle_intent(self.cid)
        self.assertEqual((result["failed_phase"], result["customer_status"], result["stop_pending"]),
                         ("create", "suspended", True))
        self.assertNotIn("services_stopped", result)
        self.assertNotIn("private timeout fixture", json.dumps(result))
        self.assertEqual(result["retry_suspend_revision"], latest["expected_revision"])
        self.assertEqual((latest["action"], latest["state"]), ("suspend", "pending"))
        self.assertEqual(self.commands, ["create"])
        self.assertFalse(self.containers)

        self.containers = {name: {"id": str(i) * 64, "state": "created"}
                           for i, name in enumerate(self.services, 1)}
        stopped = activation.lifecycle.stop_runtime(self.project, self.store, self.cid, None,
                                                    result["retry_suspend_revision"])
        self.assertTrue(stopped["services_stopped"])
        self.assertEqual(self.commands, ["create", "stop", "rm"])
        self.assertFalse(self.containers)

    def test_concurrent_stop_owns_cleanup_and_prevents_policy_activation(self):
        self.during_start = lambda: self.store.begin_managed_suspension(self.cid, self.stop_request, 2)
        result = self.start()
        latest = self.store.get_managed_lifecycle_intent(self.cid)
        self.assertEqual((latest["request_id"], latest["state"], latest["customer"]["status"]),
                         (self.stop_request, "pending", "suspended"))
        self.assertTrue(result["stop_pending"])
        self.assertEqual((result["retry_suspend_command"], result["retry_suspend_request_id"]),
                         ("runtime-stop", self.stop_request))
        self.assertEqual(self.commands, ["create", "start"])
        stopped = activation.lifecycle.stop_runtime(self.project, self.store, self.cid, self.stop_request, 2)
        self.assertTrue(stopped["services_stopped"])
        self.assertFalse(self.containers)

    def test_prior_pending_with_residual_containers_is_compensated(self):
        plan = activation.plan_web_activation(self.project, self.store, self.cid, 1)
        self.store.begin_managed_activation(self.cid, self.request, 1, plan["source_sha256"], plan["manifest_sha256"])
        self.containers = {name: {"id": str(i) * 64, "state": "created"}
                           for i, name in enumerate(self.services, 1)}
        result = self.start()
        self.assertEqual((result["failed_phase"], result["customer_status"], result["services_stopped"]),
                         ("preflight", "suspended", True))
        self.assertEqual(self.commands, ["stop", "rm"])
        self.assertEqual(self.store.get_managed_lifecycle_intent(self.cid, self.request)["state"], "superseded")

    def test_prior_pending_with_empty_scope_reenters_using_original_request(self):
        plan = activation.plan_web_activation(self.project, self.store, self.cid, 1)
        self.store.begin_managed_activation(self.cid, self.request, 1, plan["source_sha256"], plan["manifest_sha256"])
        result = self.start()
        self.assertEqual((result["customer_status"], result["revision"]), ("active", 3))
        self.assertEqual(self.commands, ["create", "start"])
        self.assertEqual(self.store.get_managed_lifecycle_intent(self.cid, self.request)["state"], "completed")

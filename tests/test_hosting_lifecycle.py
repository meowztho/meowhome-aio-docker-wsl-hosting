from contextlib import ExitStack, nullcontext
import copy
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from assets.tools import hosting_lifecycle as lifecycle
from assets.tools.hosting_runtime import render_runtime, runtime_project_name


class ManagedSuspensionTests(unittest.TestCase):
    customer = "a" * 32
    request = "d" * 32
    host = "/srv/meowhome"
    project = Path("/local/meowhome")
    secret = "simulated-sensitive-docker-output"

    def setUp(self):
        self.events = []
        self.container_rows = []
        self.commands = []
        self.stop_failure = None
        self.remove_failure = None
        self.after_stop = None
        self.inspection = None
        self.storage = {"customer_id": self.customer, "storage_id": "b" * 32,
                        "filesystem_uuid": "12345678-1234-5678-1234-567812345678",
                        "size_bytes": 64 * 1024**2, "inode_limit": 4096}
        self.identity = {"customer_id": self.customer, "uid": 23001, "gid": 23001,
                         "profile_id": "isolated-v2"}
        self.snapshot = render_runtime(
            {"id": self.customer}, self.identity, self.storage,
            [{"id": "c" * 32, "customer_id": self.customer, "kind": "site",
              "hostnames": ["site.example.test"]}],
            {role: "sha256:" + str(i) * 64 for i, role in enumerate(("web", "php", "db"))},
            self.host)
        self.scope = runtime_project_name(self.customer, self.host)
        self.intent = {"action": "suspend", "state": "pending", "request_id": self.request,
                       "reserved_revision": 8,
                       "customer": {"id": self.customer, "status": "suspended", "revision": 8}}
        self.store = Mock()
        self.store.begin_managed_suspension.side_effect = self.begin
        self.store.get_managed_lifecycle_intent.side_effect = lambda *_: copy.deepcopy(self.intent)
        self.store.get_customer_storage.return_value = self.storage
        self.store.get_customer_runtime.return_value = self.identity
        self.store.complete_managed_suspension.side_effect = self.complete
        os_mock = SimpleNamespace(name="posix", geteuid=Mock(return_value=0),
                                  environ={"COMPOSE_FILE": "foreign.yml", "COMPOSE_PROJECT_NAME": "foreign",
                                           "COMPOSE_PROFILES": "extra", "COMPOSE_ENV_FILES": "foreign.env",
                                           "DOCKER_HOST": "unix:///test.sock", "DOCKER_CONTEXT": "test"})
        patches = ExitStack()
        self.addCleanup(patches.close)
        self.os = patches.enter_context(patch.object(lifecycle, "os", os_mock))
        provision = lifecycle.provision
        patches.enter_context(patch.object(provision, "_run", side_effect=self.run_docker))
        self.engine = patches.enter_context(patch.object(
            provision, "assert_engine", side_effect=lambda *_, **__: self.events.append("engine")))
        self.bind_verifier = patches.enter_context(patch.object(lifecycle, "verify_runtime_bind_files",
            side_effect=AssertionError("unexpected bind verification")))
        patches.enter_context(patch.object(provision.core, "read_env", return_value={}))
        patches.enter_context(patch.object(provision.core, "duplicate_env_keys", return_value=set()))
        self.compose_command = patches.enter_context(patch.object(provision.core, "compose_command", return_value=["docker", "compose"]))
        patches.enter_context(patch.object(provision, "configured_host_project", return_value=self.host))
        patches.enter_context(patch.object(provision, "_preparation_lock", return_value=nullcontext()))
        self.idle = patches.enter_context(patch.object(
            provision, "_require_idle_runtime", side_effect=self.check_idle))
        self.read_snapshot = patches.enter_context(patch.object(lifecycle, "read_runtime_snapshot", return_value=self.snapshot))
        self.directory = self.project / ".hosting-runtime" / self.customer
        self.compose = ["docker", "compose", "--project-name", self.scope,
                        "--project-directory", str(self.directory), "--env-file", "/dev/null",
                        "--file", str(self.directory / "compose.json")]
        self.ps = ["docker", "ps", "-aq", "--no-trunc", "--filter",
                   "label=com.docker.compose.project=" + self.scope]
        self.web = "c" + self.customer + "_web"
        self.db = "c" + self.customer + "_db"

    def begin(self, *_):
        self.events.append("policy")
        return copy.deepcopy(self.intent)

    def complete(self, *_):
        self.events.append("complete")
        self.intent["state"] = "completed"
        return copy.deepcopy(self.intent)

    def check_idle(self, project, spec, configuration, *, host_project):
        self.events.append("idle")
        self.assertEqual((project, spec.resource_id, configuration, host_project),
                         (self.project, self.storage["storage_id"], self.directory, self.host))

    def inspect_row(self, service_name, container_id, state="running"):
        compose = self.snapshot["compose"]
        service = compose["services"][service_name]
        declared = []
        effective = []
        for mount in service["volumes"]:
            kind = mount["type"]
            target = mount["target"]
            source = mount["source"]
            read_only = mount.get("read_only", False)
            if kind == "volume":
                source = compose["volumes"][source]["name"]
            declaration = {"Type": kind, "Source": source, "Target": target, "ReadOnly": read_only}
            observation = {"Type": kind, "Destination": target, "RW": not read_only}
            if kind == "volume":
                declaration["VolumeOptions"] = {"Subpath": mount["volume"]["subpath"]}
                observation["Name"] = source
            else:
                observation["Source"] = source
            declared.append(declaration)
            effective.append(observation)
        labels = {"com.docker.compose.project": self.scope,
                  "com.docker.compose.service": service_name, "com.docker.compose.oneoff": "False",
                  "com.docker.compose.container-number": "1"}
        return {"Id": container_id, "Config": {"Labels": labels, "Image": service["image"],
                                               "User": service["user"]},
                "Image": service["image"], "HostConfig": {"Mounts": declared, "Binds": None},
                "Mounts": effective, "State": {"Status": state}}

    def run_docker(self, project, command, **kwargs):
        self.assertEqual(project, self.project)
        self.commands.append(command)
        ids = [row["Id"] for row in self.container_rows]
        if command == self.ps:
            self.events.append("inventory")
            return "\n".join(ids)
        if ids and command == ["docker", "inspect", *ids]:
            self.events.append("inspect")
            rows = self.container_rows if self.inspection is None else self.inspection
            return json.dumps(rows)
        if command[:len(self.compose)] == self.compose:
            self.assertEqual(kwargs["env"]["DOCKER_HOST"], "unix:///test.sock")
            self.assertEqual(kwargs["env"]["DOCKER_CONTEXT"], "test")
            self.assertEqual({k: v for k, v in kwargs["env"].items() if k.startswith("COMPOSE_")},
                             {"COMPOSE_DISABLE_ENV_FILE": "1"})
            services = sorted(row["Config"]["Labels"]["com.docker.compose.service"]
                              for row in self.container_rows)
            operation = command[len(self.compose):]
            if operation == ["stop", "--timeout", "20", *services]:
                self.events.append("stop")
                for row in self.container_rows:
                    row["State"]["Status"] = "exited"
                if self.after_stop is not None:
                    self.after_stop()
                if self.stop_failure is not None:
                    raise self.stop_failure
                return ""
            if operation == ["rm", "--force", *services]:
                self.events.append("rm")
                self.container_rows.clear()
                if self.remove_failure is not None:
                    raise self.remove_failure
                return ""
        raise AssertionError(f"Unexpected Docker invocation: {command!r}")

    def stop(self):
        return lifecycle.stop_runtime(self.project, self.store, self.customer, self.request, 7)

    def assert_pending(self, result):
        self.assertEqual(result["customer_status"], "suspended")
        self.assertEqual(result["revision"], 8)
        self.assertTrue(result["stop_pending"])
        self.assertFalse(result["services_stopped"])
        self.assertNotIn(self.secret, json.dumps(result))
        self.assertEqual(self.intent["state"], "pending")
        self.store.complete_managed_suspension.assert_not_called()

    def test_policy_committed_before_non_root_refusal(self):
        self.os.geteuid.return_value = 1000
        self.assert_pending(self.stop())
        self.assertEqual(self.events, ["policy"])
        self.assertEqual(self.commands, [])
        self.store.begin_managed_suspension.assert_called_once_with(self.customer, self.request, 7)

    def test_policy_committed_before_engine_failure(self):
        def fail(*_, **__):
            self.events.append("engine")
            raise ValueError(self.secret)

        self.engine.side_effect = fail
        self.assert_pending(self.stop())
        self.assertEqual(self.events, ["policy", "engine"])
        self.assertEqual(self.commands, [])

    def test_engine_failure_reports_newer_policy_instead_of_initial_receipt(self):
        current = copy.deepcopy(self.intent)
        current.update(state="superseded")
        current["customer"].update(status="active", revision=10)
        def fail(*args, **kwargs):
            self.store.get_managed_lifecycle_intent.side_effect = None
            self.store.get_managed_lifecycle_intent.return_value = current
            raise ValueError(self.secret)
        self.engine.side_effect = fail
        result = self.stop()
        self.assertEqual((result["customer_status"], result["revision"]), ("active", 10))
        self.assertFalse(result["stop_pending"])
        self.assertFalse(result["services_stopped"])
        self.assertNotIn(self.secret, json.dumps(result))
        self.assertEqual(self.commands, [])

    def test_partial_inspection_or_foreign_container_never_mutates_compose(self):
        owned = self.inspect_row(self.web, "1" * 64)
        for mismatch in ("partial", "labels", "image", "user", "mount", "subpath"):
            with self.subTest(mismatch=mismatch):
                foreign = self.inspect_row(self.db, "2" * 64)
                self.container_rows = [owned, foreign]
                self.inspection = None
                self.commands.clear()
                if mismatch == "partial":
                    self.inspection = [owned]
                elif mismatch == "labels":
                    foreign["Config"]["Labels"]["com.docker.compose.project"] = "foreign-project"
                elif mismatch == "image":
                    foreign["Image"] = "sha256:" + "f" * 64
                elif mismatch == "user":
                    foreign["Config"]["User"] = "0:0"
                elif mismatch == "mount":
                    foreign["Mounts"][0]["RW"] = not foreign["Mounts"][0]["RW"]
                else:
                    volume = next(m for m in foreign["HostConfig"]["Mounts"] if m["Type"] == "volume")
                    volume["VolumeOptions"]["Subpath"] = "foreign"
                self.assert_pending(self.stop())
                self.assertEqual(self.commands, [self.ps, ["docker", "inspect", "1" * 64, "2" * 64]])
                self.idle.assert_not_called()

    def test_stop_reinspects_exact_ids_before_removal_and_requires_idle_before_complete(self):
        self.container_rows = [self.inspect_row(self.web, "1" * 64), self.inspect_row(self.db, "2" * 64)]
        result = self.stop()
        self.assertTrue(result["services_stopped"])
        self.assertFalse(result["stop_pending"])
        self.assertEqual(self.events, ["policy", "engine", "inventory", "inspect", "stop",
                                       "inventory", "inspect", "rm", "idle", "inventory", "complete"])
        self.store.complete_managed_suspension.assert_called_once_with(self.customer, self.request)
        self.assertEqual(self.intent["state"], "completed")

    def test_replaced_or_running_container_after_stop_refuses_removal(self):
        for new_id, state in (("2" * 64, "exited"), ("1" * 64, "running")):
            with self.subTest(new_id=new_id, state=state):
                self.events.clear()
                self.container_rows = [self.inspect_row(self.web, "1" * 64)]
                def replace_after_stop():
                    self.container_rows = [self.inspect_row(self.web, new_id, state)]

                self.after_stop = replace_after_stop
                self.assert_pending(self.stop())
                self.assertEqual(self.events, ["policy", "engine", "inventory", "inspect",
                                               "stop", "inventory", "inspect"])

    def test_stop_failure_does_not_remove_or_complete(self):
        self.container_rows = [self.inspect_row(self.web, "1" * 64)]
        self.stop_failure = OSError(self.secret)
        self.assert_pending(self.stop())
        self.assertEqual(self.events, ["policy", "engine", "inventory", "inspect", "stop"])

    def test_lost_removal_reply_stays_pending_and_exact_retry_proves_idle(self):
        self.container_rows = [self.inspect_row(self.web, "1" * 64)]
        self.remove_failure = OSError(self.secret)
        self.assert_pending(self.stop())
        self.assertEqual(self.events[-1], "rm")
        self.assertEqual(self.container_rows, [])
        self.events.clear()
        result = self.stop()
        self.assertTrue(result["services_stopped"])
        self.assertFalse(result["stop_pending"])
        self.assertEqual(self.events, ["policy", "engine", "inventory", "idle", "inventory", "complete"])

    def test_remaining_reference_keeps_policy_pending(self):
        self.idle.side_effect = ValueError(self.secret)
        self.assert_pending(self.stop())
        self.assertEqual(self.events, ["policy", "engine", "inventory"])
        self.idle.assert_called_once()

    def test_completed_retry_cannot_remove_recreated_containers(self):
        self.intent["state"] = "completed"
        self.container_rows = [self.inspect_row(self.web, "1" * 64)]
        result = self.stop()
        self.assertFalse(result["services_stopped"])
        self.assertEqual(self.events, ["policy", "engine", "inventory", "inspect"])
        self.store.complete_managed_suspension.assert_not_called()

    def test_remapped_bind_requires_metadata_identity_proof(self):
        row = self.inspect_row(self.web, "1" * 64)
        for mount in row["HostConfig"]["Mounts"]:
            if mount["Type"] == "bind":
                mount["Source"] = "/platform/remapped-file"
        for mount in row["Mounts"]:
            if mount["Type"] == "bind":
                mount["Source"] = "/platform/remapped-file"
        self.container_rows = [row]
        self.bind_verifier.side_effect = ValueError("Different file identity")
        self.assert_pending(self.stop())
        self.assertNotIn("stop", self.events)
        self.bind_verifier.assert_called_once_with(self.project, "1" * 64, "",
            self.host + "/.hosting-runtime/" + self.customer, {"/meowhome-config/httpd.conf": "httpd.conf"})
        self.bind_verifier.side_effect = None
        self.events.clear()
        self.assertTrue(self.stop()["services_stopped"])
        self.assertIn("stop", self.events)

    def test_configuration_cannot_rebind_registry_storage(self):
        self.container_rows = [self.inspect_row(self.web, "1" * 64)]
        self.snapshot["compose"]["volumes"]["c" + self.customer + "_data"]["name"] = "foreign-volume"
        self.assert_pending(self.stop())
        self.assertEqual(self.commands, [self.ps])

    def test_superseded_pending_request_cannot_mutate_containers(self):
        current = copy.deepcopy(self.intent)
        current["customer"].update(status="active", revision=9)
        current["state"] = "superseded"
        self.store.get_managed_lifecycle_intent.side_effect = None
        self.store.get_managed_lifecycle_intent.return_value = current
        result = self.stop()
        self.assertEqual((result["customer_status"], result["revision"]), ("active", 9))
        self.assertFalse(result["stop_pending"])
        self.assertFalse(result["services_stopped"])
        self.assertNotIn(self.secret, json.dumps(result))
        self.store.complete_managed_suspension.assert_not_called()
        self.assertEqual(self.commands, [])

    def test_storage_only_suspension_requires_empty_scope_and_idle(self):
        self.store.get_customer_runtime.side_effect = lifecycle.NotFoundError("runtime absent")
        self.container_rows = [self.inspect_row(self.web, "1" * 64)]
        self.assert_pending(self.stop())
        self.assertEqual(self.events, ["policy", "engine", "inventory"])
        self.container_rows.clear()
        self.events.clear()
        result = self.stop()
        self.assertTrue(result["services_stopped"])
        self.assertEqual(self.events, ["policy", "engine", "inventory", "idle", "inventory", "complete"])

    def test_reserved_identity_without_bundle_can_complete_empty_scope(self):
        self.read_snapshot.side_effect = FileNotFoundError("interrupted before first publication")
        result = self.stop()
        self.assertTrue(result["services_stopped"])
        self.assertFalse(result["stop_pending"])
        self.read_snapshot.assert_not_called()
        self.assertEqual(self.events, ["policy", "engine", "inventory", "idle", "inventory", "complete"])

    def test_missing_bundle_with_container_cannot_complete(self):
        self.read_snapshot.side_effect = FileNotFoundError("missing bundle")
        self.container_rows = [self.inspect_row(self.web, "1" * 64)]
        self.assert_pending(self.stop())
        self.idle.assert_not_called()
        self.assertEqual(self.events, ["policy", "engine", "inventory"])

    def test_container_appearing_during_idle_check_cannot_complete(self):
        def new_container(*args, **kwargs):
            self.check_idle(*args, **kwargs)
            self.container_rows = [self.inspect_row(self.web, "1" * 64)]
        self.idle.side_effect = new_container
        self.assert_pending(self.stop())
        self.assertEqual(self.events, ["policy", "engine", "inventory", "idle", "inventory"])

    def test_missing_compose_returns_committed_partial_result(self):
        self.container_rows = [self.inspect_row(self.web, "1" * 64)]
        self.compose_command.return_value = None
        self.assert_pending(self.stop())
        self.assertEqual(self.events, ["policy", "engine", "inventory", "inspect"])

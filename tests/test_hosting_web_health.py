from contextlib import ExitStack, nullcontext, redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from assets.tools import hosting, hosting_web_health as health, meowhome
from assets.tools.hosting_storage import MIN_SIZE


@unittest.skipUnless(os.name == "posix", "HostingStore requires POSIX permissions")
class ManagedWebHealthTests(unittest.TestCase):
    manifest = "a" * 64
    host = "/srv/meowhome-web-health"

    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.project = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        (self.project / "docker-compose.yml").touch()
        self.store = hosting.HostingStore(self.project / "state/hosting.sqlite")
        self.store.initialize()
        self.customer_id = self.store.create_customer("Web customer")["id"]
        self.store.prepare_customer_storage(self.customer_id, MIN_SIZE, 4096, "health-storage-0001", 1)
        self.store.reserve_customer_runtime(self.customer_id, "health-runtime-0001", 1,
            uid_min=23000, uid_max=23001, unavailable_ids=set(), profile_id="isolated-v2")
        self.store.begin_managed_activation(self.customer_id, "health-activate-0001", 1, "b" * 64, self.manifest)
        self.store.complete_managed_activation(self.customer_id, "health-activate-0001")

        def mock(owner, name, **kwargs):
            return stack.enter_context(patch.object(owner, name, **kwargs))

        mock(health, "os", new=SimpleNamespace(name="posix", geteuid=lambda: 0))
        self.lock = mock(health.provision, "_preparation_lock", side_effect=lambda *a, **kw: nullcontext())
        self.engine = mock(health.provision, "assert_engine", return_value={"id": "engine"})
        mock(health.provision, "configured_host_project", return_value=self.host)
        mock(health.activation, "_config", return_value=({"mode": "multi", "engine_id": "engine"}, {}))
        self.identity = mock(health.activation, "_verify_identity")
        self.bundle = mock(health.activation, "_web_bundle", return_value={"manifest_sha256": self.manifest})
        self.geometry = {"file_identity": {"device": 1, "inode": 2}}
        mock(health.activation, "_inspect_storage", return_value=self.geometry)
        mock(health, "StorageAdapter")
        self.binding = {"device": "/dev/loop2", "volume": "fixture", "helper_image": "fixture"}
        self.observe = mock(health.provision, "observe_storage_binding", return_value=self.binding)
        self.owned = {"web": {"id": "one", "state": "running"}}
        self.scope = mock(health.activation, "_service_snapshot", return_value=(self.owned, "network"))
        self.mounts = mock(health.activation, "verify_web_mounts")
        self.ready = mock(health.activation, "verify_web_readiness")
        self.runtime_command = mock(health.provision, "_run", side_effect=AssertionError("Unexpected command"))

    def verify(self):
        return health.verify_web_health(self.project, self.store, self.customer_id)

    def test_current_activation_remains_unchanged_across_fresh_observations(self):
        before = self.store.get_managed_lifecycle_intent(self.customer_id)
        self.assertEqual(self.verify(), {
            "customer_id": self.customer_id, "revision": before["customer"]["revision"],
            "customer_status": "active", "readiness_verified": True,
        })
        self.assertEqual(self.store.get_managed_lifecycle_intent(self.customer_id), before)
        self.lock.assert_called_once_with(self.project / ".hosting-storage", create=False)
        self.identity.assert_called_once()
        self.mounts.assert_called_once_with(self.project, self.bundle.return_value,
                                           self.owned, self.binding, self.binding["helper_image"])
        self.ready.assert_called_once_with(self.project, self.customer_id, self.owned)
        self.assertEqual(self.scope.call_args.kwargs, {"running": True, "previous": self.owned, "network_id": "network"})
        self.assertEqual(self.observe.call_count, 2)
        self.runtime_command.assert_not_called()

    def test_current_active_status_does_not_override_registry_digest(self):
        with sqlite3.connect(self.store.path) as connection:
            connection.execute("UPDATE customers SET display_name = 'Changed' WHERE id = ?", (self.customer_id,))
        with self.assertRaises(hosting.ConflictError):
            self.verify()
        self.scope.assert_not_called()

    def test_policy_change_during_readiness_refuses_live_result(self):
        row = self.store.get_managed_web_health_candidate(self.customer_id)["customer"]
        self.ready.side_effect = lambda *args: self.store.begin_managed_suspension(
            self.customer_id, "health-suspend-0001", row["revision"])
        with self.assertRaises(hosting.ConflictError):
            self.verify()
        with self.assertRaises(hosting.ConflictError):
            self.verify()
        self.ready.assert_called_once()

    def test_partial_scope_or_changed_volume_binding_refuses_live_result(self):
        self.scope.side_effect = ValueError("Partial scope")
        with self.assertRaises(ValueError):
            self.verify()
        self.ready.assert_not_called()
        self.scope.side_effect = None
        self.observe.side_effect = [self.binding, dict(self.binding, device="/dev/loop3")]
        with self.assertRaises(hosting.ConflictError):
            self.verify()

    def test_wrong_engine_or_manifest_refuses_before_observing_services(self):
        self.engine.return_value = {"id": "foreign"}
        with self.assertRaises(hosting.ConflictError):
            self.verify()
        self.engine.return_value = {"id": "engine"}
        self.bundle.return_value = {"manifest_sha256": "c" * 64}
        with self.assertRaises(hosting.ConflictError):
            self.verify()
        self.scope.assert_not_called()

    def test_cli_sanitizes_failed_observation(self):
        argv = ["--project", str(self.project), "hosting", "runtime-health-web", self.customer_id, "--json"]
        with patch.dict(sys.modules, {"hosting": hosting, "hosting_web_health": health}), \
                patch.object(health, "verify_web_health", side_effect=ValueError("private details")) as verify, \
                redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
            self.assertEqual(meowhome.main(argv), 1)
        self.assertEqual(verify.call_args.args[2], self.customer_id)
        self.assertEqual(json.loads(out.getvalue()), health.WEB_HEALTH_REFUSED)
        self.assertEqual(err.getvalue(), "")

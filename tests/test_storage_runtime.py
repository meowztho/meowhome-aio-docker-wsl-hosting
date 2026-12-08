"""Offline contract checks for the trusted storage preparation boundary."""
from contextlib import ExitStack, redirect_stdout
from dataclasses import asdict
import importlib.util
import io
import json
from pathlib import Path
import stat
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

from assets.tools import meowhome as core, hosting_storage as storage, hosting


class StorageRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.project = Path(self.stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.spec = storage.StorageSpec("a" * 32, "12345678-1234-5678-1234-567812345678",
                                        storage.MIN_SIZE, 4096)
        self.store = Mock(spec=["get_customer_storage", "list_customers", "get_managed_lifecycle_intent"])
        self.store.get_managed_lifecycle_intent.side_effect = hosting.NotFoundError("No lifecycle intent")
        self.store.get_customer_storage.return_value = dict(
            storage_id=self.spec.resource_id, filesystem_uuid=self.spec.filesystem_uuid,
            size_bytes=self.spec.size_bytes, inode_limit=self.spec.inode_limit)
        self.store.list_customers.return_value = [{"id": "customer-1", "status": "suspended"}]
        def mock(target, name, **kwargs):
            return self.stack.enter_context(patch.object(target, name, **kwargs))
        mock(core, "os", new=SimpleNamespace(name="posix", geteuid=lambda: 0,
                                             environ={"DOCKER_HOST": "unreachable://unit-test"}))
        self.policy = mock(core, "engine_policy", return_value={"mode": "multi"})
        self.engine = mock(core, "assert_engine")
        self.env = mock(core, "read_env", return_value={"MEOWHOME_HOST_PROJECT_DIR": str(self.project)})
        self.compose = mock(core, "require_compose", return_value=["docker", "compose"])
        self.run = mock(core.subprocess, "run", return_value=subprocess.CompletedProcess(
            [], 0, json.dumps({"ok": True, "result": "/storage/" + self.spec.resource_id + ".ext4"}), "secret"))
        self.mkdir = mock(Path, "mkdir")
        self.lstat = mock(Path, "lstat", return_value=SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=0))
        self.adapter = mock(storage, "StorageAdapter")
        self.adapter.return_value.inspect.return_value = dict(
            filesystem_uuid=self.spec.filesystem_uuid, size_bytes=self.spec.size_bytes, inode_count=2048)

    def prepare(self):
        return core.prepare_storage_image(self.project, self.store, "customer-1")

    def test_pending_lifecycle_refuses_physical_preparation(self):
        self.store.get_managed_lifecycle_intent.side_effect = None
        self.store.get_managed_lifecycle_intent.return_value = {"state": "pending"}
        with self.assertRaisesRegex(ValueError, "pending lifecycle"):
            self.prepare()
        self.run.assert_not_called()
        self.mkdir.assert_not_called()

    def test_stale_reservation_never_allocates_storage(self):
        with self.assertRaisesRegex(ValueError, "reservation changed"):
            core.prepare_storage_image(self.project, self.store, "customer-1", expected_storage_id="b" * 32)
        self.mkdir.assert_not_called()
        self.compose.assert_not_called()

    def test_success_uses_registry_spec_fixed_command_and_actual_image_inspection(self):
        result = self.prepare()
        self.assertEqual(result, dict(customer_id="customer-1", storage_id=self.spec.resource_id,
                                     prepared=True, filesystem_uuid=self.spec.filesystem_uuid,
                                     size_bytes=self.spec.size_bytes, inode_count=2048,
                                     customer_status="suspended"))
        self.store.get_customer_storage.assert_called_once_with("customer-1")
        self.run.assert_called_once()
        self.assertEqual(self.run.call_args.args[0], ["docker", "compose", "--file",
            str(self.project / "docker-compose.yml"), "--project-directory", str(self.project),
            "run", "--rm", "--no-deps", "--build", "-T", "storage", "prepare"])
        kwargs = self.run.call_args.kwargs
        self.assertEqual(json.loads(kwargs["input"]), asdict(self.spec))
        self.assertEqual(kwargs["cwd"], self.project)
        self.assertEqual(kwargs["timeout"], 1900)
        self.assertTrue(kwargs["capture_output"])
        self.assertFalse(kwargs["check"])
        self.adapter.assert_called_once_with(self.project / ".hosting-storage")
        self.adapter.return_value.inspect.assert_called_once_with(self.spec)
        self.assertEqual(self.engine.call_count, 2)
        self.assertEqual(self.store.method_calls, [
            call.get_customer_storage("customer-1"), call.list_customers(), call.get_managed_lifecycle_intent("customer-1")])

    def test_wrong_engine_precedes_directory_and_compose(self):
        self.engine.side_effect = ValueError("Wrong engine")
        with self.assertRaises(ValueError):
            self.prepare()
        self.mkdir.assert_not_called()
        self.compose.assert_not_called()
        self.run.assert_not_called()

    def test_engine_rechecked_immediately_before_command(self):
        self.engine.side_effect = [None, ValueError("Changed engine")]
        with self.assertRaises(ValueError):
            self.prepare()
        self.assertEqual(self.engine.call_count, 2)
        self.compose.assert_called_once_with(self.project)
        self.run.assert_not_called()

    def test_nonroot_and_single_mode_refuse_without_mutation(self):
        for uid, mode in ((1000, "multi"), (0, "single")):
            with self.subTest(uid=uid, mode=mode):
                core.os.geteuid = lambda: uid
                self.policy.return_value = {"mode": mode}
                with self.assertRaises(ValueError):
                    self.prepare()
                self.mkdir.assert_not_called()
                self.run.assert_not_called()

    def test_noncanonical_host_paths_and_duplicates_refuse(self):
        from assets.tools.runtime_engine import read_env

        self.env.side_effect = read_env
        for paths in (["relative"], [str(self.project / "other")], [str(self.project)] * 2):
            with self.subTest(paths=paths):
                (self.project / ".env").write_text("".join(f"MEOWHOME_HOST_PROJECT_DIR={path}\n" for path in paths))
                with self.assertRaises(ValueError):
                    self.prepare()
                self.mkdir.assert_not_called()
                self.run.assert_not_called()

    def test_unsafe_existing_storage_directory_is_refused(self):
        for mode, uid in ((stat.S_IFLNK | 0o700, 0), (stat.S_IFREG | 0o600, 0),
                          (stat.S_IFDIR | 0o755, 0), (stat.S_IFDIR | 0o700, 1000)):
            with self.subTest(mode=mode, uid=uid):
                self.lstat.return_value = SimpleNamespace(st_mode=mode, st_uid=uid)
                with self.assertRaises(ValueError):
                    self.prepare()
                self.run.assert_not_called()

    def test_active_customer_and_unsafe_registry_spec_refuse(self):
        self.store.list_customers.return_value = [{"id": "customer-1", "status": "active"}]
        with self.assertRaises(ValueError):
            self.prepare()
        self.store.list_customers.return_value = [{"id": "customer-1", "status": "suspended"}]
        self.store.get_customer_storage.return_value["storage_id"] = "../../arbitrary"
        with self.assertRaises(ValueError):
            self.prepare()
        self.mkdir.assert_not_called()
        self.run.assert_not_called()

    def test_helper_failures_are_generic_and_never_trust_claimed_success(self):
        failures = [subprocess.TimeoutExpired("secret", 1900, stderr="secret"), OSError("secret"),
                    subprocess.CompletedProcess([], 1, '{"ok":false,"code":"refused"}', "secret"),
                    subprocess.CompletedProcess([], 0, "secret", "secret"),
                    subprocess.CompletedProcess([], 0, "[]", "secret"),
                    subprocess.CompletedProcess([], 0, "", "secret"),
                    subprocess.CompletedProcess([], 0, '{"ok":true,"result":"/other"}', "secret")]
        for failure in failures:
            with self.subTest(failure=type(failure).__name__):
                self.run.side_effect = failure if isinstance(failure, Exception) else None
                self.run.return_value = failure
                with self.assertRaises(ValueError) as caught:
                    self.prepare()
                self.assertNotIn("secret", str(caught.exception))
                self.adapter.assert_not_called()

    def test_helper_success_is_refused_when_local_image_inspection_fails(self):
        self.adapter.return_value.inspect.side_effect = storage.StorageError("secret")
        with self.assertRaises(ValueError) as caught:
            self.prepare()
        self.assertNotIn("secret", str(caught.exception))
        self.adapter.return_value.inspect.assert_called_once_with(self.spec)

    def test_verify_attachment_helper_accepts_only_fixed_spec_and_returns_canonical_loop_path(self):
        path = Path(__file__).resolve().parents[1] / "meowhome-storage/helper.py"
        spec = importlib.util.spec_from_file_location("test_storage_helper", path)
        helper = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(helper)

        def invoke(request):
            stdin = SimpleNamespace(buffer=io.BytesIO(json.dumps(request).encode()))
            with patch.object(helper.sys, "stdin", stdin), redirect_stdout(io.StringIO()) as output:
                status = helper.main(["verify-attachment"])
                return status, json.loads(output.getvalue())

        with patch.object(helper, "StorageAdapter") as adapter:
            adapter.return_value.verify_attachment.return_value = "/dev/loop12"
            file_identity = {"device": 100, "inode": 200}
            request = {**asdict(self.spec), "file_identity": file_identity}
            self.assertEqual(invoke(request), (0, {"ok": True, "result": "/dev/loop12"}))
            adapter.assert_called_once_with(Path("/storage"))
            self.assertEqual(adapter.return_value.method_calls, [call.verify_attachment(self.spec, file_identity=file_identity)])
            rejected = (1, {"ok": False, "code": "refused"})
            self.assertEqual(invoke({**request, "device": "/dev/loop12"}), rejected)
            self.assertEqual(invoke(asdict(self.spec)), rejected)
            self.assertEqual(invoke({**request, "file_identity": {"device": True, "inode": 200}}), rejected)
            adapter.return_value.verify_attachment.assert_called_once_with(self.spec, file_identity=file_identity)
            adapter.return_value.verify_attachment.return_value = "/outside/loop12"
            self.assertEqual(invoke(request), rejected)


if __name__ == "__main__":
    unittest.main()

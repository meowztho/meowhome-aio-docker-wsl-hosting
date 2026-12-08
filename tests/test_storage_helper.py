import importlib.util
import io
import json
from pathlib import Path
import subprocess
import unittest
from unittest.mock import call, patch

from assets.tools.hosting_storage import (
    MIN_SIZE, RecoveryRequiredError, StorageBusyError, StorageError, StorageSpec,
)


_MODULE = importlib.util.spec_from_file_location(
    "storage_helper", Path(__file__).resolve().parents[1] / "meowhome-storage" / "helper.py")
helper = importlib.util.module_from_spec(_MODULE)
_MODULE.loader.exec_module(helper)


class StorageHelperTests(unittest.TestCase):
    def setUp(self):
        self.values = dict(resource_id="a" * 32,
                           filesystem_uuid="12345678-1234-5678-1234-567812345678",
                           size_bytes=MIN_SIZE, inode_limit=4096)

    def invoke(self, payload=None, argv=None, *, result=None, error=None):
        if payload is None:
            payload = json.dumps(self.values).encode()
        output = io.StringIO()
        errors = io.StringIO()
        with patch.object(helper, "StorageAdapter") as adapter, \
                patch.object(helper.sys, "stdin", io.TextIOWrapper(io.BytesIO(payload))), \
                patch.object(helper.sys, "stdout", output), \
                patch.object(helper.sys, "stderr", errors):
            operation = argv[0] if argv and argv[0] in helper.OPERATIONS else "prepare"
            method = getattr(adapter.return_value, {"layout": "initialize_layout", "verify-layout": "validate_layout", "sites": "initialize_sites", "verify-sites": "validate_sites"}.get(operation, operation))
            method.return_value = result
            method.side_effect = error
            code = helper.main(["prepare"] if argv is None else argv)
        self.assertEqual(errors.getvalue(), "")
        self.assertEqual(len(output.getvalue().splitlines()), 1)
        return code, json.loads(output.getvalue()), adapter

    def test_fixed_operations_and_root(self):
        for operation in ("prepare", "inspect", "attach", "detach"):
            with self.subTest(operation=operation):
                code, response, adapter = self.invoke(argv=[operation])
                self.assertEqual(code, 0)
                self.assertEqual(response, {"ok": True, "result": None})
                adapter.assert_called_once_with(Path("/storage"))
                self.assertEqual(adapter.return_value.method_calls,
                                 [getattr(call, operation)(StorageSpec(**self.values))])

    def test_layout_uses_fixed_mount_and_bounded_paired_identity(self):
        self.assertEqual(helper.OPERATIONS, ("prepare", "inspect", "attach", "detach", "verify-attachment",
                                            "layout", "verify-layout", "sites", "verify-sites"))
        for operation, identity in ((op, uid) for op in ("layout", "verify-layout") for uid in (10000, 60000)):
            with self.subTest(identity=identity):
                payload = json.dumps(dict(self.values, uid=identity, gid=identity)).encode()
                code, response, adapter = self.invoke(payload, [operation], result={"ready": True})
                self.assertEqual((code, response), (0, {"ok": True, "result": {"ready": True}}))
                adapter.assert_called_once_with(Path("/storage"))
                self.assertEqual(adapter.return_value.method_calls, [getattr(call, {"layout": "initialize_layout", "verify-layout": "validate_layout", "sites": "initialize_sites", "verify-sites": "validate_sites"}[operation])(
                    StorageSpec(**self.values), identity, identity, Path("/customer"))])

    def test_invalid_layout_requests_refused_before_adapter(self):
        values = dict(self.values, uid=10000, gid=10000)
        invalid = [dict(self.values), {k: v for k, v in values.items() if k != "gid"}]
        for uid, gid in ((True, True), (10000, True), ("10000", 10000), (10000, "10000"),
                         (10000.0, 10000), (10000, 10000.0), (None, 10000),
                         (9999, 9999), (60001, 60001), (10000, 10001), (-1, -1)):
            invalid.append(dict(values, uid=uid, gid=gid))
        for field in ("path", "mount_root", "root", "profile", "options"):
            invalid.append(dict(values, **{field: "/tmp"}))
        payloads = [json.dumps(value).encode() for value in invalid]
        valid = json.dumps(values).encode()
        payloads.extend(valid[:-1] + b', "' + field + b'": 10000}' for field in (b"uid", b"gid"))
        for operation, payload in ((op, raw) for op in ("layout", "verify-layout") for raw in payloads):
            with self.subTest(operation=operation, payload=payload):
                code, response, adapter = self.invoke(payload, [operation])
                self.assertEqual((code, response), (1, {"ok": False, "code": "refused"}))
                adapter.assert_not_called()

    def test_sites_dispatch_and_profile_validation(self):
        values = dict(self.values, uid=10000, gid=10000, profile_id='isolated-v2',
                      site_ids=['b' * 32])
        code, response, adapter = self.invoke(json.dumps(values).encode(), ['sites'])
        self.assertEqual(code, 0)
        self.assertEqual(adapter.return_value.method_calls, [call.initialize_sites(
            StorageSpec(**self.values), 10000, 10000, Path('/customer'), site_ids=['b' * 32])])
        code, response, adapter = self.invoke(json.dumps(values).encode(), ['verify-sites'])
        self.assertEqual(code, 0)
        self.assertEqual(adapter.return_value.method_calls, [call.validate_sites(
            StorageSpec(**self.values), 10000, 10000, Path('/customer'), site_ids=['b' * 32])])
        for changes in ({'profile_id': 'isolated-v1'}, {'site_ids': []},
                        {'site_ids': ['../db']}, {'site_ids': ['b' * 32] * 2},
                        {'gid': 10001}, {'mount_root': '/tmp'}):
            code, response, adapter = self.invoke(json.dumps(dict(values, **changes)).encode(), ['sites'])
            self.assertEqual(code, 1)
            adapter.assert_not_called()
        for operation, method in (('layout', 'initialize_layout'), ('verify-layout', 'validate_layout')):
            payload = dict(self.values, uid=10000, gid=10000, profile_id='isolated-v2')
            code, response, adapter = self.invoke(json.dumps(payload).encode(), [operation])
            self.assertEqual(code, 0)
            self.assertEqual(adapter.return_value.method_calls, [getattr(call, method)(
                StorageSpec(**self.values), 10000, 10000, Path('/customer'), profile_id='isolated-v2')])

    def test_existing_operations_reject_layout_identity(self):
        payload = json.dumps(dict(self.values, uid=10000, gid=10000)).encode()
        for operation in ("prepare", "inspect", "attach", "detach"):
            with self.subTest(operation=operation):
                code, response, adapter = self.invoke(payload, [operation])
                self.assertEqual((code, response), (1, {"ok": False, "code": "refused"}))
                adapter.assert_not_called()

    def test_prepare_serializes_path(self):
        code, response, _ = self.invoke(result=Path("/storage") / ("a" * 32 + ".ext4"))
        self.assertEqual(code, 0)
        self.assertEqual(response["result"], str(Path("/storage") / ("a" * 32 + ".ext4")))

    def test_invalid_requests_refused_before_adapter(self):
        valid = json.dumps(self.values).encode()
        invalid = [b"{", b"[]", b"null", b"1", b"\xff", b"{}",
                   valid + b" {}", b" " * 4097,
                   valid[:-1] + b', "resource_id": "' + b"a" * 32 + b'"}',
                   json.dumps(dict(self.values, root="/tmp")).encode(),
                   json.dumps(dict(self.values, resource_id="../escape")).encode(),
                   json.dumps(dict(self.values, size_bytes=True)).encode(),
                   valid.replace(str(MIN_SIZE).encode(), b"NaN")]
        for payload in invalid:
            with self.subTest(payload=payload[:100]):
                code, response, adapter = self.invoke(payload)
                self.assertEqual((code, response), (1, {"ok": False, "code": "refused"}))
                adapter.assert_not_called()

    def test_request_limit_accepts_exact_boundary(self):
        raw = json.dumps(self.values).encode()
        code, _, adapter = self.invoke(raw + b" " * (4096 - len(raw)))
        self.assertEqual(code, 0)
        adapter.assert_called_once()

    def test_unknown_operations_and_extra_arguments_refused(self):
        for argv in ([], ["exec"], ["prepare", "/tmp"], ["layout", "/tmp"], ["verify-layout", "/tmp"],
                     ["initialize_layout"], ["--help"], ["__class__"]):
            code, response, adapter = self.invoke(argv=argv)
            self.assertEqual((code, response), (1, {"ok": False, "code": "refused"}))
            adapter.assert_not_called()

    def test_error_classification_never_exposes_details(self):
        for error, expected in ((StorageBusyError("secret"), "busy"),
                                (RecoveryRequiredError("secret"), "recovery_required"),
                                (StorageError("secret"), "refused"),
                                (subprocess.CalledProcessError(1, "secret", stderr=b"secret"), "refused"),
                                (RuntimeError("secret"), "refused")):
            for operation in ("prepare", "layout", "verify-layout"):
                with self.subTest(error=type(error).__name__, operation=operation):
                    values = dict(self.values, uid=10000, gid=10000) if operation in ("layout", "verify-layout") else self.values
                    code, response, _ = self.invoke(json.dumps(values).encode(), [operation], error=error)
                    self.assertEqual((code, response), (1, {"ok": False, "code": expected}))


if __name__ == "__main__":
    unittest.main()

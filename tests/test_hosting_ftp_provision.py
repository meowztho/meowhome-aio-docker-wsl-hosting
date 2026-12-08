"""Focused tests for the opt-in inactive customer FTP provisioning path."""
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from assets.tools import hosting_provision as provision
from assets.tools.hosting_storage import MIN_SIZE, StorageSpec


class FtpSettingsTests(unittest.TestCase):
    def test_disabled_is_legacy_and_enabled_requires_complete_canonical_values(self):
        self.assertIsNone(provision._ftp_settings({}))
        self.assertIsNone(provision._ftp_settings({"MEOWHOME_CUSTOMER_FTP_ENABLED": "0"}))
        base = {"MEOWHOME_CUSTOMER_FTP_ENABLED": "1",
                "MEOWHOME_CUSTOMER_FTP_HOSTNAME": "ftp.example.test",
                "MEOWHOME_CUSTOMER_FTP_CERT_NAME": "example.test",
                "MEOWHOME_CUSTOMER_FTP_PASSIVE_ADDRESS": "192.0.2.10"}
        self.assertEqual(provision._ftp_settings(base), {
            "hostname": "ftp.example.test", "cert_name": "example.test",
            "passive_address": "192.0.2.10"})
        for bad in ({**base, "MEOWHOME_CUSTOMER_FTP_ENABLED": "true"},
                    {**base, "MEOWHOME_CUSTOMER_FTP_HOSTNAME": ""},
                    {**base, "MEOWHOME_CUSTOMER_FTP_CERT_NAME": ""},
                    {**base, "MEOWHOME_CUSTOMER_FTP_PASSIVE_ADDRESS": "192.0.2.010"},
                    {**base, "MEOWHOME_CUSTOMER_FTP_PASSIVE_ADDRESS": "2001:db8::1"}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                provision._ftp_settings(bad)


class FtpHelperCommandTests(unittest.TestCase):
    def test_fixed_helper_is_offline_readonly_for_inspect_and_checks_response(self):
        project = Path("/srv/meowhome")
        spec = StorageSpec("b" * 32, "12345678-1234-5678-1234-567812345678", MIN_SIZE, 4096)
        identity = {"uid": 23000, "gid": 23000}
        image = "sha256:" + "a" * 64
        captured = {}

        def run(_project, command, **kwargs):
            captured.update(command=command, request=json.loads(kwargs["input"]), kwargs=kwargs)
            return json.dumps({"ready": True, "image_id": image, "uid": 23000, "gid": 23000,
                               "auth_sha256": "c" * 64, "generation_sha256": "d" * 64})

        with patch.object(provision, "_run", side_effect=run), \
                patch.object(provision, "assert_engine") as engine:
            result = provision._ftp_state(project, spec, identity, image, {},
                host_project="/srv/meowhome,customer", operation="inspect")
        engine.assert_not_called()  # _run owns the engine check.
        command = captured["command"]
        self.assertIn("--network", command)
        self.assertEqual(command[command.index("--network") + 1], "none")
        self.assertIn("--read-only", command)
        self.assertEqual(command[command.index("--cap-drop") + 1], "ALL")
        self.assertTrue(any("volume-subpath=ftp-etc,readonly" in part for part in command))
        for script in ("ftp/runtime_state.py", "ftp/meowftp.py", "runtime_engine.py"):
            self.assertIn(f'type=bind,"src=/srv/meowhome,customer/tools/{script}",dst=/meowhome-tools/{script},readonly',
                          command)
        self.assertNotIn("ftp.example.test", command)
        self.assertNotIn("private-password", json.dumps(command))
        self.assertEqual(result["generation_sha256"], "d" * 64)
        self.assertEqual(captured["request"], {"image_id": image, "uid": 23000, "gid": 23000,
                                                "operation": "inspect"})

        for invalid in ({"ready": 1, "image_id": image, "uid": 23000, "gid": 23000,
                         "auth_sha256": "c" * 64, "generation_sha256": "d" * 64},
                        {"ready": True, "image_id": image, "uid": 23000, "gid": 23000,
                         "auth_sha256": "c" * 64, "generation_sha256": "d" * 64, "extra": "x"}):
            with patch.object(provision, "_run", return_value=json.dumps(invalid)), \
                    self.assertRaisesRegex(ValueError, "response"):
                provision._ftp_state(project, spec, identity, image, {}, host_project="/srv/meowhome",
                                     operation="inspect")


@unittest.skipUnless(os.name == "posix" and os.geteuid() == 0,
                     "full profile: requires disposable POSIX root metadata")
class InactiveFtpProvisionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.project = Path(self.temp.name)
        self.customer_id = "a" * 32
        self.spec = StorageSpec("b" * 32, "12345678-1234-5678-1234-567812345678", MIN_SIZE, 4096)
        self.identity = {"uid": 23000, "gid": 23000, "profile_id": "isolated-v2"}
        self.customer = {"id": self.customer_id, "status": "suspended", "revision": 4}
        self.values = {"MEOWHOME_HOST_PROJECT_DIR": str(self.project), "PUID": "1000", "PGID": "1000",
            "MEOWHOME_CUSTOMER_FTP_ENABLED": "1", "MEOWHOME_CUSTOMER_FTP_HOSTNAME": "ftp.example.test",
            "MEOWHOME_CUSTOMER_FTP_CERT_NAME": "example.test",
            "MEOWHOME_CUSTOMER_FTP_PASSIVE_ADDRESS": "192.0.2.10",
            "MEOWHOME_CUSTOMER_FTP_IMAGE": "sha256:" + "e" * 64}
        self.store = unittest.mock.Mock()
        self.store.get_ftp_endpoint.return_value = {"customer_id": self.customer_id, "revision": 0,
            "control_port": None, "passive_min": None, "passive_max": None}
        self.store.get_managed_lifecycle_intent.side_effect = provision.NotFoundError("No lifecycle intent")
        self.store.list_customers.return_value = [self.customer]
        self.store.list_site_domains.return_value = [{"id": "c" * 32, "customer_id": self.customer_id,
                                                       "domain": "example.test"}]
        self.store.get_customer_storage.return_value = {"storage_id": self.spec.resource_id,
            "filesystem_uuid": self.spec.filesystem_uuid, "size_bytes": self.spec.size_bytes,
            "inode_limit": self.spec.inode_limit}
        self.store.get_customer_runtime.return_value = self.identity
        self.store.reserve_customer_runtime.return_value = self.identity
        self.patches = []
        def mock(obj, name, **kwargs):
            p = patch.object(obj, name, **kwargs)
            value = p.start()
            self.patches.append(p)
            return value
        self.mock = mock
        self.mock(provision, "engine_policy", return_value={"mode": "multi"})
        self.mock(provision, "assert_engine")
        self.mock(provision, "collect_unavailable_ids", return_value=set())
        self.mock(provision, "render_runtime", return_value={"files": {}, "compose": {}})
        self.mock(provision, "render_ftp_runtime", return_value={"auth": {"users.txt": "", "users.d": {}},
              "compose": {"services": {}, "volumes": {}, "networks": {}}})
        self.mock(provision, "with_ftp_runtime", side_effect=lambda _web, _ftp, state, pem:
                  {"files": {"ftp-vsftpd.pem": pem}, "compose": {}, "ftp_state": state})
        self.mock(provision, "publish_runtime", return_value=self.project / "bundle")
        self.mock(provision, "replace_runtime", return_value=self.project / "bundle")
        self.mock(provision, "validate_replacement")
        self.mock(provision, "replacement_pending", return_value=False)
        self.mock(provision, "_require_idle_runtime")
        self.mock(provision, "_run", side_effect=AssertionError("unexpected Docker boundary"))
        self.mock(provision, "StorageAdapter")
        self.mock(provision, "_helper", side_effect=["/dev/loop7",
            {"ready": True, "resource_id": self.spec.resource_id, "uid": 23000, "gid": 23000,
             "profile_id": "isolated-v2"},
            {"ready": True, "resource_id": self.spec.resource_id, "uid": 23000, "gid": 23000,
             "profile_id": "isolated-v2", "site_ids": ["c" * 32]}])
        self.mock(provision, "_volume", return_value="meowhome-" + self.spec.resource_id)
        self.mock(provision.core, "read_env", return_value=self.values)
        self.mock(provision.core, "duplicate_env_keys", return_value=[])
        self.mock(provision.core, "prepare_storage_image")
        self.mock(provision.core, "require_compose", return_value=["docker", "compose"])
        self.mock(provision, "customer_account_records", return_value=[{"customer_id": self.customer_id,
            "username": "customer", "pass_hash": "$6$hash", "enabled": True, "site_ids": ["c" * 32]}])
        self.mock(provision, "read_pem", return_value=b"fixture PEM bytes")
        self.mock(provision, "_ftp_state", side_effect=lambda *a, operation, **kw:
            {"ready": True, "image_id": self.values["MEOWHOME_CUSTOMER_FTP_IMAGE"], "uid": 23000, "gid": 23000}
            if operation in {"initialize", "verify"} else
            {"ready": True, "image_id": self.values["MEOWHOME_CUSTOMER_FTP_IMAGE"], "uid": 23000, "gid": 23000,
             "auth_sha256": "c" * 64, "generation_sha256": "d" * 64})

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()

    def test_new_v2_publishes_only_after_layout_and_ftp_initialize_inspect(self):
        events = unittest.mock.Mock()
        events.attach_mock(provision._helper, "layout")
        events.attach_mock(provision._ftp_state, "ftp")
        events.attach_mock(provision.publish_runtime, "publish")
        result = provision.prepare_runtime(self.project, self.store, self.customer_id, "intent", 3)
        self.assertEqual(result["customer_status"], "suspended")
        self.assertFalse(result["services_started"])
        self.assertTrue(result["ftp_prepared"])
        self.assertEqual([c[0] for c in events.mock_calls], ["layout", "layout", "layout", "ftp", "ftp", "publish"])
        self.assertEqual([call.args[3] for call in provision._helper.call_args_list],
                         ["attach", "layout", "sites"])
        self.assertEqual([call.kwargs["operation"] for call in provision._ftp_state.call_args_list],
                         ["initialize", "inspect"])
        self.assertEqual(provision.customer_account_records.call_args.kwargs["database_path"],
                         self.project / "ftp" / "users.sqlite")
        self.assertEqual(provision.read_pem.call_args.kwargs,
                         {"hostname": "ftp.example.test"})
        provision.publish_runtime.assert_called_once()
        provision.publish_runtime.assert_called_once_with(self.project, self.customer_id, 23000, 23000,
            unittest.mock.ANY, require_existing=False)
        self.assertEqual(provision.render_ftp_runtime.call_args.kwargs, {})

    def assign_endpoint(self):
        endpoint = {"customer_id": self.customer_id, "revision": 1,
                    "control_port": 24021, "passive_min": 24100, "passive_max": 24109}
        self.store.get_ftp_endpoint.return_value = endpoint
        return endpoint

    def test_new_ftp_renders_assigned_passive_range(self):
        self.assign_endpoint()
        provision.prepare_runtime(self.project, self.store, self.customer_id, "intent", 3)
        self.assertEqual(provision.render_ftp_runtime.call_args.kwargs,
                         {"passive_min": 24100, "passive_max": 24109})
        self.assertTrue(all(call.kwargs == {"require_available": True}
                            for call in self.store.get_ftp_endpoint.call_args_list))

    def assert_no_ftp_work(self):
        provision.read_pem.assert_not_called()
        self.store.get_ftp_endpoint.assert_not_called()
        provision.customer_account_records.assert_not_called()
        provision.render_ftp_runtime.assert_not_called()
        provision._ftp_state.assert_not_called()

    def test_web_only_prepare_skips_unavailable_ftp_certificate_and_publishes_web_bundle(self):
        provision.read_pem.side_effect = ValueError("missing FTP certificate")
        result = provision.prepare_runtime(self.project, self.store, self.customer_id, "intent", 3,
                                           web_only=True)
        self.assertTrue(result["prepared"])
        self.assertNotIn("ftp_prepared", result)
        self.assertEqual(self.values["MEOWHOME_CUSTOMER_FTP_ENABLED"], "1")
        provision.publish_runtime.assert_called_once_with(
            self.project, self.customer_id, 23000, 23000, provision.render_runtime.return_value,
            require_existing=False)
        self.assert_no_ftp_work()

    def test_web_only_update_does_not_add_ftp_to_published_web_bundle(self):
        self.existing(version=1)
        provision.read_pem.side_effect = ValueError("missing FTP certificate")
        result = provision.update_runtime(self.project, self.store, self.customer_id, 4,
                                          self.saved["manifest_sha256"], web_only=True)
        self.assertTrue(result["updated"])
        self.assertNotIn("ftp_prepared", result)
        self.assertEqual(provision.replace_runtime.call_args.args[-1], provision.render_runtime.return_value)
        self.assert_no_ftp_work()

    def test_web_only_requests_refuse_published_ftp_before_storage_steps(self):
        self.existing()
        for call in (
            lambda: provision.prepare_runtime(self.project, self.store, self.customer_id, "intent", 3,
                                              web_only=True),
            lambda: provision.update_runtime(self.project, self.store, self.customer_id, 4,
                                             self.saved["manifest_sha256"], web_only=True),
        ):
            with self.assertRaisesRegex(ValueError, "cannot remove managed FTP"):
                call()
        provision.core.prepare_storage_image.assert_not_called()
        provision.StorageAdapter.assert_not_called()
        provision._helper.assert_not_called()
        provision._volume.assert_not_called()
        provision.publish_runtime.assert_not_called()
        provision.replace_runtime.assert_not_called()
        self.assert_no_ftp_work()

    def test_web_only_prepare_refuses_pending_replacement_before_storage_steps(self):
        self.existing(version=1)
        provision.replacement_pending.return_value = True
        with self.assertRaisesRegex(ValueError, "exact runtime update retry"):
            provision.prepare_runtime(self.project, self.store, self.customer_id, "intent", 3, web_only=True)
        provision.core.prepare_storage_image.assert_not_called()
        provision._helper.assert_not_called()
        provision.publish_runtime.assert_not_called()

    def test_recovery_preserves_published_web_bundle_despite_ftp_default(self):
        self.existing(version=1)
        provision.read_pem.side_effect = ValueError("missing FTP certificate")
        result = provision.recover_runtime(self.project, self.store, self.customer_id)
        self.assertTrue(result["recovered"])
        self.assertNotIn("ftp_prepared", result)
        provision.publish_runtime.assert_called_once_with(
            self.project, self.customer_id, 23000, 23000, provision.render_runtime.return_value,
            require_existing=True)
        self.assert_no_ftp_work()

    def test_invalid_configuration_or_certificate_refuses_before_database_or_mutation(self):
        original = dict(self.values)
        for change in ({"MEOWHOME_CUSTOMER_FTP_ENABLED": "maybe"},
                       {"MEOWHOME_CUSTOMER_FTP_HOSTNAME": ""},
                       {"MEOWHOME_CUSTOMER_FTP_PASSIVE_ADDRESS": "192.0.2.010"}):
            with self.subTest(change=change):
                self.values.clear()
                self.values.update(original)
                self.values.update(change)
                with self.assertRaises(ValueError):
                    provision.prepare_runtime(self.project, self.store, self.customer_id, "intent", 3)
                provision._helper.assert_not_called()
                provision.publish_runtime.assert_not_called()
                provision.customer_account_records.assert_not_called()
        self.values.clear()
        self.values.update(original)
        provision.read_pem.side_effect = ValueError("bad certificate")
        with self.assertRaisesRegex(ValueError, "bad certificate"):
            provision.prepare_runtime(self.project, self.store, self.customer_id, "intent", 3)
        provision.customer_account_records.assert_not_called()
        provision._helper.assert_not_called()
        provision.publish_runtime.assert_not_called()

    def existing(self, version=2):
        path = self.project / ".hosting-runtime" / self.customer_id
        path.mkdir(parents=True)
        storage = self.project / ".hosting-storage"
        storage.mkdir(mode=0o700)
        (storage / ".runtime-prepare.lock").touch(mode=0o600)
        self.saved = {"manifest_sha256": "a" * 64, "manifest": {"version": version,
            "ftp_state": {"image_id": self.values["MEOWHOME_CUSTOMER_FTP_IMAGE"],
                          "auth_sha256": "c" * 64, "generation_sha256": "d" * 64}},
                      "files": {"ftp-vsftpd.pem": b"recorded certificate"},
                      "compose": {"services": {"c" + self.customer_id + "_ftp": {
                          "environment": {"FTP_PUBLIC_HOST": "192.0.2.22",
                                          "FTP_PASV_MIN": "25100", "FTP_PASV_MAX": "25109"}}}}}
        self.mock(provision, "read_runtime_snapshot", return_value=self.saved)

    def test_recovery_only_reads_state_and_retains_recorded_certificate(self):
        self.existing()
        self.assign_endpoint()
        self.values["MEOWHOME_CUSTOMER_FTP_ENABLED"] = "0"
        result = provision.recover_runtime(self.project, self.store, self.customer_id)
        self.assertTrue(result["recovered"])
        provision.read_pem.assert_not_called()
        self.store.get_ftp_endpoint.assert_not_called()
        self.assertEqual(provision.render_ftp_runtime.call_args.args[-1], "192.0.2.22")
        self.assertEqual(provision.render_ftp_runtime.call_args.kwargs,
                         {"passive_min": 25100, "passive_max": 25109})
        self.assertEqual([c.kwargs["operation"] for c in provision._ftp_state.call_args_list],
                         ["verify", "inspect"])
        self.assertEqual([c.args[3] for c in provision._helper.call_args_list],
                         ["attach", "verify-layout", "verify-sites"])
        self.assertEqual(provision.with_ftp_runtime.call_args.args[-1], "recorded certificate")
        provision.core.prepare_storage_image.assert_not_called()
        provision.replace_runtime.assert_not_called()
        self.assertTrue(all(c.kwargs["require_existing"] for c in provision.publish_runtime.call_args_list))

    def test_update_uses_recorded_generation_and_manifest(self):
        self.existing()
        self.assign_endpoint()
        result = provision.update_runtime(self.project, self.store, self.customer_id, 4, "a" * 64)
        self.assertTrue(result["updated"])
        calls = provision._ftp_state.call_args_list
        self.assertEqual([c.kwargs["operation"] for c in calls], ["refresh", "inspect"])
        self.assertEqual(calls[0].kwargs["expected_generation"], "d" * 64)
        self.assertEqual(provision.render_ftp_runtime.call_args.kwargs,
                         {"passive_min": 24100, "passive_max": 24109})
        self.assertEqual(provision.replace_runtime.call_args.kwargs["expected_manifest_sha256"], "a" * 64)
        provision.publish_runtime.assert_not_called()
        provision.core.prepare_storage_image.assert_not_called()

    def test_stale_manifest_and_retained_reference_precede_state_writes(self):
        self.existing(version=1)
        with self.assertRaisesRegex(ValueError, "revision conflict"):
            provision.update_runtime(self.project, self.store, self.customer_id, 4, "0" * 64)
        provision._helper.assert_not_called()
        provision._ftp_state.assert_not_called()
        provision._require_idle_runtime.side_effect = ValueError("retained reference")
        with self.assertRaisesRegex(ValueError, "retained reference"):
            provision.update_runtime(self.project, self.store, self.customer_id, 4, "a" * 64)
        provision._helper.assert_not_called()
        provision._ftp_state.assert_not_called()

    def test_existing_web_runtime_requires_explicit_ftp_upgrade(self):
        self.existing(version=1)
        with self.assertRaisesRegex(ValueError, "explicit runtime update"):
            provision.prepare_runtime(self.project, self.store, self.customer_id, "intent", 3)
        provision._helper.assert_not_called()
        provision._ftp_state.assert_not_called()

    def test_completed_update_retry_is_checked_before_helpers(self):
        self.existing()
        provision.validate_replacement.side_effect = ValueError("not an exact retry")
        with self.assertRaisesRegex(ValueError, "not an exact retry"):
            provision.update_runtime(self.project, self.store, self.customer_id, 4, "0" * 64)
        provision._helper.assert_not_called()
        provision._ftp_state.assert_not_called()

    def test_current_digest_pending_journal_is_checked_before_helpers(self):
        self.existing()
        provision.validate_replacement.side_effect = ValueError("Conflicting pending runtime replacement")
        with self.assertRaisesRegex(ValueError, "Conflicting pending"):
            provision.update_runtime(self.project, self.store, self.customer_id, 4, "a" * 64)
        provision._helper.assert_not_called()
        provision._ftp_state.assert_not_called()
        provision._volume.assert_not_called()
        provision.replace_runtime.assert_not_called()

    def test_pending_web_upgrade_refuses_before_writable_ftp_or_sites(self):
        self.existing(version=1)
        provision.replacement_pending.return_value = True
        provision._ftp_state.side_effect = ValueError("No initialized FTP state")
        with self.assertRaisesRegex(ValueError, "No initialized FTP state"):
            provision.update_runtime(self.project, self.store, self.customer_id, 4, "a" * 64)
        self.assertEqual([c.args[3] for c in provision._helper.call_args_list], ["attach", "verify-layout"])
        self.assertEqual([c.kwargs["operation"] for c in provision._ftp_state.call_args_list], ["inspect"])
        self.assertTrue(provision._volume.call_args.kwargs["require_existing"])
        provision.replace_runtime.assert_not_called()

    def test_changed_pending_ftp_upgrade_refuses_before_writable_ftp_or_sites(self):
        self.existing(version=1)
        provision.replacement_pending.return_value = True
        provision.validate_replacement.side_effect = ValueError("Conflicting pending runtime replacement")
        with self.assertRaisesRegex(ValueError, "Conflicting pending"):
            provision.update_runtime(self.project, self.store, self.customer_id, 4, "a" * 64)
        self.assertEqual([c.args[3] for c in provision._helper.call_args_list], ["attach", "verify-layout"])
        self.assertEqual([c.kwargs["operation"] for c in provision._ftp_state.call_args_list], ["inspect"])
        provision.replace_runtime.assert_not_called()

    def test_matching_pending_ftp_upgrade_validates_before_sites_and_initialize(self):
        self.existing(version=1)
        provision.replacement_pending.return_value = True
        events = unittest.mock.Mock()
        events.attach_mock(provision._helper, "layout")
        events.attach_mock(provision._ftp_state, "ftp")
        events.attach_mock(provision.validate_replacement, "validate")
        provision.update_runtime(self.project, self.store, self.customer_id, 4, "a" * 64)
        self.assertEqual([c[0] for c in events.mock_calls],
                         ["layout", "layout", "ftp", "validate", "layout", "ftp", "ftp"])
        self.assertEqual([c.kwargs["operation"] for c in provision._ftp_state.call_args_list],
                         ["inspect", "initialize", "inspect"])

    def test_changed_account_snapshot_refuses_before_allocation(self):
        provision.customer_account_records.side_effect = [[{"source": "first"}], [{"source": "changed"}]]
        with self.assertRaisesRegex(ValueError, "FTP source changed"):
            provision.prepare_runtime(self.project, self.store, self.customer_id, "intent", 3)
        provision._helper.assert_not_called()
        provision.core.prepare_storage_image.assert_not_called()

    def test_endpoint_assignment_during_allocation_blocks_helpers(self):
        provision.core.prepare_storage_image.side_effect = lambda *_args: self.assign_endpoint()
        with self.assertRaisesRegex(ValueError, "FTP endpoint changed"):
            provision.prepare_runtime(self.project, self.store, self.customer_id, "intent", 3)
        provision._helper.assert_not_called()
        provision._ftp_state.assert_not_called()
        provision.publish_runtime.assert_not_called()

    def test_endpoint_edit_during_ftp_refresh_blocks_replacement(self):
        self.existing()
        endpoint = self.assign_endpoint()
        state = provision._ftp_state.side_effect

        def refresh(*args, operation, **kwargs):
            if operation == "refresh":
                self.store.get_ftp_endpoint.return_value = {**endpoint, "revision": 2, "control_port": 24022}
            return state(*args, operation=operation, **kwargs)

        provision._ftp_state.side_effect = refresh
        with self.assertRaisesRegex(ValueError, "FTP endpoint changed"):
            provision.update_runtime(self.project, self.store, self.customer_id, 4, "a" * 64)
        provision.replace_runtime.assert_not_called()

    def test_disabled_setting_never_reads_ftp_or_certificate(self):
        self.values["MEOWHOME_CUSTOMER_FTP_ENABLED"] = "0"
        result = provision.prepare_runtime(self.project, self.store, self.customer_id, "intent", 3)
        self.assertNotIn("ftp_prepared", result)
        provision.read_pem.assert_not_called()
        provision.customer_account_records.assert_not_called()
        self.store.get_ftp_endpoint.assert_not_called()
        provision._ftp_state.assert_not_called()

    def test_recovery_follows_recorded_version_instead_of_global_toggle(self):
        self.existing(version=1)
        self.identity["profile_id"] = "isolated-v1"
        provision._helper.side_effect = ["/dev/loop7", {"ready": True,
            "resource_id": self.spec.resource_id, "uid": 23000, "gid": 23000, "profile_id": "isolated-v1"}]
        result = provision.recover_runtime(self.project, self.store, self.customer_id)
        self.assertNotIn("ftp_prepared", result)
        provision.customer_account_records.assert_not_called()
        provision.read_pem.assert_not_called()
        provision._ftp_state.assert_not_called()

    def test_new_reference_during_allocation_blocks_all_helpers(self):
        referenced = False
        def allocate(*args):
            nonlocal referenced
            referenced = True
        def idle(*args, **kwargs):
            if referenced:
                raise ValueError("retained reference")
        provision.core.prepare_storage_image.side_effect = allocate
        provision._require_idle_runtime.side_effect = idle
        with self.assertRaisesRegex(ValueError, "retained reference"):
            provision.prepare_runtime(self.project, self.store, self.customer_id, "intent", 3)
        provision._helper.assert_not_called()
        provision._volume.assert_not_called()
        provision._ftp_state.assert_not_called()

    def test_new_reference_after_layout_blocks_sites_and_auth(self):
        responses = iter(provision._helper.side_effect)
        def helper(*args, **kwargs):
            response = next(responses)
            if args[3] == "layout":
                provision._require_idle_runtime.side_effect = ValueError("retained reference")
            return response
        provision._helper.side_effect = helper
        with self.assertRaisesRegex(ValueError, "retained reference"):
            provision.prepare_runtime(self.project, self.store, self.customer_id, "intent", 3)
        self.assertEqual([c.args[3] for c in provision._helper.call_args_list], ["attach", "layout"])
        provision._ftp_state.assert_not_called()


if __name__ == "__main__":
    unittest.main()

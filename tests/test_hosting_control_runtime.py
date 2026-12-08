"""Real HTTP routing checks with every engine and CLI boundary mocked."""
import http.client
import json
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch

from tests.test_control_adapter import control
from assets.tools.runtime_engine import EnginePolicyError


class HostingControlRuntimeTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.project = Path(temporary.name)
        for name, value in (("admin", "a"), ("certbot", "b")):
            (self.project / name).write_text(value * 64)
        for name, value in (("PROJECT_DIR", self.project), ("ADMIN_TOKEN_FILE", self.project / "admin"),
                            ("CERTBOT_TOKEN_FILE", self.project / "certbot")):
            patcher = patch.object(control, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        engine_patch = patch.object(control, "assert_engine")
        self.engine = engine_patch.start()
        self.addCleanup(engine_patch.stop)
        run_patch = patch.object(control, "run", side_effect=AssertionError("Unexpected CLI boundary"))
        self.run = run_patch.start()
        self.addCleanup(run_patch.stop)
        self.server = control.ThreadingHTTPServer(("127.0.0.1", 0), control.Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": .01}, daemon=True)
        self.thread.start()
        self.addCleanup(self.stop_server)
        self.cid = "c" * 32
        self.payload = {"customer_id": self.cid, "revision": 4, "request_id": "intent_unchanged_1234"}

    def stop_server(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(2)

    def post(self, operation, body=None, token="a"):
        return self.request("POST", "runtime-" + operation, json.dumps(body or {}), token)

    def request(self, method, operation, body=None, token="a"):
        connection = http.client.HTTPConnection(*self.server.server_address, timeout=3)
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = "Bearer " + token * 64
        connection.request(method, "/v1/hosting/" + operation, body, headers)
        response = connection.getresponse()
        result = response.status, json.loads(response.read())
        connection.close()
        return result

    def success(self, result=None):
        self.run.side_effect = None
        self.run.return_value = subprocess.CompletedProcess([], 0, json.dumps(result or {"customer_id": self.cid}), "")

    def test_admin_authentication_and_certbot_exclusion(self):
        for operation in ("prepare", "update", "recover", "config", "stop"):
            for token, expected in ((None, 401), ("b", 403)):
                with self.subTest(operation=operation, token=token):
                    self.assertEqual(self.request("POST", "runtime-" + operation, token=token)[0], expected)
        self.run.assert_not_called()
        self.engine.assert_not_called()

    def test_customer_account_inventory_only_exposes_admin_metadata(self):
        route = "ftp-accounts?customer_id=" + self.cid
        for token, expected in ((None, 401), ("b", 403)):
            self.assertEqual(self.request("GET", route, token=token)[0], expected)
        self.assertEqual(self.request("GET", "ftp-accounts?customer_id=")[0], 400)
        with patch.object(control, "engine_policy", return_value={"mode": "single"}):
            self.assertEqual(self.request("GET", route)[0], 409)
        self.run.assert_not_called()
        account = dict(resource_id="1" * 32, username="files", revision=1, enabled=False, site_ids=[])
        response = dict(customer_id=self.cid, accounts=[dict(account, pass_hash="fixture-private")],
                        sites={}, unbound_resource_ids=[], database_state="ready")
        self.run.side_effect = None
        self.run.return_value = subprocess.CompletedProcess([], 0, json.dumps(response), "")
        with patch.object(control, "engine_policy", return_value={"mode": "multi"}):
            status, receipt = self.request("GET", route)
        self.assertEqual(status, 200)
        self.assertEqual(receipt["result"]["accounts"], [account])
        self.assertNotIn("fixture-private", json.dumps(receipt))
        self.assertEqual(self.run.call_args.args[0][-3:], ["ftp-accounts", self.cid, "--json"])

    def test_admin_site_assignment_pins_customer_and_checks_public_receipt(self):
        resource, site = "1" * 32, "2" * 32
        body = dict(customer_id=self.cid, resource_id=resource, revision=3, site_ids=[site])

        def save(fields, token="a"):
            return self.request("POST", "ftp-account-sites", json.dumps(fields), token)

        for token, status in ((None, 401), ("b", 403)):
            self.assertEqual(save(body, token)[0], status)
        self.engine.assert_not_called()
        for changed in ({"revision": True}, {"site_ids": [site, site]}, {"site_ids": []},
                        {"resource_id": "invalid"}, {"customer_id": ""}, {"extra": 1}):
            self.assertEqual(save({**body, **changed})[0], 400)
        self.run.assert_not_called()
        self.success({"resource_id": resource, "site_ids": [site], "revision": 4, "pass_hash": "fixture-private"})
        self.assertEqual(save(body), (200, {"ok": True}))
        self.assertEqual(self.run.call_args.args[0][-10:],
                         ["hosting", "ftp-account-sites", "--json", "--customer-id", self.cid,
                          "--revision", "3", "--", resource, site])
        for changed in ({"revision": 9}, {"site_ids": []}, {"resource_id": self.cid}):
            self.success({"resource_id": resource, "site_ids": [site], "revision": 4, **changed})
            self.assertEqual(save(body)[0], 409)
        self.run.return_value = subprocess.CompletedProcess([], 1, "fixture-private", "fixture-private")
        status, result = save(body)
        self.assertEqual(status, 409)
        self.assertNotIn("fixture-private", json.dumps(result))

    def test_account_changes_check_role_owner_receipt_and_send_password_only_through_stdin(self):
        resource, site = "1" * 32, "2" * 32
        password = "fixture-secret with spaces"
        common = dict(customer_id=self.cid, resource_id=resource)
        requests = {
            "ftp-account-create": dict(username="--help", password=password, site_ids=[site]),
            "ftp-account-enable": dict(revision=1),
            "ftp-account-disable": dict(revision=1),
            "ftp-account-passwd": dict(revision=1, password=password),
            "ftp-resource-reserve": dict(customer_id=self.cid, request_id="3" * 32),
        }
        for operation, extra in requests.items():
            fields = extra if operation == "ftp-resource-reserve" else {**common, **extra}
            for token, status in ((None, 401), ("b", 403)):
                self.assertEqual(self.request("POST", operation, json.dumps(fields), token)[0], status)
        self.run.assert_not_called()
        self.engine.assert_not_called()
        for operation, extra in requests.items():
            if operation == "ftp-resource-reserve":
                with patch.object(control, "admin_hosting_store") as owner:
                    self.assertEqual(self.request("POST", operation, json.dumps(extra)), (200, {"ok": True}))
                    owner.return_value.reserve_ftp_resource.assert_called_once_with(self.cid, extra["request_id"])
                continue
            fields = {**common, **extra}
            self.success(dict(resource_id=resource, username="--help", revision=2, site_ids=[site],
                              enabled=operation == "ftp-account-enable", private=password))
            self.assertEqual(self.request("POST", operation, json.dumps(fields)), (200, {"ok": True}))
            command = self.run.call_args.args[0]
            self.assertEqual(command[command.index("--customer-id") + 1], self.cid)
            self.assertEqual(command[command.index("--") + 1], resource)
            self.assertNotIn(password, command)
            self.assertEqual(self.run.call_args.kwargs["input_text"], password + "\n" if "password" in extra else None)
            self.success(dict(resource_id="b" * 32, revision=2))
            self.assertEqual(self.request("POST", operation, json.dumps(fields))[0], 409)

    def test_fixed_prepare_command_and_identical_intent_retry(self):
        self.success()
        self.payload["request_id"] = "--named-prepare-intent"
        for attempt in range(2):
            self.assertEqual(self.post("prepare", self.payload)[0], 200)
        expected = ["python3", str(self.project / "tools/meowhome.py"), "--project", str(self.project),
                    "hosting", "runtime-prepare", self.cid, "--revision", "4",
                    "--request-id=" + self.payload["request_id"], "--json"]
        self.assertEqual([call.args[0] for call in self.run.call_args_list], [expected, expected])
        self.assertEqual(self.run.call_args.kwargs, {"timeout": 3900})
        self.assertIn(unittest.mock.call(self.project, required=True), self.engine.call_args_list)

    def test_mode_routes_require_admin_token(self):
        for method, operation in (("GET", "mode"), ("POST", "enable-multi")):
            for token, expected in ((None, 401), ("b", 403)):
                with self.subTest(method=method, token=token):
                    self.assertEqual(self.request(method, operation, token=token)[0], expected)
        self.run.assert_not_called()
        self.engine.assert_not_called()

    def test_fixed_mode_commands_and_explicit_enable(self):
        engine_id = "engine-1234"
        result = {"mode": "single", "engine_id": "", "engine_matches": False,
                  "selected_engine": {"id": engine_id, "name": "docker-desktop", "desktop": True}}
        self.success(result)
        self.assertEqual(self.request("GET", "mode"), (200, {"ok": True, "result": result}))
        prefix = ["python3", str(self.project / "tools/meowhome.py"), "--project", str(self.project), "hosting"]
        self.run.assert_called_once_with([*prefix, "mode", "--json"], timeout=30)
        result.update(mode="multi", engine_id=engine_id, engine_matches=True, changed=True)
        payload = json.dumps({"engine_id": engine_id})
        self.success(result)
        self.assertEqual(self.request("POST", "enable-multi", payload), (200, {"ok": True, "result": result}))
        self.run.assert_called_with([*prefix, "enable-multi", f"--engine-id={engine_id}", "--json"], timeout=30)
        result["changed"] = False
        self.success(result)
        self.assertEqual(self.request("POST", "enable-multi", payload), (200, {"ok": True, "result": result}))
        self.engine.assert_not_called()

    def test_mode_routes_reject_invalid_requests_and_hide_diagnostics(self):
        for body in ('{"engine_id": "engine-1234", "args": []}', '{"engine_id": true}',
                     '{"engine_id": "engine-1234; shell"}', '["engine-1234"]', 'secret-marker'):
            with self.subTest(body=body):
                status, response = self.request("POST", "enable-multi", body)
                self.assertEqual(status, 400)
                self.assertNotIn("secret-marker", json.dumps(response))
        self.run.assert_not_called()

        self.run.side_effect = None
        for returncode, stdout in ((1, "secret-marker"), (0, "secret-marker"), (0, '{"secret-marker": true}')):
            self.run.return_value = subprocess.CompletedProcess([], returncode, stdout, "secret-marker")
            for method, operation, expected in (("GET", "mode", 503), ("POST", "enable-multi", 409)):
                body = '{"engine_id": "engine-1234"}' if method == "POST" else None
                status, response = self.request(method, operation, body)
                self.assertEqual(status, expected)
                self.assertNotIn("secret-marker", json.dumps(response))

        result = {"mode": "single", "engine_id": "", "engine_matches": False,
                  "selected_engine": {"id": "engine-1234", "name": "secret-marker", "desktop": False}}
        self.success(result)
        status, response = self.request("GET", "mode")
        self.assertEqual(status, 200)
        self.assertEqual(response["result"]["selected_engine"]["name"], "")
        result["selected_engine"]["desktop"] = True
        self.success(result)
        self.assertEqual(self.request("GET", "mode")[0], 503)

    def test_fixed_update_recover_and_customer_bound_config(self):
        self.success({"customer_id": self.cid, "manifest_sha256": "e" * 64})
        for operation, body, suffix in (
                ("update", {"customer_id": self.cid, "revision": 4, "expected_manifest": "e" * 64},
                 ["--revision", "4", "--expected-manifest", "e" * 64]),
                ("recover", {"customer_id": self.cid}, []),
                ("config", {"customer_id": self.cid}, [])):
            with self.subTest(operation=operation):
                status, response = self.post(operation, body)
                self.assertEqual(status, 200)
                self.assertEqual(response["result"]["customer_id"], self.cid)
                self.assertEqual(self.run.call_args.args[0][-len(suffix)-3:],
                                 ["runtime-" + operation, self.cid, *suffix, "--json"])
        self.assertEqual(self.run.call_args.kwargs, {"timeout": 30})
        self.success({"customer_id": "d" * 32})
        self.assertEqual(self.post("config", {"customer_id": self.cid})[0], 400)

    def test_invalid_payload_cannot_supply_arguments_or_paths(self):
        for changed in ({"args": ["--project", "/elsewhere"]}, {"project": "/elsewhere"},
                        {"revision": True}, {"revision": 0}, {"revision": 2**63},
                        {"customer_id": "../escape"}, {"request_id": "; shell"}):
            with self.subTest(changed=changed):
                self.assertEqual(self.post("prepare", {**self.payload, **changed})[0], 400)
        self.run.assert_not_called()
        self.assertEqual(self.post("shell", self.payload)[0], 404)
        self.run.assert_not_called()

    def test_wrong_engine_prevents_cli(self):
        self.engine.side_effect = EnginePolicyError("wrong engine")
        self.assertEqual(self.post("prepare", self.payload)[0], 409)
        self.run.assert_not_called()

    def test_stop_records_policy_despite_engine_outage_and_returns_pending_state(self):
        self.engine.side_effect = EnginePolicyError("wrong engine")
        self.run.side_effect = None
        result = {"customer_id": self.cid, "request_id": self.payload["request_id"],
                  "customer_status": "suspended", "revision": 5,
                  "services_stopped": False, "stop_pending": True, "error": "secret-marker"}
        self.run.return_value = subprocess.CompletedProcess([], 1, json.dumps(result), "secret-marker")
        status, response = self.post("stop", self.payload)
        self.assertEqual(status, 409)
        self.assertEqual(response["result"]["customer_status"], "suspended")
        self.assertTrue(response["result"]["stop_pending"])
        self.assertNotIn("secret-marker", json.dumps(response))
        self.engine.assert_not_called()
        self.assertEqual(self.run.call_args.args[0][-6:], ["runtime-stop", self.cid,
            "--revision", "4", "--request-id=" + self.payload["request_id"], "--json"])
        result.update(services_stopped=True, stop_pending=False)
        result.pop("error")
        self.run.return_value = subprocess.CompletedProcess([], 0, json.dumps(result), "")
        self.assertEqual(self.post("stop", self.payload)[0], 200)
        result.update(customer_status="active", revision=6, services_stopped=False, stop_pending=False)
        self.run.return_value = subprocess.CompletedProcess([], 1, json.dumps(result), "")
        status, response = self.post("stop", self.payload)
        self.assertEqual(status, 409)
        self.assertEqual(response["result"]["customer_status"], "active")

    def test_stop_refuses_unverifiable_or_secret_bearing_result(self):
        self.run.side_effect = None
        for stdout in ("secret-marker", json.dumps({"customer_id": self.cid, "password": "secret-marker"})):
            self.run.return_value = subprocess.CompletedProcess([], 1, stdout, "secret-marker")
            status, response = self.post("stop", self.payload)
            self.assertEqual(status, 409)
            self.assertNotIn("secret-marker", json.dumps(response))

    def test_cli_failures_and_malformed_results_do_not_return_diagnostics(self):
        self.run.side_effect = None
        for returncode, stdout, stderr in ((1, "ENV_PASSWORD=secret-marker", "secret-marker"),
                                          (0, "secret-marker", "secret-marker")):
            self.run.return_value = subprocess.CompletedProcess([], returncode, stdout, stderr)
            status, body = self.post("prepare", self.payload)
            self.assertIn(status, (400, 409))
            self.assertNotIn("secret-marker", json.dumps(body))

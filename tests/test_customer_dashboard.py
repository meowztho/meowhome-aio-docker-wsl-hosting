"""Admin forms, HTTP control dispatch and durable project state on Linux."""
from pathlib import Path
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient
from tests.test_control_adapter import control
from tests.test_ui_security import ui


@unittest.skipUnless(os.name == "posix", "Hosting registry uses Unix permissions")
class CustomerDashboardTests(unittest.TestCase):
    def setUp(self):
        self.project = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (self.project / "apache/vhosts").mkdir(parents=True)
        (self.project / "state").mkdir(mode=0o700)
        self.env = self.project / ".env"
        self.env.write_text(f"MEOWHOME_HOSTING_MODE=multi\nMEOWHOME_ENGINE_ID=test-engine-123\n"
                            f"PUID={os.getuid()}\nPGID={os.getgid()}\n")
        for name, char in (("admin.token", "a"), ("certbot.token", "b")):
            (self.project / name).write_text(char * 64)
        server = control.ThreadingHTTPServer(("127.0.0.1", 0), control.Handler)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .01}, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)
        for module, values in (
            (control, {"PROJECT_DIR": self.project, "ADMIN_TOKEN_FILE": self.project / "admin.token",
                       "CERTBOT_TOKEN_FILE": self.project / "certbot.token"}),
            (ui, {"CONTROL_URL": "http://127.0.0.1:" + str(server.server_port),
                  "CONTROL_TOKEN_FILE": str(self.project / "admin.token"), "ENV_PATH": str(self.env),
                  "AUDIT_LOG": str(self.project / "state/audit.jsonl")})):
            for key, value in values.items():
                self.enterContext(patch.object(module, key, value))
        self.enterContext(patch.object(control, "assert_engine"))
        self.client = self.enterContext(TestClient(ui.app, follow_redirects=False))
        self.auth = (ui.UI_USER, ui.UI_PASS)

    def get_form(self):
        response = self.client.get("/hosting/customers", auth=self.auth)
        self.assertEqual(response.status_code, 200, response.text[:200])
        csrf = re.search(r'name="csrf_token" value="([^"]+)"', response.text)[1]
        return csrf, response.text

    def post(self, path, csrf, **fields):
        return self.client.post(path, auth=self.auth, headers={"Origin": "http://testserver"},
                                data={"csrf_token": csrf, **fields})

    def test_create_customer_and_manage_reserved_domains(self):
        csrf, page = self.get_form()
        db = self.project / "state/hosting.sqlite"
        self.assertFalse(db.exists())
        key = re.search(r'name="customer_id" value="([0-9a-f]+)"', page)[1]
        for _ in range(2):
            self.assertEqual(self.post("/hosting/customers", csrf, name="Firma A", customer_id=key).status_code, 303)
        store = control.HostingStore(db)
        self.assertEqual([row["id"] for row in store.list_customers()], [key])
        self.assertEqual(store.list_customers()[0]["status"], "suspended")
        self.assertEqual(self.post("/hosting/domains-enable", csrf).status_code, 303)
        self.assertEqual(self.post("/hosting/sites", csrf, customer_id=key, hostnames="www.example.org, example.org").status_code, 303)
        site, = store.list_site_domains()
        self.assertEqual(site["customer_id"], key)
        self.assertIn("www.example.org", self.get_form()[1])
        update = dict(site_id=site["id"], revision=site["revision"], hostnames="shop.example.org")
        self.assertEqual(self.post("/hosting/site-domains", csrf, **update).status_code, 303)
        self.assertEqual(self.post("/hosting/site-domains", csrf, **update).status_code, 409)
        self.assertEqual(store.list_site_domains()[0]["hostnames"], ["shop.example.org"])

    def test_capacity_form_before_first_customer_and_existing_reservations(self):
        csrf, page = self.get_form()
        path = "/hosting/capacity"
        self.assertIn(f'action="{path}"', page)
        db = self.project / "state/hosting.sqlite"
        before = self.env.read_bytes()
        self.assertEqual(self.client.post(path).status_code, 401)
        self.assertEqual(self.client.post(path, auth=self.auth).status_code, 422)
        self.assertEqual(self.post(path, "invalid-csrf", storage_budget_mib="64").status_code, 403)
        for invalid in ("0", "-1", "1.5", str(2**63)):
            self.assertEqual(self.post(path, csrf, runtime_slots=invalid).status_code, 400)
        self.assertEqual(self.env.read_bytes(), before)
        self.assertEqual(self.post(path, csrf, storage_budget_mib="64", runtime_slots="2").status_code, 303)
        self.assertFalse(db.exists())
        self.assertEqual(self.post(path, csrf, storage_budget_mib="128").status_code, 409)
        customer_id = "1" * 32
        self.assertEqual(self.post("/hosting/customers", csrf, name="Test", customer_id=customer_id).status_code, 303)
        store = control.HostingStore(db)
        store.prepare_customer_storage(customer_id, 64 * 1024**2, 8192, "capacity-test-request", 1)
        self.assertIn("Reserviert: 64 MiB", self.get_form()[1])
        self.assertEqual(self.post(path, csrf, previous_storage="64", previous_slots="2",
                                   storage_budget_mib="32").status_code, 303)
        self.assertEqual(store.get_capacity(), {"storage_budget_mib": 32, "reserved_storage_mib": 64,
                                                "runtime_slots": None, "occupied_runtime_slots": 0})
        self.assertEqual(self.post(path, csrf, previous_storage="32").status_code, 303)
        self.assertIsNone(store.get_capacity()["storage_budget_mib"])
        self.env.write_text(self.env.read_text().replace("MODE=multi", "MODE=single"))
        before = self.env.read_bytes()
        self.assertEqual(self.post(path, csrf, storage_budget_mib="64").status_code, 409)
        self.assertEqual(self.env.read_bytes(), before)

    def test_single_mode_refuses_customer_creation_and_discovery(self):
        csrf, _ = self.get_form()
        self.env.write_text(self.env.read_text().replace("MODE=multi", "MODE=single"))
        self.assertEqual(self.client.get("/hosting/customers", auth=self.auth).status_code, 409)
        self.assertEqual(self.post("/hosting/customers", csrf, name="A", customer_id="a"*32).status_code, 409)
        self.assertFalse((self.project / "state/hosting.sqlite").exists())

    def test_customer_storage_form_shares_cli_reservations_and_project_budget(self):
        (self.project / "docker-compose.yml").write_text("services: {}\n")
        csrf, _ = self.get_form()
        store = control.HostingStore(self.project / "state/hosting.sqlite")
        store.initialize()
        first, second = [store.create_customer(name)["id"] for name in ("Kunde A", "Kunde B")]
        self.assertEqual(self.post("/hosting/capacity", csrf, storage_budget_mib="64").status_code, 303)
        path = "/hosting/storage-reserve"
        detail = "/hosting/customer-status?customer_id=" + first
        page = self.client.get(detail, auth=self.auth)
        request_id = re.search(r'name="request_id" value="([a-f0-9]{32})"', page.text)[1]
        fields = dict(customer_id=first, revision=1, request_id=request_id, size_mib=64, inode_limit=4096)
        for token, status in ((None, 401), ("invalid", 403)):
            response = self.client.post(path, data=fields) if token is None else self.post(path, token, **fields)
            self.assertEqual(response.status_code, status)
        for changes in ({"size_mib": 65}, {"inode_limit": 500}, {"revision": 2}):
            self.assertEqual(self.post(path, csrf, **{**fields, **changes}).status_code, 409)
        impossible = self.post(path, csrf, **{**fields, "inode_limit": 16777216})
        self.assertEqual(impossible.status_code, 400)
        self.assertIn("passt nicht zur gewählten Speichergröße", impossible.text)
        self.assertEqual(store.capacity_usage()["reserved_storage_mib"], 0)
        for _ in range(2):
            response = self.post(path, csrf, **fields)
            self.assertEqual(response.status_code, 303)
            self.assertEqual(response.headers["location"], detail)
        tools = Path(__file__).resolve().parents[1] / "assets/tools/meowhome.py"
        result = subprocess.run([sys.executable, str(tools), "--project", str(self.project),
                                 "hosting", "storage", first, "--json"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        reservation = json.loads(result.stdout)
        self.assertEqual((reservation["size_bytes"], reservation["inode_limit"], reservation["intent_id"]),
                         (64 * 1024**2, 4096, request_id))
        page = self.client.get(detail, auth=self.auth).text
        self.assertNotIn('action="/hosting/storage-reserve"', page)
        self.assertIn("Reserviert: 64 MiB", page)
        self.assertIn("4096", page)
        fresh = re.search(r'name="request_id" value="([a-f0-9]{32})"',
                          self.client.get(detail.replace(first, second), auth=self.auth).text)[1]
        for intent in (request_id, fresh):
            self.assertEqual(self.post(path, csrf, **{**fields, "customer_id": second,
                                                       "request_id": intent}).status_code, 409)
        self.assertEqual(store.capacity_usage()["reserved_storage_mib"], 64)
        self.assertFalse((self.project / ".hosting-storage").exists())

    def test_prepare_form_checks_customer_storage_and_only_displays_confirmed_geometry(self):
        csrf, _ = self.get_form()
        store = control.HostingStore(self.project / "state/hosting.sqlite")
        store.initialize()
        customer = store.create_customer("Webkunde")["id"]
        row = store.prepare_customer_storage(customer, 64 * 1024**2, 4097, "storage-" + customer, 1)
        fields = {"customer_id": customer, "storage_id": row["storage_id"]}
        route = "/hosting/storage-prepare"
        detail = "/hosting/customer-status?customer_id=" + customer
        self.assertIn('action="' + route + '"', self.client.get(detail, auth=self.auth).text)
        receipt = dict(fields, prepared=True, filesystem_uuid=row["filesystem_uuid"], size_bytes=row["size_bytes"],
                       inode_count=4096, private_marker="fixture-secret")
        with patch.object(control, "run") as call:
            self.assertEqual(self.client.post(route, data=fields).status_code, 401)
            self.assertEqual(self.post(route, "wrong", **fields).status_code, 403)
            self.assertEqual(self.post(route, csrf, **{**fields, "storage_id": "0"*32}).status_code, 409)
            call.assert_not_called()
            for changed in ({"customer_id": "0"*32}, {"storage_id": "0"*32}, {"filesystem_uuid": "other"},
                            {"size_bytes": 1}, {"inode_count": 4098}, {"inode_count": True}, {"prepared": False}):
                call.return_value = subprocess.CompletedProcess([], 0, json.dumps({**receipt, **changed}), "")
                response = self.post(route, csrf, **fields)
                self.assertEqual(response.status_code, 409)
                self.assertNotIn("fixture-secret", response.text)
            call.return_value = subprocess.CompletedProcess([], 0, json.dumps(receipt), "")
            response = self.post(route, csrf, **fields)
            self.assertEqual(response.status_code, 200)
            self.assertIn("4096", response.text)
            self.assertNotIn("fixture-secret", response.text)
            self.assertEqual(call.call_args.args[0][-6:], ["hosting", "storage-prepare", customer,
                             "--expected-storage-id", row["storage_id"], "--json"])
        store.begin_managed_suspension(customer, None, 1)
        self.assertNotIn('action="' + route + '"', self.client.get(detail, auth=self.auth).text)

    def test_suspend_form_uses_installed_cli_and_resumes_named_or_legacy_stop(self):
        shutil.copytree(Path(__file__).resolve().parents[1] / "assets/tools", self.project / "tools")
        (self.project / "docker-compose.yml").write_text("services: {}\n")
        self.enterContext(patch.dict(os.environ, {"DOCKER_HOST": "unix://" + str(self.project / "missing.sock"),
                                                 "DOCKER_CONFIG": str(self.project / "docker-config"), "DOCKER_CONTEXT": ""}))
        csrf, _ = self.get_form()
        store = control.HostingStore(self.project / "state/hosting.sqlite")
        store.initialize()
        first, second = [store.create_customer(name)["id"] for name in ("Kunde A", "Kunde B")]
        a = store.set_customer_status(first, "active", 1)
        path = "/hosting/customer-suspend"
        detail = "/hosting/customer-status?customer_id=" + first
        self.assertEqual(self.client.get(detail).status_code, 401)
        self.assertIn("Kunden sperren", self.client.get(detail, auth=self.auth).text)
        self.assertEqual(self.post(path, "invalid-csrf", customer_id=first, revision=a["revision"]).status_code, 403)
        self.assertEqual(self.post(path, csrf, customer_id=first, revision=1).status_code, 409)
        self.assertEqual(self.post(path, csrf, customer_id=first, revision=a["revision"]).status_code, 303)
        self.assertEqual(store.suspension_status(first)["status"], "suspended")
        self.assertEqual(store.suspension_status(second)["revision"], 1)
        for cid, intent in ((first, None), (second, "--original-cli-stop-request")):
            revision = store.suspension_status(cid)["revision"]
            store.prepare_customer_storage(cid, 64 * 1024**2, 4096, "reserve-" + cid, revision)
            if intent:
                pending = ui.control_request("POST", "/v1/hosting/runtime-stop",
                                             {"customer_id": cid, "request_id": intent, "revision": revision})
                self.assertFalse(pending["ok"])
                self.assertTrue(pending["result"]["stop_pending"])
                self.assertEqual(pending["result"]["request_id"], intent)
            revision = store.suspension_status(cid)["revision"]
            denied = self.post(path, csrf, customer_id=cid, revision=revision)
            self.assertEqual(denied.status_code, 409)
            self.assertIn("Der Dienststopp steht aus", denied.text)
            state = store.suspension_status(cid)
            self.assertEqual(state["status"], "suspended")
            self.assertEqual(state["stop"]["state"], "pending")
            if intent:
                self.assertEqual(state["stop"]["request_id"], intent)
            retry_page = self.client.get("/hosting/customer-status?customer_id=" + cid, auth=self.auth)
            self.assertIn("Dienststopp wiederholen", retry_page.text)
            with patch.object(control, "run", wraps=control.run) as call:
                self.assertEqual(self.post(path, csrf, customer_id=cid, revision=state["revision"]).status_code, 409)
            actual = call.call_args.args[0]
            self.assertIn("runtime-stop" if intent else "suspend", actual)
            self.assertEqual(actual[actual.index("--revision") + 1], str(state["stop"]["expected_revision"]))
            if intent:
                self.assertIn("--request-id=" + intent, actual)
            self.assertEqual(store.suspension_status(cid), state)

    def test_domain_switch_preserves_existing_operator_comments_and_multiline_values(self):
        with self.env.open("a") as handle:
            handle.write('NOTES="example\nMEOWHOME_CUSTOMER_DOMAINS_ENABLED=1\n"\n'
                         "MEOWHOME_CUSTOMER_DOMAINS_ENABLED = '0' # site reservations\n")
        csrf, page = self.get_form()
        key = re.search(r'name="customer_id" value="([0-9a-f]+)"', page)[1]
        self.assertEqual(self.post("/hosting/customers", csrf, name="A", customer_id=key).status_code, 303)
        self.assertEqual(self.post("/hosting/domains-enable", csrf).status_code, 303)
        self.assertIn('action="/hosting/sites"', self.get_form()[1])
        self.assertIn('# site reservations', self.env.read_text())
        self.assertIn('NOTES="example\nMEOWHOME_CUSTOMER_DOMAINS_ENABLED=1\n"', self.env.read_text())

    def test_cloudflare_setup_persists_and_retries_only_its_services(self):
        csrf, _ = self.get_form()
        fields = dict(zones="example.org, www.example.net", email="admin@example.org", token="fixture-token")
        with patch.object(control, "compose", side_effect=[
            subprocess.CompletedProcess([], 1), subprocess.CompletedProcess([], 0)]) as compose:
            response = self.post("/certificates/cloudflare", csrf, **fields)
            self.assertEqual(response.status_code, 503)
            self.assertNotIn(fields["token"], response.text)
            self.assertIn("CLOUDFLARE_API_TOKEN=fixture-token", self.env.read_text())
            fields["token"] = ""
            self.assertEqual(self.post("/certificates/cloudflare", csrf, **fields).status_code, 303)
            for call in compose.call_args_list:
                self.assertEqual(call.args[0], ["up", "-d", "--no-deps", "certbot", "dns_updater"])
        self.assertIn("DNS_UPDATER_ENABLED=false", self.env.read_text())
        self.assertNotIn("fixture-token", (self.project / "state/audit.jsonl").read_text())

    def test_setup_preserves_database_credentials_on_failed_or_stale_validation(self):
        csrf, _ = self.get_form()
        with self.env.open("a") as source:
            source.write("DB_ROOT_PASSWORD=before\n")
        before = self.env.read_bytes()
        with patch.object(control, "confirm_database_settings", return_value=False) as confirm:
            self.assertEqual(self.post("/setup/save", csrf, DB_ROOT_PASSWORD="wrong").status_code, 409)
            confirm.assert_called_once_with({"DB_ROOT_PASSWORD": "wrong"})
        self.assertEqual(self.env.read_bytes(), before)
        def intervene(_):
            self.env.write_bytes(before.replace(b"=before", b"=updated"))
            return True
        with patch.object(control, "confirm_database_settings", side_effect=intervene):
            self.assertEqual(self.post("/setup/save", csrf, DB_ROOT_PASSWORD="valid").status_code, 409)
        self.assertEqual(self.env.read_bytes(), before.replace(b"=before", b"=updated"))

    def test_setup_accepts_matching_password_as_literal_and_does_not_echo_it(self):
        csrf, _ = self.get_form()
        password = """back\\slash "quote" 'one' $HOME # end"""
        with patch.object(control, "confirm_database_settings", return_value=True):
            response = self.post("/setup/save", csrf, DB_ROOT_PASSWORD=password)
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(password, response.text)
        self.assertNotIn(password, (self.project / "state/audit.jsonl").read_text())
        self.assertEqual(control.read_env(self.env, strict_keys=("DB_ROOT_PASSWORD",))["DB_ROOT_PASSWORD"], password)

    def test_cloudflare_requires_real_token_and_hosts_in_selected_zones(self):
        csrf, _ = self.get_form()
        with self.env.open("a") as handle:
            handle.write("CLOUDFLARE_API_TOKEN=PASTE_TOKEN_HERE\n")
        fields = dict(zones="example.org", email="ops@example.org", coverage="hosts", hosts="web.example.org")
        before = self.env.read_bytes()
        with patch.object(control, "compose", return_value=subprocess.CompletedProcess([], 0)) as compose:
            for token in ("", "PASTE_TOKEN_HERE"):
                self.assertEqual(self.post("/certificates/cloudflare", csrf, token=token, **fields).status_code, 400)
            fields["hosts"] = "web.example.net"
            self.assertEqual(self.post("/certificates/cloudflare", csrf, token="fixture", **fields).status_code, 400)
            self.assertEqual(self.env.read_bytes(), before)
            compose.assert_not_called()
            fields["hosts"] = "web.example.org, example.org"
            self.assertEqual(self.post("/certificates/cloudflare", csrf, token="fixture", **fields).status_code, 303)
            self.assertIn("WILDCARD=false", self.env.read_text())
            self.assertIn("HOSTS=web.example.org,example.org", self.env.read_text())

import importlib
from contextlib import ExitStack
import pathlib
import re
import sys
import unittest
from subprocess import CompletedProcess
from unittest.mock import patch
from urllib.parse import urlencode

from fastapi import HTTPException
from fastapi.testclient import TestClient


ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "meowhome-ui"))
ui = importlib.import_module("app.main")


class TemplateRenderingTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(ui.app)
        self.auth = (ui.UI_USER, ui.UI_PASS)

    def test_customer_ftp_inventory_requires_admin_and_preserves_selected_customer(self):
        alice, bob = "a" * 32, "b" * 32
        current, other, resource_id = "c" * 32, "d" * 32, "e" * 32
        customers = [{"id": alice, "display_name": "Alice", "status": "active"},
                     {"id": bob, "display_name": "Bob", "status": "suspended"}]
        inventory = {"customer_id": bob, "sites": {current: ["bob.example"], other: ["other.example"]},
                     "database_state": "ready", "accounts": [
                         {"username": "bob-files", "site_ids": [current], "enabled": True,
                          "revision": 3, "resource_id": resource_id}
                     ], "unbound_resource_ids": ["f" * 32]}
        with patch.object(ui, "control_request", side_effect=[{"ok": True, "result": customers},
                                                              {"ok": True, "result": inventory}]) as control:
            self.assertEqual(self.client.get("/hosting/ftp-accounts").status_code, 401)
            control.assert_not_called()
            response = self.client.get("/hosting/ftp-accounts", params={"customer_id": bob}, auth=self.auth)
        self.assertEqual(response.status_code, 200)
        for visible in ("bob-files", "bob.example", "Dieser Kunde ist gesperrt", resource_id,
                        "Website-Zugriff speichern", "other.example", "Reservierungen ohne zugeordnetes Konto"):
            self.assertIn(visible, response.text)
        self.assertEqual(response.text.count('action="/hosting/ftp-account-sites"'), 1)
        self.assertIn(f'name="site_ids" value="{current}" checked', response.text)
        self.assertIn(f'name="site_ids" value="{other}">', response.text)
        self.assertIn('name="revision" value="3"', response.text)
        self.assertRegex(response.text, r'name="csrf_token" value="[a-f0-9]{64}"')
        self.assertEqual(control.call_args.args, ("GET", "/v1/hosting/ftp-accounts?customer_id=" + bob))
        for action in ("ftp-resource-reserve", "ftp-account-create", "ftp-account-disable", "ftp-account-passwd"):
            form = re.search(rf'<form method="post" action="/hosting/{action}"[^>]*>(.*?)</form>',
                             response.text, re.S).group(1)
            self.assertIn(f'name="customer_id" value="{bob}"', form)
            self.assertRegex(form, r'name="csrf_token" value="[a-f0-9]{64}"')
            if action == "ftp-resource-reserve":
                self.assertRegex(form, r'name="request_id" value="[a-f0-9]{32}"')
            elif action == "ftp-account-create":
                self.assertIn('option value="' + "f" * 32 + '"', form)
                self.assertNotIn(resource_id, form)
                for site in (current, other):
                    self.assertIn(f'name="site_ids" value="{site}"', form)
            else:
                self.assertIn(f'name="resource_id" value="{resource_id}"', form)
                self.assertIn('name="revision" value="3"', form)

        inventory["accounts"][0]["enabled"] = False
        inventory["unbound_resource_ids"] = []
        with patch.object(ui, "control_request", side_effect=[{"ok": True, "result": customers},
                                                              {"ok": True, "result": inventory}]):
            response = self.client.get("/hosting/ftp-accounts", params={"customer_id": bob}, auth=self.auth)
        self.assertIn('action="/hosting/ftp-account-enable"', response.text)
        self.assertNotIn('action="/hosting/ftp-account-disable"', response.text)
        self.assertNotIn('action="/hosting/ftp-account-create"', response.text)

        customers[1]["status"] = "active"
        with patch.object(ui, "control_request", side_effect=[{"ok": True, "result": customers},
                                                              {"ok": True, "result": inventory}]):
            response = self.client.get("/hosting/ftp-accounts", params={"customer_id": bob}, auth=self.auth)
        self.assertEqual(response.status_code, 200)
        self.assertIn("bob-files", response.text)
        self.assertNotIn('<form method="post" action="/hosting/ftp-', response.text)

    def test_customer_ftp_actions_use_fixed_protected_control_operations(self):
        customer, resource, site, reservation = [digit * 32 for digit in "abcd"]
        password = "test-password+!%"
        account = {"customer_id": customer, "resource_id": resource}
        revision = {**account, "revision": 3}
        operations = {
            "ftp-resource-reserve": {"customer_id": customer, "request_id": reservation},
            "ftp-account-create": {**account, "username": "files", "password": password, "site_ids": [site]},
            "ftp-account-enable": revision,
            "ftp-account-disable": revision,
            "ftp-account-passwd": {**revision, "password": password},
        }
        invalid_fields = {
            "ftp-resource-reserve": {"request_id": "invalid"},
            "ftp-account-create": {"site_ids": [site, site]},
            "ftp-account-enable": {"revision": "0"},
            "ftp-account-disable": {"revision": "9223372036854775808"},
            "ftp-account-passwd": {"password": ""},
        }
        csrf = self.csrf_token()
        headers = {"Origin": "http://testserver"}
        back = "/hosting/ftp-accounts?customer_id=" + customer
        for operation, fields in operations.items():
            with self.subTest(operation=operation), patch.object(ui, "control_request") as control, \
                    patch.object(ui, "audit_event") as audit:
                route = "/hosting/" + operation
                data = {**fields, "csrf_token": csrf}
                response = self.client.post(route, data=data, headers=headers)
                self.assertEqual(response.status_code, 401)
                response = self.client.post(route, data={**data, "csrf_token": "invalid"},
                                            headers=headers, auth=self.auth)
                self.assertEqual(response.status_code, 403)
                response = self.client.post(route, data={**data, **invalid_fields[operation]},
                                            headers=headers, auth=self.auth)
                self.assertEqual(response.status_code, 400)
                self.assertNotIn(password, response.text)
                control.assert_not_called()
                audit.assert_not_called()

                control.return_value = {"ok": False, "error": password}
                response = self.client.post(route, data=data, headers=headers, auth=self.auth)
                self.assertEqual(response.status_code, 409)
                self.assertNotIn(password, response.text)
                action = "hosting_" + operation.replace("-", "_")
                target = fields.get("resource_id", customer)
                audit.assert_called_once_with(ui.UI_USER, action, target, False)

                control.return_value = {"ok": True, "result": password}
                response = self.client.post(route, data=data, headers=headers, auth=self.auth, follow_redirects=False)
                self.assertEqual(response.status_code, 303)
                self.assertEqual(response.headers["location"], back)
                self.assertNotIn(password, response.text)
                self.assertEqual(control.call_args.args, ("POST", "/v1/hosting/" + operation, fields))
                self.assertEqual(audit.call_args.args, (ui.UI_USER, action, target, True))

    def test_uncertain_customer_ftp_reservation_can_retry_the_same_request(self):
        customer, reservation = "a" * 32, "b" * 32
        data = {"customer_id": customer, "request_id": reservation, "csrf_token": self.csrf_token()}
        route = "/hosting/ftp-resource-reserve"
        headers = {"Origin": "http://testserver"}
        with patch.object(ui, "control_request", side_effect=[HTTPException(503), {"ok": True}]) as control, \
                patch.object(ui, "audit_event"):
            response = self.client.post(route, data=data, headers=headers, auth=self.auth)
            self.assertEqual(response.status_code, 503)
            self.assertIn(f'name="request_id" value="{reservation}"', response.text)
            response = self.client.post(route, data=data, headers=headers, auth=self.auth, follow_redirects=False)
            self.assertEqual(response.status_code, 303)
        self.assertEqual(control.call_args_list[0], control.call_args_list[1])

    def test_customer_ftp_site_update_checks_form_and_hides_control_errors(self):
        customer, account, first, second = [digit * 32 for digit in "abcd"]
        fields = {"customer_id": customer, "resource_id": account, "revision": "3", "site_ids": [first, second]}
        data = {**fields, "csrf_token": self.csrf_token()}
        headers = {"Origin": "http://testserver", "Content-Type": "application/x-www-form-urlencoded"}
        route = "/hosting/ftp-account-sites"
        back = "/hosting/ftp-accounts?customer_id=" + customer

        with patch.object(ui, "control_request") as control, patch.object(ui, "audit_event") as audit:
            for auth, origin, status in ((None, headers["Origin"], 401),
                                         (self.auth, "https://attacker.example", 403)):
                response = self.client.post(route, data=data, headers={**headers, "Origin": origin}, auth=auth)
                self.assertEqual(response.status_code, status)
            for changes, status in (({"csrf_token": "invalid"}, 403), ({"csrf_token": "ä"}, 403),
                                    ({"site_ids": []}, 400),
                                    ({"site_ids": [first, first]}, 400), ({"site_ids": [first] * 101}, 400),
                                    ({"revision": "1" * 8200}, 413)):
                with self.subTest(status=status, field=next(iter(changes))):
                    response = self.client.post(route, content=urlencode({**data, **changes}, doseq=True),
                                                headers=headers, auth=self.auth)
                    self.assertEqual(response.status_code, status)
            control.assert_not_called()

            control.return_value = {"ok": False, "error": "internal-sensitive-output"}
            response = self.client.post(route, data=data, headers=headers, auth=self.auth)
            self.assertEqual(response.status_code, 409)
            self.assertIn(f'href="{back}"', response.text)
            self.assertNotIn("internal-sensitive-output", response.text)
            self.assertEqual(audit.call_args.args, (ui.UI_USER, "hosting_ftp_account_sites", account, False))

            control.return_value = {"ok": True}
            response = self.client.post(route, data=data, headers=headers, auth=self.auth, follow_redirects=False)
            self.assertEqual(response.status_code, 303)
            self.assertEqual(response.headers["location"], back)
            self.assertEqual(control.call_args.args,
                             ("POST", "/v1/hosting/ftp-account-sites", {**fields, "revision": 3}))
            self.assertEqual(audit.call_args.args, (ui.UI_USER, "hosting_ftp_account_sites", account, True))

    def csrf_token(self):
        with patch.object(ui, "ensure_backup_tool"), patch.object(ui, "list_backups", return_value=[]):
            response = self.client.get("/backup", auth=self.auth)
        self.assertEqual(response.status_code, 200)
        match = re.search(r'name="csrf_token" value="([a-f0-9]+)"', response.text)
        self.assertIsNotNone(match)
        return match.group(1)

    def test_db_user_form_renders_exact_grants_and_separate_legacy_patterns(self):
        grants = [
            {"database": "my_app", "user": "exact-user", "host": "%", "privileges": ["SELECT"]},
            {"database": "my_app", "user": "pattern-user", "host": "localhost", "privileges": ["INSERT"],
             "is_pattern": True},
            {"database": r"other\_%", "user": "legacy-user", "host": "%", "privileges": ["UPDATE"],
             "is_pattern": True},
        ]
        with patch.object(ui, "control_request", side_effect=[
            {"ok": True, "databases": ["my_app"]}, {"ok": True, "users": grants},
        ]), patch.object(ui, "env_read_raw", return_value=""):
            response = self.client.get("/databases", auth=self.auth)
        self.assertEqual(response.status_code, 200)
        exact, patterns = response.text.split("Schema-Grants mit Mustern")
        self.assertIn("exact-user@%", exact)
        self.assertIn("pattern-user@localhost", patterns)
        self.assertIn("legacy-user@%", patterns)
        self.assertIn(r"<code>other\_%</code>", patterns)
        self.assertNotIn("pattern-user", exact)
        self.assertNotIn("exact-user", patterns)
        form = re.search(r'<form method="post" action="/databases/user-create"[^>]*>(.*?)</form>',
                         exact, re.S).group(1)
        self.assertRegex(form, r'name="csrf_token" value="[a-f0-9]{64}"')
        self.assertIn('name="password" type="password"', form)
        self.assertIn("Speichere das Passwort vor dem Erstellen.", form)
        self.assertIn("Passwort erzeugen", form)
        self.assertIn("Passwort anzeigen", form)
        self.assertIn("crypto.getRandomValues", response.text)

    def test_db_user_create_uses_submitted_password_and_hides_control_errors(self):
        password = "user-picked-DB_password_123"
        route = "/databases/user-create"
        data = {"username": "app_user", "database": "my_app", "password": password, "csrf_token": self.csrf_token()}
        headers = {"Origin": "http://testserver"}
        with patch.object(ui, "control_request") as control, patch.object(ui, "audit_event") as audit:
            self.assertEqual(self.client.post(route, data=data, headers=headers).status_code, 401)
            self.assertEqual(self.client.post(route, data={**data, "csrf_token": "bad"},
                                             headers=headers, auth=self.auth).status_code, 403)
            for invalid in ("", "a" * 19, "a" * 129, "a" * 19 + "ä", "a" * 19 + "$"):
                with self.subTest(invalid=invalid):
                    response = self.client.post(route, data={**data, "password": invalid},
                                                headers=headers, auth=self.auth)
                    self.assertEqual(response.status_code, 400)
            control.assert_not_called()
            audit.assert_not_called()

            control.side_effect = [
                {"ok": False, "error": password, "stderr": "internal-secret"},
                HTTPException(503, detail=password),
                {"ok": True, "result": password},
            ]
            for status in (400, 503, 303):
                response = self.client.post(route, data=data, headers=headers, auth=self.auth, follow_redirects=False)
                self.assertEqual(response.status_code, status)
                self.assertNotIn(password, response.text)
                self.assertNotIn("internal-secret", response.text)
                control.assert_called_with("POST", "/v1/database-user-create",
                                           {"database": "my_app", "user": "app_user", "password": password},
                                           timeout=30)
                audit.assert_called_with(ui.UI_USER, "database_user_create", "app_user@my_app", status == 303)
            self.assertEqual(response.headers["location"], "/databases")

    def test_real_get_routes_render_templates(self):
        with patch.object(ui, "ensure_backup_tool") as ensure_backup, patch.object(
            ui, "list_backups", return_value=[{"name": "meowhome-backup-a.tar.gz", "size": 12, "mtime": 1}]
        ):
            response = self.client.get("/backup", auth=self.auth)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Neues Backup", response.text)
        self.assertIn("meowhome-backup-a.tar.gz", response.text)
        ensure_backup.assert_called_once_with()

        with patch.object(ui, "certificate_inventory", return_value=[]), patch.object(
            ui, "site_inventory", return_value=[]
        ):
            sites = self.client.get("/sites", auth=self.auth)
        self.assertEqual(sites.status_code, 200)
        self.assertIn("0 Hosting-Einträge", sites.text)
        self.assertIn("Noch keine VHosts vorhanden", sites.text)

    def test_real_post_route_renders_success_and_error_templates(self):
        token = self.csrf_token()
        headers = {"Origin": "http://testserver"}

        with patch.object(ui, "ensure_backup_tool"), patch.object(ui, "list_backups", return_value=[]), patch.object(
            ui,
            "control_proc",
            return_value=CompletedProcess(
                ["backup"], 0, "[backup] Fertig: /backups/meowhome-backup-test.tar.gz", "",
            ),
        ) as control_proc, patch.object(ui, "audit_event") as audit_event:
            success = self.client.post(
                "/backup/create",
                data={"csrf_token": token, "with_htdocs": "true"},
                headers=headers,
                auth=self.auth,
            )
        self.assertEqual(success.status_code, 200)
        self.assertIn("Neues Backup", success.text)
        self.assertIn("meowhome-backup-test.tar.gz", success.text)
        self.assertIn("Backup erstellen", success.text)
        control_proc.assert_called_once_with("/v1/backup-create", {"with_htdocs": True}, timeout=3600)
        audit_event.assert_called_once_with(ui.UI_USER, "backup_create", "with_htdocs", True)

        token = self.csrf_token()
        with patch.object(ui, "ensure_backup_tool"), patch.object(ui, "list_backups", return_value=[]), patch.object(
            ui,
            "control_proc",
            return_value=CompletedProcess(["backup"], 1, "<script>failed</script>", ""),
        ) as control_proc, patch.object(ui, "audit_event") as audit_event:
            error = self.client.post(
                "/backup/create",
                data={"csrf_token": token},
                headers=headers,
                auth=self.auth,
            )
        self.assertEqual(error.status_code, 200)
        self.assertIn("Neues Backup", error.text)
        self.assertIn("&lt;script&gt;failed&lt;/script&gt;", error.text)
        self.assertNotIn("<script>failed</script>", error.text)
        control_proc.assert_called_once_with("/v1/backup-create", {"with_htdocs": False}, timeout=3600)
        audit_event.assert_called_once_with(ui.UI_USER, "backup_create", "core", False)

    def test_real_post_route_rejects_unauthenticated_and_foreign_origin_without_side_effects(self):
        token = self.csrf_token()
        with patch.object(ui, "ensure_backup_tool") as ensure_backup, patch.object(ui, "control_proc") as control_proc, patch.object(
            ui, "audit_event"
        ) as audit_event:
            unauthenticated = self.client.post(
                "/backup/create",
                data={"csrf_token": token},
                headers={"Origin": "http://testserver"},
            )
            foreign_origin = self.client.post(
                "/backup/create",
                data={"csrf_token": token},
                headers={"Origin": "https://attacker.example"},
                auth=self.auth,
            )

        self.assertEqual(unauthenticated.status_code, 401)
        self.assertEqual(foreign_origin.status_code, 403)
        ensure_backup.assert_not_called()
        control_proc.assert_not_called()
        audit_event.assert_not_called()


class HostingModeHttpTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(ui.app, follow_redirects=False)
        self.auth = (ui.UI_USER, ui.UI_PASS)
        self.engine_id = "desktop-engine-1"
        self.mode = "single"
        self.desktop = True
        self.pin = ""
        self.unavailable = False
        self.fail_enable = False
        self.activations = []
        stack = self.enterContext(ExitStack())
        stack.enter_context(patch.object(ui, "control_request", side_effect=self.control))
        self.audit = stack.enter_context(patch.object(ui, "audit_event"))
        for name in ("certificate_inventory", "site_inventory", "list_backups"):
            stack.enter_context(patch.object(ui, name, return_value=[]))
        stack.enter_context(patch.object(ui, "ftp_state", return_value={}))
        stack.enter_context(patch.object(ui, "env_read_raw", return_value=["MEOWHOME_PORTAL_VHOST=portal.example\n"]))
        stack.enter_context(patch.object(ui, "portal_vhost_choices", return_value=["portal.example"]))

    def control(self, method, path, payload=None, timeout=120):
        if self.unavailable:
            raise HTTPException(503, "synthetic private diagnostic")
        if (method, path) == ("GET", "/v1/hosting/mode"):
            return {"ok": True, "result": {
                "mode": self.mode,
                "engine_id": self.pin,
                "selected_engine": {"id": self.engine_id, "name": "docker-desktop", "desktop": self.desktop},
                "engine_matches": self.pin == self.engine_id,
            }}
        if (method, path) == ("POST", "/v1/hosting/enable-multi"):
            self.activations.append(payload)
            if self.fail_enable or payload["engine_id"] != self.engine_id:
                return {"ok": False, "error": "synthetic private diagnostic"}
            self.mode = "multi"
            self.pin = self.engine_id
            return {"ok": True}
        if path == "/v1/doctor":
            return {"ok": True, "report": {"ok": True, "issues": [], "summary": {"warnings": 0}}}
        self.assertIn(path, ("/v1/ping", "/v1/containers", "/v1/databases"))
        self.assertEqual(method, "GET")
        return {"ok": True}

    def form(self):
        response = self.client.get("/", auth=self.auth)
        self.assertEqual(response.status_code, 200)
        form = re.search(r'<form [^>]*action="/hosting/enable-multi".*?</form>', response.text, re.S).group(0)
        return {
            "csrf_token": re.search(r'name="csrf_token" value="([^"]+)"', form).group(1),
            "engine_id": re.search(r'name="engine_id" value="([^"]+)"', form).group(1),
            "confirm": "yes",
        }

    def post(self, form, auth=True, origin="http://testserver"):
        return self.client.post("/hosting/enable-multi", data=form, auth=self.auth if auth else None,
                                headers={"Origin": origin})

    def test_dashboard_activation_post_pins_displayed_engine_and_preserves_portal_selection(self):
        form = self.form()
        self.assertEqual(form["engine_id"], self.engine_id)
        response = self.post(form)
        self.assertEqual(response.status_code, 303)
        self.assertEqual(response.headers["location"], "/")
        self.assertEqual(self.activations, [{"engine_id": self.engine_id}])
        self.audit.assert_called_once_with(self.auth[0], "hosting_enable_multi", "multi", True)
        dashboard = self.client.get("/", auth=self.auth)
        self.assertIn("Mehrkundenmodus", dashboard.text)
        self.assertIn('value="portal.example" selected', dashboard.text)
        self.assertIn("Kunden-Login und öffentliches Routing befinden sich in Vorbereitung", dashboard.text)
        self.assertNotIn('action="/hosting/enable-multi"', dashboard.text)

    def test_auth_csrf_and_confirmation_gate_activation(self):
        form = self.form()
        self.assertEqual(self.post(form, auth=False).status_code, 401)
        self.assertEqual(self.post(form, origin="https://other.example").status_code, 403)
        self.assertEqual(self.post(dict(form, csrf_token="invalid")).status_code, 403)
        self.audit.assert_not_called()
        self.assertEqual(self.post(dict(form, confirm="")).status_code, 400)
        self.audit.assert_called_once_with(self.auth[0], "hosting_enable_multi", "multi", False)
        self.assertEqual(self.activations, [])

    def test_stale_selected_engine_and_rejected_activation_are_safe(self):
        stale_form = self.form()
        self.engine_id = "desktop-engine-2"
        stale = self.post(stale_form)
        self.assertEqual(stale.status_code, 409)
        self.assertNotIn("synthetic private diagnostic", stale.text)
        self.assertEqual(self.mode, "single")
        self.audit.assert_called_with(self.auth[0], "hosting_enable_multi", "multi", False)

        current_form = self.form()
        self.fail_enable = True
        failure = self.post(current_form)
        self.assertEqual(failure.status_code, 409)
        self.assertNotIn("synthetic private diagnostic", failure.text)
        self.assertEqual(self.mode, "single")

    def test_non_desktop_engine_and_engine_mismatch_hide_activation(self):
        for desktop, pin in ((False, ""), (True, "another-engine")):
            with self.subTest(desktop=desktop, pin=pin):
                self.desktop, self.pin = desktop, pin
                dashboard = self.client.get("/", auth=self.auth)
                self.assertEqual(dashboard.status_code, 200)
                self.assertIn("Einzelbetrieb", dashboard.text)
                self.assertNotIn('action="/hosting/enable-multi"', dashboard.text)

    def test_unavailable_control_leaves_dashboard_and_portal_selection_accessible(self):
        form = self.form()
        self.unavailable = True
        failure = self.post(form)
        self.assertEqual(failure.status_code, 503)
        self.assertNotIn("synthetic private diagnostic", failure.text)
        dashboard = self.client.get("/", auth=self.auth)
        self.assertEqual(dashboard.status_code, 200)
        self.assertIn("Status nicht verfügbar", dashboard.text)
        self.assertIn('action="/hosting/portal-vhost"', dashboard.text)
        self.assertNotIn('action="/hosting/enable-multi"', dashboard.text)
        self.assertNotIn("synthetic private diagnostic", dashboard.text)


if __name__ == "__main__":
    unittest.main()

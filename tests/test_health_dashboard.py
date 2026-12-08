"""Health forms, control HTTP authorization, and private access-review reporting."""
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import sqlite3
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from unittest.mock import patch

from fastapi.testclient import TestClient
from tests.test_control_adapter import control
from tests.test_ui_security import ui


@unittest.skipUnless(os.name == "posix", "Access review uses Unix ownership")
class HealthDashboardTests(unittest.TestCase):
    def setUp(self):
        self.project = Path(self.enterContext(tempfile.TemporaryDirectory())) / "WSL #%2F"
        self.project.mkdir()
        for name, char in (("admin.token", "a"), ("certbot.token", "b")):
            (self.project / name).write_text(char * 64)
        server = control.ThreadingHTTPServer(("127.0.0.1", 0), control.Handler)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .01}, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)
        self.control_url = f"http://127.0.0.1:{server.server_port}"
        self.enterContext(patch.dict(os.environ, {"COMPOSE_PROJECT_NAME": "fixture"}))
        self.enterContext(patch.multiple(control, PROJECT_DIR=self.project,
                                         ADMIN_TOKEN_FILE=self.project / "admin.token",
                                         CERTBOT_TOKEN_FILE=self.project / "certbot.token"))
        self.enterContext(patch.multiple(ui, CONTROL_URL=self.control_url,
                                         CONTROL_TOKEN_FILE=str(self.project / "admin.token"),
                                         AUDIT_LOG=str(self.project / "audit.jsonl")))
        self.client = self.enterContext(TestClient(ui.app, follow_redirects=False))
        self.auth = (ui.UI_USER, ui.UI_PASS)

    def test_state_specific_forms_and_existing_action_boundary(self):
        (self.project / ".env").write_text("MEOWHOME_HOSTING_MODE=single\n")
        states = {"php": "running", "ftp": "exited", "mariadb": "created",
                  "phpmyadmin": "restarting", "ui": "running", "control": "running", "foreign": "running"}
        inventory = [{"Name": f"custom-{service}", "Service": service, "State": state, "Project": "fixture",
                      "Labels": "com.docker.compose.oneoff=False"}
                     for service, state in states.items()]
        inventory.extend([
            dict(inventory[0], Project="other", Name="meowhome_php"),
            dict(inventory[0], Service="certbot", Name="fixture-certbot-run-123",
                 Labels={"com.docker.compose.oneoff": "True"}),
        ])
        rows = "\n".join(map(json.dumps, inventory))
        ping, listing = [subprocess.CompletedProcess([], 0, output, "") for output in ("{}", rows)]
        done = subprocess.CompletedProcess([], 0, "", "")
        prefix = ["docker", "compose", "--project-name", "fixture"]
        with patch.object(control, "run", side_effect=[ping, listing, done, done, done, done]) as run:
            response = self.client.get("/health", auth=self.auth)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(run.call_args.args[0], prefix + ["ps", "-a", "--orphans=false", "--format", "json"])
            self.assertIn('href="/health/access-review"', response.text)
            csrf = re.search(r'name="csrf_token" value="([^"]+)"', response.text)[1]
            forms = re.findall(r'<form class="toolbar" action="/container/([^/]+)/action"[^>]*>(.*?)</form>',
                               response.text, re.S)
            self.assertEqual({name: re.findall(r'name="action" value="([^"]+)"', html)
                              for name, html in forms},
                             {"meowhome_php": ["stop", "restart"], "meowhome_ftp": ["start"],
                              "meowhome_db": ["start"], "meowhome_pma": ["stop"]})
            for name in ("foreign", "custom-php", "meowhome_certbot"):
                self.assertNotIn(name, response.text)
            self.assertIn('/container/meowhome_control/logs', response.text)
            headers = {"Origin": "http://testserver"}
            for name, args in (("meowhome_ftp", ["start", "ftp"]), ("meowhome_php", ["stop", "php"]),
                               ("meowhome_php", ["restart", "--no-deps", "php"])):
                path = f"/container/{name}/action"
                fields = {"action": args[0], "return_to_health": "true"}
                self.assertEqual(self.client.post(path, auth=self.auth, headers=headers, data=fields).status_code, 422)
                invalid = self.client.post(path, auth=self.auth, headers=headers,
                                           data={**fields, "csrf_token": "invalid"})
                self.assertEqual(invalid.status_code, 403)
                result = self.client.post(path, auth=self.auth, headers=headers,
                                          data={**fields, "csrf_token": csrf})
                self.assertEqual(result.status_code, 303)
                self.assertEqual(result.headers["location"], "/health")
                self.assertEqual(run.call_args.args[0], prefix + args)
            for name in ("meowhome_ui", "meowhome_control", "foreign"):
                result = self.client.post(f"/container/{name}/action", auth=self.auth, headers=headers,
                                          data={"csrf_token": csrf, "action": "stop", "return_to_health": "true"})
                self.assertEqual(result.status_code, 400)
                self.assertIn('href="/health"', result.text)
            self.assertEqual(self.client.get("/container/meowhome_control/logs", auth=self.auth).status_code, 200)
            self.assertEqual(run.call_args.args[0], prefix + ["logs", "--no-color", "--tail", "200", "control"])
            self.assertEqual(run.call_count, 6)

    def test_control_operations_stay_inside_compose_project(self):
        (self.project / ".env").write_text("MEOWHOME_HOSTING_MODE=single\nDB_ROOT_PASSWORD=test-root\n")
        (self.project / "apache/vhosts").mkdir(parents=True)
        done = subprocess.CompletedProcess([], 0, "", "")
        reload_failed = subprocess.CompletedProcess([], 1, "", "graceful reload failed")
        prefix = ["docker", "compose", "--project-name", "fixture"]

        def request(path, method="POST", token="a"):
            headers = {"Authorization": "Bearer " + token * 64, "Content-Type": "application/json"}
            body = b"{}" if method == "POST" else None
            http = urllib.request.Request(self.control_url + path, data=body, headers=headers, method=method)
            with urllib.request.urlopen(http, timeout=5) as response:
                self.assertEqual(response.status, 200)

        model = {"services": {"mariadb": {"environment": {"MYSQL_ROOT_PASSWORD": "test-root"}}}}
        config = subprocess.CompletedProcess([], 0, json.dumps(model), "")
        with patch.object(control, "run", side_effect=[done, reload_failed, done, config] + [done] * 5) as run:
            request("/v1/apache-reload", token="b")
            request("/v1/databases", method="GET")
            request("/v1/certbot-renew")
            request("/v1/dns-run")
            # Renewal includes a second Apache check and graceful reload.
            commands = [call.args[0][len(prefix):] for call in run.call_args_list]
            self.assertTrue(all(call.args[0][:len(prefix)] == prefix for call in run.call_args_list))
            self.assertEqual(commands[0:3], [
                ["exec", "-T", "web", "apachectl", "-t"],
                ["exec", "-T", "web", "apachectl", "-k", "graceful"],
                ["restart", "--no-deps", "web"],
            ])
            self.assertEqual(commands[3], ["config", "--format", "json", "mariadb"])
            self.assertEqual(commands[4][:5], ["exec", "-T", "mariadb", "sh", "-lc"])
            self.assertEqual(run.call_args_list[4].kwargs["input_text"], "test-root\nSHOW DATABASES\n")
            self.assertEqual(commands[5:], [
                ["exec", "-T", "certbot", "certbot", "renew", "--non-interactive"],
                ["exec", "-T", "web", "apachectl", "-t"],
                ["exec", "-T", "web", "apachectl", "-k", "graceful"],
                ["restart", "--no-deps", "dns_updater"],
            ])

    @unittest.skipUnless(os.environ.get("MEOWHOME_DOCKER_TESTS") == "1", "full profile: requires the release Docker fixture")
    def test_dashboard_creates_a_literal_schema_grant_in_mariadb(self):
        project = "meowhome-sql-test-" + secrets.token_hex(7)
        self.enterContext(patch.dict(os.environ, {"COMPOSE_PROJECT_NAME": project, "COMPOSE_FILE": "docker-compose.yml"}))
        root_password = "test$" + secrets.token_urlsafe(24)
        (self.project / ".env").write_text("MEOWHOME_HOSTING_MODE=single\nDB_ROOT_PASSWORD_REF='" + root_password
                                         + "'\nDB_ROOT_PASSWORD=${DB_ROOT_PASSWORD_REF}\n")
        (self.project / "docker-compose.yml").write_text(
            "networks: {default: {internal: true}}\nservices:\n  mariadb:\n    image: mariadb:10.11\n"
            '    tmpfs: [/var/lib/mysql]\n    environment: {MYSQL_ROOT_PASSWORD: "${DB_ROOT_PASSWORD}"}\n')
        self.addCleanup(subprocess.run, ["docker", "compose", "down"], cwd=self.project, capture_output=True, check=True)
        subprocess.run(["docker", "compose", "up", "-d", "--pull", "never"], cwd=self.project,
                       check=True, capture_output=True, timeout=60)
        for _ in range(60):
            probe = control.compose(["exec", "-T", "mariadb", "sh", "-c",
                'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mariadb -h127.0.0.1 --protocol=tcp -uroot -Nse "SELECT 1"'])
            if probe.returncode == 0:
                break
            time.sleep(1)
        else:
            self.fail("disposable MariaDB did not become ready")
        self.assertTrue(control.confirm_database_settings({"DB_ROOT_PASSWORD": root_password}))
        self.assertFalse(control.confirm_database_settings({"DB_ROOT_PASSWORD": "incorrect"}))
        csrf = re.search(r'name="csrf_token" value="([^"]+)"',
                         self.client.get("/databases", auth=self.auth).text)[1]

        def post(path, **fields):
            return self.client.post("/databases/" + path, auth=self.auth, headers={"Origin": "http://testserver"},
                                    data={"csrf_token": csrf, **fields})

        for schema in ("shop_main", "shopXmain"):
            self.assertEqual(post("create", name=schema).status_code, 303)
        password = secrets.token_urlsafe(24)
        fields = {"username": "shopowner", "password": password, "database": "shop_main"}
        long_name = "shop_" + "a" * 59
        self.assertEqual(post("create", name=long_name).status_code, 303)
        refused = post("user-create", **{**fields, "database": long_name})
        self.assertIn(refused.status_code, (400, 409))
        self.assertEqual(post("user-create", **fields).status_code, 303)
        self.assertTrue(control.confirm_database_settings(
            {"DB_USER": "shopowner", "DB_NAME": "shop_main", "DB_PASSWORD": password}))
        self.assertFalse(control.confirm_database_settings(
            {"DB_USER": "shopowner", "DB_NAME": "shopXmain", "DB_PASSWORD": password}))
        local = control.mariadb_sql(f"CREATE USER 'localonly'@'localhost' IDENTIFIED BY '{password}'; "
                                   "GRANT SELECT ON `shop\\_main`.* TO 'localonly'@'localhost';")
        self.assertEqual(local.returncode, 0)
        self.assertFalse(control.confirm_database_settings(
            {"DB_USER": "localonly", "DB_NAME": "shop_main", "DB_PASSWORD": password}))
        denied = post("user-create", **{**fields, "database": "shopXmain", "password": secrets.token_urlsafe(24)})
        self.assertIn(denied.status_code, (400, 409))
        with patch.dict(os.environ, {"MYSQL_PWD": password}):
            result = control.compose(["exec", "-T", "-e", "MYSQL_PWD", "mariadb", "mariadb", "-ushopowner", "-BNe",
                                      "SHOW DATABASES"])
        self.assertEqual(result.returncode, 0)
        self.assertIn("shop_main", result.stdout.splitlines())
        self.assertNotIn("shopXmain", result.stdout.splitlines())
        grants, proc = control.database_user_list()
        self.assertEqual(proc.returncode, 0)
        self.assertEqual([(g["database"], g["is_pattern"]) for g in grants if g["user"] == "shopowner"],
                         [("shop_main", False)])
        self.assertNotIn(password, (self.project / "audit.jsonl").read_text())

    def test_access_review_reads_installed_core_and_exposes_no_secrets(self):
        source = Path(__file__).resolve().parents[1] / "assets/tools"
        (self.project / "tools").mkdir()
        for name in ("meowhome.py", "runtime_engine.py"):
            shutil.copyfile(source / name, self.project / "tools" / name)
        owner = f"{os.getuid() + 1}:{os.getgid() + 1}"
        (self.project / ".env").write_text(f"PUID={os.getuid() + 1}\nPGID={os.getgid() + 1}\n"
                                         "FTP_HOST_UID=fixture-legacy-value\nADMIN_PASSWORD=env-secret\n")
        root = self.project / "htdocs/example.org"
        root.mkdir(parents=True)
        root.chmod(0o750)
        (self.project / "ftp").mkdir()
        db = self.project / "ftp/users.sqlite"
        with sqlite3.connect(db) as conn:
            conn.execute("CREATE TABLE users(username, enabled, access_mode, password)")
            conn.executemany("INSERT INTO users VALUES (?, ?, ?, ?)", [
                ("wide-user", 1, "all", "account-secret"), ("disabled-user", 0, "all", "account-secret"),
                ("scoped-user", 1, "domains", "account-secret"),
            ])
        before = db.read_bytes()
        self.assertEqual(self.client.get("/health/access-review").status_code, 401)
        request = urllib.request.Request(self.control_url + "/v1/access-review",
                                         headers={"Authorization": "Bearer " + "b" * 64})
        with self.assertRaises(urllib.error.HTTPError) as refusal:
            urllib.request.urlopen(request, timeout=5)
        self.assertEqual(refusal.exception.code, 403)
        result = self.client.get("/health/access-review", auth=self.auth)
        self.assertEqual(result.status_code, 200, result.text)
        for expected in ("wide-user", "htdocs/example.org", owner, "0750", "FTP_HOST_UID",
                         "Schreibrecht fehlt", "Auflisten fehlt", "Suchrecht fehlt"):
            self.assertIn(expected, result.text)
        for forbidden in ("disabled-user", "scoped-user", "env-secret", "account-secret", "fixture-legacy-value"):
            self.assertNotIn(forbidden, result.text)
        self.assertEqual(db.read_bytes(), before)
        self.assertEqual(list(self.project.parent.iterdir()), [self.project])
        self.assertEqual(root.stat().st_mode & 0o777, 0o750)

    def test_access_review_failure_has_safe_operator_message(self):
        with patch.object(control, "run", return_value=subprocess.CompletedProcess([], 1, "", "sensitive detail")):
            result = self.client.get("/health/access-review", auth=self.auth)
        self.assertEqual(result.status_code, 503)
        self.assertIn("access-review --json", result.text)
        self.assertNotIn("sensitive detail", result.text)

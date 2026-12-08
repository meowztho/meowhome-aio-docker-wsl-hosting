import json
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import contextlib
import io

from assets.tools import hosting, meowhome as core

ROOT = pathlib.Path(__file__).resolve().parents[1]


class CoreCliTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "posix", "Webroot mode bits require Unix permissions")
    def test_webroot_review_selects_one_mode_class_and_defers_extended_acls(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp)
            path.chmod(0o570)
            info = path.stat()
            self.assertEqual(core.webroot_permissions(path, info, (info.st_uid, info.st_gid))["missing"], ["write"])
            self.assertIsNone(core.webroot_permissions(path, info, (info.st_uid + 1, info.st_gid)))
            other = core.webroot_permissions(path, info, (info.st_uid + 1, info.st_gid + 1))
            self.assertEqual((other["class"], other["missing"]), ("other", ["list", "write", "traverse"]))
            with mock.patch.object(os, "listxattr", return_value=["system.posix_acl_access"]):
                result = core.webroot_permissions(path, info, (info.st_uid + 1, info.st_gid))
                self.assertEqual(result["reason"], "acl")
                self.assertNotIn("missing", result)

    def test_private_ftp_diagnostics_use_owner_projection_and_refuse_missing_view(self):
        import sqlite3
        project = self.make_project(self.valid_env())
        path = project / "ftp/users.sqlite"
        path.parent.mkdir(exist_ok=True)
        with sqlite3.connect(path) as con:
            con.executescript("""
                CREATE TABLE users(username TEXT PRIMARY KEY, enabled INT, home_rel TEXT, access_mode TEXT);
                CREATE TABLE user_resource_bindings(username TEXT PRIMARY KEY, resource_id TEXT);
                INSERT INTO users VALUES ('private',1,'','all'),('customer',1,'','all');
                INSERT INTO user_resource_bindings VALUES ('customer','bound');
                CREATE VIEW private_users AS SELECT u.* FROM users u WHERE NOT EXISTS
                  (SELECT 1 FROM user_resource_bindings b WHERE b.username=u.username);
            """)
        self.assertEqual(core.access_review(project)["ftp_all_domain_users"], ["private"])
        generated = project / "ftp/data/users.d"
        generated.mkdir(parents=True, exist_ok=True)
        (generated / "private").write_text("local_root=/var/www\n")
        issues = core.validate_config(project)
        self.assertNotIn("ftp_generated_state_drift", [issue.code for issue in issues])
        with sqlite3.connect(path) as con:
            con.execute("DROP VIEW private_users")
        with self.assertRaises(ValueError):
            core.access_review(project)
        self.assertIn("ftp_user_db", [issue.code for issue in core.validate_config(project)])

    def test_customer_runtime_settings_are_validated_without_enabling_services(self):
        for extra, code in (("MEOWHOME_CUSTOMER_WEB_IMAGE=web:latest\n", "customer_image_id"),
                            ("MEOWHOME_CUSTOMER_UID_MIN=9999\n", "customer_uid_range"),
                            ("MEOWHOME_CUSTOMER_UID_MIN=40000\nMEOWHOME_CUSTOMER_UID_MAX=30000\n", "customer_uid_range")):
            with self.subTest(extra=extra):
                project = self.make_project(self.valid_env() + "\n" + extra)
                self.assertIn(code, [issue.code for issue in core.validate_config(project)])

    def test_engine_mismatch_refuses_cli_before_lifecycle_or_local_repair(self):
        project = self.make_project(self.valid_env() + "\nMEOWHOME_ENGINE_ID=expected-1234\n")
        before = {str(p.relative_to(project)): p.read_bytes() for p in project.rglob("*") if p.is_file()}
        for arguments in (("up", "--build"), ("restart", "php"), ("restart", "web"),
                          ("repair-control-plane", "--json"), ("logs", "php")):
            with self.subTest(arguments=arguments), mock.patch.object(core.subprocess, "run",
                    return_value=subprocess.CompletedProcess([], 0, "other-5678\n", "secret")) as run, \
                    contextlib.redirect_stderr(io.StringIO()) as stderr:
                self.assertEqual(core.main(["--project", str(project), *arguments]), 1)
                self.assertNotIn("secret", stderr.getvalue())
                self.assertEqual([call.args[0] for call in run.call_args_list],
                                 [["docker", "info", "--format", "{{.ID}}"]])
        self.assertEqual(before, {str(p.relative_to(project)): p.read_bytes()
                                  for p in project.rglob("*") if p.is_file()})

    def test_matching_engine_allows_cli_restart_and_doctor_stays_read_only(self):
        project = self.make_project(self.valid_env() + "\nMEOWHOME_ENGINE_ID=expected-1234\n")
        with mock.patch.object(core, "require_compose", return_value=["docker", "compose"]), \
                mock.patch.object(core.subprocess, "run", side_effect=[
                    subprocess.CompletedProcess([], 0, "expected-1234\n", ""),
                    subprocess.CompletedProcess([], 0)]) as run:
            self.assertEqual(core.main(["--project", str(project), "restart", "php"]), 0)
            self.assertEqual(run.call_args_list[-1].args[0], ["docker", "compose", "restart", "php"])
        with mock.patch.object(core.subprocess, "run") as run:
            self.assertTrue(core.doctor(project, include_runtime=False)["ok"])
            run.assert_not_called()
        with mock.patch.object(core.subprocess, "run", return_value=
                subprocess.CompletedProcess([], 0, "other-5678\n", "")) as run:
            report = core.doctor(project)
            self.assertFalse(report["ok"])
            self.assertIn("docker_engine_policy", [issue["code"] for issue in report["issues"]])
            self.assertEqual(run.call_count, 1)

    @unittest.skipUnless(os.name == "posix", "Hosting registry requires POSIX permissions")
    def test_hosting_operator_cli_requires_explicit_init_and_keeps_definitions_suspended(self):
        with tempfile.TemporaryDirectory(prefix="meowhome-hosting-cli-") as td:
            project = pathlib.Path(td)
            (project / "docker-compose.yml").write_text("services: {}\n")
            # B1 only prepares inactive logical definitions. No backend binding
            # or Docker operation is allowed here, even for a pinned project.
            (project / ".env").write_text("MEOWHOME_HOSTING_MODE=multi\nMEOWHOME_ENGINE_ID=offline-definition-1234\n")
            bindir = project / "bin"
            bindir.mkdir()
            for executable in ("docker", "docker-compose"):
                tool = bindir / executable
                tool.write_text('#!/bin/sh\necho unexpected-docker-call >> "$PROBE_LOG"\nexit 97\n')
                tool.chmod(0o700)
            env = dict(os.environ, PATH=str(bindir) + os.pathsep + os.environ["PATH"],
                       PROBE_LOG=str(project / "calls"), DOCKER_HOST="unix://" + str(project / "unavailable.sock"))
            env.pop("DOCKER_CONTEXT", None)
            def invoke(*args):
                return subprocess.run(
                    [sys.executable, str(ROOT / "assets/tools/meowhome.py"), "--project", str(project), "hosting", *args],
                    env=env, text=True, capture_output=True, timeout=10)
            missing = invoke("list", "--json")
            self.assertEqual(missing.returncode, 1)
            self.assertFalse((project / "state").exists())
            self.assertEqual(json.loads(invoke("init", "--json").stdout), {"schema_version": 8, "created": True})
            self.assertEqual(json.loads(invoke("init", "--json").stdout)["created"], False)
            self.assertEqual(json.loads(invoke("migrate", "--json").stdout),
                             {"from_version": 8, "schema_version": 8, "migrated": False})
            created = json.loads(invoke("create", "Alice", "--json").stdout)
            self.assertEqual(created["status"], "suspended")
            self.assertEqual(json.loads(invoke("list", "--json").stdout), [created])
            refused = invoke("suspend", created["id"], "--revision", "99", "--json")
            self.assertEqual(refused.returncode, 1)
            self.assertIn("revision conflict", refused.stderr)
            self.assertEqual(json.loads(invoke("list", "--json").stdout), [created])
            self.assertEqual(invoke("activate", created["id"]).returncode, 2)
            self.assertEqual(invoke("issue-session", created["id"]).returncode, 2)
            self.assertEqual(invoke("storage", created["id"], "--json").returncode, 1)
            arguments = ("storage-reserve", created["id"], "--size-mib", "64", "--inodes", "1024",
                         "--request-id", "cli-storage-test-0001", "--revision", "1", "--json")
            reserved = invoke(*arguments)
            self.assertEqual(reserved.returncode, 0, reserved.stderr)
            self.assertEqual(json.loads(invoke(*arguments).stdout), json.loads(reserved.stdout))
            self.assertEqual(json.loads(invoke("storage", created["id"], "--json").stdout),
                             json.loads(reserved.stdout))
            self.assertEqual(json.loads(invoke("list", "--json").stdout), [created])
            self.assertFalse(list(project.rglob("*.ext4")))
            self.assertFalse((project / "calls").exists())

    def test_runtime_update_cli_requires_revision_and_manifest_expectations(self):
        parser = core.build_parser()
        base = ["hosting", "runtime-update", "a" * 32]
        for flags in ([], ["--revision", "4"], ["--expected-manifest", "e" * 64]):
            with self.subTest(flags=flags), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                parser.parse_args(base + flags)
        args = parser.parse_args(base + ["--revision", "4", "--expected-manifest", "e" * 64])
        self.assertEqual((args.revision, args.expected_manifest), (4, "e" * 64))

    def test_runtime_config_and_update_dispatch_to_existing_owners(self):
        from assets.tools import hosting_provision, hosting_runtime_files
        project = self.make_project(self.valid_env())
        cid = "a" * 32
        digest = "e" * 64
        identity = {"uid": 23000, "gid": 23000}
        with mock.patch.dict(sys.modules, {"hosting": hosting,
                "hosting_provision": hosting_provision, "hosting_runtime_files": hosting_runtime_files}), \
                mock.patch.object(hosting, "HostingStore") as store, \
                mock.patch.object(hosting_runtime_files, "read_manifest", return_value={"manifest_sha256": digest}) as read, \
                mock.patch.object(hosting_provision, "update_runtime", return_value={"updated": True, "services_started": False}) as update, \
                mock.patch.object(core.subprocess, "run", side_effect=AssertionError("unexpected Docker call")), \
                contextlib.redirect_stdout(io.StringIO()) as output:
            store.return_value.get_customer_runtime.return_value = identity
            self.assertEqual(core.main(["--project", str(project), "hosting", "runtime-config", cid, "--json"]), 0)
            self.assertEqual(json.loads(output.getvalue()), {"manifest_sha256": digest})
            read.assert_called_once_with(project, cid, 23000, 23000)
            output.seek(0)
            output.truncate()
            self.assertEqual(core.main(["--project", str(project), "hosting", "runtime-update", cid,
                "--revision", "4", "--expected-manifest", digest, "--json"]), 0)
            self.assertFalse(json.loads(output.getvalue())["services_started"])
            update.assert_called_once_with(project, store.return_value, cid, 4, digest, web_only=False)

    def test_web_only_cli_flag_reaches_prepare_and_update_only(self):
        from assets.tools import hosting_provision
        project = self.make_project(self.valid_env())
        cid = "a" * 32
        base = ["--project", str(project), "hosting"]
        receipt = {"services_started": False}
        with mock.patch.dict(sys.modules, {"hosting": hosting, "hosting_provision": hosting_provision}), \
                mock.patch.object(hosting, "HostingStore") as store, \
                mock.patch.object(hosting_provision, "prepare_runtime", return_value=receipt) as prepare, \
                mock.patch.object(hosting_provision, "update_runtime", return_value=receipt) as update, \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(core.main(base + ["runtime-prepare", cid, "--request-id", "prepare-web-only",
                "--revision", "3", "--web-only", "--json"]), 0)
            prepare.assert_called_once_with(project, store.return_value, cid, "prepare-web-only", 3,
                                            web_only=True)
            self.assertEqual(core.main(base + ["runtime-update", cid, "--revision", "4",
                "--expected-manifest", "e" * 64, "--web-only", "--json"]), 0)
            update.assert_called_once_with(project, store.return_value, cid, 4, "e" * 64, web_only=True)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            core.build_parser().parse_args(["hosting", "runtime-recover", cid, "--web-only"])

    def test_managed_stop_cli_preserves_partial_result_and_nonzero_exit(self):
        from assets.tools import hosting_lifecycle
        project = self.make_project(self.valid_env())
        cid, request = "a" * 32, "stop-request-test-1234"
        base = ["--project", str(project), "hosting"]
        with mock.patch.dict(sys.modules, {"hosting": hosting, "hosting_lifecycle": hosting_lifecycle}), \
                mock.patch.object(hosting, "HostingStore") as store, \
                mock.patch.object(hosting_lifecycle, "stop_runtime") as stop, \
                mock.patch.object(hosting_lifecycle, "suspend_customer") as suspend, \
                mock.patch.object(core.subprocess, "run", side_effect=AssertionError("unexpected Docker")), \
                contextlib.redirect_stdout(io.StringIO()) as output:
            for pending in (True, False):
                stop.return_value = {"customer_id": cid, "customer_status": "suspended",
                                     "services_stopped": False, "stop_pending": pending}
                output.seek(0); output.truncate()
                self.assertEqual(core.main(base + ["runtime-stop", cid, "--request-id", request,
                    "--revision", "4", "--json"]), 1)
                self.assertEqual(json.loads(output.getvalue()), stop.return_value)
            stop.assert_called_with(project, store.return_value, cid, request, 4)
            suspend.return_value = {"customer_id": cid, "services_stopped": True, "stop_pending": False}
            self.assertEqual(core.main(base + ["suspend", cid, "--revision", "4", "--json"]), 0)
            suspend.assert_called_once_with(project, store.return_value, cid, 4)
            output.seek(0); output.truncate()
            store.return_value.get_managed_lifecycle_intent.return_value = {"customer_id": cid, "state": "pending"}
            self.assertEqual(core.main(base + ["runtime-state", cid, "--json"]), 0)
            self.assertEqual(json.loads(output.getvalue())["state"], "pending")

    def test_web_runtime_check_cli_requires_revision_and_dispatches_initial_plan(self):
        from assets.tools import hosting_activation

        project = self.make_project(self.valid_env())
        cid = "a" * 32
        base = ["--project", str(project), "hosting", "runtime-check-web", cid]
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            core.build_parser().parse_args(base + ["--json"])
        result = {"customer_id": cid, "expected_revision": 4, "compose_project": "test-scope",
                  "manifest_sha256": "d" * 64, "source_sha256": "e" * 64}
        with mock.patch.dict(sys.modules, {"hosting": hosting, "hosting_activation": hosting_activation}), \
                mock.patch.object(hosting, "HostingStore") as store, \
                mock.patch.object(hosting_activation, "plan_web_activation", return_value=result) as plan, \
                contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(core.main(base + ["--revision", "4", "--json"]), 0)
            self.assertEqual(json.loads(output.getvalue()), result)
            plan.assert_called_once_with(project, store.return_value, cid, 4)

    def test_web_runtime_start_cli_preserves_partial_failure_and_completed_retry(self):
        from assets.tools import hosting_activation

        project = self.make_project(self.valid_env())
        cid, request = "a" * 32, "start-web-request-1234"
        base = ["--project", str(project), "hosting", "runtime-start-web", cid]
        for flags in (("--request-id", request), ("--revision", "4")):
            with self.subTest(flags=flags), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                core.build_parser().parse_args(base + list(flags))
        with mock.patch.dict(sys.modules, {"hosting": hosting, "hosting_activation": hosting_activation}), \
                mock.patch.object(hosting, "HostingStore") as store, \
                mock.patch.object(hosting_activation, "start_web_runtime") as start:
            outcomes = (
                (0, {"customer_status": "active", "readiness_verified": True}),
                (0, {"already_completed": True, "readiness_verified": None}),
                (1, {"customer_status": "suspended", "readiness_verified": False, "error": "Start pending"}),
            )
            for expected, result in outcomes:
                with self.subTest(result=result), contextlib.redirect_stdout(io.StringIO()) as output:
                    start.return_value = result
                    self.assertEqual(core.main(base + ["--request-id", request, "--revision", "4", "--json"]), expected)
                    self.assertEqual(json.loads(output.getvalue()), result)
                    start.assert_called_with(project, store.return_value, cid, request, 4)

    def make_project(self, env_text: str) -> pathlib.Path:
        directory = tempfile.TemporaryDirectory(prefix="meowhome-core-test-")
        self.addCleanup(directory.cleanup)
        tmp = pathlib.Path(directory.name)
        directory_paths = {"apache/vhosts", "htdocs"}
        for rel in core.CORE_PATHS:
            p = tmp / rel
            if rel in directory_paths:
                p.mkdir(parents=True, exist_ok=True)
            else:
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text("# test\n", encoding="utf-8")
        (tmp / ".env").write_text(env_text, encoding="utf-8")
        control = tmp / "control"
        control.mkdir(parents=True, exist_ok=True)
        for name, char in (("control.token", "x"), ("certbot.token", "y")):
            token = control / name
            token.write_text(char * 64 + "\n", encoding="utf-8")
            token.chmod(0o600)
        return tmp

    def valid_env(self) -> str:
        return "\n".join([
            "PUID=1000", "PGID=1000", "MEOWHOME_HOST_PROJECT_DIR=/srv/meowhome",
            "DOMAINS=example.org", "FTP_PUBLIC_HOST=ftp.example.org",
            "CERTBOT_ENABLED=false", "DNS_UPDATER_ENABLED=false", "ACME_CHALLENGE=http",
            "DB_ROOT_PASSWORD=strong-root-secret", "DB_PASSWORD=strong-app-secret",
            "MEOWHOME_UI_BIND=127.0.0.1", "MEOWHOME_UI_PASS=strong-ui-secret",
            "FTP_PASV_MIN=21000", "FTP_PASV_MAX=21010", "FTP_TLS=NO",
        ])

    def test_cli_version_matches_release_version(self):
        expected = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
        self.assertEqual(core.VERSION, expected)

    def test_valid_static_config_has_no_errors(self):
        project = self.make_project(self.valid_env())
        report = core.doctor(project, include_runtime=False)
        self.assertTrue(report["ok"], report)
        self.assertEqual(report["summary"]["errors"], 0)

    @unittest.skipUnless(os.name == "posix", "Hosting registry requires POSIX permissions")
    def test_validate_config_reads_schema3_registry_from_package_namespace(self):
        env = self.valid_env() + "\nMEOWHOME_CUSTOMER_DOMAINS_ENABLED=1"
        project = self.make_project(env)
        state = project / "state"
        state.mkdir(mode=0o700)
        store = hosting.HostingStore(state / "hosting.sqlite")
        store.initialize()

        codes = {issue.code for issue in core.validate_config(project)}
        self.assertNotIn("customer_domains_unavailable", codes)


    def test_host_project_dir_is_required_and_absolute(self):
        missing = self.make_project(self.valid_env().replace("MEOWHOME_HOST_PROJECT_DIR=/srv/meowhome\n", ""))
        missing_codes = [issue.code for issue in core.validate_config(missing)]
        self.assertIn("host_project_dir_missing", missing_codes)

        relative = self.make_project(self.valid_env().replace("MEOWHOME_HOST_PROJECT_DIR=/srv/meowhome", "MEOWHOME_HOST_PROJECT_DIR=./meowhome"))
        relative_codes = [issue.code for issue in core.validate_config(relative)]
        self.assertIn("host_project_dir_relative", relative_codes)

    def test_control_socket_path_must_be_absolute(self):
        project = self.make_project(self.valid_env() + "\nMEOWHOME_DOCKER_SOCKET=relative.sock\n")
        self.assertIn("docker_socket_relative", {issue.code for issue in core.validate_config(project)})

    def test_cloudflare_requirement_is_explicit(self):
        project = self.make_project(self.valid_env().replace("CERTBOT_ENABLED=false", "CERTBOT_ENABLED=true").replace("ACME_CHALLENGE=http", "ACME_CHALLENGE=dns") + "\nLE_EMAIL=admin@example.org\nCLOUDFLARE_API_TOKEN=PASTE_TOKEN_HERE")
        report = core.doctor(project, include_runtime=False)
        codes = {item["code"] for item in report["issues"] if item["severity"] == "error"}
        self.assertIn("cloudflare_token_missing", codes)

    def test_zones_are_optional_until_dns_or_certificates_are_enabled(self):
        local = self.valid_env().replace("DOMAINS=example.org", "DOMAINS=")
        for key in (None, "DNS_UPDATER_ENABLED", "CERTBOT_ENABLED"):
            with self.subTest(enabled=key):
                env = local.replace(f"{key}=false", f"{key}=true") if key else local
                codes = [issue.code for issue in core.validate_config(self.make_project(env))]
                self.assertEqual("domains_invalid" in codes, key is not None)

    def test_legacy_and_numeric_config_are_reported(self):
        project = self.make_project(self.valid_env() + "\nFTP_ENABLED=true\nCERTBOT_RETRY_SECONDS=5")
        codes = [issue.code for issue in core.validate_config(project)]
        self.assertIn("legacy_ftp_enabled", codes)
        self.assertIn("numeric_range", codes)

    def test_lan_ui_with_default_password_is_error(self):
        env = self.valid_env().replace("MEOWHOME_UI_BIND=127.0.0.1", "MEOWHOME_UI_BIND=0.0.0.0").replace("MEOWHOME_UI_PASS=strong-ui-secret", "MEOWHOME_UI_PASS=admin")
        report = core.doctor(self.make_project(env), include_runtime=False)
        issues = [i for i in report["issues"] if i["code"] == "ui_default_password"]
        self.assertEqual(issues[0]["severity"], "error")


    def test_duplicate_canonical_ids_are_errors_and_last_value_is_effective(self):
        env = self.valid_env() + "\nPUID=1001\nPGID=1001"
        project = self.make_project(env)
        issues = core.validate_config(project)
        duplicate_issues = [i for i in issues if i.code == "duplicate_env_key"]
        self.assertEqual(len(duplicate_issues), 2)
        self.assertTrue(all(i.severity == "error" for i in duplicate_issues))
        self.assertEqual(core.read_env(project / ".env")["PUID"], "1001")
        self.assertEqual(core.read_env(project / ".env")["PGID"], "1001")

    def test_doctor_and_permission_repair_read_the_same_commented_host_ids(self):
        settings = self.valid_env().replace("PUID=1000", "PUID = '1234' # operator")
        settings = settings.replace("PGID=1000", 'PGID="2345" # project group')
        project = self.make_project(settings + '\nDESCRIPTION="notes\nPUID=998\nPGID=999\n"\n')
        self.assertEqual(core.canonical_host_ids(project), (1234, 2345))
        issues = core.validate_config(project)
        self.assertFalse(any(i.code in {"duplicate_env_key", "numeric_value", "env_syntax"} for i in issues))

    def test_ftp_generated_state_drift_is_reported(self):
        project = self.make_project(self.valid_env())
        import sqlite3
        db_path = project / "ftp/users.sqlite"
        db_path.parent.mkdir(parents=True, exist_ok=True)
        con = sqlite3.connect(db_path)
        try:
            con.execute("CREATE TABLE users (username TEXT PRIMARY KEY, pass_hash TEXT NOT NULL, home_rel TEXT NOT NULL DEFAULT '', enabled INTEGER NOT NULL DEFAULT 1)")
            con.execute("INSERT INTO users VALUES ('testuser', 'hash', '', 1)")
            con.commit()
        finally:
            con.close()
        users_d = project / "ftp/data/users.d"
        users_d.mkdir(parents=True)
        (users_d / "testuser").write_text("local_root=/var/www\n", encoding="utf-8")
        (users_d / "test").write_text("local_root=/var/www\n", encoding="utf-8")
        codes = [issue.code for issue in core.validate_config(project)]
        self.assertIn("ftp_generated_state_drift", codes)
        self.assertIn("ftp_all_domains", codes)

    def test_sensitive_env_permissions_are_reported(self):
        project = self.make_project(self.valid_env())
        (project / ".env").chmod(0o644)
        codes = [issue.code for issue in core.validate_config(project)]
        self.assertIn("sensitive_permissions", codes)



    def test_repair_control_plane_normalizes_only_managed_apache_metadata(self):
        env = self.valid_env().replace("PUID=1000", f"PUID={os.getuid()}").replace("PGID=1000", f"PGID={os.getgid()}")
        project = self.make_project(env)
        snippets = project / "apache/snippets"
        snippets.mkdir(parents=True, exist_ok=True)
        vhost = project / "apache/vhosts/example.org.conf"
        vhost.write_text("<VirtualHost *:80>\n</VirtualHost>\n", encoding="utf-8")
        vhost.chmod(0o600)
        snippet = snippets / "ssl-common.conf"
        snippet.write_text("# managed\n", encoding="utf-8")
        snippet.chmod(0o600)

        result = core.repair_control_plane_permissions(project)

        self.assertEqual(stat.S_IMODE((project / "apache/vhosts").stat().st_mode), 0o2775)
        self.assertEqual(stat.S_IMODE(vhost.stat().st_mode), 0o664)
        self.assertEqual(stat.S_IMODE(snippet.stat().st_mode), 0o644)
        self.assertIn("apache/vhosts/example.org.conf", result["changed"])

    def test_doctor_reports_missing_managed_aop_ca(self):
        project = self.make_project(self.valid_env())
        (project / "apache/vhosts/example.org.conf").write_text(
            "SSLCACertificateFile /etc/apache2/snippets/cloudflare-origin-pull-ca.pem\nSSLVerifyClient require\n",
            encoding="utf-8",
        )
        report = core.doctor(project, include_runtime=False)
        issues = [item for item in report["issues"] if item["code"] == "cloudflare_aop_ca_missing"]
        self.assertEqual(len(issues), 1)
        self.assertEqual(issues[0]["severity"], "error")

    def test_invalid_external_network_name_is_rejected(self):
        project = self.make_project(self.valid_env() + "\nMEOWHOME_WEB_EXTERNAL_NETWORKS=ok,bad network")
        codes = [issue.code for issue in core.validate_config(project)]
        self.assertIn("external_network_name", codes)

    def test_missing_control_token_is_error(self):
        project = self.make_project(self.valid_env())
        (project / "control/certbot.token").unlink()
        report = core.doctor(project, include_runtime=False)
        issues = [item for item in report["issues"] if item["code"] == "control_token_missing"]
        self.assertTrue(any("certbot.token" in item["message"] for item in issues))
        self.assertFalse(report["ok"])

    def test_historical_env_backup_permissions_are_reported(self):
        project = self.make_project(self.valid_env())
        backup = project / ".env.pre-2.6.2"
        backup.write_text("DB_PASSWORD=secret\n", encoding="utf-8")
        backup.chmod(0o644)
        issues = core.validate_config(project)
        matches = [i for i in issues if i.code == "sensitive_permissions" and ".env.pre-2.6.2" in i.message]
        self.assertEqual(len(matches), 1)

    def test_proxy_override_typo_outside_managed_domains_is_reported(self):
        project = self.make_project(self.valid_env() + "\nPROXIED_OVERRIDES=mail.example.invalid=false")
        codes = [issue.code for issue in core.validate_config(project)]
        self.assertIn("proxied_override_outside_domains", codes)

    def test_spf_reconciliation_requires_complete_template(self):
        project = self.make_project(self.valid_env() + "\nSPF_UPDATE_example_org=true")
        report = core.doctor(project, include_runtime=False)
        codes = [item["code"] for item in report["issues"] if item["severity"] == "error"]
        self.assertIn("spf_template_missing", codes)

    def test_doctor_rejects_direct_ui_or_certbot_docker_socket(self):
        project = self.make_project(self.valid_env())
        (project / "docker-compose.yml").write_text(
            "services:\n"
            "  ui:\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n"
            "  certbot:\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n",
            encoding="utf-8",
        )
        issues = [i for i in core.validate_config(project) if i.code == "docker_socket_exposure"]
        self.assertEqual({"ui", "certbot"}, {i.message.split()[0] for i in issues})


if __name__ == "__main__":
    unittest.main()

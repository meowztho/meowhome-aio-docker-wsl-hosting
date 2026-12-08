import pathlib
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
import unittest
from unittest.mock import patch
from fastapi import HTTPException
from starlette.requests import Request

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "meowhome-ui"))
from app import main as ui


class PortalSelectionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name)
        self.vhosts = self.root / "apache/vhosts"
        self.vhosts.mkdir(parents=True)
        self.env = self.root / ".env"
        self.env.write_text("# preserved\nSECRET=unchanged\nMEOWHOME_HOSTING_MODE=single\n")
        for name, value in (("PROJECT_DIR", str(self.root)), ("VHOST_DIR", str(self.vhosts)),
                            ("ENV_PATH", str(self.env))):
            helper = patch.object(ui, name, value)
            helper.start()
            self.addCleanup(helper.stop)
        for name in ("set_host_file_metadata", "audit_event"):
            helper = patch.object(ui, name)
            helper.start()
            self.addCleanup(helper.stop)
        self.site = self.vhosts / "portal.example.com.conf"
        self.site.write_text(ui.generate_site_vhost("portal.example.com", [], "website", False, "", ""))

    def test_save_and_clear_preserve_configuration_without_runtime_calls(self):
        with patch.object(ui, "control_request") as control:
            self.assertEqual(ui.portal_vhost_choices(), ["portal.example.com"])
            response = ui.portal_vhost_save("PORTAL.example.com.", "admin", None)
            self.assertEqual(response.status_code, 303)
            self.assertIn("MEOWHOME_PORTAL_VHOST=portal.example.com", self.env.read_text())
            ui.portal_vhost_save("", "admin", None)
            control.assert_not_called()
        result = self.env.read_text()
        self.assertIn("# preserved\nSECRET=unchanged\nMEOWHOME_HOSTING_MODE=single\n", result)
        self.assertIn("MEOWHOME_PORTAL_VHOST=\n", result)
        self.assertTrue(list(self.root.glob(".env*")))

    def test_env_updates_share_lock_and_keep_inode(self):
        inode = self.env.stat().st_ino
        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(lambda number: ui.env_update_values({f"KEY_{number}": str(number)}), range(12)))
        values = ui.env_parse(ui.env_read_raw(), tuple(f"KEY_{number}" for number in range(12)))
        for number in range(12):
            self.assertEqual(values[f"KEY_{number}"], str(number))
        self.assertEqual(self.env.stat().st_ino, inode)
        backups = list(self.root.glob(".env.bak.*"))
        self.assertEqual(len(backups), 12)

    def test_managed_assignments_leave_unrelated_multiline_bytes_untouched(self):
        original = (b"\xef\xbb\xbf# preserve UTF-8 BOM and mixed line endings\r\n"
                    b"TLS_CERT[0]='first line\r\nMEOWHOME_PORTAL_VHOST=unrelated.example\n"
                    b"DB_PASSWORD=also-unrelated\r\nlast line'\r\n"
                    b"export MEOWHOME_PORTAL_VHOST : 'old.example'# keep comment\r\n"
                    b"MEOWHOME_PORTAL_VHOST=latest.example\nDB_PASSWORD : 'old-value'\t# keep too\r\n"
                    b"LAST=untouched")
        self.env.write_bytes(original)
        values = ui.env_parse(ui.env_read_raw())
        self.assertEqual(values["MEOWHOME_PORTAL_VHOST"], "latest.example")
        self.assertEqual(values["DB_PASSWORD"], "old-value")

        ui.portal_vhost_save("portal.example.com", "admin", None)
        ui.env_update_values({"DB_PASSWORD": "new-value"})
        expected = original.replace(b"'old.example'#", b"portal.example.com #").replace(
            b"MEOWHOME_PORTAL_VHOST=latest.example\n", b""
        ).replace(b"DB_PASSWORD : 'old-value'\t#", b"DB_PASSWORD : new-value\t #")
        self.assertEqual(self.env.read_bytes(), expected)
        self.assertEqual(ui.env_parse(ui.env_read_raw())["DB_PASSWORD"], "new-value")
        ui.portal_vhost_save("", "admin", None)
        self.assertEqual(self.env.read_bytes(), expected.replace(b"portal.example.com #", b"'' #"))
        self.assertEqual(ui.env_parse(ui.env_read_raw())["MEOWHOME_PORTAL_VHOST"], "")

    def test_ambiguous_managed_assignment_refuses_save_without_backup(self):
        for original in (b"COPY='first' MEOWHOME_PORTAL_VHOST=old.example\n",
                         b"export MEOWHOME_PORTAL_VHOST\n",
                         b"MEOWHOME_PORTAL_VHOST='first\nsecond'\n"):
            with self.subTest(original=original):
                self.env.write_bytes(original)
                with self.assertRaises(HTTPException) as raised:
                    ui.portal_vhost_save("portal.example.com", "admin", None)
                self.assertEqual(raised.exception.status_code, 409)
                self.assertEqual(raised.exception.detail, "Die Konfiguration enthält eine nicht unterstützte Zuweisung.")
                self.assertEqual(self.env.read_bytes(), original)
                self.assertFalse(list(self.root.glob(".env.bak.*")))

    def test_editing_another_value_leaves_uneditable_setup_value_untouched(self):
        original = (b"DB_PASSWORD=older\nDB_PASSWORD='first line\n"
                    b"FTP_PUBLIC_HOST=unrelated.example\nlast line'\nFTP_PUBLIC_HOST=old.example\n")
        self.env.write_bytes(original)
        updated, _ = ui.env_update_values({"FTP_PUBLIC_HOST": "new.example"})
        self.assertEqual(ui.env_parse(updated)["FTP_PUBLIC_HOST"], "new.example")
        self.assertNotEqual(ui.env_parse(updated).get("DB_PASSWORD"), "older")
        self.assertEqual(self.env.read_bytes(), original.replace(b"old.example", b"new.example"))

    def test_backup_is_unique_and_metadata_failure_leaves_source_unchanged(self):
        original = self.env.read_bytes()
        first = pathlib.Path(ui.env_backup_file())
        second = pathlib.Path(ui.env_backup_file())
        self.assertNotEqual(first, second)
        self.assertEqual(first.read_bytes(), original)
        with patch.object(ui, "set_host_file_metadata", side_effect=OSError("denied")):
            with self.assertRaises(OSError):
                ui.env_update_values({"SECRET": "changed"})
        self.assertEqual(self.env.read_bytes(), original)
        self.assertEqual(len(list(self.root.glob(".env.bak.*"))), 2)

    def test_missing_or_nonregular_env_is_rejected(self):
        self.env.unlink()
        with self.assertRaises(FileNotFoundError):
            ui.env_update_values({"SECRET": "changed"})
        self.assertFalse(self.env.exists())
        self.env.mkdir()
        with self.assertRaises(HTTPException):
            ui.env_update_values({"SECRET": "changed"})

    def test_dashboard_renders_selection_and_stale_warning(self):
        request = Request({"type": "http", "headers": [], "scheme": "http", "path": "/"})
        context = dict(request=request, containers=[], certs=[], sites=[], tls_issues=[],
                       databases=[], backups=[], doctor={"ok": True, "summary": {"warnings": 0}, "issues": []},
                       docker_ok=True, project_dir=str(self.root), user="admin",
                       portal_vhosts=["portal.example.com"], portal_vhost="portal.example.com")
        template = ui.templates.get_template("dashboard.html")
        rendered = template.render(context)
        self.assertIn('value="portal.example.com" selected', rendered)
        self.assertIn('name="csrf_token"', rendered)
        self.assertIn("Inaktiv", rendered)
        context["portal_vhost"] = "old.example.com"
        self.assertIn("nicht mehr verfügbar", template.render(context))

    def test_route_requires_admin_and_csrf(self):
        route = next(route for route in ui.app.routes if route.path == "/hosting/portal-vhost")
        calls = [dep.call for dep in route.dependant.dependencies]
        self.assertIn(ui.require_auth, calls)
        self.assertIn(ui.require_csrf, calls)

    def test_stale_or_arbitrary_selection_cannot_write(self):
        self.site.unlink()
        before = self.env.read_bytes()
        with self.assertRaises(HTTPException):
            ui.portal_vhost_save("portal.example.com", "admin", None)
        self.assertEqual(before, self.env.read_bytes())

    def test_custom_and_mixed_vhosts_are_excluded(self):
        self.site.write_text(self.site.read_text() + "\nHeader set X-Custom 1\n")
        self.assertEqual(ui.portal_vhost_choices(), [])
        self.site.write_text(ui.generate_site_vhost("portal.example.com", [], "website", False, "", "")
                             + "<VirtualHost *:80>\nServerName other.example.com\n</VirtualHost>\n")
        self.assertEqual(ui.portal_vhost_choices(), [])

    def test_wildcard_overlap_and_unverifiable_inventory_are_excluded(self):
        (self.vhosts / "wildcard.conf").write_text("ServerName *.example.com\n")
        self.assertEqual(ui.portal_vhost_choices(), [])
        with self.assertRaises(HTTPException):
            ui.portal_vhost_save("portal.example.com", "admin", None)


if __name__ == "__main__":
    unittest.main()

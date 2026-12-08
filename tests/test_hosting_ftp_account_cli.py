import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

from assets.tools.hosting import HostingStore


CLI = Path(__file__).resolve().parents[1] / "assets/tools/meowhome.py"


@unittest.skipUnless(os.name == "posix", "Hosted accounts require POSIX file permissions")
class CustomerFTPCommandTests(unittest.TestCase):
    def test_operator_commands_use_the_selected_project_and_keep_secrets_out_of_receipts(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory) / "selected"
            (project / "apache/vhosts").mkdir(parents=True)
            (project / "docker-compose.yml").write_text("services: {}\n")
            (project / ".env").write_text(
                f"PUID='{os.getuid() or 1001}' # project owner\nPGID={os.getgid() or 1001}\n"
                "MEOWHOME_ENGINE_ID=account-fixture-01\nMEOWHOME_HOSTING_MODE=multi\n"
                "MEOWHOME_CUSTOMER_DOMAINS_ENABLED=1\n")
            fake_docker = Path(directory) / "docker"
            fake_docker.write_text("#!/bin/sh\n[ \"$1\" = info ] || exit 99\necho account-fixture-01\n")
            fake_docker.chmod(0o755)
            env = dict(os.environ, PATH=directory + os.pathsep + os.environ["PATH"])
            secret = "fixture password with spaces"

            def run(*args, password=None, expected=0):
                proc = subprocess.run([sys.executable, str(CLI), "--project", str(project), "hosting",
                                       *args, "--json"], env=env, input=password, capture_output=True, text=True)
                self.assertNotIn(secret, proc.stdout + proc.stderr)
                self.assertNotIn("$6$", proc.stdout + proc.stderr)
                self.assertEqual(proc.returncode, expected, proc.stderr)
                return json.loads(proc.stdout) if expected == 0 else None

            store = HostingStore(project / "state/hosting.sqlite")
            store.initialize()
            customer = store.create_customer("Owner")
            site = store.create_site(customer["id"], ["first.example"])
            resource = run("ftp-resource-reserve", customer["id"], "--request-id", "first-site-ftp-account")
            rid = resource["id"]
            db = project / "ftp/users.sqlite"
            empty = run("ftp-accounts", customer["id"])
            self.assertEqual(empty, dict(customer_id=customer["id"], sites={site["id"]: ["first.example"]},
                                         accounts=[], unbound_resource_ids=[rid], database_state="missing"))
            run("ftp-account", rid, expected=1)
            self.assertFalse(db.exists())
            args = ("ftp-account-create", rid, "files", site["id"])
            other = store.create_customer("Other")
            run(*args, "--customer-id", other["id"], "--password-stdin", password=secret, expected=1)
            self.assertFalse(db.exists())
            run(*args, expected=1)
            run(*args, "--password-stdin", password=secret + "\nsecond line", expected=1)
            self.assertFalse(db.exists())
            settings = project / ".env"
            good_settings = settings.read_text()
            settings.write_text(good_settings.replace("PGID=", "PGID=invalid"))
            run(*args, "--password-stdin", password=secret + "\n", expected=1)
            run("ftp-account", rid, expected=1)
            settings.write_text(good_settings)
            created = run(*args, "--password-stdin", password=secret+"\n")
            metadata = db.stat()
            self.assertEqual((metadata.st_uid, metadata.st_gid, metadata.st_mode & 0o777),
                             (os.getuid() or 1001, os.getgid() or 1001, 0o600))
            info = dict(resource_id=rid, username="files", site_ids=[site["id"]], enabled=False, revision=1)
            self.assertEqual(created, dict(info, created=True))
            self.assertEqual(run(*args, "--password-stdin", password=secret+"\n"), dict(info, created=False))
            run(*args, "--password-stdin", password="mistyped credentials", expected=1)
            self.assertEqual(run(*args, "--password-stdin", password=secret+"\n"), dict(info, created=False))
            for operation in ("ftp-account-enable", "ftp-account-disable", "ftp-account-passwd"):
                flags = ["--password-stdin"] if operation == "ftp-account-passwd" else []
                run(operation, rid, "--customer-id", other["id"], "--revision", "1", *flags,
                    password="different" if flags else None, expected=1)
            self.assertEqual(run("ftp-account", rid), info)
            self.assertEqual(run("ftp-account-enable", rid, "--revision", "1"), dict(info, enabled=True, revision=2))
            self.assertEqual(run("ftp-account-disable", rid, "--revision", "2"), dict(info, revision=3))
            run("ftp-account-enable", rid, "--revision", "1", expected=1)
            second = store.create_site(customer["id"], ["second.example"])
            foreign_site = store.create_site(other["id"], ["other.example"])
            run("ftp-account-sites", rid, foreign_site["id"], "--revision", "3", expected=1)
            run("ftp-account-sites", rid, second["id"], "--revision", "3", "--customer-id", other["id"], expected=1)
            self.assertEqual(run("ftp-account", rid), dict(info, revision=3))
            change_sites = ("ftp-account-sites", rid, second["id"], "--revision", "3", "--customer-id", customer["id"])
            reassigned = dict(info, site_ids=[second["id"]], revision=4)
            self.assertEqual(run(*change_sites), reassigned)
            self.assertEqual(run(*change_sites), reassigned)
            run("ftp-account-sites", rid, site["id"], "--revision", "3", expected=1)

            rotate = ("ftp-account-passwd", rid, "--revision", "4", "--password-stdin")
            next_password = "ä" * 128
            run(*rotate, password=next_password + "a", expected=1)
            self.assertEqual(run(*rotate, password=next_password + "\n"), dict(reassigned, revision=5))
            with sqlite3.connect(db) as con:
                after_hash = con.execute("SELECT pass_hash FROM users WHERE username='files'").fetchone()[0]
            self.assertEqual(run(*rotate, password=next_password + "\n"), dict(reassigned, revision=5))
            run(*rotate, password=secret, expected=1)
            with sqlite3.connect(db) as con:
                self.assertEqual(con.execute("SELECT pass_hash FROM users WHERE username='files'").fetchone()[0], after_hash)
            store.set_customer_status(customer["id"], "active", customer["revision"])
            run("ftp-account-enable", rid, "--revision", "5", expected=1)
            self.assertEqual(run("ftp-account", rid), dict(reassigned, revision=5))
            inventory = run("ftp-accounts", customer["id"])
            self.assertEqual(inventory["database_state"], "ready")
            self.assertEqual(inventory["accounts"], [dict(reassigned, revision=5)])
            self.assertEqual(inventory["unbound_resource_ids"], [])
            self.assertEqual(inventory["sites"], {site["id"]: ["first.example"], second["id"]: ["second.example"]})
            self.assertEqual(run("ftp-accounts", other["id"])["accounts"], [])
            os.link(db, project / "linked-account-database")
            run("ftp-account", rid, expected=1)
            (project / "linked-account-database").unlink()
            with sqlite3.connect(db) as con:
                self.assertEqual(con.execute("SELECT count(*) FROM private_users").fetchone()[0], 0)

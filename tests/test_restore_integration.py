"""Opt-in MariaDB and FTPS recovery on a disposable Linux installation.

MEOWHOME_DOCKER_TESTS=1 python3 -m unittest tests.test_restore_integration -v
The fixture uses custom container names and publishes no ports.
"""
import json
import os
import pathlib
import secrets
import sqlite3
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]


FTPS_CLIENT = """import ftplib, io, json, ssl, sys
data = json.load(sys.stdin)
with ftplib.FTP_TLS(context=ssl.create_default_context(cadata=data["cert"]), timeout=10) as ftp:
    ftp.connect("127.0.0.1", 21)
    ftp.login("alice", data["password"])
    ftp.prot_p()
    page = io.BytesIO()
    ftp.retrbinary("RETR index.html", page.write)
    assert page.getvalue() == b"web\\n"
    try:
        ftp.storbinary("STOR client.txt", io.BytesIO(data["marker"].encode()))
    except ftplib.error_perm as exc:
        if data["writable"] or not str(exc).startswith(("550", "553")):
            raise
    else:
        assert data["writable"], "unexpected write access"
        shared = io.BytesIO()
        ftp.retrbinary("RETR php.txt", shared.write)
        assert shared.getvalue() == data["marker"].encode()
        ftp.storbinary("STOR php.txt", io.BytesIO(b"edited by FTP"))
"""


@unittest.skipUnless(os.environ.get("MEOWHOME_DOCKER_TESTS") == "1",
                     "full profile: set MEOWHOME_DOCKER_TESTS=1 in WSL/Linux for real recovery")
class RestoreIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.name != "posix" or os.geteuid() != 0:
            raise RuntimeError("run recovery as root in WSL/Linux for installed FTP apply and ownership checks")
        cls.docker = shutil.which("docker")
        if not cls.docker:
            raise RuntimeError("Docker CLI unavailable")
        cls.ftp_image = os.environ.get("MEOWHOME_FTP_TEST_IMAGE", "meowhome-ftp:latest")
        cls.php_image = os.environ.get("MEOWHOME_PHP_TEST_IMAGE", "meowhome-php:latest")
        cls.web_image = os.environ.get("MEOWHOME_WEB_TEST_IMAGE", "meowhome-web:latest")
        for image in ("mariadb:10.11", cls.ftp_image, cls.php_image, cls.web_image):
            result = subprocess.run([cls.docker, "image", "inspect", image], capture_output=True, timeout=15)
            if result.returncode:
                raise RuntimeError(f"cannot inspect {image!r} on the selected Docker engine")

    def test_backup_restores_rows_into_fresh_database_and_rebuilds_ftps(self):
        name = "meowhome-recovery-it-" + uuid.uuid4().hex[:12]
        restored_name = name + "-dst"
        with tempfile.TemporaryDirectory(prefix="meowhome-recovery-it-") as td:
            base = pathlib.Path(td)
            source = base / "project"
            uid, gid = 1001, 1001
            install = subprocess.run(["bash", str(ROOT / "init-meowhome.sh"), str(source)],
                                     env=dict(os.environ, SUDO_UID=str(uid), SUDO_GID=str(gid)),
                                     capture_output=True, text=True, timeout=60)
            self.assertEqual(install.returncode, 0, install.stderr)
            env_file = source / ".env"
            password = "backup $" + secrets.token_hex(12) + " # test"
            ftp_password = secrets.token_urlsafe(24)
            env_file.write_text("DB_ROOT_PASSWORD=retired\nFTP_TLS=NO\nFTP_CERT_DOMAIN=retired.example\n"
                                f"DB_SECRET='{password}'\nDB_ROOT_PASSWORD=${{DB_SECRET}}\nFTP_TLS='YES' # require TLS\n"
                                "FTP_CERT_DOMAIN='example.org' # selected lineage\n"
                                f"MEOWHOME_HOST_PROJECT_DIR={source}\nPUID='{uid}' # operator\n"
                                f'PGID="{gid}" # operator\nCOMPOSE_PROJECT_NAME={name}\n')
            certs = source / "letsencrypt/archive/example.org"
            certs.mkdir(parents=True)
            cert = certs / "fullchain1.pem"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                            "-subj", "/CN=example.org", "-addext", "subjectAltName=DNS:example.org,IP:127.0.0.1",
                            "-keyout", str(certs / "privkey1.pem"), "-out", str(cert)],
                           check=True, capture_output=True)
            live = source / "letsencrypt/live/example.org"
            live.mkdir(parents=True)
            for filename in ("privkey", "fullchain"):
                (live / f"{filename}.pem").symlink_to(f"../../archive/example.org/{filename}1.pem")
            (source / "backups").rmdir()
            compose_file = source / "docker-compose.yml"
            installed = yaml.safe_load(compose_file.read_text())["services"]
            services = {"mariadb": {"image": "mariadb:10.11", "container_name": "${COMPOSE_PROJECT_NAME}", "network_mode": "none",
                                    "environment": {"MYSQL_ROOT_PASSWORD": "${DB_ROOT_PASSWORD}", "MYSQL_ROOT_HOST": "%"},
                                    "tmpfs": ["/var/lib/mysql"]}}
            for service, image in (("ftp", self.ftp_image), ("php", self.php_image), ("web", self.web_image)):
                # Use installed mounts, process identity and service environment.
                config = installed[service]
                config.pop("build")
                config.pop("ports", None)
                config.update(image=image, container_name="${COMPOSE_PROJECT_NAME}-" + service, restart="no")
                if service == "ftp":
                    config["network_mode"] = "none"
                services[service] = config
            compose_file.write_text(yaml.safe_dump({"services": services, "networks": {"default": {"internal": True}}}))
            (source / "htdocs/example.com/probe.php").write_text('<?php echo "php-recovery-ok";')
            bindir = base / "bin"
            bindir.mkdir()
            wrapper = bindir / "docker"
            wrapper.write_text(
                "#!/usr/bin/env python3\nimport os,sys\n"
                "if any(os.environ['MEOWHOME_FIXTURE_PASSWORD'] in arg for arg in sys.argv[1:]): sys.exit(95)\n"
                "if {'meowhome_db','meowhome_ftp'}.intersection(sys.argv[1:]): sys.exit(96)\n"
                f"args=[{self.docker!r},*sys.argv[1:]]\n"
                "os.execv(args[0],args)\n"
            )
            wrapper.chmod(0o700)
            # Keep the selected Docker engine, but use only the fixture's
            # Compose file, project name, credentials and filesystem settings.
            env = {k: v for k, v in os.environ.items()
                   if not k.startswith(("COMPOSE_", "MEOWHOME_", "FTP_"))
                   and k not in {"PUID", "PGID", "DB_ROOT_PASSWORD"}}
            env.update(PATH=str(bindir) + os.pathsep + os.environ["PATH"],
                       COMPOSE_FILE="docker-compose.yml",
                       MEOWHOME_PROJECT_DIR=str(source), MEOWHOME_FIXTURE_PASSWORD=password, MYSQL_PWD=password)

            def run(args, **kwargs):
                command_env = env.copy()
                if args[0] == "bash":
                    command_env.pop("MYSQL_PWD")
                result = subprocess.run(args, env=command_env, capture_output=True, text=True, **kwargs)
                self.assertEqual(result.returncode, 0, "recovery fixture command failed: " + result.stderr[-1500:])
                return result.stdout

            def check_ftps(project, marker, *, writable=True):
                php = ["docker", "compose", "exec", "-T", "php", "php", "-r"]
                self.assertEqual(run(php + ['echo file_get_contents("http://web/probe.php");'], cwd=project),
                                 "php-recovery-ok")
                if writable:
                    run(php + ['if (file_put_contents("/var/www/example.org/php.txt", $argv[1]) === false) exit(1);',
                               marker], cwd=project)
                payload = json.dumps(dict(cert=cert.read_text(), password=ftp_password, marker=marker, writable=writable))
                run(["docker", "compose", "exec", "-T", "ftp", "python3", "-c", FTPS_CLIENT],
                    cwd=project, input=payload, timeout=30)
                upload = project / "htdocs/example.org/client.txt"
                if not writable:
                    self.assertFalse(upload.exists())
                    return
                self.assertEqual(upload.read_text(), marker)
                info = upload.stat()
                self.assertEqual((info.st_uid, info.st_gid, info.st_mode & 0o777), (uid, gid, 0o664))
                php_file = upload.with_name("php.txt")
                self.assertEqual((php_file.stat().st_uid, php_file.stat().st_gid), (uid, gid))
                run(php + ['$dir="/var/www/example.org/"; '
                           'if (file_get_contents($dir."php.txt") !== "edited by FTP" || '
                           'file_get_contents($dir."client.txt") !== $argv[1] || '
                           'file_put_contents($dir."client.txt", "edited by PHP") === false) exit(1);',
                           marker], cwd=project)
                self.assertEqual(upload.read_bytes(), b"edited by PHP")

            query = ["docker", "exec", "-e", "MYSQL_PWD", name,
                     "mariadb", "--protocol=tcp", "-h127.0.0.1", "-uroot", "-Nse"]
            try:
                run(["docker", "compose", "up", "-d", "mariadb", "web"], cwd=source)
                ftp_tool = str(source / "tools/ftp/meowftp.py")
                site = source / "htdocs/example.org"
                run([ftp_tool, "add", "alice", "example.org", "--password-stdin"], input=ftp_password + "\n")
                info = site.stat()
                self.assertEqual((info.st_uid, info.st_gid, info.st_mode & 0o7777), (uid, gid, 0o2775))
                (site / "index.html").write_text("web\n")
                run(["bash", str(source / "ftp/build-ftps-pem.sh"), "example.org"], cwd=source)
                run([ftp_tool, "apply"], timeout=120)
                check_ftps(source, "fresh install")
                (site / "client.txt").unlink()
                # The matching UID takes the owner bits, even when group write is set.
                site.chmod(0o2575)
                review = json.loads(run([str(source / "tools/meowhome.py"), "access-review", "--json"]))
                self.assertNotIn("example.org", [r["name"] for r in review["webroot_owner_mismatches"]])
                finding, = [r for r in review["webroot_permission_issues"] if r["name"] == "example.org"]
                self.assertEqual((finding["class"], finding["missing"]), ("owner", ["write"]))
                check_ftps(source, "matching owner without write permission", writable=False)
                # Existing installations may also contain a readable, root-owned site.
                os.chown(site, 0, 0)
                site.chmod(0o755)
                run([ftp_tool, "apply"], timeout=120)
                self.assertEqual((site.stat().st_uid, site.stat().st_mode & 0o7777), (0, 0o755))
                check_ftps(source, "before repair", writable=False)
                run(["bash", str(source / "tools/permissions_hardening.sh"), "--apply"], cwd=source)
                info = site.stat()
                self.assertEqual((info.st_uid, info.st_gid, info.st_mode & 0o7777), (uid, gid, 0o2775))
                check_ftps(source, "before backup")
                site.chmod(0o2770)
                for _ in range(60):
                    result = subprocess.run(query + ["SELECT 1"], env=env, capture_output=True)
                    if result.returncode == 0:
                        break
                    time.sleep(1)
                else:
                    self.fail("initial fixture database did not become ready")
                run(query + ["CREATE DATABASE recovery_probe; "
                             "CREATE TABLE recovery_probe.items(id INT PRIMARY KEY, value VARCHAR(64)); "
                             "INSERT INTO recovery_probe.items VALUES (1,'roundtrip sentinel');"])
                rotated = "rotated $" + secrets.token_hex(12) + " # test"
                run(["docker", "exec", "-i", "-e", "MYSQL_PWD", name, "mariadb", "-uroot"],
                    input=f"ALTER USER 'root'@'localhost' IDENTIFIED BY '{rotated}', "
                          f"'root'@'%' IDENTIFIED BY '{rotated}';\n")
                env_file.write_text(env_file.read_text().replace(f"'{password}'", f"'{rotated}'"))
                env.update(MYSQL_PWD=rotated, MEOWHOME_FIXTURE_PASSWORD=rotated)
                run(["bash", str(source / "tools/backup/backup.sh"), "--with-htdocs"], cwd=source)
                backup = next((source / "backups").glob("meowhome-backup-*"))
                for path, mode in ((backup.parent, 0o700), (backup, 0o600)):
                    info = path.stat()
                    self.assertEqual((info.st_uid, info.st_gid, info.st_mode & 0o777), (uid, gid, mode))
                # Permit traversal of the fixture parents, then open the archive as the operator.
                base.chmod(0o711)
                source.chmod(0o711)
                reader = subprocess.run([sys.executable, "-IB", "-c",
                    "import sys,tarfile; assert 'db/all-databases.sql.gz' in tarfile.open(sys.argv[1]).getnames()",
                    str(backup)], user=uid, group=gid, extra_groups=[], capture_output=True)
                self.assertEqual(reader.returncode, 0, reader.stderr.decode())
                # The source stays live. Its post-backup row must survive a
                # restore into a different Compose project on the same engine.
                source_ids = run(["docker", "compose", "ps", "-q"], cwd=source).splitlines()
                run(query + ["UPDATE recovery_probe.items SET value='source only' WHERE id=1"])
                destination = base / "restored # $recovery"
                destination.mkdir()
                (destination / ".env").write_text(f"COMPOSE_PROJECT_NAME={restored_name}\n")
                old_service = {"image": self.php_image, "container_name": restored_name + "-old",
                               "entrypoint": ["sleep", "300"], "network_mode": "none"}
                (destination / "docker-compose.yml").write_text(yaml.safe_dump({"services": {"old": old_service}}))
                run(["docker", "compose", "up", "-d", "old"], cwd=destination)
                env["MEOWHOME_PROJECT_DIR"] = str(destination)
                # A static container name can be taken even by a standalone
                # container. Reject it before stopping the existing target.
                collision = run(["docker", "run", "-d", "--network", "none", "--name", restored_name,
                                 "--entrypoint", "sleep", self.php_image, "300"]).strip()
                before = run(["docker", "compose", "ps", "-q", "old"], cwd=destination).strip()
                refused = subprocess.run(["bash", str(source / "tools/backup/restore.sh"), str(backup)],
                                         cwd=source, env=env, text=True, capture_output=True, timeout=90)
                self.assertNotEqual(refused.returncode, 0)
                self.assertIn("Containername " + restored_name, refused.stderr)
                self.assertEqual(run(["docker", "compose", "ps", "-q", "old"], cwd=destination).strip(), before)
                self.assertFalse((destination / "ftp").exists())
                run(["docker", "rm", "-f", collision])
                run(["bash", str(source / "tools/backup/restore.sh"), str(backup)], cwd=source, timeout=180)
                restored_query = [restored_name if arg == name else arg for arg in query]
                select = ["SELECT value FROM recovery_probe.items WHERE id=1"]
                self.assertEqual(run(restored_query + select).strip(), "roundtrip sentinel")
                self.assertEqual(run(query + select).strip(), "source only")
                self.assertCountEqual(run(["docker", "compose", "ps", "-q"], cwd=source).splitlines(), source_ids)
                self.assertEqual((destination / "htdocs/example.org/index.html").read_text(), "web\n")
                self.assertEqual((destination / "ftp/ssl/vsftpd.pem").stat().st_mode & 0o777, 0o600)
                self.assertEqual((destination / ".env").stat().st_mode & 0o777, 0o600)
                ftp_db = destination / "ftp/users.sqlite"
                metadata = ftp_db.stat()
                self.assertEqual((metadata.st_uid, metadata.st_gid, metadata.st_mode & 0o777), (uid, gid, 0o600))
                with sqlite3.connect(ftp_db) as ftp:
                    self.assertEqual(ftp.execute("SELECT username FROM users").fetchall(), [("alice",)])
                restored_access = json.loads(run([str(destination / "tools/meowhome.py"), "access-review", "--json"]))
                self.assertEqual(restored_access["ftp_all_domain_users"], [])
                self.assertNotIn("example.org", [row["name"] for row in restored_access["webroot_permission_issues"]])
                check_ftps(destination, "after recovery")
                self.assertEqual((destination / "htdocs/example.org").stat().st_mode & 0o7777, 0o2770)
                config = run(["docker", "compose", "config", "--environment"], cwd=destination)
                locator = [line for line in config.splitlines() if line.startswith("MEOWHOME_HOST_PROJECT_DIR=")]
                self.assertEqual(locator, ["MEOWHOME_HOST_PROJECT_DIR=" + str(destination)])
                self.assertIn(f"COMPOSE_PROJECT_NAME={restored_name}", config.splitlines())
            finally:
                for fixture in (name, restored_name):
                    subprocess.run([self.docker, "rm", "-f", fixture + "-ftp", fixture + "-web", fixture + "-php",
                                    fixture + "-old", fixture], capture_output=True)
                    subprocess.run([self.docker, "network", "rm", fixture + "_default"], capture_output=True)


if __name__ == "__main__":
    unittest.main()

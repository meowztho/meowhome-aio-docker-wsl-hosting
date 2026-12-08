"""Filesystem and control-route tests for serialized VHost transactions.

The HTTP tests use a loopback stdlib server and replace only the Apache reload
boundary. They never need Docker or a running MeowHome installation.
"""
from __future__ import annotations

import hashlib
import http.client
import importlib.util
import json
import multiprocessing
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from assets.tools import vhost_transactions as tx

SPEC = importlib.util.spec_from_file_location("meowhome_control_vhost_tests", ROOT / "meowhome-control/server.py")
control = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = control
assert SPEC.loader is not None
SPEC.loader.exec_module(control)

VHOST = "<VirtualHost *:80>\nServerName {name}\nDocumentRoot /var/www/site\n</VirtualHost>\n"


def _race_create(project: str, filename: str, marker: str, start_file: str, result_file: str) -> None:
    """Child process entry point; coordinate starts without sharing Python locks."""
    start = pathlib.Path(start_file)
    deadline = time.monotonic() + 10
    while not start.exists() and time.monotonic() < deadline:
        time.sleep(.005)
    try:
        tx.apply_vhost(pathlib.Path(project), filename, "new", VHOST.format(name="race.example"),
                       reload=lambda: {"ok": True})
        outcome = "ok"
    except tx.VhostPolicyError as exc:
        outcome = f"{exc.status}:{exc}"
    pathlib.Path(result_file).write_text(outcome, encoding="utf-8")


@unittest.skipUnless(os.name == "posix", "VHost transaction lock requires POSIX")
class VhostTransactionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="meowhome-vhost-tx-")
        self.addCleanup(self.tmp.cleanup)
        self.project = pathlib.Path(self.tmp.name)
        (self.project / "apache/vhosts").mkdir(parents=True)
        (self.project / ".env").write_text(f"PUID={os.getuid()}\nPGID={os.getgid()}\n", encoding="utf-8")

    def apply(self, filename, revision, proposed, callback=None):
        return tx.apply_vhost(self.project, filename, revision, proposed,
                              reload=callback or (lambda: {"ok": True}), uid=os.getuid(), gid=os.getgid())

    def test_create_update_delete_and_noop(self):
        path = self.project / "apache/vhosts/demo.conf"
        created = self.apply("demo.conf", "new", VHOST.format(name="one.example"))
        self.assertEqual(created, {"ok": True, "changed": True})
        first = path.read_bytes()
        first_revision = hashlib.sha256(first).hexdigest()
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o664)
        self.assertEqual(self.apply("demo.conf", first_revision, first.decode()), {"ok": True, "changed": False})
        updated = VHOST.format(name="two.example")
        self.assertEqual(self.apply("demo.conf", first_revision, updated), {"ok": True, "changed": True})
        second_revision = hashlib.sha256(path.read_bytes()).hexdigest()
        self.assertTrue(list(path.parent.glob("demo.conf.bak.*")))
        self.assertEqual(self.apply("demo.conf", second_revision, None), {"ok": True, "changed": True})
        self.assertFalse(path.exists())

    def test_stale_revision_and_noop_do_not_reload(self):
        path = self.project / "apache/vhosts/demo.conf"
        path.write_text(VHOST.format(name="one.example"), encoding="utf-8")
        before = path.read_bytes()
        calls = []
        with self.assertRaises(tx.VhostPolicyError) as stale:
            self.apply("demo.conf", "0" * 64, VHOST.format(name="two.example"), lambda: calls.append(1) or {"ok": True})
        self.assertEqual(stale.exception.status, 409)
        self.assertEqual(self.apply("demo.conf", hashlib.sha256(before).hexdigest(), before.decode(), lambda: calls.append(1) or {"ok": True}),
                         {"ok": True, "changed": False})
        self.assertEqual(calls, [])

    def test_reload_failure_restores_exact_bytes_metadata_and_private_backup(self):
        path = self.project / "apache/vhosts/demo.conf"
        original = VHOST.format(name="one.example").encode()
        path.write_bytes(original)
        path.chmod(0o640)
        os.utime(path, (1_700_000_000, 1_700_000_000))
        before_stat = path.stat()
        revision = hashlib.sha256(original).hexdigest()
        reload_results = iter(({"ok": False}, {"ok": True}))
        with self.assertRaises(tx.VhostPolicyError) as failed:
            self.apply("demo.conf", revision, VHOST.format(name="two.example"), lambda: next(reload_results))
        self.assertEqual(failed.exception.status, 400)
        after = path.stat()
        self.assertEqual(path.read_bytes(), original)
        self.assertEqual(stat.S_IMODE(after.st_mode), stat.S_IMODE(before_stat.st_mode))
        self.assertEqual((after.st_uid, after.st_gid), (before_stat.st_uid, before_stat.st_gid))
        backups = list(path.parent.glob("demo.conf.bak.*"))
        self.assertEqual(len(backups), 1)
        self.assertEqual(backups[0].read_bytes(), original)
        self.assertEqual(stat.S_IMODE(backups[0].stat().st_mode), 0o600)

    def test_rejects_symlink_hardlink_invalid_path_and_oversized_content(self):
        outside = self.project / "outside.conf"
        outside.write_text(VHOST.format(name="outside.example"), encoding="utf-8")
        link = self.project / "apache/vhosts/link.conf"
        link.symlink_to(outside)
        with self.assertRaises(tx.VhostPolicyError):
            self.apply("link.conf", hashlib.sha256(outside.read_bytes()).hexdigest(), VHOST.format(name="link.example"))
        hard = self.project / "apache/vhosts/hard.conf"
        os.link(outside, hard)
        with self.assertRaises(tx.VhostPolicyError):
            self.apply("hard.conf", hashlib.sha256(outside.read_bytes()).hexdigest(), VHOST.format(name="hard.example"))
        for filename, content in [("../escape.conf", VHOST.format(name="escape.example")),
                                  ("size.conf", "x" * 131073)]:
            with self.assertRaises(tx.VhostPolicyError):
                self.apply(filename, "new", content)

    def test_backup_or_publish_failure_leaves_target_and_foreign_file_intact(self):
        path = self.project / "apache/vhosts/demo.conf"
        original = VHOST.format(name="one.example").encode()
        path.write_bytes(original)
        revision = hashlib.sha256(original).hexdigest()
        foreign = path.with_name("demo.conf.bak.foreign")
        foreign.write_text("foreign", encoding="utf-8")
        with mock.patch.object(tx, "_publish", side_effect=OSError("backup failure")):
            with self.assertRaises(OSError):
                self.apply("demo.conf", revision, VHOST.format(name="two.example"))
        self.assertEqual(path.read_bytes(), original)
        self.assertEqual(foreign.read_text(), "foreign")

        newpath = self.project / "apache/vhosts/new.conf"
        real_publish = tx._publish
        def publish_then_fail(target, data, uid, gid, mode, *, create=False):
            if target == newpath:
                target.write_bytes(data)  # simulate an unexpected foreign publisher
                raise OSError("publish failed")
            return real_publish(target, data, uid, gid, mode, create=create)
        with mock.patch.object(tx, "_publish", side_effect=publish_then_fail):
            with self.assertRaises(tx.VhostPolicyError):
                self.apply("new.conf", "new", VHOST.format(name="new.example"))
        self.assertEqual(newpath.read_text(), VHOST.format(name="new.example"))

    def test_two_processes_cannot_claim_same_hostname(self):
        if "fork" not in multiprocessing.get_all_start_methods():
            self.skipTest("fork-based process synchronization unavailable")
        start = self.project / "start"
        results = [self.project / "result-a", self.project / "result-b"]
        processes = [multiprocessing.get_context("fork").Process(target=_race_create,
                      args=(str(self.project), f"race-{i}.conf", str(i), str(start), str(results[i]))) for i in range(2)]
        for proc in processes: proc.start()
        start.touch()
        for proc in processes:
            proc.join(15)
            self.assertFalse(proc.is_alive(), "VHost creator process hung")
            self.assertEqual(proc.exitcode, 0)
        outcomes = [p.read_text(encoding="utf-8") for p in results]
        self.assertEqual(sum(x == "ok" for x in outcomes), 1, outcomes)
        self.assertEqual(sum(x.startswith("409:") for x in outcomes), 1, outcomes)

    def test_cli_metadata_repair_waits_for_vhost_lock(self):
        path = self.project / "apache/vhosts/demo.conf"
        path.write_text(VHOST.format(name="one.example"), encoding="utf-8")
        path.chmod(0o600)
        (self.project / "docker-compose.yml").write_text("services: {}\n")
        command = [sys.executable, str(ROOT / "assets/tools/meowhome.py"),
                   "--project", str(self.project), "repair-control-plane", "--json"]
        with tx.vhost_guard(self.project):
            blocked = subprocess.run(command, capture_output=True, text=True, timeout=10)
            self.assertEqual(blocked.returncode, 1, blocked.stderr)
            self.assertIn("Another VHost operation", blocked.stderr)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        repaired = subprocess.run(command, capture_output=True, text=True, timeout=10)
        self.assertEqual(repaired.returncode, 0, repaired.stderr)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o664)


@unittest.skipUnless(os.name == "posix", "VHost transaction lock requires POSIX")
class VhostControlHTTPTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="meowhome-control-vhost-")
        self.addCleanup(self.tmp.cleanup)
        self.project = pathlib.Path(self.tmp.name)
        (self.project / "apache/vhosts").mkdir(parents=True)
        (self.project / ".env").write_text(f"PUID={os.getuid()}\nPGID={os.getgid()}\n", encoding="utf-8")
        self.admin_file, self.certbot_file = self.project / "admin.token", self.project / "certbot.token"
        self.admin_file.write_text("a" * 64, encoding="utf-8")
        self.certbot_file.write_text("b" * 64, encoding="utf-8")
        self.patches = [mock.patch.object(control, "PROJECT_DIR", self.project),
                        mock.patch.object(control, "ADMIN_TOKEN_FILE", self.admin_file),
                        mock.patch.object(control, "CERTBOT_TOKEN_FILE", self.certbot_file),
                        mock.patch.object(control, "_apache_reload_unlocked", return_value={"ok": True})]
        for item in self.patches: item.start()
        self.addCleanup(lambda: [item.stop() for item in reversed(self.patches)])
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), control.Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self._stop_server)

    def _stop_server(self):
        self.server.shutdown(); self.server.server_close(); self.thread.join(3)

    def post(self, path, token, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        raw = json.dumps(body or {}).encode()
        conn.request("POST", path, body=raw, headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
        response = conn.getresponse(); data = json.loads(response.read())
        conn.close()
        return response.status, data

    def test_admin_apply_and_stale_conflict(self):
        body = {"file": "demo.conf", "revision": "new", "content": VHOST.format(name="demo.example")}
        self.assertEqual(self.post("/v1/vhost-apply", "a" * 64, body)[0], 200)
        body["revision"] = "new"
        status, result = self.post("/v1/vhost-apply", "a" * 64, body)
        self.assertEqual(status, 409)
        self.assertFalse(result["ok"])

    def test_engine_mismatch_blocks_http_changes_before_files_or_docker_mutations(self):
        with (self.project / ".env").open("a") as stream:
            stream.write("MEOWHOME_ENGINE_ID=expected-1234\n")
        routes = [
            ("/v1/vhost-apply", {"file": "demo.conf", "revision": "new", "content": VHOST.format(name="demo.example")}),
            ("/v1/container-action", {"name": "meowhome_php", "action": "restart"}),
            ("/v1/compose-action", {"action": "up"}),
            ("/v1/webroot-ensure", {"host": "demo.example"}),
            ("/v1/ftp", {"args": ["disable", "alice"]}),
            ("/v1/backup-create", {}),
        ]
        before = {str(p.relative_to(self.project)): p.read_bytes()
                  for p in self.project.rglob("*") if p.is_file()}
        with mock.patch.object(control.subprocess, "run", return_value=
                subprocess.CompletedProcess([], 0, "other-5678\n", "secret-stderr")) as run:
            for route, body in routes:
                status, payload = self.post(route, "a" * 64, body)
                self.assertEqual(status, 409, (route, payload))
                self.assertNotIn("secret-stderr", json.dumps(payload))
            status, _ = self.post("/v1/apache-reload", "b" * 64)
            self.assertEqual(status, 409)
            self.assertEqual([call.args[0] for call in run.call_args_list],
                             [["docker", "info", "--format", "{{.ID}}"]] * (len(routes) + 1))
        self.assertEqual(before, {str(p.relative_to(self.project)): p.read_bytes()
                                  for p in self.project.rglob("*") if p.is_file()})
        with mock.patch.object(control.subprocess, "run", return_value=
                subprocess.CompletedProcess([], 0, "expected-1234\n", "")):
            self.assertEqual(self.post(routes[0][0], "a" * 64, routes[0][1])[0], 200)
        self.assertTrue((self.project / "apache/vhosts/demo.conf").exists())

    def test_certbot_cannot_apply_but_can_reload_and_reload_checks_inventory(self):
        body = {"file": "demo.conf", "revision": "new", "content": VHOST.format(name="demo.example")}
        self.assertEqual(self.post("/v1/vhost-apply", "b" * 64, body)[0], 403)
        status, result = self.post("/v1/apache-reload", "b" * 64)
        self.assertEqual(status, 200); self.assertTrue(result["ok"])
        (self.project / "apache/vhosts/one.conf").write_text(VHOST.format(name="clash.example"), encoding="utf-8")
        (self.project / "apache/vhosts/two.conf").write_text(VHOST.format(name="CLASH.example."), encoding="utf-8")
        status, result = self.post("/v1/apache-reload", "b" * 64)
        self.assertEqual(status, 409)
        self.assertFalse(result["ok"])

    def test_reload_guard_serializes_with_vhost_mutation(self):
        entered = threading.Event(); release = threading.Event()
        def blocked_reload():
            entered.set(); release.wait(3); return {"ok": True}
        control._apache_reload_unlocked = blocked_reload
        body = {"file": "demo.conf", "revision": "new", "content": VHOST.format(name="demo.example")}
        apply_result = {}
        worker = threading.Thread(target=lambda: apply_result.setdefault("value", self.post("/v1/vhost-apply", "a" * 64, body)))
        worker.start(); self.assertTrue(entered.wait(3))
        path = self.project / "apache/vhosts/other.conf"
        path.write_text(VHOST.format(name="other.example"), encoding="utf-8")
        reload_result = {}
        reload_worker = threading.Thread(target=lambda: reload_result.setdefault("value", self.post("/v1/apache-reload", "b" * 64)))
        reload_worker.start(); time.sleep(.08)
        self.assertTrue(reload_worker.is_alive(), "reload should wait behind the in-flight apply")
        release.set(); worker.join(4); reload_worker.join(4)
        self.assertEqual(apply_result["value"][0], 200)
        self.assertEqual(reload_result["value"][0], 200)


if __name__ == "__main__":
    unittest.main()

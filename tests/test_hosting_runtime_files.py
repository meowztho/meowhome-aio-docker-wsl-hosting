import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from assets.tools.hosting_runtime_files import publish_runtime, read_manifest

CID = "a" * 32
UID = 23001


def bundle():
    prefix = "c" + CID
    return {"files": {"httpd.conf": "apache\n", "fpm.conf": "php\n"}, "compose": {
        "services": {prefix + "_" + role: {"user": f"{UID}:{UID}"} for role in ("web", "php", "db")},
        "volumes": {prefix + "_data": {}}, "networks": {prefix + "_webnet": {}}}}


def ftp_bundle():
    value = bundle()
    prefix = "c" + CID
    value["ftp_state"] = {"image_id": "sha256:" + "a" * 64,
                          "auth_sha256": "b" * 64, "generation_sha256": "c" * 64}
    value["files"].update({"ftp-hosts": "127.0.0.1 localhost\n", "ftp-hostname": "localhost\n",
                           "ftp-resolv.conf": "nameserver 127.0.0.1\n", "ftp-vsftpd.pem": "opaque private PEM\n"})
    value["compose"]["services"][prefix + "_ftp"] = {"user": "0:0", "image": value["ftp_state"]["image_id"],
                                                     "environment": {"PUID": str(UID), "PGID": str(UID)}}
    value["compose"]["networks"][prefix + "_ftpnet"] = {}
    return value


class InputTests(unittest.TestCase):
    def test_invalid_inputs_precede_filesystem(self):
        with self.assertRaises(ValueError):
            publish_runtime(Path("/nonexistent"), CID, UID, UID, bundle(), require_existing=1)
        for cid, uid, gid in [("../escape", UID, UID), (CID, True, True), (CID, UID, UID + 1)]:
            with self.assertRaises(ValueError):
                publish_runtime(Path("/nonexistent"), cid, uid, gid, bundle())
        for mutate in (lambda b: b["files"].update({"evil": "x"}),
                       lambda b: b["compose"]["services"]["c" + CID + "_web"].update({"cpus": float("nan")})):
            value = bundle()
            mutate(value)
            with self.assertRaises(ValueError):
                publish_runtime(Path("/nonexistent"), CID, UID, UID, value)

    def test_invalid_ftp_inputs_precede_filesystem(self):
        prefix = "c" + CID
        for mutate in (
            lambda b: b.pop("ftp_state"),
            lambda b: b["files"].pop("ftp-vsftpd.pem"),
            lambda b: b["files"].update({"users.txt": "credential"}),
            lambda b: b["ftp_state"].update({"ready": True}),
            lambda b: b["ftp_state"].update({"generation_sha256": "C" * 64}),
            lambda b: b["compose"]["services"].pop(prefix + "_ftp"),
            lambda b: b["compose"]["networks"].pop(prefix + "_ftpnet"),
            lambda b: b["compose"]["services"][prefix + "_ftp"].update({"user": str(UID)}),
            lambda b: b["compose"]["services"][prefix + "_ftp"].update({"image": "sha256:" + "d" * 64}),
            lambda b: b["compose"]["services"][prefix + "_ftp"]["environment"].update({"PGID": str(UID + 1)}),
        ):
            value = ftp_bundle()
            mutate(value)
            with self.assertRaises(ValueError):
                publish_runtime(Path("/nonexistent"), CID, UID, UID, value)


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() == 0, "full profile: Linux root required")
class PublicationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.project = Path(self.temp.name)

    def publish(self, value=None):
        return publish_runtime(self.project, CID, UID, UID, value or bundle())

    def test_require_existing_never_creates_or_publishes(self):
        def validate():
            return publish_runtime(self.project, CID, UID, UID, bundle(), require_existing=True)
        with self.assertRaises(FileNotFoundError):
            validate()
        self.assertEqual(list(self.project.iterdir()), [])
        root = self.project / ".hosting-runtime"
        root.mkdir(mode=0o700)
        with self.assertRaises(FileNotFoundError):
            validate()
        self.assertEqual(list(root.iterdir()), [])
        lock = root / ".publish.lock"
        lock.touch(mode=0o600)
        with self.assertRaises(ValueError):
            validate()
        stage = root / ("." + CID + ".staging")
        stage.mkdir(mode=0o700)
        (stage / "foreign").write_bytes(b"keep")
        with self.assertRaises(ValueError):
            validate()
        self.assertEqual(set(root.iterdir()), {lock, stage})
        self.assertEqual(list(stage.iterdir()), [stage / "foreign"])
        self.assertEqual((stage / "foreign").read_bytes(), b"keep")

    def test_require_existing_matching_retry_and_drift(self):
        final = self.publish()
        def snapshot():
            return {str(p.relative_to(final)): (p.read_bytes(), p.stat().st_mtime_ns)
                    for p in final.rglob("*") if p.is_file()}
        before = snapshot()
        self.assertEqual(publish_runtime(self.project, CID, UID, UID, bundle(),
                                        require_existing=True), final)
        self.assertEqual(snapshot(), before)
        (final / "httpd.conf").write_bytes(b"drift")
        before = snapshot()
        with self.assertRaises(ValueError):
            publish_runtime(self.project, CID, UID, UID, bundle(), require_existing=True)
        self.assertEqual(snapshot(), before)

    def test_initial_and_exact_retry(self):
        final = self.publish()
        secret = (final / "secrets/db-root").read_bytes()
        self.assertEqual(len(secret), 48)
        self.assertEqual((final / "secrets/db-root").stat().st_uid, UID)
        self.assertEqual((final / "secrets/db-root").stat().st_mode & 0o777, 0o400)
        self.assertEqual(self.publish(), final)
        self.assertEqual((final / "secrets/db-root").read_bytes(), secret)
        self.assertNotIn(secret, (final / "manifest.json").read_bytes())

    def test_ftp_initial_and_exact_retry_expose_only_manifest_metadata(self):
        value = ftp_bundle()
        final = self.publish(value)
        pem = final / "ftp-vsftpd.pem"
        self.assertEqual((pem.stat().st_uid, pem.stat().st_gid, pem.stat().st_mode & 0o777), (0, 0, 0o600))
        self.assertEqual(pem.read_text(), value["files"][pem.name])
        public = read_manifest(self.project, CID, UID, UID)
        self.assertEqual(public["version"], 2)
        self.assertEqual(public["ftp_state"], value["ftp_state"])
        self.assertEqual(set(public["hashes"]), value["files"].keys() | {"compose.json"})
        self.assertNotIn(pem.read_text().strip(), json.dumps(public))
        before = {p: p.stat().st_mtime_ns for p in final.rglob("*")}
        self.assertEqual(self.publish(value), final)
        self.assertEqual(before, {p: p.stat().st_mtime_ns for p in final.rglob("*")})
        with self.assertRaises(ValueError):
            self.publish()

    def test_ftp_pem_drift_and_links_refused(self):
        value = ftp_bundle()
        final = self.publish(value)
        pem = final / "ftp-vsftpd.pem"
        pem.write_text("drift\n")
        with self.assertRaises(ValueError):
            read_manifest(self.project, CID, UID, UID)
        outside = self.project / "private"
        outside.write_text(value["files"][pem.name])
        outside.chmod(0o600)
        for link in (lambda: pem.symlink_to(outside), lambda: os.link(outside, pem)):
            pem.unlink()
            link()
            with self.assertRaises((OSError, ValueError)):
                read_manifest(self.project, CID, UID, UID)
            self.assertEqual(outside.read_text(), value["files"][pem.name])

    def test_partial_resume_preserves_secrets(self):
        import assets.tools.hosting_runtime_files as module
        original = module._write
        def crash(parent, name, *args):
            if name == "db-app":
                raise OSError("simulated interruption")
            return original(parent, name, *args)
        with patch.object(module, "_write", side_effect=crash):
            with self.assertRaises(OSError):
                self.publish()
        stage = self.project / ".hosting-runtime" / ("." + CID + ".staging")
        secret = (stage / "secrets/db-root").read_bytes()
        self.assertEqual((self.publish() / "secrets/db-root").read_bytes(), secret)

    def test_drift_foreign_file_and_rebinding_refused(self):
        final = self.publish()
        config = final / "httpd.conf"
        config.write_text("drift")
        with self.assertRaises(ValueError):
            self.publish()
        self.assertEqual(config.read_text(), "drift")
        config.write_text("apache\n")
        (final / "foreign").write_text("keep")
        with self.assertRaises(ValueError):
            self.publish()
        (final / "foreign").unlink()
        value = bundle()
        for service in value["compose"]["services"].values():
            service["user"] = "23002:23002"
        with self.assertRaises(ValueError):
            publish_runtime(self.project, CID, 23002, 23002, value)

    def test_symlink_and_hardlink_refused(self):
        final = self.publish()
        config = final / "httpd.conf"
        config.rename(self.project / "copy")
        config.symlink_to(self.project / "copy")
        with self.assertRaises((ValueError, OSError)):
            self.publish()
        config.unlink()
        (self.project / "copy").rename(config)
        os.link(config, self.project / "linked")
        with self.assertRaises(ValueError):
            self.publish()

    def test_partial_foreign_entry_refuses_without_writes(self):
        root = self.project / ".hosting-runtime"
        root.mkdir(mode=0o700)
        stage = root / ("." + CID + ".staging")
        stage.mkdir(mode=0o700)
        (stage / "foreign").write_bytes(b"keep")
        before = {p.name: p.read_bytes() for p in stage.iterdir()}
        with self.assertRaises(ValueError):
            self.publish()
        self.assertEqual({p.name: p.read_bytes() for p in stage.iterdir()}, before)

    def test_runtime_root_symlink_refused(self):
        elsewhere = self.project / "elsewhere"
        elsewhere.mkdir()
        (self.project / ".hosting-runtime").symlink_to(elsewhere, target_is_directory=True)
        with self.assertRaises(OSError):
            self.publish()
        self.assertEqual(list(elsewhere.iterdir()), [])


if __name__ == "__main__":
    unittest.main()

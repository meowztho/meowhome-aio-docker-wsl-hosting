import copy
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from assets.tools import hosting_runtime_files as runtime
from tests.test_hosting_runtime_files import CID, UID, bundle, ftp_bundle


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() == 0, "full profile: Linux root required")
class ReplacementTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir="/var/tmp")
        self.addCleanup(self.temp.cleanup)
        self.project = Path(self.temp.name)
        self.final = runtime.publish_runtime(self.project, CID, UID, UID, bundle())
        self.old = runtime.read_manifest(self.project, CID, UID, UID)["manifest_sha256"]
        self.new = bundle()
        self.new["files"]["httpd.conf"] = "updated site\n"
        self.idle = Mock()
        self.secrets = {p.name: (p.read_bytes(), p.stat().st_uid, p.stat().st_gid,
                                 p.stat().st_mode) for p in (self.final / "secrets").iterdir()}

    def replace(self, **kwargs):
        return runtime.replace_runtime(self.project, CID, UID, UID, self.new,
            expected_manifest_sha256=kwargs.pop("revision", self.old),
            check_idle=kwargs.pop("check_idle", self.idle), **kwargs)

    def replacement_tree(self):
        return {p: (p.stat().st_ino, p.stat().st_mtime_ns,
                    p.read_bytes() if p.is_file() else None)
                for p in self.final.parent.rglob("*")}

    def assert_pending(self, expected):
        before = self.replacement_tree()
        self.assertIs(runtime.replacement_pending(self.project, CID, UID, UID), expected)
        self.assertEqual(before, self.replacement_tree())

    def test_pending_query_tracks_publication_without_changes(self):
        self.assert_pending(False)
        stage = self.final.parent / ("." + CID + ".replacement")
        original = runtime._directory

        def fail_before_stage(parent, name, **kwargs):
            if name == stage.name:
                raise OSError("interrupted before staging")
            return original(parent, name, **kwargs)

        with patch.object(runtime, "_directory", side_effect=fail_before_stage):
            with self.assertRaisesRegex(OSError, "interrupted before staging"):
                self.replace()
        self.assertFalse(stage.exists())
        self.assert_pending(True)
        exchange = runtime._exchange

        def fail_after_exchange(*args):
            exchange(*args)
            raise OSError("interrupted after exchange")

        with patch.object(runtime, "_exchange", side_effect=fail_after_exchange):
            with self.assertRaisesRegex(OSError, "interrupted after exchange"):
                self.replace()
        self.assert_pending(True)
        self.replace()
        self.assert_pending(False)

    def test_pending_query_flags_zero_byte_candidate_and_orphan_stage(self):
        prefix = self.final.parent / ("." + CID)
        candidate = prefix.with_suffix(".replace.json.candidate")
        candidate.touch(mode=0o600)
        self.assert_pending(True)
        candidate.unlink()
        stage = prefix.with_suffix(".replacement")
        stage.mkdir(mode=0o700)
        self.assert_pending(True)
        with self.assertRaisesRegex(ValueError, "Unowned replacement staging directory"):
            runtime.validate_replacement(self.project, CID, UID, UID, self.new,
                                         expected_manifest_sha256=self.old)

    def test_pending_query_rejects_invalid_or_unrelated_journal(self):
        self.replace()
        journal = self.final.parent / ("." + CID + ".replace.json")
        unrelated = json.loads(journal.read_bytes())
        unrelated["new"] = "f" * 64
        for content, message in ((b"{}\n", "Invalid replacement journal"),
                                 (runtime._json(unrelated), "conflicts with active runtime")):
            with self.subTest(message=message):
                journal.write_bytes(content)
                before = self.replacement_tree()
                with self.assertRaisesRegex(ValueError, message):
                    runtime.replacement_pending(self.project, CID, UID, UID)
                self.assertEqual(before, self.replacement_tree())

    def test_replace_and_exact_retry_preserve_credentials(self):
        self.assertEqual(self.replace(), self.final)
        self.assertEqual(self.idle.call_count, 2)
        self.assertEqual((self.final / "httpd.conf").read_text(), "updated site\n")
        self.assertEqual(self.secrets, {p.name: (p.read_bytes(), p.stat().st_uid,
            p.stat().st_gid, p.stat().st_mode) for p in (self.final / "secrets").iterdir()})
        before = {p: p.stat().st_mtime_ns for p in self.final.rglob("*")}
        self.assertEqual(self.replace(), self.final)
        self.assertEqual(before, {p: p.stat().st_mtime_ns for p in self.final.rglob("*")})

    def test_ftp_upgrade_and_replacement_recover_across_exchange(self):
        self.new = ftp_bundle()
        with patch.object(runtime, "_exchange", side_effect=OSError("interrupted before exchange")):
            with self.assertRaises(OSError):
                self.replace()
        self.assertEqual(runtime.read_manifest(self.project, CID, UID, UID)["version"], 1)
        self.replace()
        self.replace()
        upgraded = runtime.read_manifest(self.project, CID, UID, UID)
        self.assertEqual(upgraded["version"], 2)
        self.old = upgraded["manifest_sha256"]
        self.new["ftp_state"]["generation_sha256"] = "d" * 64
        self.new["files"]["ftp-vsftpd.pem"] = "replacement private PEM\n"
        exchange = runtime._exchange
        def fail_after_exchange(*args):
            exchange(*args)
            raise OSError("interrupted after exchange")
        with patch.object(runtime, "_exchange", side_effect=fail_after_exchange):
            with self.assertRaises(OSError):
                self.replace()
        self.replace()
        self.assertEqual((self.final / "ftp-vsftpd.pem").read_text(), "replacement private PEM\n")
        self.assertEqual(self.secrets, {p.name: (p.read_bytes(), p.stat().st_uid,
            p.stat().st_gid, p.stat().st_mode) for p in (self.final / "secrets").iterdir()})
        current = runtime.read_manifest(self.project, CID, UID, UID)
        self.assertEqual(current["ftp_state"], self.new["ftp_state"])
        self.new = bundle()
        with self.assertRaisesRegex(ValueError, "cannot remove managed FTP"):
            self.replace(revision=current["manifest_sha256"])
        self.assertEqual(runtime.read_manifest(self.project, CID, UID, UID), current)

    def test_noop_and_conflicts(self):
        self.new = bundle()
        self.replace()
        self.assertEqual(self.idle.call_count, 1)
        self.new["files"]["httpd.conf"] = "changed"
        with self.assertRaises(ValueError):
            self.replace(revision="f" * 64)
        self.new["compose"]["volumes"]["c" + CID + "_data"] = {"external": True, "name": "foreign"}
        with self.assertRaises(ValueError):
            self.replace()

    def test_old_drift_or_missing_secret_refused(self):
        (self.final / "httpd.conf").write_text("drift")
        with self.assertRaises(ValueError):
            self.replace()
        (self.final / "httpd.conf").write_text("apache\n")
        (self.final / "secrets/db-app").unlink()
        with self.assertRaises(ValueError):
            self.replace()
        self.assertFalse((self.final / "secrets/db-app").exists())

    def test_idle_failures_preserve_active(self):
        for callback in (Mock(side_effect=RuntimeError("busy")),
                         Mock(side_effect=[None, RuntimeError("became busy")])):
            with self.assertRaises(RuntimeError):
                self.replace(check_idle=callback)
            self.assertEqual(runtime.read_manifest(self.project, CID, UID, UID)["manifest_sha256"], self.old)
        self.replace()

    def test_fault_before_exchange_resumes_stage(self):
        original = runtime._write
        def fail(parent, name, *args):
            if name == ".db-app.pending":
                raise OSError("interrupted")
            return original(parent, name, *args)
        with patch.object(runtime, "_write", side_effect=fail):
            with self.assertRaises(OSError):
                self.replace()
        self.assertEqual(runtime.read_manifest(self.project, CID, UID, UID)["manifest_sha256"], self.old)
        self.replace()

    def test_fault_after_exchange_resumes_cleanup(self):
        original = runtime._exchange
        def fail(*args):
            original(*args)
            raise OSError("interrupted after atomic exchange")
        with patch.object(runtime, "_exchange", side_effect=fail):
            with self.assertRaises(OSError):
                self.replace()
        self.assertEqual((self.final / "httpd.conf").read_text(), "updated site\n")
        stage = self.final.parent / ("." + CID + ".replacement")
        before = {str(p): p.lstat().st_mtime_ns for p in stage.rglob("*")}
        with self.assertRaisesRegex(RuntimeError, "busy"):
            self.replace(check_idle=Mock(side_effect=RuntimeError("busy")))
        self.assertEqual(before, {str(p): p.lstat().st_mtime_ns for p in stage.rglob("*")})
        self.replace()
        self.assertFalse((self.final.parent / ("." + CID + ".replacement")).exists())

    def test_cleanup_interruption_resumes(self):
        original = os.unlink
        def fail(name, *args, **kwargs):
            if name == "compose.json":
                raise OSError("cleanup interrupted")
            return original(name, *args, **kwargs)
        with patch.object(runtime.os, "unlink", side_effect=fail):
            with self.assertRaises(OSError):
                self.replace()
        self.replace()

    def test_foreign_stage_and_journal_refused(self):
        stage = self.final.parent / ("." + CID + ".replacement")
        stage.mkdir(mode=0o700)
        (stage / "foreign").write_bytes(b"keep")
        with self.assertRaises(ValueError):
            self.replace()
        self.assertEqual((stage / "foreign").read_bytes(), b"keep")
        (stage / "foreign").unlink()
        stage.rmdir()
        journal = self.final.parent / ("." + CID + ".replace.json")
        journal.symlink_to(self.final / "manifest.json")
        with self.assertRaises(OSError):
            self.replace()
        journal.unlink()
        os.link(self.final / "manifest.json", journal)
        with self.assertRaises(ValueError):
            self.replace()

    def test_real_partial_candidates_resume(self):
        for target in (".httpd.conf.pending", ".db-root.pending", ".manifest.json.pending"):
            with self.subTest(target=target):
                original = runtime._write
                def partial(parent, name, data, mode, uid=0, gid=0):
                    if name == target:
                        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                     mode, dir_fd=parent)
                        try:
                            os.fchown(fd, uid, gid)
                            os.fchmod(fd, mode)
                            os.write(fd, data[:3])
                            os.fsync(fd)
                        finally:
                            os.close(fd)
                        raise OSError("actual partial file")
                    return original(parent, name, data, mode, uid, gid)
                with patch.object(runtime, "_write", side_effect=partial):
                    with self.assertRaises(OSError):
                        self.replace()
                runtime.validate_replacement(self.project, CID, UID, UID, self.new,
                                             expected_manifest_sha256=self.old)
                self.replace()
                self.old = runtime.read_manifest(self.project, CID, UID, UID)["manifest_sha256"]
                self.new["files"]["httpd.conf"] += target

    def test_empty_secret_candidate_after_exclusive_create_resumes(self):
        original = runtime._write
        def interrupt(parent, name, data, mode, uid=0, gid=0):
            if name == ".db-root.pending":
                fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode, dir_fd=parent)
                os.close(fd)
                raise OSError("after O_EXCL before ownership")
            return original(parent, name, data, mode, uid, gid)
        with patch.object(runtime, "_write", side_effect=interrupt):
            with self.assertRaises(OSError):
                self.replace()
        self.replace()

    def test_partial_candidate_hardlink_symlink_and_drift_refused(self):
        with patch.object(runtime, "_stage_write", side_effect=OSError("before stage writes")):
            with self.assertRaises(OSError):
                self.replace()
        stage = self.final.parent / ("." + CID + ".replacement")
        candidate = stage / ".httpd.conf.pending"
        source = self.project / "foreign"
        source.write_bytes(b"u")
        source.chmod(0o644)
        candidate.symlink_to(source)
        with self.assertRaises(OSError):
            self.replace()
        candidate.unlink()
        os.link(source, candidate)
        with self.assertRaises(ValueError):
            self.replace()
        candidate.unlink()
        candidate.write_bytes(b"foreign")
        candidate.chmod(0o644)
        with self.assertRaises(ValueError):
            self.replace()
        self.assertEqual(candidate.read_bytes(), b"foreign")

    def test_partial_journal_and_foreign_completed_candidate(self):
        original = runtime._write
        def partial(parent, name, data, mode, uid=0, gid=0):
            if name.endswith(".candidate"):
                original(parent, name, data[:9], mode, uid, gid)
                raise OSError("partial journal")
            return original(parent, name, data, mode, uid, gid)
        with patch.object(runtime, "_write", side_effect=partial):
            with self.assertRaises(OSError):
                self.replace()
        self.replace()
        candidate = self.final.parent / ("." + CID + ".replace.json.candidate")
        candidate.write_bytes(b"foreign")
        candidate.chmod(0o600)
        with self.assertRaises(ValueError):
            self.replace()
        self.assertEqual(candidate.read_bytes(), b"foreign")

    def test_readonly_preflight_rejects_conflict_before_guard(self):
        before = {str(p): (p.read_bytes(), p.stat().st_mtime_ns)
                  for p in self.final.parent.rglob("*") if p.is_file()}
        with self.assertRaises(ValueError):
            runtime.validate_replacement(self.project, CID, UID, UID, self.new,
                                         expected_manifest_sha256="f" * 64)
        with self.assertRaises(ValueError):
            self.replace(revision="f" * 64)
        self.idle.assert_not_called()
        self.assertEqual(before, {str(p): (p.read_bytes(), p.stat().st_mtime_ns)
                         for p in self.final.parent.rglob("*") if p.is_file()})
        with patch.object(runtime, "_exchange", side_effect=OSError("pending")):
            with self.assertRaises(OSError):
                self.replace()
        self.idle.reset_mock()
        self.new["files"]["httpd.conf"] += "conflicting"
        with self.assertRaises(ValueError):
            runtime.validate_replacement(self.project, CID, UID, UID, self.new,
                                         expected_manifest_sha256=self.old)
        with self.assertRaises(ValueError):
            self.replace()
        self.idle.assert_not_called()

    def test_changed_completed_staged_file_is_not_repaired(self):
        with patch.object(runtime, "_exchange", side_effect=OSError("before exchange")):
            with self.assertRaises(OSError):
                self.replace()
        stage = self.final.parent / ("." + CID + ".replacement")
        (stage / "httpd.conf").write_bytes(b"foreign")
        with self.assertRaises(ValueError):
            self.replace()
        self.assertEqual((stage / "httpd.conf").read_bytes(), b"foreign")


if __name__ == "__main__":
    unittest.main()

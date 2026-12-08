import contextlib
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

from assets.tools import meowhome, runtime_engine


class HostingModeTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.project = Path(work.name)
        (self.project / "docker-compose.yml").touch()
        self.env = self.project / ".env"
        self.engine_id = "engine-1234"

    def engine(self, *, engine_id=None, name="docker-desktop", os_name="Docker Desktop"):
        result = json.dumps({"id": engine_id or self.engine_id, "name": name, "os": os_name})
        return Mock(return_value=subprocess.CompletedProcess([], 0, result, ""))

    def test_installed_entry_point_reports_and_changes_mode_without_registry(self):
        self.env.write_bytes(b"# reserved\n")
        runner = self.engine(os_name="Docker Desktop (containerized)")
        prefix = ["--project", str(self.project), "hosting"]
        with patch.object(runtime_engine.subprocess, "run", runner):
            for command, mode, pin, changed in (
                (["mode"], "single", "", None),
                (["enable-multi", "--engine-id", self.engine_id], "multi", self.engine_id, True),
                (["enable-multi", "--engine-id", self.engine_id], "multi", self.engine_id, False),
                (["mode"], "multi", self.engine_id, None),
            ):
                stdout = io.StringIO()
                with contextlib.redirect_stdout(stdout):
                    self.assertEqual(meowhome.main(prefix + command + ["--json"]), 0)
                expected = {
                    "mode": mode,
                    "engine_id": pin,
                    "selected_engine": {"id": self.engine_id, "name": "docker-desktop", "desktop": True},
                    "engine_matches": bool(pin),
                }
                if changed is not None:
                    expected["changed"] = changed
                self.assertEqual(json.loads(stdout.getvalue()), expected)
        self.assertEqual(runner.call_count, 4)
        self.assertFalse((self.project / "state").exists())

    def test_preserves_inode_permissions_comments_and_unrelated_bytes(self):
        original = (
            b"# reserved \r\nexport MEOWHOME_HOSTING_MODE = 'single'  # keep\r\n"
            b' MEOWHOME_ENGINE_ID=""  # selected daemon\r\nDB_PASSWORD=\'secret # literal\'\r\nLAST=value'
        )
        self.env.write_bytes(original)
        self.env.chmod(0o640)
        before = self.env.stat()
        runtime_engine.enable_multi(self.project, self.engine_id, runner=self.engine())
        expected = original.replace(b"'single'", b"'multi'").replace(
            b'ENGINE_ID=""  #', b'ENGINE_ID="engine-1234"  #'
        )
        self.assertEqual(self.env.read_bytes(), expected)
        after = self.env.stat()
        self.assertTrue(os.path.samestat(before, after))
        self.assertEqual(stat.S_IMODE(before.st_mode), stat.S_IMODE(after.st_mode))
        self.assertEqual((before.st_uid, before.st_gid), (after.st_uid, after.st_gid))

    def test_rejects_invalid_settings_and_wrong_daemons_without_writing(self):
        native = self.engine(name="docker-desktop.fake", os_name="Docker Desktop")
        fake_desktop = self.engine(os_name="Docker Desktop (unrecognized)")
        for original, runner in (
            (b"# default\n", native),
            (b"# default\n", fake_desktop),
            (b"# default\n", self.engine(engine_id="engine-5678")),
            (b"MEOWHOME_ENGINE_ID=engine-5678\n", Mock()),
            (b"MEOWHOME_HOSTING_MODE=other\n", Mock()),
            (b"MEOWHOME_HOSTING_MODE=multi\n", Mock()),
            (b"MEOWHOME_ENGINE_ID=\nexport MEOWHOME_ENGINE_ID=engine-1234\n", Mock()),
            (b"export MEOWHOME_HOSTING_MODE\n", Mock()),
            (b"MEOWHOME_HOSTING_MODE: single\n", Mock()),
            (b"MEOWHOME_ENGINE_ID: engine-1234\n", Mock()),
            (b"MEOWHOME_ENGINE_ID=  # placeholder\n", Mock()),
            (b"MEOWHOME_ENGINE_ID=engine-1234\t# note\n", Mock()),
        ):
            with self.subTest(original=original):
                self.env.write_bytes(original)
                with self.assertRaises(runtime_engine.EnginePolicyError):
                    runtime_engine.enable_multi(self.project, self.engine_id, runner=runner)
                self.assertEqual(self.env.read_bytes(), original)
        self.env.write_bytes(b"# default\n")
        self.assertFalse(runtime_engine.hosting_mode(self.project, runner=native)["selected_engine"]["desktop"])

    def test_does_not_edit_policy_like_text_in_a_multiline_value(self):
        original = (
            b"SECRET[0]='first line\\\nMEOWHOME_ENGINE_ID=other-engine\nlast line\\\\'\n"
            b'SECRET[1]: "first line\\\\\nMEOWHOME_HOSTING_MODE=unrelated\nlast line\\\" still quoted"\n'
        )
        self.env.write_bytes(original)
        runtime_engine.enable_multi(self.project, self.engine_id, runner=self.engine())
        self.assertEqual(
            self.env.read_bytes(),
            original + b"MEOWHOME_HOSTING_MODE=multi\nMEOWHOME_ENGINE_ID=engine-1234\n",
        )

    def test_finds_policy_assignment_after_multiline_quote_closes(self):
        original = b"SECRET[0]='first line\nlast line' MEOWHOME_HOSTING_MODE=single\n"
        self.env.write_bytes(original)
        runtime_engine.enable_multi(self.project, self.engine_id, runner=self.engine())
        self.assertEqual(
            self.env.read_bytes(),
            original.replace(b"MODE=single", b"MODE=multi") + b"MEOWHOME_ENGINE_ID=engine-1234\n",
        )

    def test_shared_assignment_scanner_exposes_only_editable_top_level_keys(self):
        original = (
            b"\xef\xbb\xbf# comment\r\nunrelated[0]='open\r\nCAP=ignored\r\nclose'\r\n"
            b"export CAP: '42' # cap\r\n"
        )
        assignment, = runtime_engine.env_assignments(original, ("CAP",))["CAP"]
        self.assertEqual((assignment.line, assignment.value, assignment.exported, assignment.separator),
                         (4, "42", True, ":"))
        self.assertEqual(original[slice(*assignment.span)], b"'42'")
        with self.assertRaises(runtime_engine.EnginePolicyError):
            runtime_engine.env_assignments(b"OTHER='open\nclose' CAP=42\n", ("CAP",))

    def test_strict_read_ignores_multiline_lookalikes_and_refuses_alternate_assignments(self):
        self.env.write_bytes(b"unrelated[0]='open\nCAP=ignored\nclose'\nCAP=42 # cap\n")
        self.assertEqual(runtime_engine.read_env(self.env, strict_keys=("CAP",))["CAP"], "42")
        for value in (b"CAP: 42\n", b"export CAP=42\n", b"CAP=42\nCAP=42\n"):
            with self.subTest(value=value):
                self.env.write_bytes(value)
                with self.assertRaises(ValueError):
                    runtime_engine.read_env(self.env, strict_keys=("CAP",))

    def test_lenient_reads_omit_unsupported_effective_values(self):
        parse = runtime_engine.env_assignments
        for unsupported in (b"KEY\n", b"KEY='multiline\nvalue'\n"):
            content = b"KEY=old\n" + unsupported
            with self.subTest(unsupported=unsupported):
                self.assertEqual(parse(content, ("KEY",), ignore_unsupported=True), {})
                with self.assertRaises(runtime_engine.EnginePolicyError):
                    parse(content, ("KEY",))

    def test_rolls_back_after_write_failure(self):
        original = b"MEOWHOME_HOSTING_MODE=single\nDB_PASSWORD=secret\n"
        self.env.write_bytes(original)
        before = self.env.stat()
        with patch.object(runtime_engine.os, "fsync", side_effect=[OSError("secret"), None]) as sync:
            with self.assertRaisesRegex(runtime_engine.EnginePolicyError, "Cannot save"):
                runtime_engine.enable_multi(self.project, self.engine_id, runner=self.engine())
        self.assertEqual(sync.call_count, 2)
        self.assertEqual(self.env.read_bytes(), original)
        self.assertTrue(os.path.samestat(before, self.env.stat()))

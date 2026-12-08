import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock

from assets.tools.runtime_engine import EnginePolicyError, assert_engine, engine_policy, locked_env_file, main


class RuntimeEngineTests(unittest.TestCase):
    def project(self, env: str = "") -> Path:
        temporary = tempfile.TemporaryDirectory(prefix="meowhome-engine-policy-")
        self.addCleanup(temporary.cleanup)
        project = Path(temporary.name)
        if env:
            (project / ".env").write_text(env, encoding="utf-8")
        return project

    def test_legacy_private_mode_does_not_call_docker(self):
        project = self.project("DB_PASSWORD=first-secret\nDB_PASSWORD=second-secret\n")
        runner = Mock()
        self.assertEqual(assert_engine(project, runner=runner), {"pinned": False})
        runner.assert_not_called()

    @unittest.skipUnless(os.name == "posix", "flock requires POSIX")
    def test_policy_read_waits_for_cross_process_in_place_update(self):
        key = "MEOWHOME_CUSTOMER_RUNTIME_SLOTS"
        project = self.project(f"MEOWHOME_HOSTING_MODE=single\n{key}=1\n")
        path = project / ".env"
        reader = """
import sys
from pathlib import Path
from assets.tools.runtime_engine import engine_policy, read_env
path, key = Path(sys.argv[1]), sys.argv[2]
print("reading", flush=True)
print(read_env(path, strict_keys=(key,))[key])
print(engine_policy(path.parent)["mode"])
"""
        process = None
        try:
            with locked_env_file(path, write=True) as writer:
                writer.truncate(0)
                process = subprocess.Popen([sys.executable, "-B", "-c", reader, str(path), key],
                                           cwd=Path(__file__).resolve().parents[1],
                                           text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                self.assertEqual(process.stdout.readline().strip(), "reading")
                with self.assertRaises(subprocess.TimeoutExpired):
                    process.wait(timeout=0.2)
                writer.write(f"MEOWHOME_HOSTING_MODE=multi\nMEOWHOME_ENGINE_ID=engine-test\n{key}=2\n".encode())
                writer.flush()
            output, errors = process.communicate(timeout=5)
            self.assertEqual((process.returncode, output.splitlines(), errors), (0, ["2", "multi"], ""))
        finally:
            if process is not None:
                if process.poll() is None:
                    process.kill()
                process.communicate()

    def test_required_and_multi_mode_refuse_missing_pin_without_docker(self):
        for env, required in (("OTHER_SETTING=value\n", True), ("MEOWHOME_HOSTING_MODE=multi\n", False)):
            with self.subTest(env=env, required=required):
                project = self.project(env)
                runner = Mock()
                with self.assertRaises(EnginePolicyError):
                    assert_engine(project, required=required, runner=runner)
                runner.assert_not_called()

    def test_policy_file_must_exist_and_be_regular(self):
        missing = self.project()
        with self.assertRaises(EnginePolicyError):
            engine_policy(missing)

        directory = self.project()
        (directory / ".env").mkdir()
        with self.assertRaises(EnginePolicyError):
            engine_policy(directory)

        if os.name == "posix":
            dangling = self.project()
            (dangling / ".env").symlink_to(dangling / "not-present")
            with self.assertRaises(EnginePolicyError):
                engine_policy(dangling)

    def test_export_prefix_is_parsed_and_duplicates_cross_syntaxes_refuse(self):
        project = self.project("export MEOWHOME_HOSTING_MODE=multi\nexport MEOWHOME_ENGINE_ID=engine-1234\n")
        self.assertEqual(engine_policy(project), {"mode": "multi", "engine_id": "engine-1234"})
        duplicate = self.project("export MEOWHOME_ENGINE_ID=engine-1234\nMEOWHOME_ENGINE_ID=engine-5678\n")
        with self.assertRaises(EnginePolicyError):
            engine_policy(duplicate)

    def test_interpolation_is_rejected_for_policy_values(self):
        for env in (
            "MEOWHOME_ENGINE_ID=${ENGINE_ID}\n",
            "MEOWHOME_HOSTING_MODE=${MODE}\n",
        ):
            with self.subTest(env=env), self.assertRaises(EnginePolicyError):
                engine_policy(self.project(env))

    def test_invalid_mode_id_and_duplicate_policy_keys_are_refused(self):
        examples = (
            "MEOWHOME_HOSTING_MODE=shared\n",
            "MEOWHOME_ENGINE_ID=bad/id\n",
            "MEOWHOME_ENGINE_ID=engine-1234\nMEOWHOME_ENGINE_ID=engine-5678\n",
            "MEOWHOME_HOSTING_MODE=single\nMEOWHOME_HOSTING_MODE=multi\n",
            "MEOWHOME_ENGINE_ID\n",
        )
        for env in examples:
            with self.subTest(env=env):
                with self.assertRaises(EnginePolicyError):
                    assert_engine(self.project(env), runner=Mock())

    def test_matching_engine_uses_fixed_read_only_command_and_project_cwd(self):
        project = self.project("MEOWHOME_ENGINE_ID=engine-1234\nMEOWHOME_HOSTING_MODE=multi\n")
        runner = Mock(return_value=subprocess.CompletedProcess([], 0, "engine-1234\n", "secret stderr"))
        self.assertEqual(assert_engine(project, runner=runner), {"pinned": True, "id": "engine-1234"})
        runner.assert_called_once_with(
            ["docker", "info", "--format", "{{.ID}}"],
            cwd=project,
            text=True,
            capture_output=True,
            timeout=15,
            check=False,
        )

    def test_mismatch_empty_and_unavailable_engine_fail_without_leaking_output(self):
        project = self.project("MEOWHOME_ENGINE_ID=engine-1234\nDB_PASSWORD=private-secret\n")
        for result in (
            subprocess.CompletedProcess([], 0, "engine-5678\n", "private-secret"),
            subprocess.CompletedProcess([], 0, "  \n", "private-secret"),
            subprocess.CompletedProcess([], 2, "", "private-secret"),
        ):
            with self.subTest(result=result.returncode, stdout=result.stdout):
                with self.assertRaises(EnginePolicyError) as caught:
                    assert_engine(project, runner=Mock(return_value=result))
                self.assertNotIn("private-secret", str(caught.exception))
                self.assertNotIn("engine-5678", str(caught.exception))

        def unavailable(*_args, **_kwargs):
            raise FileNotFoundError("private-secret")

        with self.assertRaises(EnginePolicyError) as caught:
            assert_engine(project, runner=unavailable)
        self.assertNotIn("private-secret", str(caught.exception))

    def test_cli_checks_engine_through_stub_runner(self):
        project = self.project("MEOWHOME_ENGINE_ID=engine-1234\nMEOWHOME_HOSTING_MODE=multi\n")
        runner = Mock(return_value=subprocess.CompletedProcess([], 0, "engine-1234\n", "stubbed"))
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = main(["--project", str(project), "--required", "--json"], runner=runner)
        self.assertEqual(code, 0, stderr.getvalue())
        self.assertEqual(json.loads(stdout.getvalue()), {"ok": True, "pinned": True, "id": "engine-1234"})
        runner.assert_called_once()

        mismatch = Mock(return_value=subprocess.CompletedProcess([], 2, "", "private-secret"))
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = main(["--project", str(project), "--json"], runner=mismatch)
        self.assertEqual(code, 1)
        self.assertNotIn("private-secret", stdout.getvalue() + stderr.getvalue())
        self.assertEqual(json.loads(stdout.getvalue())["ok"], False)


if __name__ == "__main__":
    unittest.main()

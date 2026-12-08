from collections import deque
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

from assets.tools import hosting_web_readiness as readiness


class WebReadinessTests(unittest.TestCase):
    def setUp(self):
        self.project = Path("/disposable/meowhome")
        self.customer = "a" * 32
        self.owned = {"c" + self.customer + "_" + role: {"id": digit * 64, "state": "running"}
                      for digit, role in zip("123", ("web", "php", "db"))}
        self.clock = 0
        self.responses = deque()
        self.default = (0, b"ready\n")
        self.engine = self.mock(readiness, "assert_engine")
        self.run = self.mock(readiness.subprocess, "run", side_effect=self.invoke)
        self.mock(readiness.time, "monotonic", side_effect=lambda: self.clock)
        self.mock(readiness.time, "sleep", side_effect=self.advance)

    def mock(self, obj, name, **kwargs):
        patcher = patch.object(obj, name, **kwargs)
        self.addCleanup(patcher.stop)
        return patcher.start()

    def advance(self, seconds):
        self.clock += seconds

    def invoke(self, command, **kwargs):
        self.assertEqual(kwargs["stderr"], subprocess.DEVNULL)
        self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
        self.assertEqual(kwargs["cwd"], self.project)
        self.assertFalse(kwargs["check"])
        self.assertLessEqual(kwargs["timeout"], min(readiness._DEADLINE_SECONDS - self.clock, 6))
        response = self.responses.popleft() if self.responses else self.default
        if isinstance(response, Exception):
            raise response
        status, output = response
        return subprocess.CompletedProcess(command, status, output)

    def verify(self):
        return readiness.verify_web_readiness(self.project, self.customer, self.owned)

    def test_success_observes_fixed_commands_on_exact_running_container_ids(self):
        self.assertIsNone(self.verify())
        self.engine.assert_called_once_with(self.project, required=True)
        commands = [entry.args[0] for entry in self.run.call_args_list]
        self.assertEqual([cmd[:5] for cmd in commands],
                         [["docker", "exec", digit * 64, "timeout", "4"] for digit in "123"])
        self.assertIn("HEAD / HTTP/1.1", commands[0][-1])
        self.assertIn("Host: [::1]", commands[0][-1])
        self.assertIn("403", commands[0][-1])
        self.assertIn("unix:///run/fpm/app.sock", commands[1][-1])
        self.assertIn("FCGI_MPXS_CONNS", commands[1][-1])
        self.assertNotIn("SCRIPT_FILENAME", commands[1][-1])
        self.assertIn("/run/secrets/db-app", commands[2][-1])
        self.assertIn("--user=app --database=app", commands[2][-1])
        self.assertIn("--socket=/run/mysqld/mysqld.sock", commands[2][-1])
        self.assertIn("SELECT 1", commands[2][-1])

    def test_retry_distinguishes_failed_or_unexpected_output_from_readiness(self):
        self.responses.extend([(1, b"ready\n"), (0, b"ready\nextra"), (0, b"ready\n")])
        self.verify()
        self.assertEqual([entry.args[0][2][0] for entry in self.run.call_args_list], list("11123"))
        self.assertEqual(self.clock, 2)

    def test_shared_deadline_fails_closed_without_disclosing_output_or_errors(self):
        self.responses.extend([(0, b"ready\n"), subprocess.TimeoutExpired("private", 6)])
        self.default = (0, b"private")
        with self.assertRaisesRegex(ValueError, "^Customer php readiness could not be verified$"):
            self.verify()
        self.assertEqual(self.clock, readiness._DEADLINE_SECONDS)
        self.assertNotIn("3" * 64, [entry.args[0][2] for entry in self.run.call_args_list])

    def test_refuses_unverified_container_sets_before_engine_or_exec(self):
        name = "c" + self.customer + "_web"
        original = dict(self.owned)
        for mapping in (
            {key: value for key, value in original.items() if key != name},
            {**original, "c" + self.customer + "_ftp": {"id": "4" * 64, "state": "running"}},
            {**original, name: {"id": "1" * 64, "state": "paused"}},
            {**original, name: {"id": "--privileged", "state": "running"}},
            {**original, name: {"id": "2" * 64, "state": "running"}},
        ):
            with self.subTest(mapping=mapping), self.assertRaisesRegex(ValueError, "exact running web service set"):
                self.owned = mapping
                self.verify()
        self.engine.assert_not_called()
        self.run.assert_not_called()

    def test_engine_check_can_exhaust_budget_before_any_exec(self):
        self.engine.side_effect = lambda *a, **k: self.advance(readiness._DEADLINE_SECONDS)
        with self.assertRaisesRegex(ValueError, "Customer web readiness"):
            self.verify()
        self.run.assert_not_called()

import subprocess
import json
import csv
import os
import sys
import tempfile
from pathlib import Path, PurePosixPath
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from assets.tools import hosting_preflight as preflight


class RuntimeBindIdentityTests(unittest.TestCase):
    def test_metadata_program_requires_the_same_regular_single_link_file(self):
        runner = Mock(return_value=subprocess.CompletedProcess([], 0, '{"matched":true}', ''))
        with patch.object(preflight, "assert_engine"):
            preflight.verify_runtime_bind_files(Path("."), "b" * 64, "sha256:" + "c" * 64,
                "/srv/meowhome/.hosting-runtime/" + "a" * 32, {"/probe": "httpd.conf"}, runner=runner)
        script = runner.call_args.args[0][-1]
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            expected = root / "httpd.conf"
            expected.write_bytes(b"same bytes")
            copied = root / "copy"
            copied.write_bytes(expected.read_bytes())
            program = script.replace("'/meowhome-expected/'", repr(str(root) + os.sep))
            def matches(target):
                result = subprocess.run([sys.executable, "-I", "-S", "-B", "-c", program],
                    input=json.dumps({str(target): "httpd.conf"}), text=True, capture_output=True, check=True)
                return json.loads(result.stdout)["matched"]
            self.assertTrue(matches(expected))
            self.assertFalse(matches(copied))
            self.assertFalse(matches(root))
            linked = root / "linked"
            os.link(expected, linked)
            self.assertFalse(matches(expected))
            self.assertFalse(matches(linked))
            linked.unlink()
            if os.name == "posix":
                linked.symlink_to(expected)
                self.assertFalse(matches(linked))

    def test_fixed_readonly_metadata_helper_and_strict_result(self):
        directory = "/srv/meow,home/.hosting-runtime/" + "a" * 32
        bindings = {"/run/secrets/db-app": "secrets/db-app"}
        runner = Mock(return_value=subprocess.CompletedProcess([], 0, '{"matched":true}', ''))
        with patch.object(preflight, "assert_engine") as engine:
            preflight.verify_runtime_bind_files(Path("."), "b" * 64, "sha256:" + "c" * 64,
                                                directory, bindings, runner=runner)
        engine.assert_called_once()
        command = runner.call_args.args[0]
        self.assertEqual(command[command.index("--volumes-from")+1], "b" * 64 + ":ro")
        self.assertEqual(next(csv.reader([command[command.index("--mount")+1]])),
            ["type=bind", "source=" + directory, "target=/meowhome-expected", "readonly"])
        self.assertEqual(command[command.index("--network")+1], "none")
        self.assertIn("--read-only", command)
        self.assertEqual(command[command.index("--cap-drop")+1], "ALL")
        self.assertNotIn("--cap-add", command)
        self.assertIn("-I", command)
        self.assertIn("-S", command)
        self.assertEqual(json.loads(runner.call_args.kwargs["input"]), bindings)
        for output in ('{"matched":false}', '{"matched":1}', '{"matched":true,"extra":1}', 'garbage'):
            runner.return_value = subprocess.CompletedProcess([], 0, output, "secret")
            with patch.object(preflight, "assert_engine"), self.assertRaises(ValueError):
                preflight.verify_runtime_bind_files(Path("."), "b" * 64, "sha256:" + "c" * 64,
                                                    directory, bindings, runner=runner)

    def test_invalid_paths_and_identities_never_invoke_engine(self):
        runner = Mock(side_effect=AssertionError("unexpected external call"))
        directory = "/srv/meowhome/.hosting-runtime/" + "a" * 32
        for cid, image, root, bindings in (
            ("short", "sha256:" + "b" * 64, directory, {"/x": "httpd.conf"}),
            ("a" * 64, "latest", directory, {"/x": "httpd.conf"}),
            ("a" * 64, "sha256:" + "b" * 64, "/", {"/x": "httpd.conf"}),
            ("a" * 64, "sha256:" + "b" * 64, directory, {"/x": "../../.env"}),
            ("a" * 64, "sha256:" + "b" * 64, directory, {"/x": []}),
        ):
            with self.subTest(bindings=bindings), self.assertRaises(ValueError):
                preflight.verify_runtime_bind_files(Path("."), cid, image, root, bindings, runner=runner)
        runner.assert_not_called()


class RuntimeAliasReferenceTests(unittest.TestCase):
    image = "sha256:" + "b" * 64
    directory = "/srv/meowhome/.hosting-runtime/" + "a" * 32
    backing_image = "/srv/meowhome/.hosting-storage/" + "b" * 32 + ".ext4"

    def invoke(self, runner, sources=("/opaque",), image=None, directory=None, backing_image=None):
        with patch.object(preflight, "assert_engine"):
            return preflight.runtime_alias_references(Path("."), sources, image or self.image,
                                                       directory or self.directory,
                                                       backing_image or self.backing_image, runner=runner)

    def test_command_uses_fixed_readonly_mounts_and_strict_response(self):
        runner = Mock(return_value=subprocess.CompletedProcess([], 0, '{"referenced":false}', ''))
        self.assertFalse(self.invoke(runner, ["/opaque,q", "/another", "/another"]))
        command = runner.call_args.args[0]
        mounts = [next(csv.reader([command[index + 1]])) for index, value in enumerate(command)
                  if value == "--mount"]
        self.assertEqual(mounts, [
            ["type=bind", "source=/", "target=/meowhome-host", "readonly", "bind-propagation=rprivate", "bind-recursive=readonly"],
            ["type=bind", "source=/srv/meowhome", "target=/meowhome-project", "readonly", "bind-propagation=rprivate", "bind-recursive=readonly"],
            ["type=bind", "source=/another", "target=/meowhome-alias/0", "readonly", "bind-propagation=rprivate", "bind-recursive=readonly"],
            ["type=bind", "source=/opaque,q", "target=/meowhome-alias/1", "readonly", "bind-propagation=rprivate", "bind-recursive=readonly"],
        ])
        self.assertNotIn("--volumes-from", command)
        self.assertEqual([command[i + 1] for i, arg in enumerate(command) if arg == "--cap-add"],
                         ["DAC_READ_SEARCH"])
        self.assertIn("--read-only", command)
        self.assertEqual(command[command.index("--cap-drop") + 1], "ALL")
        self.assertEqual(command[command.index("--network") + 1], "none")
        self.assertEqual(command[-5:-1], ["-I", "-S", "-B", "-c"])
        self.assertEqual(json.loads(runner.call_args.kwargs["input"]), [self.directory, self.backing_image, 2])
        for output in ('{"referenced":1}', '{"referenced":true,"referenced":false}',
                       '{"referenced":false,"extra":0}', '[["referenced",false]]', 'secret'):
            with self.subTest(output=output), self.assertRaisesRegex(ValueError, "^Runtime alias identities could not be verified$"):
                runner.return_value = subprocess.CompletedProcess([], 0, output, 'secret')
                self.invoke(runner)
        runner.side_effect = subprocess.TimeoutExpired("secret", 60)
        with self.assertRaisesRegex(ValueError, "^Runtime alias identities could not be verified$"):
            self.invoke(runner)

    def test_invalid_request_never_calls_docker(self):
        runner = Mock(side_effect=AssertionError("unexpected external call"))
        for sources in ([], ["/alias"] * 129, "/alias", ["/a/../b"], ["//alias"], ["/a//b"],
                        ["/a/./b"], ["/a\nb"], ["/a\x7fb"], ["/a\x00b"], [None]):
            with self.subTest(sources=sources), self.assertRaises(ValueError):
                self.invoke(runner, sources)
        with self.assertRaises(ValueError):
            self.invoke(runner, image="latest")
        with self.assertRaises(ValueError):
            self.invoke(runner, directory="/not-the-runtime/" + "a" * 32)
        with self.assertRaises(ValueError):
            self.invoke(runner, directory="/.hosting-runtime/" + "a" * 32)
        with self.assertRaises(ValueError):
            self.invoke(runner, backing_image=self.backing_image.replace("/srv/meowhome/", "/srv/other/"))
        with self.assertRaises(ValueError):
            self.invoke(runner, backing_image=self.backing_image.removesuffix(".ext4"))
        runner.assert_not_called()

    @unittest.skipUnless(os.name == "posix", "Linux helper uses directory file descriptors")
    def test_metadata_program_matches_only_runtime_paths_and_rejects_unsafe_trees(self):
        runner = Mock(return_value=subprocess.CompletedProcess([], 0, '{"referenced":true}', ''))
        self.assertTrue(self.invoke(runner))
        script = runner.call_args.args[0][-1]
        with tempfile.TemporaryDirectory() as td:
            host = Path(td)
            root = host / self.directory.lstrip("/")
            root.mkdir(parents=True)
            secret_dir = root / "secrets"
            secret_dir.mkdir()
            config = root / "httpd.conf"
            config.write_text("contents")
            secret = secret_dir / "db-app"
            secret.touch()
            unrelated = root.with_name("b" * 32)
            unrelated.mkdir()
            copy = unrelated / config.name
            copy.write_text("contents")
            storage = host / self.backing_image.lstrip("/")
            storage.parent.mkdir()
            storage.write_bytes(b"image")
            other_image = storage.with_name("c" * 32 + ".ext4")
            other_image.write_bytes(b"image")

            def classify(source, configuration=self.directory, project_mount=None, backing_image=None):
                if project_mount is None:
                    project_mount = root.parent.parent
                if backing_image is None:
                    backing_image = str(PurePosixPath(configuration).parent.parent /
                                        ".hosting-storage" / storage.name)
                program = script.replace("'/meowhome-host'", repr(str(host))).replace(
                    "'/meowhome-project'", repr(str(project_mount))).replace(
                    "'/meowhome-alias/'+str(index)", repr(str(source)))
                result = subprocess.run([sys.executable, "-I", "-S", "-B", "-c", program],
                    input=json.dumps([configuration, backing_image, 1]), text=True, capture_output=True, check=False)
                return None if result.returncode else json.loads(result.stdout)["referenced"]

            for source in (host, root.parent.parent, root.parent, root, secret_dir, config, secret, storage, storage.parent):
                with self.subTest(source=source):
                    self.assertIs(classify(source), True)
            for source in (unrelated, copy, other_image):
                with self.subTest(source=source):
                    self.assertIs(classify(source), False)
            absent = self.directory.rsplit("/", 1)[0] + "/" + "c" * 32
            self.assertIs(classify(unrelated, absent), False)
            self.assertIs(classify(root.parent, absent), True)
            absent_image = self.backing_image.replace("b" * 32, "d" * 32)
            self.assertIs(classify(storage.parent, backing_image=absent_image), True)
            self.assertIs(classify(storage, backing_image=absent_image), False)
            image_link = storage.with_name("d" * 32 + ".ext4")
            image_link.symlink_to(storage)
            self.assertIsNone(classify(unrelated, backing_image=absent_image))
            missing_project = self.directory.replace("/srv/meowhome/", "/srv/missing/")
            self.assertIsNone(classify(unrelated, missing_project))
            self.assertIsNone(classify(unrelated, project_mount=unrelated))
            empty_project = host / "srv" / "empty"
            empty_project.mkdir()
            absent_runtime = self.directory.replace("/srv/meowhome/", "/srv/empty/")
            self.assertIs(classify(unrelated, absent_runtime, empty_project), False)
            self.assertIs(classify(empty_project, absent_runtime, empty_project), True)
            self.assertIsNone(classify(root / "missing"))
            link = root / "bad-link"
            link.symlink_to(unrelated)
            self.assertIsNone(classify(unrelated))
            link.unlink()
            deep = secret_dir / "deep"
            deep.mkdir()
            too_deep = deep / "unexpected"
            too_deep.touch()
            self.assertIsNone(classify(unrelated))
            too_deep.unlink()
            for index in range(65):
                (root / str(index)).touch()
            self.assertIsNone(classify(unrelated))


class HostingPreflightTests(unittest.TestCase):
    def setUp(self):
        self.images = dict.fromkeys(("web", "php", "db", "ftp"), "sha256:" + "a" * 64)
        self.patches = [
            patch.object(preflight.os, "name", "posix"),
            patch.object(preflight.os, "geteuid", return_value=0, create=True),
            patch.object(preflight, "engine_policy", return_value={"mode": "multi"}),
            patch.dict(sys.modules, {
                "pwd": SimpleNamespace(getpwall=lambda: [SimpleNamespace(pw_uid=10001, pw_gid=10002)]),
                "grp": SimpleNamespace(getgrall=lambda: [SimpleNamespace(gr_gid=10003)]),
            }),
        ]
        # Construct Path before changing os.name on Windows.
        self.project = Path(".")
        for item in self.patches:
            item.start()
            self.addCleanup(item.stop)

    def runner(self, command, **kwargs):
        if command[1] == "info":
            return subprocess.CompletedProcess(command, 0, "engine-1234\n")
        output = b"root:x:10004:10005::/:/bin/false\n" if command[-1] == "/etc/passwd" else b"root:x:10006:\n"
        return subprocess.CompletedProcess(command, 0, output)

    def collect(self, runner, images=None, uid=10007, gid=10008):
        return preflight.collect_unavailable_ids(self.project, self.images if images is None else images, uid, gid, runner)

    def test_union_and_dedup_and_fixed_probe(self):
        with patch.object(preflight, "assert_engine") as engine:
            runner = Mock(side_effect=self.runner)
            self.assertEqual(self.collect(runner), set(range(10001, 10009)))
        self.assertEqual(engine.call_count, 2)
        self.assertEqual(runner.call_count, 2)
        self.assertEqual(runner.call_args_list[0].args[0], [
            "docker", "run", "--rm", "--pull", "never", "--network", "none",
            "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--memory", "32m", "--pids-limit", "16", "--user", "65534:65534",
            "--entrypoint", "/bin/cat", self.images["web"], "/etc/passwd"])

    def test_invalid_input_before_docker(self):
        for images in ({}, {**self.images, "web": "latest"}, {**self.images, "extra": self.images["web"]}):
            runner = Mock()
            with self.assertRaises(ValueError):
                self.collect(runner, images)
            runner.assert_not_called()
        for uid in (True, -1, 2**31, "10000"):
            runner = Mock()
            with self.assertRaises(ValueError):
                self.collect(runner, uid=uid)
            runner.assert_not_called()

    def test_engine_pin_failure_prevents_image_probe(self):
        with patch.object(preflight, "Path", return_value=self.project), patch.object(preflight, "engine_policy", return_value={"mode": "multi", "engine_id": "engine-1234"}), patch("assets.tools.runtime_engine.engine_policy", return_value={"mode": "multi", "engine_id": "engine-1234"}):
            runner = Mock(return_value=subprocess.CompletedProcess([], 0, "wrong-engine"))
            with self.assertRaises(ValueError):
                self.collect(runner)
            self.assertEqual(runner.call_count, 1)
            self.assertEqual(runner.call_args.args[0][1], "info")

    def test_malformed_empty_oversized_and_failed_probes_are_sanitized(self):
        for output in (b"", b"secret", b"user:x:-1:0::/:/bin/sh\n", b"u:x:0:2147483648::/:/bin/sh\n", b"x" * (1024 * 1024 + 1)):
            with self.subTest(length=len(output)), patch.object(preflight, "assert_engine"):
                runner = Mock(return_value=subprocess.CompletedProcess([], 0, output))
                with self.assertRaises(ValueError) as caught:
                    self.collect(runner)
                self.assertNotIn("secret", str(caught.exception))
        for failure in (subprocess.CompletedProcess([], 1, b"secret", b"secret"), subprocess.TimeoutExpired("secret", 15)):
            with patch.object(preflight, "assert_engine"):
                runner = Mock(side_effect=failure) if isinstance(failure, Exception) else Mock(return_value=failure)
                with self.assertRaises(ValueError) as caught:
                    self.collect(runner)
                self.assertNotIn("secret", str(caught.exception))

    def test_non_root_or_single_mode_prevents_docker(self):
        for target, value in (("geteuid", 1000),):
            with patch.object(preflight.os, target, return_value=value):
                runner = Mock()
                with self.assertRaises(ValueError):
                    self.collect(runner)
                runner.assert_not_called()
        with patch.object(preflight, "engine_policy", return_value={"mode": "single"}):
            runner = Mock()
            with self.assertRaises(ValueError):
                self.collect(runner)
            runner.assert_not_called()

    def test_empty_group_cannot_hide_behind_valid_passwd(self):
        def run(command, **kwargs):
            if command[-1] == "/etc/group":
                return subprocess.CompletedProcess(command, 0, b"")
            return self.runner(command, **kwargs)
        with patch.object(preflight, "assert_engine"), self.assertRaises(ValueError):
            self.collect(run)

    def test_final_engine_change_refuses_snapshot(self):
        with patch.object(preflight, "assert_engine", side_effect=[{}, ValueError("engine changed")]):
            runner = Mock(side_effect=self.runner)
            with self.assertRaisesRegex(ValueError, "engine changed"):
                self.collect(runner)
            self.assertEqual(runner.call_count, 2)

@unittest.skipUnless(sys.platform != "win32", "POSIX project mapping")
class HostingControlPreflightTests(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.native = Path(self.temporary.name).resolve()
        self.host = "/srv/meowhome"
        self.project = Path("/meowhome")
        self.images = dict.fromkeys(("web", "php", "db", "ftp"), "sha256:" + "a" * 64)
        from tests.test_hosting_runtime_update import IdleRuntimeTests
        fixture = IdleRuntimeTests()
        fixture.project = Path(self.host)
        self.manager = fixture.manager()
        self.manager["state"] = "running"

    def test_native_canonical_path_does_not_inspect_docker(self):
        runner = Mock(side_effect=AssertionError("unexpected Docker boundary"))
        self.assertEqual(preflight.configured_host_project(self.native,
                         {"MEOWHOME_HOST_PROJECT_DIR": str(self.native)}, runner), str(self.native))
        runner.assert_not_called()

    def mapping(self, row=None):
        import json
        runner = Mock(return_value=subprocess.CompletedProcess([], 0, json.dumps(row or self.manager), ""))
        result = preflight.configured_host_project(self.project, {"MEOWHOME_HOST_PROJECT_DIR": self.host}, runner)
        self.assertEqual(runner.call_args.args[0], ["docker", "inspect", "--format",
                         preflight.MANAGER_INVENTORY_TEMPLATE, "a" * 12])
        return result

    def test_adapter_requires_own_running_manager_with_matching_host_source(self):
        import json
        with patch.dict(preflight.os.environ, {"HOSTNAME": "a" * 12}), patch.object(preflight, "assert_engine"):
            self.assertEqual(self.mapping(), self.host)
            for change in ("id", "state", "mount", "environment"):
                row = json.loads(json.dumps(self.manager))
                if change == "id":
                    row["id"] = "b" * 64
                elif change == "state":
                    row["state"] = "exited"
                elif change == "mount":
                    row["mounts"][0]["Source"] = "/srv/other"
                else:
                    row["environment"] = ["MEOWHOME_PROJECT_DIR=/meowhome", "MEOWHOME_HOST_PROJECT_DIR=/other"]
                with self.subTest(change=change), self.assertRaises(ValueError):
                    self.mapping(row)

    def test_invalid_mapping_inputs_and_engine_pin_fail_before_inspect(self):
        runner = Mock(side_effect=AssertionError("unexpected Docker boundary"))
        for host in ("", "/", "relative", "/srv/../srv/meowhome", "/srv//meowhome", "/srv/meowhome:rw"):
            with self.subTest(host=host), self.assertRaises(ValueError):
                preflight.configured_host_project(self.project, {"MEOWHOME_HOST_PROJECT_DIR": host}, runner)
        with patch.dict(preflight.os.environ, {"HOSTNAME": "a" * 12}), patch.object(
                preflight, "assert_engine", side_effect=ValueError("wrong pin")), self.assertRaisesRegex(ValueError, "wrong pin"):
            preflight.configured_host_project(self.project, {"MEOWHOME_HOST_PROJECT_DIR": self.host}, runner)
        runner.assert_not_called()

    def test_daemon_host_accounts_union_excludes_no_host_only_id(self):
        def runner(command, **kwargs):
            target = command[-1]
            if target == "/host-accounts/passwd":
                output = b"hostonly:x:24001:24002::/:/bin/false\n"
            elif target == "/host-accounts/group":
                output = b"hostonly:x:24003:\n"
            elif target == "/etc/passwd":
                output = b"root:x:0:0::/:/bin/false\n"
            else:
                output = b"root:x:0:\n"
            return subprocess.CompletedProcess(command, 0, output, b"")
        run = Mock(side_effect=runner)
        with patch.object(preflight.os, "geteuid", return_value=0), patch.object(
                preflight, "assert_engine"), patch.object(preflight, "engine_policy", return_value={"mode": "multi"}):
            result = preflight.collect_unavailable_ids(self.project, self.images, 25001, 25002,
                                                       run, host_project=self.host)
        self.assertTrue({0, 24001, 24002, 24003, 25001, 25002} <= result)
        self.assertEqual(run.call_count, 4)
        self.assertIn("type=bind,source=/etc,target=/host-accounts,readonly", run.call_args_list[0].args[0])

    def test_malformed_daemon_accounts_fail_closed(self):
        for output in (b"", b"secret-marker", b"host:x:-1:0::/:/bin/sh\n", b"x" * (1024 * 1024 + 1)):
            run = Mock(return_value=subprocess.CompletedProcess([], 0, output, b"secret-marker"))
            with self.subTest(length=len(output)), patch.object(preflight.os, "geteuid", return_value=0), patch.object(
                    preflight, "assert_engine"), patch.object(
                    preflight, "engine_policy", return_value={"mode": "multi"}):
                with self.assertRaises(ValueError) as caught:
                    preflight.collect_unavailable_ids(self.project, self.images, 25001, 25002,
                                                     run, host_project=self.host)
                self.assertNotIn("secret-marker", str(caught.exception))
                run.assert_called_once()

    def test_compose_environment_uses_verified_label_only_for_mapped_caller(self):
        with patch.dict(preflight.os.environ, {"COMPOSE_PROJECT_NAME": "inherited"}), patch.object(
                preflight, "_control_project", return_value=self.manager) as control:
            native = preflight.runtime_compose_environment(self.native, str(self.native))
            control.assert_not_called()
            mapped = preflight.runtime_compose_environment(self.project, self.host)
            control.assert_called_once_with(self.project, self.host)
        self.assertEqual(native["COMPOSE_PROJECT_NAME"], "inherited")
        self.assertEqual(native["MEOWHOME_HOST_PROJECT_DIR"], str(self.native))
        self.assertEqual(mapped["COMPOSE_PROJECT_NAME"], self.manager["labels"]["com.docker.compose.project"])
        self.assertEqual(mapped["MEOWHOME_HOST_PROJECT_DIR"], self.host)


class CanonicalHostPathsTests(unittest.TestCase):
    image = "sha256:" + "f" * 64
    paths = ["/alias", "/project"]
    actual = {"/alias": "/project/config", "/project": "/project"}

    def test_fixed_read_only_probe_and_engine_checks(self):
        import json
        events = []

        def run(command, **kwargs):
            events.append("resolve")
            self.assertIn("type=bind,source=/,target=/host,readonly", command)
            for option, value in (("--network", "none"), ("--cap-drop", "ALL"),
                                  ("--cap-add", "SYS_CHROOT"), ("--pull", "never"),
                                  ("--entrypoint", "python3")):
                self.assertEqual(command[command.index(option) + 1], value)
            self.assertIn("--read-only", command)
            self.assertIn(self.image, command)
            self.assertEqual(json.loads(kwargs["input"]), self.paths)
            return subprocess.CompletedProcess(command, 0, json.dumps(self.actual))

        with patch.object(preflight, "assert_engine", side_effect=lambda *a, **kw: events.append("engine")) as engine:
            self.assertEqual(preflight.canonical_host_paths(Path("."), self.paths[::-1] + self.paths, self.image, run), self.actual)
        self.assertEqual(events, ["engine", "resolve", "engine"])
        self.assertTrue(all(call.kwargs == {"required": True, "runner": run} for call in engine.call_args_list))

    def test_malformed_or_inexact_results_and_nonzero_refuse(self):
        import json
        for code, output in ((1, json.dumps(self.actual)), (0, "secret-marker"),
                             (0, json.dumps({"/alias": "/project/config"})),
                             (0, json.dumps({**self.actual, "/extra": "/elsewhere"})),
                             (0, json.dumps({**self.actual, "/alias": "/project/../elsewhere"}))):
            run = Mock(return_value=subprocess.CompletedProcess([], code, output, "secret-marker"))
            with self.subTest(code=code, output=output), patch.object(preflight, "assert_engine") as engine:
                with self.assertRaises(ValueError) as caught:
                    preflight.canonical_host_paths(Path("."), self.paths, self.image, run)
                self.assertNotIn("secret-marker", str(caught.exception))
                engine.assert_called_once()

    def test_engine_change_refuses_before_or_after_probe(self):
        import json
        for checks, calls in (([ValueError("wrong engine")], 0), ([None, ValueError("wrong engine")], 1)):
            run = Mock(return_value=subprocess.CompletedProcess([], 0, json.dumps(self.actual)))
            with self.subTest(calls=calls), patch.object(preflight, "assert_engine", side_effect=checks):
                with self.assertRaisesRegex(ValueError, "wrong engine"):
                    preflight.canonical_host_paths(Path("."), self.paths, self.image, run)
                self.assertEqual(run.call_count, calls)

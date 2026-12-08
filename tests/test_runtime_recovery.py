"""Stateful fake Docker recovery checks; no Docker process is executed."""
import copy
import hashlib
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from assets.tools import hosting_provision as provision
from assets.tools.hosting_storage import MIN_SIZE, StorageSpec


class RuntimeVolumeRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.project = Path("/srv/meowhome")
        self.spec = StorageSpec("b" * 32, "12345678-1234-5678-1234-567812345678", MIN_SIZE, 4096)
        self.name = "meowhome-" + self.spec.resource_id
        self.row = dict(Name=self.name, Driver="local", Scope="local",
            Options={"type": "ext4", "device": "/dev/loop2", "o": "nosuid,nodev,noexec"},
            Labels={"io.meowhome.storage": self.spec.resource_id,
                    "io.meowhome.project": hashlib.sha256(str(self.project).encode()).hexdigest()})
        self.references = []
        self.commands = []
        self.inspect_count = self.ps_count = 0
        self.race = None
        self.fail_create = False

    def docker(self, project, command, **kwargs):
        self.assertEqual(project, self.project)
        self.commands.append(command)
        self.assertNotIn("--force", command)
        self.assertNotIn("-f", command)
        self.assertEqual(command[0], "docker")
        if command[1] == "ps":
            self.assertEqual(command[2:], ["-aq", "--filter", "volume=" + self.name])
            self.ps_count += 1
            if self.race == "reference" and self.ps_count == 2:
                self.references.append("stopped-container")
            return "\n".join(self.references)
        self.assertEqual(command[1], "volume")
        action = command[2]
        if action == "ls":
            return self.name if self.row is not None else ""
        if action == "inspect":
            self.inspect_count += 1
            if self.race == "identity" and self.inspect_count == 2:
                self.row["Labels"]["foreign"] = "changed"
            return json.dumps([self.row])
        if action == "rm":
            self.assertEqual(command, ["docker", "volume", "rm", self.name])
            self.assertFalse(self.references)
            self.row = None
            return self.name
        if action == "create":
            if self.fail_create:
                raise ValueError("injected create failure")
            self.assertIsNone(self.row)
            options, labels = {}, {}
            for index, item in enumerate(command):
                if item in ("--opt", "--label"):
                    key, value = command[index + 1].split("=", 1)
                    (options if item == "--opt" else labels)[key] = value
            self.assertEqual(command[3:5], ["--driver", "local"])
            self.assertEqual(command[-1], self.name)
            self.row = dict(Name=self.name, Driver="local", Scope="local", Options=options, Labels=labels)
            return self.name
        self.fail("unexpected Docker operation")

    def recover(self):
        with patch.object(provision, "_run", side_effect=self.docker):
            return provision._volume(self.project, self.spec, "/dev/loop7", recover=True)

    def test_owned_unreferenced_stale_device_rebinds_only_metadata(self):
        before = copy.deepcopy(self.row)
        self.assertEqual(self.recover(), self.name)
        before["Options"]["device"] = "/dev/loop7"
        self.assertEqual(self.row, before)
        self.assertEqual(self.inspect_count, 3)
        self.assertEqual(self.ps_count, 2)

    def test_stopped_container_reference_blocks_even_matching_device(self):
        for device in ("/dev/loop2", "/dev/loop7"):
            self.row["Options"]["device"] = device
            before = copy.deepcopy(self.row)
            self.references = ["stopped-container"]
            with self.assertRaisesRegex(ValueError, "container references"):
                self.recover()
            self.assertEqual(self.row, before)

    def test_foreign_identity_and_nondevice_option_changes_refused(self):
        original = copy.deepcopy(self.row)
        for key, value in (("Driver", "foreign"), ("Scope", "global"), ("Labels", {}),
                           ("Options", dict(original["Options"], o="rw")),
                           ("Options", dict(original["Options"], extra="foreign")),
                           ("Options", dict(original["Options"], device="/tmp/data"))):
            with self.subTest(key=key, value=value):
                self.row = dict(copy.deepcopy(original), **{key: value})
                before = copy.deepcopy(self.row)
                with self.assertRaisesRegex(ValueError, "replacement refused"):
                    self.recover()
                self.assertEqual(self.row, before)
        self.assertFalse(any(c[1:3] == ["volume", "rm"] for c in self.commands))

    def test_reference_or_identity_race_refuses_removal(self):
        for race in ("reference", "identity"):
            with self.subTest(race=race):
                self.setUp()
                self.race = race
                with self.assertRaisesRegex(ValueError, "changed or gained references"):
                    self.recover()
                self.assertIsNotNone(self.row)
                self.assertFalse(any(c[1:3] == ["volume", "rm"] for c in self.commands))

    def test_failed_create_after_remove_can_retry_without_touching_data(self):
        self.fail_create = True
        with self.assertRaisesRegex(ValueError, "injected create failure"):
            self.recover()
        self.assertIsNone(self.row)
        self.fail_create = False
        self.assertEqual(self.recover(), self.name)
        self.assertEqual(self.row["Options"]["device"], "/dev/loop7")
        self.assertEqual(sum(c[1:3] == ["volume", "rm"] for c in self.commands), 1)

    def test_ordinary_prepare_never_replaces_stale_device(self):
        original = copy.deepcopy(self.row)
        with patch.object(provision, "_run", side_effect=self.docker), self.assertRaisesRegex(ValueError, "replacement refused"):
            provision._volume(self.project, self.spec, "/dev/loop7")
        self.assertEqual(self.row, original)
        self.assertFalse(any(c[1:3] == ["volume", "rm"] for c in self.commands))

    def test_engine_error_prevents_any_docker_command(self):
        before = copy.deepcopy(self.row)
        with patch.object(provision, "assert_engine", side_effect=ValueError("wrong engine")), patch.object(provision.subprocess, "run") as run:
            with self.assertRaisesRegex(ValueError, "wrong engine"):
                provision._volume(self.project, self.spec, "/dev/loop7", recover=True)
            run.assert_not_called()
        self.assertEqual(self.row, before)


if __name__ == "__main__":
    unittest.main()

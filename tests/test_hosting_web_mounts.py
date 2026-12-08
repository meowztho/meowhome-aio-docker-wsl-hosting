import json
from pathlib import Path
import unittest
from unittest.mock import patch

from assets.tools.hosting_runtime import render_runtime
from assets.tools.hosting_web_mounts import verify_web_mounts


class EffectiveWebMountTests(unittest.TestCase):
    def setUp(self):
        customer = "a" * 32
        storage = "b" * 32
        image = "sha256:" + "f" * 64
        self.snapshot = render_runtime(
            {"id": customer}, {"customer_id": customer, "uid": 23001, "gid": 23001,
                               "profile_id": "isolated-v2"},
            {"customer_id": customer, "storage_id": storage,
             "filesystem_uuid": "12345678-1234-5678-1234-567812345678",
             "size_bytes": 64 * 1024**2, "inode_limit": 4096},
            [{"id": "c" * 32, "customer_id": customer, "kind": "site", "hostnames": ["a.example.test"]}],
            {role: image for role in ("web", "php", "db")}, "/srv/meowhome")
        self.project = Path("/srv/meowhome")
        self.owned = {name: {"id": str(i) * 64, "state": "running"}
                      for i, name in enumerate(self.snapshot["compose"]["services"], 1)}
        self.bindings = {"volume": "meowhome-" + storage, "device": "/dev/loop321"}
        self.image = image
        self.expected = {path: [267073, i] for i, path in enumerate(
            ("db", "logs/db", "logs/php", "logs/web", "run/fpm", "run/sql", "web"), 10)}
        self.commands = []
        self.bad_subpath = False

    def run_command(self, project, command, *, input=None, timeout):
        self.assertEqual(project, self.project)
        self.commands.append(command)
        if command[1] == "run":
            self.assertEqual(json.loads(input), [321, sorted(self.expected)])
            return json.dumps(self.expected)
        name = next(service for service, value in self.owned.items() if value["id"] in command)
        actual_mounts = {entry["target"]: entry["volume"]["subpath"]
                         for entry in self.snapshot["compose"]["services"][name]["volumes"]
                         if entry["type"] == "volume"}
        result = []
        for target in command[command.index("--") + 1:]:
            device, inode = self.expected[actual_mounts[target]]
            if self.bad_subpath and target == "/var/www":
                inode = 2
            result.append(f"{device}:{inode}:45f8")
        return "\n".join(result)

    def verify(self):
        with patch("assets.tools.hosting_web_mounts._run", self.run_command):
            verify_web_mounts(self.project, self.snapshot, self.owned, self.bindings, self.image)

    def test_checks_running_service_mounts_against_read_only_volume_root(self):
        self.verify()
        self.assertEqual(len(self.commands), 4)
        self.assertIn("type=volume,src=" + self.bindings["volume"] +
                      ",dst=/meowhome-volume,readonly,volume-nocopy", self.commands[0])
        self.assertIn(self.image, self.commands[0])
        executions = self.commands[1:]
        self.assertTrue(all(command[:4] == ["docker", "exec", "--user", "23001:23001"]
                            for command in executions))
        self.assertEqual(sum("/usr/bin/stat" in command for command in executions), 2)
        self.assertEqual(sum("/bin/busybox" in command and "stat" in command for command in executions), 1)

    def test_refuses_when_effective_mount_is_volume_root(self):
        self.bad_subpath = True
        with self.assertRaisesRegex(ValueError, "Effective customer web volume mounts"):
            self.verify()

    def test_refuses_unexpected_container_without_docker_call(self):
        self.owned["other"] = {"id": "0" * 64, "state": "running"}
        with self.assertRaisesRegex(ValueError, "Effective customer web volume mounts"):
            self.verify()
        self.assertEqual(self.commands, [])


if __name__ == "__main__":
    unittest.main()

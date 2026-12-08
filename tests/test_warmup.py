from pathlib import Path
import os
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


class WarmupContractTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "posix", "Warmup requires Bash")
    def test_wrong_engine_stops_before_mount_probe_and_recreate(self):
        with tempfile.TemporaryDirectory(prefix="meowhome-warmup-engine-") as td:
            project = Path(td)
            (project / "tools").mkdir()
            for name in ("warmup.sh", "runtime_engine.py"):
                (project / "tools" / name).write_bytes((ROOT / "assets/tools" / name).read_bytes())
            (project / ".env").write_text("MEOWHOME_ENGINE_ID=expected-1234\n")
            bindir = project / "bin"
            bindir.mkdir()
            stub = ('#!/usr/bin/env bash\n'
                    'printf "%s\\n" "$*" >> "$PROBE_LOG"\n'
                    'if [[ "$1" == version ]]; then echo MEOWHOME_DOCKER_SERVER=27.0; exit 0; fi\n'
                    'if [[ "$1" == info ]]; then echo other-5678; exit 0; fi\n'
                    'exit 97\n')
            for name in ("docker", "docker-compose"):
                (bindir / name).write_text(stub)
                (bindir / name).chmod(0o700)
            env = dict(os.environ, PATH=str(bindir) + os.pathsep + os.environ["PATH"],
                       DOCKER_HOST="unix://" + str(project / "unavailable.sock"),
                       DOCKER_CONFIG=str(project / "docker-config"), PROBE_LOG=str(project / "calls"))
            env.pop("DOCKER_CONTEXT", None)
            result = subprocess.run(["bash", str(project / "tools/warmup.sh")], env=env,
                                    text=True, capture_output=True, timeout=10)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual((project / "calls").read_text().splitlines(),
                             ["version --format MEOWHOME_DOCKER_SERVER={{.Server.Version}}", "info --format {{.ID}}"])

    def test_warmup_requires_real_engine_and_fresh_bind_probe_before_recreate(self):
        text = (ROOT / "assets/tools/warmup.sh").read_text(encoding="utf-8")
        self.assertNotIn("docker info >/dev/null", text)
        self.assertIn("MEOWHOME_DOCKER_SERVER={{.Server.Version}}", text)
        self.assertIn("MEOWHOME_BIND_OK", text)
        self.assertIn('test -f /meowhome-probe/VERSION', text)
        self.assertIn("seq 1 180", text)
        self.assertIn("compose up -d --force-recreate --no-build", text)
        self.assertNotIn("compose restart", text)


if __name__ == "__main__":
    unittest.main()

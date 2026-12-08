import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import unittest


TOOLS = Path(__file__).resolve().parents[1] / "assets/tools"


@unittest.skipUnless(sys.platform.startswith("linux"), "requires Linux filesystem permissions")
class PrivatePermissionsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="meowhome-permissions-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.project = self.base / "installation"
        self.project.mkdir()
        self.webroot = self.project / "htdocs"
        self.webroot.mkdir(mode=0o700)
        (self.project / "docker-compose.yml").touch()
        installed_tools = self.project / "tools"
        (installed_tools / "ftp").mkdir(parents=True)
        for name in ("runtime_engine.py", "permissions_hardening.sh", "ftp/fix-permissions.sh"):
            shutil.copyfile(TOOLS / name, installed_tools / name)
        self.tool = installed_tools / "permissions_hardening.sh"
        self.tool.chmod(0o755)
        self.uid = os.getuid() or 12345
        self.gid = os.getgid() or 12346
        self.env = self.project / ".env"
        self.valid = f'PUID = "{self.uid}" # project owner\nPGID=\'{self.gid}\'\n'
        self.env.write_text(self.valid)

    def invoke(self, script=None):
        cmd = ["bash", script or self.tool]
        if script is None:
            cmd.append("--apply")
        return subprocess.run(cmd, cwd=self.base, capture_output=True, text=True, timeout=10)

    @staticmethod
    def metadata(path):
        info = path.stat()
        return info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)

    def test_repairs_private_tree_twice_through_both_entry_points(self):
        site = self.webroot / "site with spaces"
        site.mkdir(mode=0o700)
        page = site / "index.html"
        page.touch(mode=0o600)
        script = site / "script.cgi"
        script.touch(mode=0o700)
        outside = self.base / "outside"
        outside.mkdir(mode=0o700)
        foreign = outside / "customer.txt"
        foreign.touch(mode=0o600)
        foreign_metadata = self.metadata(foreign)
        (site / "outside-dir").symlink_to(outside, target_is_directory=True)
        (site / "outside-file").symlink_to(foreign)
        os.link(foreign, site / "outside-hardlink")
        os.mkfifo(site / "pipe", mode=0o600)

        for entry in (None, self.project / "tools/ftp/fix-permissions.sh"):
            with self.subTest(entry=entry):
                run = self.invoke(entry)
                self.assertEqual(run.returncode, 0, run.stderr)
                for path, mode in ((self.webroot, 0o2775), (site, 0o2775),
                                   (page, 0o664), (script, 0o764)):
                    self.assertEqual(self.metadata(path), (self.uid, self.gid, mode))
                self.assertEqual(self.metadata(foreign), foreign_metadata)
                self.assertEqual(self.metadata(site / "pipe")[2], 0o600)
                self.assertEqual(self.env.read_text(), self.valid)
                if os.geteuid() == 0:
                    self.base.chmod(0o755)
                    reader = subprocess.run(
                        ["cat", page], user=65534, group=65534, extra_groups=[],
                        capture_output=True, timeout=10,
                    )
                    self.assertEqual(reader.returncode, 0, reader.stderr)
                    writer = subprocess.run(
                        ["bash", "-c", 'test -w "$1" && test -w "$2" && test -x "$2"',
                         "bash", page, site],
                        user=12347, group=self.gid, extra_groups=[], capture_output=True, timeout=10,
                    )
                    self.assertEqual(writer.returncode, 0, writer.stderr)

    def test_unsafe_configuration_is_rejected_without_changes(self):
        before = self.metadata(self.webroot)
        configs = (
            None, f"PUID={self.uid}\n", self.valid + f"export PUID={self.uid}\n",
            f"PUID=0\nPGID={self.gid}\n", f"PUID={self.uid}\nPGID=0\n",
            f"PUID={self.uid}\nPGID=4294967295\n",
            f"PUID=１\nPGID={self.gid}\n",
        )
        for config in configs:
            with self.subTest(config=config):
                if config is None:
                    self.env.unlink()
                else:
                    self.env.write_text(config)
                self.assertEqual(self.invoke().returncode, 2)
                self.assertEqual(self.metadata(self.webroot), before)
                if config is None:
                    self.assertFalse(self.env.exists())
                else:
                    self.assertEqual(self.env.read_text(), config)

    def test_multi_mode_still_repairs_only_private_htdocs(self):
        self.env.write_text(self.valid + "MEOWHOME_HOSTING_MODE=multi\n")
        tenant_file = self.project / ".hosting-storage" / "disk.ext4"
        tenant_file.parent.mkdir()
        tenant_file.touch(mode=0o600)
        original = self.metadata(tenant_file)
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.metadata(tenant_file), original)
        self.assertEqual(self.metadata(self.webroot), (self.uid, self.gid, 0o2775))

    def test_duplicate_ids_use_last_assignment(self):
        self.env.write_text("PUID=10000\nPGID=10000\n" + self.valid)
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.metadata(self.webroot), (self.uid, self.gid, 0o2775))

    def test_symlinked_webroot_is_rejected(self):
        outside = self.base / "outside"
        self.webroot.rename(outside)
        self.webroot.symlink_to(outside, target_is_directory=True)
        before = self.metadata(outside)
        self.assertEqual(self.invoke().returncode, 2)
        self.assertEqual(self.metadata(outside), before)

    @unittest.skipUnless(os.name == "posix" and os.geteuid() == 0, "full profile: requires root to test a bind mount")
    def test_skips_same_filesystem_bind_mount(self):
        outside = self.base / "outside"
        outside.mkdir(mode=0o700)
        page = outside / "customer.txt"
        page.touch(mode=0o600)
        mountpoint = self.webroot / "customer"
        mountpoint.mkdir()
        if not shutil.which("unshare") or not shutil.which("mount"):
            self.skipTest("mount namespace utilities unavailable")
        namespace = ["unshare", "--mount", "--propagation", "private"]
        if subprocess.run(namespace + ["true"], capture_output=True, timeout=10).returncode:
            self.skipTest("mount namespaces unavailable")
        before = self.metadata(page)
        run = subprocess.run(
            namespace + ["bash", "-ec", 'mount --bind "$1" "$2"; bash "$3" --apply',
                         "bash", outside, mountpoint, self.tool],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(self.metadata(page), before)
        self.assertEqual(self.metadata(self.webroot), (self.uid, self.gid, 0o2775))

    def test_access_acl_does_not_unmask_unrelated_principals(self):
        page = self.webroot / "index.html"
        page.touch(mode=0o600)
        access = "system.posix_acl_access"
        default = "system.posix_acl_default"
        def acl(entries):
            return struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *entry) for entry in entries)

        undefined = 0xffffffff
        entries = [(1, 6, undefined), (2, 7, 65534), (4, 4, undefined),
                   (16, 4, undefined), (32, 0, undefined)]
        os.setxattr(page, access, acl(entries))
        os.setxattr(self.webroot, default, acl(entries))
        for _ in range(2):
            run = self.invoke()
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertEqual(self.metadata(page), (self.uid, self.gid, 0o664))
            self.assertEqual(os.getxattr(page, access), acl(
                [(1, 6, undefined), (2, 5, 65534), (4, 6, undefined),
                 (16, 6, undefined), (32, 4, undefined)]
            ))
            self.assertEqual(os.getxattr(self.webroot, default), acl(entries))


if __name__ == "__main__":
    unittest.main()

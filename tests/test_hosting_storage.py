import os
import pathlib
import stat
import errno
import struct
import tempfile
import unittest
import uuid
from types import SimpleNamespace
from unittest.mock import patch

from assets.tools.hosting_storage import StorageAdapter, StorageError, StorageBusyError, StorageSpec, MIN_SIZE, RecoveryRequiredError


def make_spec(**changes):
    values = dict(resource_id="a" * 32, filesystem_uuid="12345678-1234-5678-1234-567812345678",
                  size_bytes=MIN_SIZE, inode_limit=4096)
    values.update(changes)
    return StorageSpec(**values)


def make_image(root, spec, *, fs_uuid=None, size=None, inodes=2048, blocks=None):
    path = root / (spec.resource_id + ".ext4")
    size = size or spec.size_bytes
    with path.open("wb") as stream:
        stream.truncate(size)
    with path.open("r+b") as stream:
        sb = bytearray(1024)
        struct.pack_into("<I", sb, 0, inodes)
        struct.pack_into("<I", sb, 4, blocks if blocks is not None else size // 1024)
        struct.pack_into("<I", sb, 24, 0)
        struct.pack_into("<H", sb, 56, 0xEF53)
        sb[104:120] = uuid.UUID(fs_uuid or spec.filesystem_uuid).bytes
        stream.seek(1024)
        stream.write(sb)
    os.chmod(path, 0o600)
    return path


class HostingStorageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="hosting-storage-")
        self.root = pathlib.Path(self.tmp.name)
        os.chmod(self.root, 0o700)
        self.spec = make_spec()
        self.path = make_image(self.root, self.spec)
        self.adapter = StorageAdapter(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def test_prepare_existing_image_is_reused_without_formatting(self):
        if os.name == "nt":
            self.skipTest("preparation requires POSIX")
        before = self.path.read_bytes()
        adapter = StorageAdapter(self.root, runner=lambda *a, **k: self.fail("formatted existing image"))
        self.assertEqual(adapter.prepare(self.spec), self.path)
        self.assertEqual(self.path.read_bytes(), before)
        make_image(self.root, self.spec, fs_uuid="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
        before = self.path.read_bytes()
        with self.assertRaises(StorageError):
            adapter.prepare(self.spec)
        self.assertEqual(self.path.read_bytes(), before)

    @unittest.skipIf(os.name == "nt", "preparation requires POSIX")
    def test_prepare_atomic_creation_and_crash_recovery(self):
        self.path.unlink()
        stage = self.root / ("." + self.spec.resource_id + ".preparing")
        calls = []
        def format_image(args, **kwargs):
            if args[0] == "e2fsck":
                fd = kwargs["pass_fds"][0]
                self.assertEqual(args, ["e2fsck", "-f", "-n", f"/proc/self/fd/{fd}"])
                return SimpleNamespace(returncode=0)
            calls.append((args, kwargs))
            fd = kwargs["pass_fds"][0]
            self.assertEqual(args, ["mkfs.ext4", "-q", "-F", "-m", "0", "-b", "4096",
                                    "-I", "256", "-g", "32768", "-N", "4096",
                                    "-U", self.spec.filesystem_uuid, "-E", "nodiscard",
                                    f"/proc/self/fd/{fd}"])
            self.assertEqual(os.fstat(fd).st_size, self.spec.size_bytes)
            self.assertGreaterEqual(os.fstat(fd).st_blocks * 512, self.spec.size_bytes)
            source = make_image(self.root, make_spec(resource_id="b" * 32))
            with source.open("rb") as stream:
                stream.seek(1024)
                os.pwrite(fd, stream.read(1024), 1024)
            source.unlink()
        adapter = StorageAdapter(self.root, runner=format_image)
        self.assertEqual(adapter.prepare(self.spec), self.path)
        self.assertEqual(len(calls), 1)
        self.assertFalse(stage.exists())
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
        # Interrupted after complete staging, before publication.
        self.path.rename(stage)
        self.assertEqual(adapter.prepare(self.spec), self.path)
        self.assertEqual(len(calls), 1)
        # Interrupted after link, before staging unlink.
        os.link(self.path, stage)
        before = self.path.read_bytes()
        self.assertEqual(adapter.prepare(self.spec), self.path)
        self.assertFalse(stage.exists())
        self.assertEqual(self.path.read_bytes(), before)

    @unittest.skipIf(os.name == "nt", "preparation requires POSIX")
    def test_prepare_incomplete_or_ambiguous_stage_requires_recovery(self):
        stage = self.root / ("." + self.spec.resource_id + ".preparing")
        stage.write_bytes(b"retained evidence")
        os.chmod(stage, 0o600)
        before = self.path.read_bytes()
        with self.assertRaises(RecoveryRequiredError):
            self.adapter.prepare(self.spec)
        self.assertEqual(self.path.read_bytes(), before)
        self.path.unlink()
        with self.assertRaises(RecoveryRequiredError):
            self.adapter.prepare(self.spec)
        self.assertEqual(stage.read_bytes(), b"retained evidence")

    @unittest.skipIf(os.name == "nt", "preparation requires POSIX")
    def test_prepare_failure_cleans_only_new_stage_and_does_not_overwrite_racer(self):
        self.path.unlink()
        stage = self.root / ("." + self.spec.resource_id + ".preparing")
        def failed(*args, **kwargs):
            raise RuntimeError("secret stderr")
        with self.assertRaisesRegex(StorageError, "^Image preparation failed$"):
            StorageAdapter(self.root, runner=failed).prepare(self.spec)
        self.assertFalse(stage.exists())
        self.assertFalse(self.path.exists())
        # Valid retained staging must survive a destination race.
        make_image(self.root, self.spec).rename(stage)
        with stage.open("r+b") as stream:
            os.posix_fallocate(stream.fileno(), 0, self.spec.size_bytes)
        self.adapter._runner = lambda *a, **k: SimpleNamespace(returncode=0)
        os.chmod(stage, 0o600)
        original_link = os.link
        def raced(source, dest, **kwargs):
            self.path.write_bytes(b"foreign final")
            return original_link(source, dest, **kwargs)
        with patch("assets.tools.hosting_storage.os.link", side_effect=raced):
            with self.assertRaises(StorageError):
                self.adapter.prepare(self.spec)
        self.assertEqual(self.path.read_bytes(), b"foreign final")
        self.assertTrue(stage.exists())

    @unittest.skipIf(os.name == "nt", "preparation requires POSIX")
    def test_prepare_refuses_unclean_or_unreserved_retained_stage(self):
        stage = self.root / ("." + self.spec.resource_id + ".preparing")
        self.path.rename(stage)
        before = stage.read_bytes()
        calls = []
        def check(args, **kwargs):
            fd = kwargs["pass_fds"][0]
            self.assertEqual(args, ["e2fsck", "-f", "-n", f"/proc/self/fd/{fd}"])
            self.assertEqual(kwargs["timeout"], 1800)
            calls.append(args)
            return SimpleNamespace(returncode=4)
        self.adapter._runner = check
        with self.assertRaises(RecoveryRequiredError):
            self.adapter.prepare(self.spec)
        self.assertEqual(len(calls), 1)
        self.assertEqual(stage.read_bytes(), before)
        self.assertFalse(self.path.exists())
        self.adapter._runner = lambda *a, **k: SimpleNamespace(returncode=0)
        with self.assertRaises(RecoveryRequiredError):
            self.adapter.prepare(self.spec)
        self.assertEqual(stage.read_bytes(), before)
        self.assertFalse(self.path.exists())

    @unittest.skipIf(os.name == "nt", "preparation requires POSIX")
    def test_prepare_link_interruption_retains_published_inode_for_retry(self):
        stage = self.root / ("." + self.spec.resource_id + ".preparing")
        self.path.rename(stage)
        with stage.open("r+b") as stream:
            os.posix_fallocate(stream.fileno(), 0, self.spec.size_bytes)
        self.adapter._runner = lambda *a, **k: SimpleNamespace(returncode=0)
        original_link = os.link
        def interrupted(*args, **kwargs):
            original_link(*args, **kwargs)
            raise OSError("interrupted after publication")
        with patch("assets.tools.hosting_storage.os.link", side_effect=interrupted):
            with self.assertRaises(StorageError):
                self.adapter.prepare(self.spec)
        self.assertEqual(self.path.stat().st_ino, stage.stat().st_ino)
        self.adapter.prepare(self.spec)
        self.assertFalse(stage.exists())
        self.adapter.inspect(self.spec)

    @unittest.skipIf(os.name == "nt", "preparation requires POSIX")
    def test_prepare_unlink_interruption_can_be_retried(self):
        stage = self.root / ("." + self.spec.resource_id + ".preparing")
        self.path.rename(stage)
        with stage.open("r+b") as stream:
            os.posix_fallocate(stream.fileno(), 0, self.spec.size_bytes)
        self.adapter._runner = lambda *a, **k: SimpleNamespace(returncode=0)
        os.chmod(stage, 0o600)
        with patch("assets.tools.hosting_storage.os.unlink", side_effect=OSError("interrupted")):
            with self.assertRaises(StorageError):
                self.adapter.prepare(self.spec)
        self.assertEqual(self.path.stat().st_ino, stage.stat().st_ino)
        self.adapter.prepare(self.spec)
        self.assertFalse(stage.exists())
        self.adapter.inspect(self.spec)

    def test_spec_rejects_malformed_and_out_of_range_values(self):
        for change in ({"resource_id": "../escape"}, {"resource_id": "A" * 32},
                       {"filesystem_uuid": "not-a-uuid"},
                       {"filesystem_uuid": "12345678123456781234567812345678"},
                       {"size_bytes": True}, {"size_bytes": MIN_SIZE + 1},
                       {"size_bytes": 2**40 + MIN_SIZE}, {"inode_limit": True},
                       {"inode_limit": 1023}, {"inode_limit": 16777217}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                make_spec(**change)

    def test_inspect_reads_existing_image_without_mutation(self):
        before = self.path.read_bytes()
        result = self.adapter.inspect(self.spec)
        self.assertEqual(result["filesystem_uuid"], self.spec.filesystem_uuid)
        self.assertEqual(result["inode_count"], 2048)
        self.assertEqual(self.path.read_bytes(), before)

    def test_inspect_without_creation_requires_existing_lock(self):
        lock = self.root / ".hosting-storage.lock"
        with self.assertRaisesRegex(StorageError, "Storage lock unavailable"):
            self.adapter.inspect(self.spec, create_lock=False)
        self.assertFalse(lock.exists())
        existing = self.adapter.inspect(self.spec)
        self.assertTrue(lock.is_file())
        self.assertEqual(self.adapter.inspect(self.spec, create_lock=False), existing)

    @unittest.skipIf(os.name == "nt", "image ownership checks require POSIX")
    def test_inspect_refuses_group_or_world_permissions_without_repair(self):
        for mode in (0o640, 0o604):
            with self.subTest(mode=mode):
                self.path.chmod(mode)
                with self.assertRaisesRegex(StorageError, "unsafe type, size, owner or permissions"):
                    self.adapter.inspect(self.spec)
                self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), mode)

    @unittest.skipUnless(os.name == "posix" and os.geteuid() == 0, "full profile: changing image owner requires root")
    def test_inspect_refuses_wrong_owner_without_repair(self):
        os.chown(self.path, 65534, -1)
        with self.assertRaisesRegex(StorageError, "unsafe type, size, owner or permissions"):
            self.adapter.inspect(self.spec)
        self.assertEqual(self.path.stat().st_uid, 65534)

    def test_rejects_missing_symlink_hardlink_and_foreign_image(self):
        self.path.unlink()
        with self.assertRaises(StorageError):
            self.adapter.inspect(self.spec)
        if os.name != "nt":
            self.path.symlink_to(self.root / "elsewhere")
            with self.assertRaises(StorageError):
                self.adapter.inspect(self.spec)
            self.path.unlink()
        make_image(self.root, self.spec)
        os.link(self.path, self.root / "other.ext4")
        with self.assertRaises(StorageError):
            self.adapter.inspect(self.spec)

    def test_rejects_uuid_size_and_inode_geometry_mismatch(self):
        make_image(self.root, self.spec, fs_uuid="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
        with self.assertRaises(StorageError):
            self.adapter.inspect(self.spec)
        make_image(self.root, self.spec, inodes=4097)
        with self.assertRaises(StorageError):
            self.adapter.inspect(self.spec)
        make_image(self.root, self.spec, inodes=0)
        with self.assertRaises(StorageError):
            self.adapter.inspect(self.spec)
        make_image(self.root, self.spec, blocks=1)
        with self.assertRaises(StorageError):
            self.adapter.inspect(self.spec)
        self.path.unlink()
        make_image(self.root, self.spec, size=MIN_SIZE * 2)
        with self.assertRaises(StorageError):
            self.adapter.inspect(self.spec)

    def test_root_must_be_private_real_directory(self):
        if os.name == "nt":
            self.skipTest("POSIX mode bits are not enforced on Windows")
        os.chmod(self.root, 0o750)
        with self.assertRaises(StorageError):
            self.adapter.inspect(self.spec)

    def _fake_kernel(self, initial=None, *, on_run=None):
        devices = {}
        files = {}
        for index, status in enumerate(initial or []):
            path = self.root / ("fake-loop" + str(index))
            path.touch()
            ino = path.stat().st_ino
            files[ino] = path
            devices[str(path)] = status

        def ioctl(fd, request, arg=None):
            if request != 0x4C05:
                raise AssertionError("unexpected ioctl")
            ino = os.fstat(fd).st_ino
            status = devices.get(str(files.get(ino, "")))
            if status is None:
                raise OSError(errno.ENXIO, "unconfigured")
            dev, backing_ino, offset, size_limit, flags = status
            return struct.pack("=QQQQQIIII", dev, backing_ino, 0, offset, size_limit,
                               0, 0, 0, flags)

        def runner(args, **kwargs):
            if on_run:
                on_run(args, devices)
        return devices, files, ioctl, runner

    def test_existing_association_is_reused_and_duplicates_refused(self):
        image_st = self.path.stat()
        status = (image_st.st_dev, image_st.st_ino, 0, 0, 0)
        def release(args, devices):
            if args[:1] == ["losetup"] and "-d" in args:
                devices.pop(args[-1], None)
        devices, files, ioctl, runner = self._fake_kernel([status], on_run=release)
        device = next(iter(devices))
        adapter = StorageAdapter(self.root, ioctl=ioctl, runner=runner)
        adapter._loops = lambda: list(devices)
        self.assertEqual(adapter.attach(self.spec), device)
        self.assertEqual(adapter.detach(self.spec), None)
        self.assertNotIn(device, devices)

        devices, files, ioctl, runner = self._fake_kernel([status, status])
        adapter = StorageAdapter(self.root, ioctl=ioctl, runner=runner)
        adapter._loops = lambda: list(devices)
        with self.assertRaises(StorageError):
            adapter.attach(self.spec)

    def test_existing_association_with_offset_limit_or_readonly_is_refused(self):
        image_st = self.path.stat()
        for offset, limit, flags in ((4096, 0, 0), (0, self.spec.size_bytes // 2, 0),
                                     (0, 0, 1)):
            devices, _, ioctl, runner = self._fake_kernel([
                (image_st.st_dev, image_st.st_ino, offset, limit, flags)])
            adapter = StorageAdapter(self.root, ioctl=ioctl, runner=runner)
            adapter._loops = lambda: list(devices)
            with self.assertRaises(StorageError):
                adapter.attach(self.spec)

    def test_verify_attachment_never_allocates_and_requires_existing_lock(self):
        lock = self.root / ".hosting-storage.lock"
        image_st = self.path.stat()
        file_identity = {"device": image_st.st_dev, "inode": image_st.st_ino}
        with self.assertRaisesRegex(StorageError, "Storage lock unavailable"):
            self.adapter.verify_attachment(self.spec, file_identity=file_identity)
        self.assertFalse(lock.exists())
        self.adapter.inspect(self.spec)
        exact = (image_st.st_dev, image_st.st_ino, 0, 0, 0)
        devices, _, ioctl, _ = self._fake_kernel([None, exact])
        adapter = StorageAdapter(self.root, ioctl=ioctl, runner=lambda *a, **k: self.fail("executed command"))
        adapter._loops = lambda: list(devices)
        self.assertEqual(adapter.verify_attachment(self.spec, file_identity=file_identity), list(devices)[1])
        with self.assertRaisesRegex(StorageError, "file identity differs"):
            adapter.verify_attachment(self.spec, file_identity={**file_identity, "inode": image_st.st_ino + 1})
        self.path.unlink()
        with self.assertRaisesRegex(StorageError, "Backing image unavailable"):
            adapter.verify_attachment(self.spec, file_identity=file_identity)
        self.assertFalse(self.path.exists())

    def test_verify_attachment_refuses_absent_foreign_ambiguous_or_unsafe_loop(self):
        self.adapter.inspect(self.spec)
        image_st = self.path.stat()
        identity = (image_st.st_dev, image_st.st_ino)
        file_identity = {"device": identity[0], "inode": identity[1]}
        exact = (*identity, 0, 0, 0)
        cases = [([None], "Existing loop association required"),
                 ([(identity[0], identity[1] + 1, 0, 0, 0)], "Existing loop association required"),
                 ([exact, exact], "Ambiguous loop association"),
                 ([(*identity, 4096, 0, 0)], "unsafe geometry"),
                 ([(*identity, 0, 1024, 0)], "unsafe geometry"),
                 ([(*identity, 0, 0, 4)], "unsafe geometry")]
        for states, reason in cases:
            with self.subTest(reason=reason, states=states):
                devices, _, ioctl, _ = self._fake_kernel(states)
                adapter = StorageAdapter(self.root, ioctl=ioctl, runner=lambda *a, **k: self.fail("executed command"))
                adapter._loops = lambda: list(devices)
                with self.assertRaisesRegex(StorageError, reason):
                    adapter.verify_attachment(self.spec, file_identity=file_identity)

    def test_attach_configures_only_free_device_and_verifies_mapping(self):
        devices, files, ioctl, _ = self._fake_kernel([])
        path = self.root / "fake-loop-free"
        path.touch()
        files[path.stat().st_ino] = path
        devices[str(path)] = None
        image_st = self.path.stat()
        def configure(args, states):
            if len(args) == 3 and args[0] == "losetup":
                states[args[1]] = (image_st.st_dev, image_st.st_ino, 0, 0, 0)
        adapter = StorageAdapter(self.root, ioctl=ioctl,
                                 runner=lambda args, **kwargs: configure(args, devices))
        adapter._loops = lambda: [d for d, status in devices.items() if status is not None]
        adapter._device_for_free = lambda: str(path)
        before = self.path.read_bytes()
        self.assertEqual(adapter.attach(self.spec), str(path))
        self.assertEqual(self.path.read_bytes(), before)

    def test_status_permission_failure_is_not_mistaken_for_absence(self):
        image_st = self.path.stat()
        path = self.root / "loop-device"
        path.touch()
        def ioctl(fd, request, arg=None):
            raise OSError(errno.EPERM, "denied")
        adapter = StorageAdapter(self.root, ioctl=ioctl, runner=lambda *a, **k: None)
        adapter._loops = lambda: [str(path)]
        with self.assertRaises(StorageError):
            adapter.attach(self.spec)

    def test_missing_loop_node_is_recreated_from_kernel_metadata(self):
        if os.name == "nt":
            self.skipTest("loop devices are POSIX-only")
        sysfs = self.root / "sys-block"
        loop = sysfs / "loop7"
        loop.mkdir(parents=True)
        (loop / "dev").write_text("7:7\n")
        created = []
        calls = []
        def node_factory(path, mode, rdev):
            created.append((path, mode, rdev))
        def node_stat(path):
            calls.append(path)
            if len(calls) == 1:
                raise FileNotFoundError
            return SimpleNamespace(st_mode=stat.S_IFBLK | 0o600, st_rdev=os.makedev(7, 7),
                                   st_uid=os.geteuid() if os.name != "nt" else 0)
        adapter = StorageAdapter(self.root, sysfs_root=sysfs, device_root=self.root / "dev",
                                 node_factory=node_factory, node_stat=node_stat)
        self.assertEqual(adapter._loops(), [str(self.root / "dev" / "loop7")])
        self.assertEqual(len(created), 1)

    def test_busy_detach_reports_pending_and_preserves_backing_bytes(self):
        image_st = self.path.stat()
        status = (image_st.st_dev, image_st.st_ino, 0, 0, 0)
        devices, _, ioctl, runner = self._fake_kernel([status])
        before = self.path.read_bytes()
        adapter = StorageAdapter(self.root, ioctl=ioctl, runner=runner, timeout=0)
        adapter._loops = lambda: list(devices)
        with self.assertRaises(StorageBusyError):
            adapter.detach(self.spec)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertTrue(devices)

    def test_detached_association_is_idempotent(self):
        devices, _, ioctl, runner = self._fake_kernel([])
        adapter = StorageAdapter(self.root, ioctl=ioctl, runner=runner)
        adapter._loops = lambda: []
        before = self.path.read_bytes()
        self.assertIsNone(adapter.detach(self.spec))
        self.assertEqual(self.path.read_bytes(), before)

    def test_repeated_busy_detach_does_not_issue_another_detach(self):
        image_st = self.path.stat()
        devices, _, ioctl, _ = self._fake_kernel([(image_st.st_dev, image_st.st_ino, 0, 0, 4)])
        def unexpected_command(*args, **kwargs):
            self.fail("pending automatic detach must not be issued twice")
        adapter = StorageAdapter(self.root, ioctl=ioctl, runner=unexpected_command)
        adapter._loops = lambda: list(devices)
        with self.assertRaises(StorageBusyError):
            adapter.detach(self.spec)
        with self.assertRaises(StorageError):
            adapter.attach(self.spec)

    def test_failed_detach_reconciles_kernel_state_without_hiding_permission_errors(self):
        image_st = self.path.stat()
        initial = (image_st.st_dev, image_st.st_ino, 0, 0, 0)
        before = self.path.read_bytes()
        for outcome in (None, initial, (*initial[:4], 4)):
            with self.subTest(outcome=outcome):
                devices, _, ioctl, _ = self._fake_kernel([initial])
                def failed(args, **kwargs):
                    devices[args[-1]] = outcome
                    raise OSError(errno.EPERM, "simulated command failure")
                adapter = StorageAdapter(self.root, ioctl=ioctl, runner=failed)
                adapter._loops = lambda: list(devices)
                if outcome is None:
                    self.assertIsNone(adapter.detach(self.spec))
                else:
                    with self.assertRaises(StorageError) as result:
                        adapter.detach(self.spec)
                    self.assertEqual(type(result.exception),
                                     StorageBusyError if outcome[-1] == 4 else StorageError)
                self.assertEqual(self.path.read_bytes(), before)


if __name__ == "__main__":
    unittest.main()

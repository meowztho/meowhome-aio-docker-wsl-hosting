import json
import os
import pathlib
import tempfile
import stat
from types import SimpleNamespace
import unittest
from contextlib import contextmanager
from unittest.mock import patch

from assets.tools.hosting_storage import StorageAdapter, StorageError, RecoveryRequiredError, StorageSpec, MIN_SIZE


@unittest.skipUnless(os.name != 'nt' and getattr(os, 'geteuid', lambda: -1)() == 0,
                     'full profile: descriptor layout tests require POSIX root')
class HostingLayoutTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='hosting-layout-')
        self.root = pathlib.Path(self.tmp.name)
        self.adapter = StorageAdapter(self.root)
        self.spec = StorageSpec('a' * 32, '12345678-1234-5678-1234-567812345678', MIN_SIZE, 4096)
        self.uid = 12345
        self.patch = patch.object(self.adapter, '_layout_root', self.fixture_root)
        self.patch.start()

    def tearDown(self):
        self.patch.stop()
        self.tmp.cleanup()

    @contextmanager
    def fixture_root(self, spec, mount_root):
        fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            yield fd
        finally:
            os.close(fd)

    def initialize(self, **kw):
        self.adapter.initialize_layout(kw.get('spec', self.spec), kw.get('uid', self.uid),
                                       kw.get('gid', self.uid), self.root)

    def metadata(self):
        return self.root / '.meowhome-layout.json'

    def ready(self):
        return self.root / '.meowhome-ready'

    def snapshot(self):
        result = {}
        for path in [self.root, *sorted(self.root.rglob('*'))]:
            st = path.lstat()
            result[str(path.relative_to(self.root))] = (
                st.st_ino, st.st_uid, st.st_gid, st.st_mode,
                path.read_bytes() if stat.S_ISREG(st.st_mode) else None)
        return result

    def verify(self, **kw):
        return self.adapter.validate_layout(kw.get('spec', self.spec), kw.get('uid', self.uid),
                                            kw.get('gid', self.uid), self.root)

    def test_verify_empty_layout_never_initializes(self):
        before = self.snapshot()
        with self.assertRaises(RecoveryRequiredError):
            self.verify()
        self.assertEqual(self.snapshot(), before)

    def test_verify_ready_layout_preserves_data_and_metadata(self):
        self.initialize()
        (self.root / 'web' / 'customer.txt').write_bytes(b'preserve')
        before = self.snapshot()
        self.assertEqual(self.verify(), dict(ready=True, resource_id=self.spec.resource_id,
                                             uid=self.uid, gid=self.uid, profile_id='isolated-v1'))
        self.assertEqual(self.snapshot(), before)

    def test_verify_refuses_incomplete_or_drifted_layout_without_mutation(self):
        for fault in ('missing-ready', 'missing-marker', 'staging', 'mode', 'owner',
                      'missing-directory', 'identity', 'uuid'):
            with self.subTest(fault=fault):
                # Each fault starts with an independently initialized ready tree.
                with tempfile.TemporaryDirectory(prefix='hosting-verify-') as directory:
                    original_root = self.root
                    self.root = pathlib.Path(directory)
                    try:
                        self.initialize()
                        (self.root / 'web' / 'customer.txt').write_bytes(b'preserve')
                        changes = {}
                        if fault == 'missing-ready':
                            self.ready().unlink()
                            os.chmod(self.root / 'db', 0o700)
                        elif fault == 'missing-marker':
                            self.metadata().unlink()
                        elif fault == 'staging':
                            os.link(self.metadata(), self.root / '.meowhome-layout.staging')
                        elif fault == 'mode':
                            os.chmod(self.root / 'db', 0o700)
                        elif fault == 'owner':
                            os.chown(self.root / 'db', self.uid + 1, self.uid + 1)
                        elif fault == 'missing-directory':
                            (self.root / 'db').rmdir()
                        elif fault == 'identity':
                            changes = dict(uid=self.uid + 1, gid=self.uid + 1)
                        elif fault == 'uuid':
                            changes = dict(spec=StorageSpec(self.spec.resource_id,
                                'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee', MIN_SIZE, 4096))
                        before = self.snapshot()
                        with self.assertRaises(RecoveryRequiredError):
                            self.verify(**changes)
                        self.assertEqual(self.snapshot(), before)
                    finally:
                        self.root = original_root

    def test_v2_sites_protect_parent_and_allow_customer_group_writes(self):
        self.root.chmod(0o755)
        self.adapter.initialize_layout(self.spec, self.uid, self.uid, self.root,
                                       profile_id='isolated-v2')
        site = 'b' * 32
        self.adapter.initialize_sites(self.spec, self.uid, self.uid, self.root, [site])
        web = self.root / 'web'
        self.assertEqual((web.stat().st_uid, web.stat().st_gid, stat.S_IMODE(web.stat().st_mode)),
                         (0, 0, 0o755))
        child = web / site
        self.assertEqual((child.stat().st_uid, child.stat().st_gid, stat.S_IMODE(child.stat().st_mode)),
                         (0, self.uid, 0o2770))
        pid = os.fork()
        if pid == 0:
            try:
                os.setgroups([])
                os.setgid(self.uid)
                os.setuid(self.uid)
                (child / 'customer.txt').write_bytes(b'preserve')
                for action in (lambda: child.rename(web / 'renamed'),
                               lambda: child.chmod(0o777),
                               lambda: (web / 'escape').symlink_to('../db')):
                    try:
                        action()
                    except PermissionError:
                        pass
                    else:
                        os._exit(2)
                os._exit(0)
            except BaseException:
                os._exit(3)
        self.assertEqual(os.waitpid(pid, 0)[1], 0)
        before = self.snapshot()
        self.adapter.initialize_sites(self.spec, self.uid, self.uid, self.root, [site])
        self.assertEqual(self.snapshot(), before)
        child.chmod(0o700)
        before = self.snapshot()
        with self.assertRaises(RecoveryRequiredError):
            self.adapter.initialize_sites(self.spec, self.uid, self.uid, self.root, [site])
        self.assertEqual(self.snapshot(), before)

    def test_sites_require_v2_ready_identity_and_valid_ids(self):
        self.initialize()
        for sites in ([], ['../db'], ['b' * 32] * 2, ['B' * 32], ['b' * 32] * 1001):
            before = self.snapshot()
            with self.assertRaises(StorageError):
                self.adapter.initialize_sites(self.spec, self.uid, self.uid, self.root, sites)
            self.assertEqual(self.snapshot(), before)
        before = self.snapshot()
        with self.assertRaises(RecoveryRequiredError):
            self.adapter.initialize_sites(self.spec, self.uid, self.uid, self.root, ['b' * 32])
        self.assertEqual(self.snapshot(), before)

    def test_v2_empty_interrupted_site_can_finish_but_foreign_site_refuses(self):
        self.adapter.initialize_layout(self.spec, self.uid, self.uid, self.root,
                                       profile_id='isolated-v2')
        site = 'b' * 32
        child = self.root / 'web' / site
        child.mkdir(mode=0o700)
        self.adapter.initialize_sites(self.spec, self.uid, self.uid, self.root, [site])
        child.rmdir()
        child.symlink_to('../db', target_is_directory=True)
        with self.assertRaises(StorageError):
            self.adapter.initialize_sites(self.spec, self.uid, self.uid, self.root, [site])
        self.assertTrue(child.is_symlink())

    def test_verify_sites_refuses_missing_and_partial_without_repairs(self):
        self.adapter.initialize_layout(self.spec, self.uid, self.uid, self.root,
                                       profile_id='isolated-v2')
        sites = ['c' * 32, 'b' * 32]
        for partial in (False, True):
            if partial:
                (self.root / 'web' / sites[0]).mkdir(mode=0o700)
            before = self.snapshot()
            with self.assertRaises(RecoveryRequiredError):
                self.adapter.validate_sites(self.spec, self.uid, self.uid, self.root, sites)
            self.assertEqual(self.snapshot(), before)
        result = self.adapter.initialize_sites(self.spec, self.uid, self.uid, self.root, sites)
        self.assertEqual(result['site_ids'], sorted(sites))
        before = self.snapshot()
        self.assertEqual(self.adapter.validate_sites(
            self.spec, self.uid, self.uid, self.root, sites), result)
        self.assertEqual(self.snapshot(), before)

    def test_fresh_layout_and_ready_retry_preserve_data(self):
        self.initialize()
        expected = {'web': (self.uid, 0o2770), 'db': (self.uid, 0o2770),
                    'run': (0, 0o755), 'run/fpm': (self.uid, 0o2770),
                    'run/sql': (self.uid, 0o2770), 'logs': (0, 0o755),
                    'logs/web': (self.uid, 0o2770), 'logs/php': (self.uid, 0o2770),
                    'logs/db': (self.uid, 0o2770), 'logs/ftp': (0, 0o750),
                    'ftp-etc': (0, 0o700)}
        for name, (uid, mode) in expected.items():
            st = (self.root / name).stat()
            self.assertEqual((st.st_uid, st.st_gid, st.st_mode & 0o7777), (uid, uid, mode))
        self.assertEqual(self.metadata().stat().st_mode & 0o7777, 0o600)
        self.assertEqual(self.ready().stat().st_mode & 0o7777, 0o400)
        data = self.root / 'web' / 'customer.txt'
        data.write_bytes(b'preserve')
        before = data.stat()
        self.initialize()
        self.assertEqual(data.read_bytes(), b'preserve')
        self.assertEqual(data.stat().st_ino, before.st_ino)

    def test_interruption_resumes_matching_pending_marker(self):
        original = os.mkdir
        def interrupt(name, *args, **kwargs):
            if name == 'db':
                raise OSError('simulated interruption')
            return original(name, *args, **kwargs)
        with patch('assets.tools.hosting_storage.os.mkdir', side_effect=interrupt):
            with self.assertRaises(StorageError):
                self.initialize()
        self.assertTrue(self.metadata().exists())
        self.assertFalse(self.ready().exists())
        os.chown(self.root / 'web', 0, 0)
        os.chmod(self.root / 'web', 0o700)
        self.initialize()
        self.assertTrue(self.ready().exists())
        self.assertEqual((self.root / 'web').stat().st_uid, self.uid)

    def test_partial_metadata_staging_refused_without_publication(self):
        (self.root / '.meowhome-layout.staging').write_bytes(b'{')
        os.chmod(self.root / '.meowhome-layout.staging', 0o600)
        with self.assertRaises(RecoveryRequiredError):
            self.initialize()
        self.assertFalse(self.metadata().exists())
        self.assertFalse((self.root / 'web').exists())

    def test_marker_foreign_identity_and_uuid_refused(self):
        self.initialize()
        self.ready().unlink()
        for changes in ({'uid': self.uid + 1, 'gid': self.uid + 1},
                        {'spec': StorageSpec(self.spec.resource_id, 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee', MIN_SIZE, 4096)}):
            with self.subTest(changes=changes), self.assertRaises(RecoveryRequiredError):
                self.initialize(**changes)
        self.assertFalse(self.ready().exists())

    def test_unmarked_user_data_refused_without_mutation(self):
        (self.root / 'web').mkdir()
        data = self.root / 'web' / 'customer.txt'
        data.write_bytes(b'preserve')
        with self.assertRaises(RecoveryRequiredError):
            self.initialize()
        self.assertEqual(data.read_bytes(), b'preserve')
        self.assertFalse(self.metadata().exists())

    def test_writable_layout_root_cannot_protect_identity_markers(self):
        self.root.chmod(0o770)
        with self.assertRaises(StorageError):
            self.initialize()
        self.assertEqual(list(self.root.iterdir()), [])

    def test_symlink_fixed_directory_refused(self):
        self.initialize()
        self.ready().unlink()
        (self.root / 'web').rmdir()
        (self.root / 'web').symlink_to(self.root / 'db', target_is_directory=True)
        with self.assertRaises(StorageError):
            self.initialize()
        self.assertTrue((self.root / 'web').is_symlink())
        self.assertFalse(self.ready().exists())

    def test_nonempty_wrong_mode_and_wrong_owner_preserved(self):
        self.initialize()
        self.ready().unlink()
        data = self.root / 'web' / 'customer.txt'
        data.write_bytes(b'preserve')
        for owner, mode in ((self.uid, 0o700), (self.uid + 1, 0o2770)):
            os.chown(self.root / 'web', owner, owner)
            os.chmod(self.root / 'web', mode)
            before = (self.root / 'web').stat()
            with self.assertRaises(RecoveryRequiredError):
                self.initialize()
            after = (self.root / 'web').stat()
            self.assertEqual((after.st_uid, after.st_mode), (before.st_uid, before.st_mode))
            self.assertEqual(data.read_bytes(), b'preserve')

    def test_ready_drift_is_validation_only(self):
        self.initialize()
        os.chmod(self.root / 'web', 0o700)
        with self.assertRaises(RecoveryRequiredError):
            self.initialize()
        self.assertEqual((self.root / 'web').stat().st_mode & 0o7777, 0o700)
        self.assertTrue(self.ready().exists())

    def test_hardlinked_marker_refused(self):
        self.initialize()
        os.link(self.metadata(), self.root / 'web' / 'link')
        with self.assertRaises(RecoveryRequiredError):
            self.initialize()

    def test_invalid_identity_refused_before_root_access(self):
        with patch.object(self.adapter, '_layout_root', side_effect=AssertionError('root accessed')):
            for uid, gid in ((0, 0), (True, True), (123, 124), (-1, -1), (2**32, 2**32)):
                with self.subTest(uid=uid), self.assertRaises(StorageError):
                    self.initialize(uid=uid, gid=gid)

    def test_ordinary_directory_rejected_before_layout_writes(self):
        self.patch.stop()
        # Real mount-root verification remains active; only image/loop evidence is supplied.
        image = self.root / (self.spec.resource_id + '.ext4')
        image.touch()
        fd = os.open(image, os.O_RDONLY)
        image_st = os.fstat(fd)
        real_stat = os.stat
        def node_stat(path, *args, **kwargs):
            if path == '/dev/null':
                return SimpleNamespace(st_mode=stat.S_IFBLK | 0o600, st_rdev=os.makedev(7, 999))
            return real_stat(path, *args, **kwargs)
        try:
            with patch('assets.tools.hosting_storage.os.stat', side_effect=node_stat), \
                    patch.object(self.adapter, '_image', return_value=(image, os.dup(fd), image_st)), \
                    patch.object(self.adapter, '_geometry'), \
                    patch.object(self.adapter, '_matches', return_value=['/dev/null']), \
                    patch.object(self.adapter, '_status', return_value=(image_st.st_dev, image_st.st_ino, 0, 0, 0)):
                with self.assertRaises(StorageError):
                    self.initialize()
        finally:
            os.close(fd)
        self.assertFalse(self.metadata().exists())
        self.assertFalse((self.root / 'web').exists())


if __name__ == '__main__':
    unittest.main()

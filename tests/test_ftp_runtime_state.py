import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest import mock
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'assets/tools/ftp'))
import runtime_state as state


@unittest.skipUnless(os.name == 'posix' and os.geteuid() == 0, 'full profile: root POSIX state contract')
class RuntimeStateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.volume = self.base / 'state'
        self.volume.mkdir(mode=0o700)
        self.source = self.base / 'etc'
        self.source.mkdir()
        (self.source / 'passwd').write_text('ftp:x:21:21::/:/bin/false\n')
        (self.source / 'link').symlink_to('passwd')
        self.auth = {'users.txt': 'alice\n$6$fixture\n',
                     'users.d': {'alice': 'local_root=/srv/sites/a\n'}}
        self.loader = mock.patch.object(state.subprocess, 'run', side_effect=self.load).start()
        self.addCleanup(mock.patch.stopall)

    def load(self, command, **kwargs):
        self.assertEqual(command[0], '/usr/bin/db5.3_load')
        self.assertEqual(kwargs['timeout'], 30)
        self.assertEqual(len(kwargs['pass_fds']), 1)
        os.fstat(kwargs['pass_fds'][0])
        Path(command[-1]).write_bytes(b'fixture Berkeley DB')

    def initialize(self, **kwargs):
        values = dict(image_id='sha256:' + 'a' * 64, uid=10001, gid=10001,
                      auth=self.auth, source_root=self.source)
        values.update(kwargs)
        return state.initialize_state(self.volume, **values)

    def test_snapshot_retry_and_verify_are_read_only(self):
        self.assertTrue(self.initialize()['ready'])
        root = self.volume / 'root'
        self.assertTrue((root / 'link').is_symlink())
        self.assertEqual((root / 'passwd').read_bytes(), (self.source / 'passwd').read_bytes())
        before = {str(p): p.lstat().st_mtime_ns for p in self.volume.rglob('*')}
        with mock.patch.object(state.shutil, 'copytree', side_effect=AssertionError):
            self.initialize()
            self.initialize(verify_only=True)
        self.assertEqual(self.loader.call_count, 1)
        self.assertEqual(before, {str(p): p.lstat().st_mtime_ns for p in self.volume.rglob('*')})

    def test_missing_verify_does_not_create(self):
        with self.assertRaises(state.StateError):
            self.initialize(verify_only=True)
        self.assertEqual(list(self.volume.iterdir()), [])

    def test_malformed_intents(self):
        for value in [{'image_id': 'latest'}, {'uid': 1}, {'gid': True},
                      {'auth': {'users.txt': 'alice\n$6$x\n', 'users.d': {}}},
                      {'auth': {'users.txt': '', 'users.d': {}, 'extra': ''}}]:
            with self.subTest(value=value), self.assertRaises((state.StateError, ValueError)):
                self.initialize(**value)
        self.assertEqual(list(self.volume.iterdir()), [])

    def test_different_intent_and_unknown_entries_rejected(self):
        self.initialize()
        for value in [{'image_id': 'sha256:' + 'b' * 64}, {'uid': 10002},
                      {'auth': {'users.txt': '', 'users.d': {}}}]:
            with self.assertRaises(state.StateError):
                self.initialize(**value)
        (self.volume / 'foreign').touch()
        with self.assertRaises(state.StateError):
            self.initialize()

    def test_auth_db_metadata_drift_and_links_rejected(self):
        self.initialize()
        cfg = self.volume / 'root/vsftpd'
        for name in ['users.txt', 'users.db', 'users.d/alice']:
            path = cfg / name
            original = path.read_bytes()
            path.write_bytes(b'drift')
            with self.assertRaises(state.StateError):
                self.initialize()
            path.write_bytes(original)
            link = self.base / 'link'
            os.link(path, link)
            with self.assertRaises(state.StateError):
                self.initialize()
            link.unlink()
            path.rename(link)
            path.symlink_to(link)
            with self.assertRaises(state.StateError):
                self.initialize()
            path.unlink()
            link.rename(path)

    def test_interrupted_copy_retries_only_own_candidate(self):
        with mock.patch.object(state.shutil, 'copy2', side_effect=OSError('interrupted')):
            with self.assertRaises(OSError):
                self.initialize()
        self.assertFalse((self.volume / 'root').exists())
        self.initialize()
        self.assertEqual(self.loader.call_count, 1)

    def test_interrupted_intent_write_retries_but_verify_is_read_only(self):
        real = state._write
        def interrupted(path, data):
            if path.name == state.INTENT_STAGING:
                real(path, b'{"version":')
                raise OSError('interrupted')
            real(path, data)
        with mock.patch.object(state, '_write', side_effect=interrupted):
            with self.assertRaises(OSError):
                self.initialize()
        candidate = self.volume / state.INTENT_STAGING
        before = (candidate.read_bytes(), candidate.stat().st_mtime_ns)
        with self.assertRaises(state.StateError):
            self.initialize(verify_only=True)
        self.assertEqual(before, (candidate.read_bytes(), candidate.stat().st_mtime_ns))
        self.assertEqual(set(p.name for p in self.volume.iterdir()), {state.INTENT_STAGING})
        self.initialize()
        self.assertFalse(candidate.exists())
        self.assertEqual(self.loader.call_count, 1)

    def test_intent_candidate_never_allows_finished_or_foreign_state_cleanup(self):
        self.initialize()
        candidate = self.volume / state.INTENT_STAGING
        candidate.write_bytes(b'partial')
        candidate.chmod(0o600)
        with self.assertRaises(state.StateError):
            self.initialize()
        self.assertTrue(candidate.exists())
        candidate.unlink()
        (self.volume / state.MARKER).write_bytes(b'partial')
        with self.assertRaises((state.StateError, ValueError)):
            self.initialize()
        self.assertTrue((self.volume / 'root').is_dir())

    def test_interrupted_publish_resumes_without_loader(self):
        real = state.os.chmod
        def chmod(path, mode, **kwargs):
            if Path(path).name == 'root':
                raise OSError('interrupted')
            return real(path, mode, **kwargs)
        with mock.patch.object(state.os, 'chmod', side_effect=chmod):
            with self.assertRaises(OSError):
                self.initialize()
        with self.assertRaises(state.StateError):
            self.initialize(verify_only=True)
        self.initialize()
        self.assertEqual(self.loader.call_count, 1)

    def test_foreign_marker_and_candidate_symlink_rejected(self):
        (self.volume / state.MARKER).write_text('{}')
        (self.volume / state.MARKER).chmod(0o600)
        with self.assertRaises(state.StateError):
            self.initialize()
        (self.volume / state.MARKER).unlink()
        with mock.patch.object(state.shutil, 'copy2', side_effect=OSError):
            with self.assertRaises(OSError):
                self.initialize()
        shutil.rmtree(self.volume / state.STAGING)
        (self.volume / state.STAGING).symlink_to(self.source)
        with self.assertRaises(state.StateError):
            self.initialize()
        self.assertTrue((self.source / 'passwd').exists())

    def test_source_vsftpd_symlink_rejected(self):
        (self.source / 'vsftpd').symlink_to(self.base)
        with self.assertRaises(state.StateError):
            self.initialize()

    def test_strict_umask_and_duplicate_json(self):
        previous = os.umask(0o077)
        try:
            self.initialize()
        finally:
            os.umask(previous)
        self.initialize(verify_only=True)
        with self.assertRaises(state.StateError):
            state._decode('{"uid":10001,"uid":10002}')


if __name__ == '__main__':
    unittest.main()

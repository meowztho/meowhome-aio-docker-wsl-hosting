from pathlib import Path
import unittest
from unittest import mock

from tests import test_ftp_runtime_state as fixtures

state = fixtures.state


@unittest.skipUnless(fixtures.os.name == 'posix' and fixtures.os.geteuid() == 0,
                     'full profile: root Linux state contract')
class AuthRefreshTests(unittest.TestCase):
    setUp = fixtures.RuntimeStateTests.setUp
    load = fixtures.RuntimeStateTests.load
    initialize = fixtures.RuntimeStateTests.initialize
    identity = ('sha256:' + 'a' * 64, 10001, 10001)
    desired = {'users.txt': 'bob\n$6$other\n',
               'users.d': {'bob': 'local_root=/srv/sites/b\n'}}

    def inspect(self):
        return state.inspect_state(self.volume, *self.identity)

    def refresh(self, expected, auth=None):
        return state.refresh_state(self.volume, *self.identity, auth or self.desired,
                                   expected_generation_sha256=expected['generation_sha256'])

    def test_refresh_preserves_configuration_and_genesis(self):
        self.initialize()
        root = self.volume / 'root'
        config = root / 'vsftpd/vsftpd.conf'
        config.write_bytes(b'test config\n')
        config.chmod(0o600)
        genesis = {path: path.read_bytes() for path in
                   (self.volume / state.MARKER, root / state.MANIFEST, root / 'passwd')}
        first = self.inspect()
        self.assertEqual(first, self.refresh(first, self.auth))
        second = self.refresh(first)
        self.assertEqual(second, self.inspect())
        self.assertEqual(second, self.refresh(first))
        self.assertEqual(second, self.refresh(second))
        self.assertNotEqual(first['generation_sha256'], second['generation_sha256'])
        self.assertNotEqual(first['auth_sha256'], second['auth_sha256'])
        self.assertEqual(config.read_bytes(), b'test config\n')
        self.assertEqual(config.stat().st_mode & 0o777, 0o600)
        self.assertEqual(genesis, {path: path.read_bytes() for path in genesis})
        self.assertTrue((root / 'link').is_symlink())
        self.assertEqual((root / 'vsftpd/users.txt').read_text(), self.desired['users.txt'])
        self.initialize(auth=self.desired, verify_only=True)
        with self.assertRaises(state.StateError):
            self.initialize(verify_only=True)
        third = self.refresh(second, self.auth)
        self.assertEqual(first['auth_sha256'], third['auth_sha256'])
        self.assertNotEqual(first['generation_sha256'], third['generation_sha256'])
        with self.assertRaises(state.StateError):
            self.refresh(first)
        self.assertEqual(self.loader.call_count, 3)

    def test_before_exchange_reuses_complete_candidate_and_rejects_foreign_entries(self):
        self.initialize()
        first = self.inspect()
        with mock.patch.object(state, '_exchange', side_effect=OSError):
            with self.assertRaises(OSError):
                self.refresh(first)
        with self.assertRaises(state.StateError):
            self.inspect()
        stage = self.volume / 'root' / state.AUTH_STAGE
        foreign = stage / 'foreign'
        foreign.touch()
        with self.assertRaises(state.StateError):
            self.refresh(first)
        self.assertTrue(foreign.exists())
        foreign.unlink()
        self.assertEqual(self.refresh(first), self.inspect())
        self.assertEqual(self.loader.call_count, 2)

    def test_partial_reservation_binds_exact_request(self):
        self.initialize()
        first = self.inspect()
        root = self.volume / 'root'
        original_write = state._write
        for length in (0, 16):
            with self.subTest(length=length):
                desired = self.desired if length == 0 else self.auth
                different = {'users.txt': '', 'users.d': {}}

                def interrupted(path, data):
                    if path.name.startswith(state.AUTH_INTENT_TMP):
                        original_write(path, data[:length])
                        raise OSError
                    original_write(path, data)

                with mock.patch.object(state, '_write', side_effect=interrupted):
                    with self.assertRaises(OSError):
                        self.refresh(first, desired)
                reserved, = root.glob(state.AUTH_INTENT_TMP + '*')
                before = (reserved.stat().st_ino, reserved.stat().st_mtime_ns)
                self.assertEqual(len(reserved.read_bytes()), length)
                with self.assertRaises(state.StateError):
                    self.refresh(first, different)
                with self.assertRaises(state.StateError):
                    self.inspect()
                with self.assertRaises(state.StateError):
                    self.initialize(verify_only=True)
                self.assertEqual(before, (reserved.stat().st_ino, reserved.stat().st_mtime_ns))
                self.assertEqual(len(reserved.read_bytes()), length)
                first = self.refresh(first, desired)
                self.assertEqual(first, self.inspect())
                self.assertFalse(reserved.exists())

    def test_foreign_reservation_remains_untouched(self):
        self.initialize()
        first = self.inspect()
        path = self.volume / 'root' / (state.AUTH_INTENT_TMP + '-foreign')
        path.touch()
        for operation in (self.inspect, lambda: self.refresh(first)):
            with self.assertRaises(state.StateError):
                operation()
        self.assertTrue(path.exists())

    def test_interrupted_loader_rebuilds_only_under_exact_intent(self):
        self.initialize()
        first = self.inspect()

        def interrupted(command, **kwargs):
            output = Path(command[-1])
            output.write_bytes(b'partial DB')
            output.chmod(0o600)
            raise OSError

        self.loader.side_effect = interrupted
        with self.assertRaises(OSError):
            self.refresh(first)
        with self.assertRaises(state.StateError):
            self.refresh(first, {'users.txt': '', 'users.d': {}})
        self.loader.side_effect = self.load
        self.assertEqual(self.refresh(first), self.inspect())
        self.assertEqual(self.loader.call_count, 3)

    def test_after_exchange_partial_cleanup_validates_survivors(self):
        self.initialize()
        first = self.inspect()
        stage = self.volume / 'root' / state.AUTH_STAGE

        def interrupted(path, files):
            (path / 'users.txt').unlink()
            raise OSError

        with mock.patch.object(state, '_remove_stage', side_effect=interrupted):
            with self.assertRaises(OSError):
                self.refresh(first)
        with self.assertRaises(state.StateError):
            self.inspect()
        with self.assertRaises(state.StateError):
            self.initialize(auth=self.desired, verify_only=True)
        foreign = stage / 'users.d/foreign'
        foreign.write_bytes(b'foreign')
        foreign.chmod(0o600)
        with self.assertRaises(state.StateError):
            self.refresh(first)
        self.assertTrue(foreign.exists())
        foreign.unlink()
        self.assertEqual(self.refresh(first), self.inspect())
        self.assertEqual(self.loader.call_count, 2)

    def test_invalid_generation_selector_never_falls_back(self):
        self.initialize()
        selector = self.volume / 'root/vsftpd' / state.AUTH_MANIFEST
        selector.write_bytes(b'{}')
        selector.chmod(0o600)
        with self.assertRaises(state.StateError):
            self.inspect()
        with self.assertRaises(state.StateError):
            self.initialize(verify_only=True)


if __name__ == '__main__':
    unittest.main()

import importlib.util
from concurrent.futures import ThreadPoolExecutor
import pathlib
import sqlite3
import tempfile
import unittest
from unittest import mock
import sys
import os

ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('ftp_bindings_test', ROOT / 'assets/tools/ftp/meowftp.py')
ftp = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ftp)
from hosting import ConflictError, HostingStore

ENSURE_DB_OWNER = ftp._ensure_db_owner


@unittest.skipIf(os.name == "nt", "HostingStore enforces POSIX permissions")
class CustomerFtpBindingsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name)
        for attr, value in [('DB_PATH', str(self.root / 'ftp/users.sqlite')), ('HTDOCS', str(self.root / 'htdocs'))]:
            patch = mock.patch.object(ftp, attr, value)
            patch.start()
            self.addCleanup(patch.stop)
        patch = mock.patch.object(ftp, '_ensure_db_owner')
        patch.start()
        self.addCleanup(patch.stop)
        patch = mock.patch.object(ftp, 'hash_pw_sha512_crypt', side_effect=lambda pw: '$6$' + pw)
        patch.start()
        self.addCleanup(patch.stop)
        self.store = HostingStore(self.root / 'state/hosting.sqlite')
        self.store.initialize()
        self.customer = self.store.create_customer('one')['id']
        self.other = self.store.create_customer('two')['id']
        self.resource = self.store.reserve_resource(self.customer, 'ftp')['id']
        self.site = self.store.reserve_resource(self.customer, 'site')['id']

    def create(self):
        return ftp.create_customer_account(self.store, self.resource, 'bound', 'original', [self.site])

    def test_inventory_reads_legacy_database_without_migration_and_refuses_missing_bindings(self):
        path = pathlib.Path(ftp.DB_PATH)
        path.parent.mkdir()
        with sqlite3.connect(path) as con:
            con.execute("CREATE TABLE users(username TEXT,pass_hash TEXT,home_rel TEXT,enabled INTEGER)")
        original = path.read_bytes()
        inventory = ftp.customer_account_inventory(self.store, self.customer, database_path=path)
        self.assertEqual(inventory["database_state"], "legacy")
        self.assertEqual(inventory["unbound_resource_ids"], [self.resource])
        self.assertEqual(path.read_bytes(), original)
        with sqlite3.connect(path) as con:
            con.execute("ALTER TABLE users ADD COLUMN access_mode TEXT")
            con.execute("INSERT INTO users VALUES ('files','stored','','0','customer')")
        with self.assertRaisesRegex(ValueError, "bindings are missing"):
            ftp.customer_account_inventory(self.store, self.customer, database_path=path)

    def snapshot(self):
        con = sqlite3.connect(ftp.DB_PATH)
        try:
            return list(con.iterdump())
        finally:
            con.close()

    def test_inactive_binding_retry_preserves_credentials_and_association(self):
        self.assertTrue(self.create()['created'])
        retry = ftp.create_customer_account(self.store, self.resource, 'bound', 'changed', [self.site])
        self.assertFalse(retry['created'])
        records = ftp.customer_account_records(self.customer, self.store)
        self.assertEqual(records[0]['pass_hash'], '$6$original')
        self.assertEqual(records[0]['customer_id'], self.customer)
        self.assertFalse(records[0]['enabled'])
        self.assertEqual(records[0]['site_ids'], [self.site])
        self.assertEqual(ftp.customer_account_records(self.other, self.store), [])
        replacement = self.store.reserve_resource(self.customer, 'ftp')['id']
        for resource, username in [(replacement, 'bound'), (self.resource, 'another')]:
            with self.assertRaises(ValueError):
                ftp.create_customer_account(self.store, resource, username, 'new', [self.site])

    def file_snapshot(self):
        path = pathlib.Path(ftp.DB_PATH)
        metadata = path.stat()
        return path.read_bytes(), metadata.st_mtime_ns, metadata.st_mode, metadata.st_uid, metadata.st_gid

    def test_customer_snapshot_reads_existing_db_without_initializer_or_owner_changes(self):
        self.create()
        with ftp.db() as con:
            con.execute("INSERT INTO users VALUES('private','$6$private','',1,'all')")
        before = self.file_snapshot()
        with mock.patch.object(ftp, 'db', side_effect=AssertionError('initializer called')), mock.patch.object(
                ftp, '_ensure_db_owner', side_effect=AssertionError('ownership changed')):
            records = ftp.customer_account_records(self.customer, self.store)
        self.assertEqual([(r['username'], r['pass_hash']) for r in records], [('bound', '$6$original')])
        self.assertEqual(self.file_snapshot(), before)

    def test_missing_customer_snapshot_does_not_create_database_or_directory(self):
        path = pathlib.Path(ftp.DB_PATH)
        with self.assertRaisesRegex(ValueError, 'existing regular file'):
            ftp.customer_account_records(self.customer, self.store)
        self.assertFalse(path.exists())
        self.assertFalse(path.parent.exists())

    def test_selected_customer_snapshot_uses_explicit_database_and_preserves_default(self):
        self.create()
        selected = self.root / 'selected/ftp/users.sqlite'
        selected.parent.mkdir(parents=True)
        with mock.patch.object(ftp, 'DB_PATH', str(selected)):
            ftp.create_customer_account(self.store, self.resource, 'selected', 'selected-pw', [self.site])

        # The selected query must ignore this existing but unrelated database;
        # the argument-free API must continue to read the historical DB_PATH.
        foreign = self.root / 'foreign.sqlite'
        with sqlite3.connect(foreign) as con:
            con.execute('CREATE TABLE unrelated(value TEXT)')
        selected_before = (selected.read_bytes(), selected.stat().st_mtime_ns, selected.stat().st_mode,
                           selected.stat().st_uid, selected.stat().st_gid)
        default_records = ftp.customer_account_records(self.customer, self.store)
        with mock.patch.object(ftp, 'DB_PATH', str(foreign)):
            records = ftp.customer_account_records(self.customer, self.store, database_path=selected)

        self.assertEqual([record['username'] for record in records], ['selected'])
        self.assertEqual([record['username'] for record in default_records], ['bound'])
        self.assertEqual((selected.read_bytes(), selected.stat().st_mtime_ns, selected.stat().st_mode,
                          selected.stat().st_uid, selected.stat().st_gid), selected_before)

    def test_missing_explicit_customer_database_is_not_created(self):
        path = self.root / 'selected/ftp/users.sqlite'
        with self.assertRaisesRegex(ValueError, 'existing regular file'):
            ftp.customer_account_records(self.customer, self.store, database_path=path)
        self.assertFalse(path.exists())
        self.assertFalse(path.parent.exists())

    def test_scoped_account_create_and_legacy_info_preserve_default_database(self):
        self.create()
        default_before = self.file_snapshot()
        selected = self.root / 'selected/ftp/users.sqlite'
        selected.parent.mkdir(parents=True)
        uid, gid = (1001, 1001) if os.geteuid() == 0 else (os.geteuid(), os.getegid())
        (selected.parent.parent / '.env').write_text(f'PUID={uid}\nPGID={gid}\n')
        with mock.patch.object(ftp, '_ensure_db_owner', side_effect=ENSURE_DB_OWNER):
            created = ftp.create_customer_account(self.store, self.resource, 'selected', 'pw',
                                                  [self.site], database_path=selected)
        self.assertTrue(created['created'])
        info = selected.stat()
        self.assertEqual((info.st_uid, info.st_gid, info.st_mode & 0o777), (uid, gid, 0o600))
        before = selected.read_bytes(), info.st_mtime_ns
        expected = {'resource_id': self.resource, 'username': 'selected',
                    'site_ids': [self.site], 'enabled': False, 'revision': 1}
        self.assertEqual(ftp.customer_account_info(self.store, self.resource, database_path=selected), expected)
        self.assertEqual((selected.read_bytes(), selected.stat().st_mtime_ns), before)
        with mock.patch.object(ftp, '_ensure_db_owner', side_effect=AssertionError('ownership changed')):
            updated = ftp.set_customer_account_enabled(self.store, self.resource, True, 1, database_path=selected)
        self.assertEqual(updated, {**expected, 'enabled': True, 'revision': 2})
        info = selected.stat()
        self.assertEqual((info.st_uid, info.st_gid, info.st_mode & 0o777), (uid, gid, 0o600))
        self.assertEqual(self.file_snapshot(), default_before)

    def test_enabled_cas_is_per_binding_rejects_aba_and_preserves_credentials(self):
        self.create()
        path = pathlib.Path(ftp.DB_PATH)
        second = self.store.reserve_resource(self.customer, 'ftp')['id']
        ftp.create_customer_account(self.store, second, 'second', 'second', [self.site], database_path=path)
        with ftp.db() as con:
            con.execute("INSERT INTO users VALUES('private','$6$private','',1,'all')")
        def set_enabled(enabled, revision):
            return ftp.set_customer_account_enabled(self.store, self.resource, enabled, revision, database_path=path)
        before = self.file_snapshot()
        self.assertEqual(set_enabled(False, 1)['revision'], 1)
        self.assertEqual(self.file_snapshot(), before)
        enabled = set_enabled(True, 1)
        self.assertEqual((enabled['enabled'], enabled['revision']), (True, 2))
        before = self.file_snapshot()
        self.assertEqual(set_enabled(True, 1), enabled)
        with self.assertRaises(ConflictError):
            set_enabled(False, 1)
        self.assertEqual(self.file_snapshot(), before)
        repeated = set_enabled(False, 2)
        self.assertEqual((repeated['enabled'], repeated['revision']), (False, 3))
        with self.assertRaises(ConflictError):
            set_enabled(False, 1)
        self.assertEqual(set_enabled(False, 2), repeated)
        self.assertEqual(ftp.customer_account_info(self.store, second, database_path=path)['revision'], 1)
        self.assertEqual(ftp._user_records()[0]['pass_hash'], '$6$private')
        self.assertEqual(ftp.customer_account_records(self.customer, self.store)[0]['pass_hash'], '$6$original')

    def test_concurrent_exact_retry_migrates_and_increments_once(self):
        self.create()
        path = pathlib.Path(ftp.DB_PATH)
        with ThreadPoolExecutor(max_workers=2) as pool:
            requests = [pool.submit(ftp.set_customer_account_enabled, self.store, self.resource, True, 1,
                                    database_path=path) for _ in range(2)]
            results = [request.result(timeout=10) for request in requests]
        self.assertEqual(results[0], results[1])
        self.assertEqual((results[0]['enabled'], results[0]['revision']), (True, 2))

    def test_refusals_leave_missing_or_legacy_database_untouched(self):
        path = pathlib.Path(ftp.DB_PATH)
        with self.assertRaisesRegex(ValueError, 'existing regular file'):
            ftp.set_customer_account_enabled(self.store, self.resource, True, 1, database_path=path)
        self.assertFalse(path.parent.exists())
        self.create()
        foreign = self.store.reserve_resource(self.other, 'site')['id']
        unbound = self.store.reserve_resource(self.other, 'ftp')['id']
        with ftp.db() as con:
            con.execute('UPDATE user_sites SET site_resource_id=?', (foreign,))
        before = self.file_snapshot()
        for resource in (self.resource, unbound):
            with self.assertRaises(ValueError):
                ftp.customer_account_info(self.store, resource, database_path=path)
            with self.assertRaises(ValueError):
                ftp.set_customer_account_enabled(self.store, resource, True, 1, database_path=path)
        self.assertEqual(self.file_snapshot(), before)

    def test_active_customer_allows_info_but_rejects_mutation(self):
        self.create()
        path = pathlib.Path(ftp.DB_PATH)
        with sqlite3.connect(self.store.path) as con:
            con.execute("UPDATE customers SET status='active' WHERE id=?", (self.customer,))
        before = self.file_snapshot()
        self.assertFalse(ftp.customer_account_info(self.store, self.resource, database_path=path)['enabled'])
        with self.assertRaises(ConflictError):
            ftp.set_customer_account_enabled(self.store, self.resource, True, 1, database_path=path)
        self.assertEqual(self.file_snapshot(), before)

    def test_legacy_and_incomplete_schema_refuse_without_migration(self):
        path = pathlib.Path(ftp.DB_PATH)
        path.parent.mkdir()
        with sqlite3.connect(path) as con:
            con.execute('CREATE TABLE users(username TEXT PRIMARY KEY,pass_hash TEXT NOT NULL,home_rel TEXT NOT NULL,enabled INTEGER NOT NULL)')
            con.execute("INSERT INTO users VALUES('legacy','$6$old','',1)")
        before = self.file_snapshot()
        with self.assertRaisesRegex(ValueError, 'could not be read'):
            ftp.customer_account_records(self.customer, self.store)
        self.assertEqual(self.file_snapshot(), before)

        with ftp.db() as con:
            con.execute('DROP TABLE user_sites')
        before = self.file_snapshot()
        with self.assertRaisesRegex(ValueError, 'could not be read'):
            ftp.customer_account_records(self.customer, self.store)
        self.assertEqual(self.file_snapshot(), before)

    def test_snapshot_sees_committed_wal_records(self):
        self.create()
        con = sqlite3.connect(ftp.DB_PATH)
        try:
            con.execute('PRAGMA journal_mode=WAL')
            con.execute("UPDATE users SET enabled=1 WHERE username='bound'")
            con.commit()
            self.assertTrue(ftp.customer_account_records(self.customer, self.store)[0]['enabled'])
        finally:
            con.close()

    def test_private_mutations_cannot_change_bound_user_or_create_home(self):
        self.create()
        before = self.snapshot()
        calls = [lambda: ftp.cmd_add('bound', 'newhome', 'overwrite'),
                 lambda: ftp.cmd_del('bound'), lambda: ftp.cmd_enable('bound', 1),
                 lambda: ftp.cmd_passwd('bound'), lambda: ftp.cmd_home('bound', 'newhome'),
                 lambda: ftp.cmd_assign('bound', ['domain']), lambda: ftp.cmd_all('bound')]
        with mock.patch.object(ftp, 'prompt_password') as prompt, mock.patch.object(ftp, 'ensure_home_dir') as home:
            for call in calls:
                with self.assertRaises(SystemExit):
                    call()
                self.assertEqual(before, self.snapshot())
            prompt.assert_not_called()
            home.assert_not_called()
        self.assertFalse((self.root / 'htdocs').exists())

    def test_private_add_rechecks_after_interactive_prompt(self):
        def provision_during_prompt():
            self.create()
            return 'overwrite'
        with mock.patch.object(ftp, 'prompt_password', side_effect=provision_during_prompt), \
                mock.patch.object(ftp, 'ensure_home_dir') as home:
            with self.assertRaises(SystemExit):
                ftp.cmd_add('bound', 'newhome')
            home.assert_not_called()
        self.assertEqual(ftp.customer_account_records(self.customer, self.store)[0]['pass_hash'], '$6$original')

    def test_invalid_resource_and_site_associations_refused_before_ftp_db(self):
        foreign = self.store.reserve_resource(self.other, 'site')['id']
        cases = [(self.site, [self.site]), (self.resource, [foreign]),
                 (self.resource, [self.resource]), (self.resource, []),
                 (self.resource, [self.site, self.site]), (self.resource, ['f' * 32]),
                 (self.resource, [self.site] * 101)]
        for resource, sites in cases:
            with self.assertRaises(Exception):
                ftp.create_customer_account(self.store, resource, 'bound', 'pw', sites)
        self.assertFalse(pathlib.Path(ftp.DB_PATH).exists())

    def test_invalid_password_refused_before_database_or_hashing(self):
        for password in ['', None, 1, 'x' * 257, 'ä' * 128 + 'x', 'first\nsecond', 'bad\r', 'bad\0']:
            with self.assertRaises(ValueError):
                ftp.create_customer_account(self.store, self.resource, 'bound', password, [self.site])
        ftp.hash_pw_sha512_crypt.assert_not_called()
        self.assertFalse(pathlib.Path(ftp.DB_PATH).exists())
        ftp.validate_ftp_password('ä' * 128)

    def test_private_username_cannot_be_claimed(self):
        with ftp.db() as con:
            con.execute("INSERT INTO users VALUES('private','$6$old','',1,'all')")
        with self.assertRaises(ValueError):
            ftp.create_customer_account(self.store, self.resource, 'private', 'new', [self.site])
        self.assertEqual(ftp._user_records()[0]['pass_hash'], '$6$old')

    def test_legacy_migration_and_dangling_binding_excluded_fail_closed(self):
        pathlib.Path(ftp.DB_PATH).parent.mkdir()
        with sqlite3.connect(ftp.DB_PATH) as con:
            con.execute('CREATE TABLE users(username TEXT PRIMARY KEY,pass_hash TEXT NOT NULL,home_rel TEXT NOT NULL,enabled INTEGER NOT NULL)')
            con.execute("INSERT INTO users VALUES('legacy','$6$old','',1)")
        self.assertEqual(ftp._user_records()[0]['access_mode'], 'all')
        self.create()
        with ftp.db() as con:
            con.execute("UPDATE user_resource_bindings SET resource_id=? WHERE username='bound'", ('f' * 32,))
            con.execute("UPDATE users SET enabled=1 WHERE username='bound'")
        self.assertEqual([u['username'] for u in ftp._user_records(True)], ['legacy'])
        with self.assertRaises(Exception):
            ftp.customer_account_records(self.other, self.store)

    def test_query_validates_all_bound_site_owners(self):
        self.create()
        foreign = self.store.reserve_resource(self.other, 'site')['id']
        with ftp.db() as con:
            con.execute('UPDATE user_sites SET site_resource_id=?', (foreign,))
        with self.assertRaises(ValueError):
            ftp.customer_account_records(self.other, self.store)

    def test_shared_renderer_deterministic_and_rejects_injection(self):
        records = [{'username': 'z', 'pass_hash': '$6$z'}, {'username': 'a', 'pass_hash': '$6$a'}]
        roots = {'z': '/srv/customer/z', 'a': '/var/www'}
        expected = {'users.txt': 'a\n$6$a\nz\n$6$z\n', 'users.d': {'a': 'local_root=/var/www\n', 'z': 'local_root=/srv/customer/z\n'}}
        self.assertEqual(ftp.render_auth(records, roots), expected)
        self.assertEqual(ftp.render_auth(records[::-1], roots), expected)
        for root in ['/var/www\nwrite_enable=YES', '/a/../b', '/a//b', 'relative', '/a\x00b', '/a\\b']:
            with self.assertRaises(ValueError):
                ftp.render_auth(records, {**roots, 'a': root})
        for ph in ['$6$bad\nhash', '$5$bad', '$6$bad\x00']:
            with self.assertRaises(ValueError):
                ftp.render_auth([{'username': 'a', 'pass_hash': ph}], roots)


if __name__ == '__main__':
    unittest.main()

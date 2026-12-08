#!/usr/bin/env python3
"""Publish derived FTP /etc state; credentials and runtime setup remain external owners.

Run as root in the pinned FTP image with no network and an exclusive state volume.
The caller validates the engine, volume identity, image and absence of active refs.
"""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys

LIMIT = 1024 * 1024
MARKER = '.meowhome-ftp-intent.json'
INTENT_STAGING = '.meowhome-ftp-intent-staging'
MANIFEST = '.meowhome-ftp-state.json'
STAGING = '.meowhome-ftp-staging'
AUTH_MANIFEST = '.meowhome-auth.json'
AUTH_STAGE = '.meowhome-auth-staging'
AUTH_INTENT = '.meowhome-auth-intent.json'
AUTH_INTENT_TMP = '.meowhome-auth-intent-staging'


class StateError(ValueError):
    """A protected, derived state invariant was not satisfied."""


def _fail():
    raise StateError('FTP runtime state validation failed')


def _json(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def _hash(data):
    return hashlib.sha256(data).hexdigest()


def _decode(data):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                _fail()
            result[key] = value
        return result
    return json.loads(data, object_pairs_hook=unique)


def _metadata(path, mode, *, directory=False):
    info = path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    if (not kind(info.st_mode) or info.st_uid != 0 or info.st_gid != 0 or
            stat.S_IMODE(info.st_mode) != mode or (not directory and info.st_nlink != 1)):
        _fail()


def _read(path):
    _metadata(path, 0o600)
    with path.open('rb') as stream:
        data = stream.read(LIMIT + 1)
    if len(data) > LIMIT:
        _fail()
    return data


def _write(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def _auth(auth):
    # Validate the exact shared renderer shape by round-tripping through its owner.
    if __package__:
        from .meowftp import render_auth
    else:
        from meowftp import render_auth
    if not isinstance(auth, dict) or set(auth) != {'users.txt', 'users.d'}:
        _fail()
    text, configs = auth['users.txt'], auth['users.d']
    if not isinstance(text, str) or not isinstance(configs, dict) or len(configs) > 1000:
        _fail()
    if len(_json(auth)) > LIMIT:
        _fail()
    lines = text.splitlines()
    if len(lines) != 2 * len(configs):
        _fail()
    records, roots = [], {}
    for name, password in zip(lines[::2], lines[1::2]):
        config = configs.get(name)
        if not isinstance(config, str) or not config.startswith('local_root=') or not config.endswith('\n'):
            _fail()
        records.append({'username': name, 'pass_hash': password})
        roots[name] = config[len('local_root='):-1]
    try:
        if render_auth(records, roots) != auth:
            _fail()
    except (ValueError, KeyError, SystemExit):
        _fail()
    return auth


def _sync_tree(root):
    for base, dirs, files in os.walk(root, followlinks=False):
        for name in files:
            path = Path(base) / name
            if not path.is_symlink():
                with path.open('rb') as stream:
                    os.fsync(stream.fileno())
        fd = os.open(base, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _identity(image_id, uid, gid):
    if (os.name != 'posix' or os.geteuid() != 0 or
            not isinstance(image_id, str) or not re.fullmatch(r'sha256:[0-9a-f]{64}', image_id) or
            type(uid) is not int or type(gid) is not int or not 10000 <= uid <= 60000 or gid != uid):
        _fail()
    return {'version': 1, 'image_id': image_id, 'uid': uid, 'gid': gid}


@contextmanager
def _locked(state_root, *, writable):
    import fcntl

    _metadata(Path(state_root), 0o700, directory=True)
    fd = os.open(state_root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (0, 0, 0o700):
            _fail()
        fcntl.flock(fd, fcntl.LOCK_EX if writable else fcntl.LOCK_SH)
        yield fd, Path('/proc/self/fd') / str(fd)
    finally:
        os.close(fd)


def _is_hash(value):
    return isinstance(value, str) and re.fullmatch(r'[0-9a-f]{64}', value) is not None


def _canonical(path):
    raw = _read(path)
    value = _decode(raw)
    if not isinstance(value, dict) or _json(value) != raw:
        _fail()
    return value, _hash(raw)


def _digest_db(path):
    _metadata(path, 0o600)
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def _entries(cfg, *, partial=False, building=False):
    mode = stat.S_IMODE(cfg.lstat().st_mode) if building else 0o755
    if mode not in {0o700, 0o755}:
        _fail()
    _metadata(cfg, mode, directory=True)
    names = {path.name for path in cfg.iterdir()}
    required = {'users.txt', 'users.db', 'users.d'}
    if names - (required | {AUTH_MANIFEST, 'vsftpd.conf'}) or (not partial and required - names):
        _fail()
    files = {name: cfg / name for name in names - {'users.d'}}
    if 'users.d' in names:
        directory = cfg / 'users.d'
        mode = stat.S_IMODE(directory.lstat().st_mode) if building else 0o755
        if mode not in {0o700, 0o755}:
            _fail()
        _metadata(directory, mode, directory=True)
        files.update({f'users.d/{path.name}': path for path in directory.iterdir()})
    return files


def _file_hashes(files):
    return {name: _digest_db(path) if name == 'users.db' else _hash(_read(path))
            for name, path in files.items()}


def _hash_map(value):
    if (not isinstance(value, dict) or not {'users.txt', 'users.db'} <= value.keys() or
            any(not _is_hash(digest) or
                (name not in {'users.txt', 'users.db', 'vsftpd.conf', AUTH_MANIFEST} and
                 not re.fullmatch(r'users\.d/[A-Za-z0-9_-]{1,32}', name))
                for name, digest in value.items())):
        _fail()


def _current(root, marker, identity, *, mode=0o755):
    _metadata(root, mode, directory=True)
    genesis, genesis_token = _canonical(root / MANIFEST)
    if (any(type(marker.get(name)) is not int for name in ('version', 'uid', 'gid')) or
            type(genesis.get('version')) is not int or
            any(type(genesis.get(name)) is not int for name in ('uid', 'gid')) or
            marker != {**identity, 'auth_sha256': marker.get('auth_sha256')} or
            not _is_hash(marker['auth_sha256']) or
            genesis != {**marker, 'db_sha256': genesis.get('db_sha256')} or
            not _is_hash(genesis['db_sha256'])):
        _fail()
    files = _entries(root / 'vsftpd')
    auth = _auth({'users.txt': _read(files['users.txt']).decode(),
                  'users.d': {name[8:]: _read(path).decode() for name, path in files.items()
                              if name.startswith('users.d/')}})
    auth_hash = _hash(_json(auth))
    hashes = _file_hashes(files)
    if AUTH_MANIFEST in files:
        manifest, token = _canonical(files[AUTH_MANIFEST])
        expected_files = {name: digest for name, digest in hashes.items()
                          if name not in {AUTH_MANIFEST, 'vsftpd.conf'}}
        if (manifest != {'version': 1, 'previous_generation_sha256': manifest.get('previous_generation_sha256'),
                         'auth_sha256': auth_hash, 'files': expected_files,
                         'previous_files': manifest.get('previous_files')} or
                type(manifest['version']) is not int or not _is_hash(manifest['previous_generation_sha256'])):
            _fail()
        previous = manifest['previous_files']
        _hash_map(previous)
        if manifest['previous_generation_sha256'] != previous.get(AUTH_MANIFEST, genesis_token):
            _fail()
        if AUTH_MANIFEST not in previous and previous['users.db'] != genesis['db_sha256']:
            _fail()
    else:
        if auth_hash != marker['auth_sha256'] or hashes['users.db'] != genesis['db_sha256']:
            _fail()
        manifest, token = genesis, genesis_token
    return manifest, token, hashes


def _existing(anchor):
    if set(os.listdir(anchor)) != {MARKER, 'root'}:
        _fail()
    marker, _ = _canonical(anchor / MARKER)
    return anchor / 'root', marker


def _result(identity, manifest, token):
    return {'ready': True, 'image_id': identity['image_id'], 'uid': identity['uid'],
            'gid': identity['gid'], 'auth_sha256': manifest['auth_sha256'], 'generation_sha256': token}


def _pending(root):
    return {path.name for path in root.iterdir()
            if path.name in {AUTH_INTENT, AUTH_STAGE} or path.name.startswith(AUTH_INTENT_TMP)}


def inspect_state(state_root, image_id, uid, gid):
    """Inspect the published, complete authentication generation."""
    identity = _identity(image_id, uid, gid)
    with _locked(state_root, writable=False) as (_, anchor):
        root, marker = _existing(anchor)
        manifest, token, _ = _current(root, marker, identity)
        if _pending(root):
            _fail()
        return _result(identity, manifest, token)


def _exchange(fd, first, second):
    import ctypes

    operation = ctypes.CDLL('libc.so.6', use_errno=True).renameat2
    operation.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    operation.restype = ctypes.c_int
    if operation(fd, os.fsencode(first), fd, os.fsencode(second), 2) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


def _load_db(cfg, fd):
    # Set the private mode at creation, including if the loader is interrupted.
    subprocess.run(['/usr/bin/db5.3_load', '-T', '-t', 'hash', '-f',
                    str(cfg / 'users.txt'), str(cfg / 'users.db')],
                   check=True, timeout=30, pass_fds=(fd,), umask=0o077,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    _metadata(cfg / 'users.db', stat.S_IMODE((cfg / 'users.db').lstat().st_mode))
    os.chmod(cfg / 'users.db', 0o600)


def _next_manifest(intent, hashes, old_hashes):
    return {'version': 1, 'previous_generation_sha256': intent['expected_generation_sha256'],
            'auth_sha256': intent['auth_sha256'], 'files': hashes, 'previous_files': old_hashes}


def _remove_stage(stage, files):
    for path in files.values():
        path.unlink()
    users = stage / 'users.d'
    if users.exists():
        users.rmdir()
    stage.rmdir()


def _stage_candidate(stage, desired, intent, old_hashes, fd):
    if stage.exists() or stage.is_symlink():
        files = _entries(stage, partial=True, building=True)
        if set(files) - (desired.keys() | {'users.db', AUTH_MANIFEST}):
            _fail()
        for name in files.keys() & desired.keys():
            if not desired[name].startswith(_read(files[name])):
                _fail()
        if 'users.db' in files:
            _metadata(files['users.db'], 0o600)
            if (not desired.keys() <= files.keys() or not (stage / 'users.d').is_dir() or
                    any(_read(files[name]) != data for name, data in desired.items())):
                _fail()
        if AUTH_MANIFEST in files:
            if files.keys() != desired.keys() | {'users.db', AUTH_MANIFEST}:
                _fail()
            if any(_read(files[name]) != data for name, data in desired.items()):
                _fail()
            hashes = _file_hashes({name: path for name, path in files.items()
                                   if name not in {AUTH_MANIFEST, 'vsftpd.conf'}})
            expected = _json(_next_manifest(intent, hashes, old_hashes))
            manifest = _read(files[AUTH_MANIFEST])
            if manifest == expected:
                _entries(stage)
                return
            if not expected.startswith(manifest):
                _fail()
            files.pop(AUTH_MANIFEST).unlink()
        if 'users.db' in files:
            files.pop('users.db').unlink()
            # A retry may accept a partial opaque DB only beside complete inputs.
            stage_fd = os.open(stage, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(stage_fd)
            finally:
                os.close(stage_fd)
        _remove_stage(stage, files)
    stage.mkdir(mode=0o700)
    stage.chmod(0o755)
    (stage / 'users.d').mkdir(mode=0o700)
    (stage / 'users.d').chmod(0o755)
    for name, data in desired.items():
        _write(stage / name, data)
    _load_db(stage, fd)
    hashes = {name: _hash(data) for name, data in desired.items() if name != 'vsftpd.conf'}
    hashes['users.db'] = _digest_db(stage / 'users.db')
    _write(stage / AUTH_MANIFEST, _json(_next_manifest(intent, hashes, old_hashes)))


def _complete_refresh(root, root_fd, pending, manifest):
    stage = root / AUTH_STAGE
    if AUTH_STAGE in pending:
        files = _entries(stage, partial=True)
        old_hashes = manifest['previous_files']
        if _file_hashes(files) != {name: old_hashes.get(name) for name in files}:
            _fail()
        _remove_stage(stage, files)
        os.fsync(root_fd)
    if AUTH_INTENT in pending:
        (root / AUTH_INTENT).unlink()
        os.fsync(root_fd)


def refresh_state(state_root, image_id, uid, gid, auth, *, expected_generation_sha256):
    """Replace only the authentication directory under a generation precondition."""
    identity = _identity(image_id, uid, gid)
    if not _is_hash(expected_generation_sha256):
        _fail()
    auth = _auth(auth)
    auth_hash = _hash(_json(auth))
    with _locked(state_root, writable=True) as (fd, anchor):
        root, marker = _existing(anchor)
        manifest, token, hashes = _current(root, marker, identity)
        committed = (manifest['auth_sha256'] == auth_hash and
                     manifest.get('previous_generation_sha256') == expected_generation_sha256)
        if token != expected_generation_sha256 and not committed:
            _fail()
        pending = _pending(root)
        if manifest['auth_sha256'] == auth_hash and not pending:
            return _result(identity, manifest, token)
        if manifest['auth_sha256'] == auth_hash and not committed:
            _fail()
        intent = {'version': 1, 'expected_generation_sha256': expected_generation_sha256,
                  'auth_sha256': auth_hash, 'config_sha256': hashes.get('vsftpd.conf')}
        intent_bytes = _json(intent)
        temporary = root / f'{AUTH_INTENT_TMP}-{_hash(intent_bytes)}'
        if pending - {AUTH_INTENT, AUTH_STAGE, temporary.name}:
            _fail()
        root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            if AUTH_INTENT in pending:
                if temporary.name in pending or _read(root / AUTH_INTENT) != intent_bytes:
                    _fail()
            elif committed or AUTH_STAGE in pending:
                _fail()
            else:
                # The name binds the exact request even if the first write never happened.
                if temporary.name in pending:
                    prefix = _read(temporary)
                    if not intent_bytes.startswith(prefix):
                        _fail()
                    partial_fd = os.open(temporary, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW)
                    with os.fdopen(partial_fd, 'wb') as stream:
                        stream.write(intent_bytes[len(prefix):])
                        stream.flush()
                        os.fsync(stream.fileno())
                else:
                    _write(temporary, intent_bytes)
                os.rename(temporary, root / AUTH_INTENT)
                os.fsync(root_fd)
            if not committed:
                cfg = root / 'vsftpd'
                desired = {'users.txt': auth['users.txt'].encode(),
                           **{f'users.d/{name}': value.encode() for name, value in auth['users.d'].items()}}
                if 'vsftpd.conf' in hashes:
                    desired['vsftpd.conf'] = _read(cfg / 'vsftpd.conf')
                    if _hash(desired['vsftpd.conf']) != intent['config_sha256']:
                        _fail()
                _stage_candidate(root / AUTH_STAGE, desired, intent, hashes, fd)
                _sync_tree(root / AUTH_STAGE)
                os.fsync(root_fd)
                _exchange(root_fd, AUTH_STAGE, 'vsftpd')
                manifest, token, _ = _current(root, marker, identity)
            os.fsync(root_fd)
            _complete_refresh(root, root_fd, _pending(root), manifest)
            return _result(identity, manifest, token)
        finally:
            os.close(root_fd)


def initialize_state(state_root, image_id, uid, gid, auth, *, source_root=Path('/etc'), verify_only=False):
    """Initialize once, or validate an exact retry without rewriting defaults/auth."""
    identity = _identity(image_id, uid, gid)
    auth = _auth(auth)
    intent = {**identity, 'auth_sha256': _hash(_json(auth))}
    with _locked(state_root, writable=not verify_only) as (fd, anchor):
        names = set(os.listdir(fd))
        if names - {MARKER, INTENT_STAGING, STAGING, 'root'}:
            _fail()
        if INTENT_STAGING in names:
            # A torn first intent write has no authoritative meaning. Only this
            # fixed, protected candidate in otherwise empty storage is disposable.
            if names != {INTENT_STAGING}:
                _fail()
            _metadata(anchor / INTENT_STAGING, 0o600)
            if verify_only:
                _fail()
            (anchor / INTENT_STAGING).unlink()
            os.fsync(fd)
            names.clear()
        marker = anchor / MARKER
        if names:
            if MARKER not in names:
                _fail()
            saved, _ = _canonical(marker)
            if 'root' not in names and saved != intent:
                _fail()
        elif not verify_only:
            _write(anchor / INTENT_STAGING, _json(intent))
            os.rename(anchor / INTENT_STAGING, marker)
            os.fsync(fd)
        if 'root' in names:
            if STAGING in names:
                _fail()
            root = anchor / 'root'
            mode = stat.S_IMODE(root.lstat().st_mode)
            actual_mode = 0o700 if mode == 0o700 and not verify_only else 0o755
            current, _, _ = _current(root, saved, identity, mode=actual_mode)
            if _pending(root) or current['auth_sha256'] != intent['auth_sha256']:
                _fail()
            if actual_mode == 0o700:
                os.chmod(root, 0o755)
                os.fsync(fd)
        else:
            if verify_only:
                _fail()
            staging = anchor / STAGING
            if STAGING in names:
                # Only our fixed candidate under our exact protected identity marker.
                _metadata(staging, 0o700, directory=True)
                shutil.rmtree(staging)
            source = Path(source_root)
            if (any(part.is_symlink() for part in (source, *source.absolute().parents)) or
                    not source.is_dir() or (source / 'vsftpd').is_symlink()):
                _fail()
            staging.mkdir(mode=0o700)
            # copytree preserves modes and symlinks, never follows source symlinks.
            for child in source.iterdir():
                target = staging / child.name
                if child.is_symlink():
                    target.symlink_to(os.readlink(child))
                elif child.is_dir():
                    shutil.copytree(child, target, symlinks=True)
                elif child.is_file():
                    shutil.copy2(child, target)
                else:
                    _fail()
            cfg = staging / 'vsftpd'
            if not cfg.exists():
                cfg.mkdir(mode=0o755)
                cfg.chmod(0o755)
            if cfg.is_symlink() or not cfg.is_dir():
                _fail()
            for name in ('users.txt', 'users.db', 'users.d'):
                path = cfg / name
                if path.exists() or path.is_symlink():
                    # Pristine defaults must not already contain generated credentials.
                    _fail()
            (cfg / 'users.d').mkdir(mode=0o755)
            os.chmod(cfg / 'users.d', 0o755)
            _write(cfg / 'users.txt', auth['users.txt'].encode())
            for name, text in auth['users.d'].items():
                _write(cfg / 'users.d' / name, text.encode())
            _load_db(cfg, fd)
            digest = _digest_db(cfg / 'users.db')
            _write(staging / MANIFEST, _json({**intent, 'db_sha256': digest}))
            _current(staging, intent, identity, mode=0o700)
            _sync_tree(staging)
            # Keep candidate private until the rename; root permissions are finalized
            # only after publication, allowing a bounded interrupted-copy retry.
            os.rename(staging, anchor / 'root')
            os.chmod(anchor / 'root', 0o755)
            os.fsync(fd)
        return {'ready': True, 'image_id': image_id, 'uid': uid, 'gid': gid}


def main():
    try:
        raw = sys.stdin.buffer.read(LIMIT + 1)
        if len(raw) > LIMIT:
            _fail()
        request = _decode(raw)
        if not isinstance(request, dict):
            _fail()
        legacy = 'operation' not in request
        operation = request.pop('operation', None)
        identity = {'image_id', 'uid', 'gid'}
        if operation == 'inspect' and request.keys() == identity:
            result = inspect_state(Path('/state'), **request)
        elif operation == 'refresh' and request.keys() == identity | {'auth', 'expected_generation_sha256'}:
            result = refresh_state(Path('/state'), **request)
        elif (legacy and request.keys() == identity | {'auth', 'verify_only'}
              and type(request['verify_only']) is bool):
            result = initialize_state(Path('/state'), **request)
        else:
            _fail()
        print(json.dumps(result))
        return 0
    except Exception:
        print('FTP runtime state request refused', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())

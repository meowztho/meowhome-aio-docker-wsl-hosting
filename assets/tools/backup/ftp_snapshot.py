"""Copy a private FTP database using SQLite's transaction and locking rules."""
import fcntl
import os
from contextlib import closing, contextmanager
from pathlib import Path
import signal
import sqlite3
import stat
import sys
import tempfile
import time


def database_file(path):
    if path.parent.is_symlink():
        raise ValueError("FTP database directory must be a real directory")
    metadata = None
    for suffix in ("", "-journal", "-wal", "-shm"):
        try:
            info = Path(str(path) + suffix).lstat()
        except FileNotFoundError:
            continue
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError("FTP database and journals must be regular files with one link")
        if not suffix:
            metadata = info
        elif metadata is None:
            raise ValueError("Found an FTP database journal without its database")
    return metadata


@contextmanager
def offline_database(path, expected):
    """A Linux write lease excludes other open handles while replacing the main file."""
    fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK)
    previous = signal.signal(signal.SIGIO, signal.SIG_IGN)
    try:
        try:
            fcntl.fcntl(fd, fcntl.F_SETLEASE, fcntl.F_WRLCK)
        except OSError:
            raise ValueError("FTP database must be closed for offline replacement") from None
        if (not os.path.samestat(os.fstat(fd), expected) or not os.path.samestat(path.lstat(), expected)
                or any(os.path.lexists(str(path) + s) for s in ("-wal", "-shm", "-journal"))
                or fcntl.fcntl(fd, fcntl.F_GETLEASE) != fcntl.F_WRLCK):
            raise ValueError("Cannot isolate FTP database for offline replacement")
        yield
    finally:
        os.close(fd)
        signal.signal(signal.SIGIO, previous)


def needs_offline_restore(source, target):
    try:
        with closing(sqlite3.connect(target.as_uri() + "?mode=rw", uri=True, timeout=3)) as con:
            con.execute("PRAGMA trusted_schema=OFF")
            # In WAL mode readers may stay connected. In rollback mode even a
            # reader can block the backup API's commit, so test its exclusive lock.
            con.execute("BEGIN EXCLUSIVE")
            if con.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
                return True
            if con.execute("PRAGMA journal_mode").fetchone() == ("wal",):
                with closing(sqlite3.connect(source.as_uri() + "?mode=ro", uri=True)) as archive:
                    return con.execute("PRAGMA page_size").fetchone() != archive.execute("PRAGMA page_size").fetchone()
            return False
    except sqlite3.DatabaseError as exc:
        # Python 3.10 (Ubuntu 22.04) does not expose sqlite_errorcode.
        code = getattr(exc, "sqlite_errorcode", None)
        if ((code is not None and (code & 0xff) in (11, 26))  # SQLITE_CORRUPT, SQLITE_NOTADB
                or (code is None and str(exc) in ("database disk image is malformed", "file is not a database"))):
            return True
        raise


def copy_database(source, target, operation):
    source_info = database_file(source)
    if source_info is None:
        if operation == "backup":
            return
        raise ValueError("FTP database is missing")
    existing = database_file(target)
    if existing and os.path.samestat(source_info, existing):
        raise ValueError("Select different FTP database files")
    offline = existing is not None and operation in ("preflight", "restore") and needs_offline_restore(source, target)
    if operation == "preflight":
        if offline:
            with offline_database(target, existing):
                pass
        return
    mode = "rw" if operation == "normalize" else "ro"
    temporary = None
    try:
        if existing is None or offline:
            fd, name = tempfile.mkstemp(prefix=".ftp-snapshot-", dir=target.parent)
            temporary = Path(name)
            try:
                os.fchmod(fd, 0o600)
            finally:
                os.close(fd)
        else:
            os.chmod(target, 0o600)
        destination = temporary or target
        with closing(sqlite3.connect(source.as_uri() + "?mode=" + mode, uri=True)) as reader, \
             closing(sqlite3.connect(destination.as_uri() + "?mode=rw", uri=True)) as writer:
            reader.execute("PRAGMA trusted_schema=OFF")
            reader.execute("BEGIN")
            if not reader.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='users'").fetchone():
                raise ValueError("FTP database is missing its users table")
            if reader.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
                raise ValueError("FTP database integrity check failed")
            waiting_since = None

            def check_busy(status, remaining, total):
                nonlocal waiting_since
                if status in (5, 6):  # SQLITE_BUSY, SQLITE_LOCKED
                    if waiting_since is None:
                        waiting_since = time.monotonic()
                    elif time.monotonic() - waiting_since >= 30:
                        raise ValueError("FTP database remained busy for 30 seconds")
                else:
                    waiting_since = None

            reader.backup(writer, pages=256, progress=check_busy)
            if temporary and writer.execute("PRAGMA journal_mode=DELETE").fetchone() != ("delete",):
                raise ValueError("Cannot finalize a standalone FTP database")
        if temporary:
            if os.geteuid() == 0:
                os.chown(temporary, source_info.st_uid, source_info.st_gid)
            if offline:
                with offline_database(target, existing):
                    os.replace(temporary, target)
            else:
                os.link(temporary, target)
        elif os.geteuid() == 0:
            # An existing WAL reader may keep these SQLite-managed files alive.
            for suffix in ("", "-wal", "-shm", "-journal"):
                path = Path(str(target) + suffix)
                try:
                    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                except FileNotFoundError:
                    continue
                try:
                    info = os.fstat(fd)
                    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                        raise ValueError("Unsafe FTP database file after restore")
                    os.fchmod(fd, 0o600)
                    os.fchown(fd, source_info.st_uid, source_info.st_gid)
                finally:
                    os.close(fd)
    finally:
        if temporary:
            temporary.unlink(missing_ok=True)


if __name__ == "__main__":
    if len(sys.argv) != 4 or sys.argv[1] not in ("backup", "normalize", "preflight", "restore"):
        raise SystemExit("Usage: ftp_snapshot.py backup|normalize|preflight|restore SOURCE DESTINATION")
    try:
        copy_database(Path(sys.argv[2]).absolute(), Path(sys.argv[3]).absolute(), sys.argv[1])
    except (ValueError, OSError, sqlite3.Error) as error:
        raise SystemExit(f"FTP database copy failed: {error}") from None

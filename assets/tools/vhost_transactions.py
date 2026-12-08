"""Serialized private VHost changes and activation, shared by control and CLI.

The operator owns the project tree. Cooperating MeowHome operations use the
same lock; direct root/manual edits are outside that concurrency contract.
"""
from __future__ import annotations

import hashlib
import os
import pathlib
import re
import secrets
import sqlite3
import stat
import tempfile
import time
from contextlib import contextmanager
from typing import Callable

if __package__:
    from .runtime_engine import read_env
    from .vhost_names import VhostPolicyError, assert_no_conflicts, inspect_inventory, primary_names, validate_change
else:
    from runtime_engine import read_env
    from vhost_names import VhostPolicyError, assert_no_conflicts, inspect_inventory, primary_names, validate_change


def operator_ids(project: pathlib.Path) -> tuple[int, int]:
    try:
        values = read_env(pathlib.Path(project) / ".env", strict_keys=("PUID", "PGID"), allow_repeated=True)
        uid = int(values.get("PUID", os.geteuid()))
        gid = int(values.get("PGID", os.getegid()))
        if min(uid, gid) < 0 or max(uid, gid) >= 2 ** 32 - 1:
            raise ValueError()
        return uid, gid
    except ValueError:
        raise VhostPolicyError("Invalid operator identity", 400) from None


def _no_symlink(path: pathlib.Path) -> None:
    if any(p.is_symlink() for p in (path, *path.parents)):
        raise VhostPolicyError("Symlink paths cannot be used for VHost operations")


def _metadata(fd: int, uid: int, gid: int, mode: int) -> None:
    current = os.fstat(fd)
    if (current.st_uid, current.st_gid) != (uid, gid):
        os.fchown(fd, uid, gid)
    os.fchmod(fd, mode)


@contextmanager
def vhost_guard(project: pathlib.Path, *, timeout: float = 5):
    if os.name != "posix":
        raise VhostPolicyError("VHost operations require POSIX filesystem locking")
    import fcntl
    project = pathlib.Path(project).absolute()
    state = project / "state"
    _no_symlink(state)
    uid, gid = operator_ids(project)
    if not state.exists():
        state.mkdir(mode=0o700)
        if os.geteuid() == 0:
            os.chown(state, uid, gid)
    if not state.is_dir() or state.stat().st_mode & 0o022:
        raise VhostPolicyError("VHost state directory must not be group/world writable")
    fd = os.open(state / "vhost-policy.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_mode & 0o077:
            raise VhostPolicyError("Unsafe VHost lock file")
        if (st.st_uid, st.st_gid) != (uid, gid):
            if os.geteuid() != 0:
                raise VhostPolicyError("VHost lock belongs to another identity")
            os.fchown(fd, uid, gid)
        deadline = time.monotonic() + timeout
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise VhostPolicyError("Another VHost operation is still running") from None
                time.sleep(0.02)
        yield
    finally:
        os.close(fd)


def combined_inventory(project: pathlib.Path, *, vhost_dir=None, replacement=None) -> dict[str, tuple[str, ...]]:
    """One projection over private files and declared customer reservations."""
    if __package__:
        from .hosting import domain_inventory_for_project, HostingError
    else:
        from hosting import domain_inventory_for_project, HostingError
    inventory = inspect_inventory(pathlib.Path(project), vhost_dir=vhost_dir, replacement=replacement)
    try:
        inventory.update(domain_inventory_for_project(project))
    except (HostingError, OSError, sqlite3.Error, UnicodeError) as exc:
        raise VhostPolicyError("Customer domain registry unavailable; check configuration and explicit migration") from exc
    return inventory


def validate_activation(project: pathlib.Path) -> None:
    """Re-read both canonical sources before controlled activation."""
    assert_no_conflicts(combined_inventory(project))


def _read_file(path: pathlib.Path) -> bytes | None:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size > 131072:
            raise VhostPolicyError("VHost must be a regular, unlinked file of at most 128 KiB")
        with os.fdopen(fd, "rb", closefd=False) as source:
            return source.read(131073)
    finally:
        os.close(fd)


def _publish(path: pathlib.Path, data: bytes, uid: int, gid: int, mode: int, *, create: bool = False) -> None:
    fd, name = tempfile.mkstemp(prefix=".meowhome-vhost-", dir=path.parent)
    temporary = pathlib.Path(name)
    try:
        with os.fdopen(fd, "wb") as target:
            target.write(data)
            target.flush()
            _metadata(target.fileno(), uid, gid, mode)
        if create:
            os.link(temporary, path, follow_symlinks=False)
        else:
            os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def validate_dependencies(project: pathlib.Path, content: str) -> None:
    for match in re.finditer(r"(?mi)^\s*SSLCACertificateFile\s+[\"']?([^\"'\s]+)", content):
        apache_path = match.group(1)
        path = None
        if apache_path.startswith("/etc/apache2/snippets/"):
            path = project / "apache/snippets" / apache_path.rsplit("/", 1)[-1]
        elif apache_path.startswith("/etc/letsencrypt/"):
            path = project / "letsencrypt" / apache_path[len("/etc/letsencrypt/"):]
        if path is not None and (not path.is_file() or path.stat().st_size == 0):
            raise VhostPolicyError("Managed Apache dependency is missing or empty", 400)


def apply_vhost(project: pathlib.Path, filename: str, revision: str, proposed: str | None,
                *, reload: Callable[[], dict], uid: int | None = None, gid: int | None = None) -> dict:
    if os.name != "posix":
        raise VhostPolicyError("VHost operations require POSIX filesystem locking")
    project = pathlib.Path(project).absolute()
    if (not isinstance(filename, str) or len(filename) > 200
            or not re.fullmatch(r"[A-Za-z0-9_.-]+\.conf", filename)):
        raise VhostPolicyError("Invalid VHost filename", 400)
    if not isinstance(revision, str) or (revision != "new" and not re.fullmatch(r"[0-9a-f]{64}", revision)):
        raise VhostPolicyError("Invalid VHost revision", 400)
    if proposed is not None and (not isinstance(proposed, str) or "\x00" in proposed or len(proposed.encode("utf-8")) > 131072):
        raise VhostPolicyError("Invalid VHost content", 400)
    if uid is None or gid is None:
        uid, gid = operator_ids(project)
    with vhost_guard(project):
        directory = project / "apache/vhosts"
        _no_symlink(directory)
        if not directory.is_dir():
            raise VhostPolicyError("VHost directory is unavailable")
        path = directory / filename
        _no_symlink(path)
        before = _read_file(path)
        actual = hashlib.sha256(before).hexdigest() if before is not None else "new"
        if actual != revision:
            raise VhostPolicyError("VHost changed; reload before saving")
        if before is None and proposed is None:
            raise VhostPolicyError("VHost not found", 404)
        try:
            original = before.decode("utf-8") if before is not None else None
        except UnicodeError:
            raise VhostPolicyError("VHost is not valid UTF-8", 400) from None
        if proposed is None:
            if not primary_names(original):
                raise VhostPolicyError("Helper configurations cannot be deleted through the VHost API")
        else:
            validate_change(original, proposed)
            validate_dependencies(project, proposed)
        assert_no_conflicts(combined_inventory(project, replacement=(filename, proposed)))
        if before is not None and proposed is not None and before == proposed.encode("utf-8"):
            return {"ok": True, "changed": False}
        old_stat = path.stat() if before is not None else None
        if before is not None:
            backup = path.with_name(path.name + ".bak." + time.strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(6))
            _publish(backup, before, uid, gid, 0o600, create=True)

        def rollback() -> bool:
            try:
                expected = proposed.encode("utf-8") if proposed is not None else None
                if _read_file(path) != expected:
                    return False  # Do not overwrite an intervening manual edit.
                if before is None:
                    path.unlink(missing_ok=True)
                else:
                    _publish(path, before, old_stat.st_uid, old_stat.st_gid, stat.S_IMODE(old_stat.st_mode))
                validate_activation(project)
                return bool(reload().get("ok"))
            except Exception:
                return False

        changed = False
        try:
            if proposed is None:
                path.unlink()
            else:
                _publish(path, proposed.encode("utf-8"), uid, gid, 0o664, create=before is None)
            changed = True
            validate_activation(project)
            result = reload()
        except Exception:
            if not changed:
                raise VhostPolicyError("VHost could not be changed", 500) from None
            restored = rollback()
            raise VhostPolicyError("VHost operation failed; rollback " + ("succeeded" if restored else "failed"), 500) from None
        if not result.get("ok"):
            restored = rollback()
            raise VhostPolicyError("Apache rejected the change; rollback " + ("succeeded" if restored else "failed"), 400 if restored else 500)
        return {"ok": True, "changed": True}

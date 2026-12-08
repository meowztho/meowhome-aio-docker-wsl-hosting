"""Protected derived runtime bundle publication; no lifecycle or registry writes."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys


_WEB_FILES = {"httpd.conf", "fpm.conf"}
_FTP_FILES = {"ftp-hosts", "ftp-hostname", "ftp-resolv.conf", "ftp-vsftpd.pem"}
_SHA256 = r"[0-9a-f]{64}"


def _json(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def _identity(customer_id, uid, gid):
    if (not isinstance(customer_id, str) or not re.fullmatch(r"[0-9a-f]{32}", customer_id)
            or type(uid) is not int or type(gid) is not int
            or not 10000 <= uid <= 60000 or gid != uid):
        raise ValueError("Invalid runtime identity")


def _validate_ftp_state(state):
    patterns = {"image_id": "sha256:" + _SHA256,
                "auth_sha256": _SHA256, "generation_sha256": _SHA256}
    if (not isinstance(state, dict) or state.keys() != patterns.keys()
            or any(not isinstance(state[name], str) or not re.fullmatch(pattern, state[name])
                   for name, pattern in patterns.items())):
        raise ValueError("Invalid runtime FTP state metadata")


def _expected(customer_id, uid, gid, bundle):
    _identity(customer_id, uid, gid)
    if not isinstance(bundle, dict):
        raise ValueError("Invalid runtime bundle")
    has_ftp = "ftp_state" in bundle
    metadata = {}
    file_names = _WEB_FILES
    bundle_keys = {"files", "compose"}
    if has_ftp:
        _validate_ftp_state(bundle["ftp_state"])
        metadata["ftp_state"] = bundle["ftp_state"]
        file_names = _WEB_FILES | _FTP_FILES
        bundle_keys.add("ftp_state")
    if (set(bundle) != bundle_keys
            or not isinstance(bundle["files"], dict)
            or set(bundle["files"]) != file_names
            or any(not isinstance(v, str) for v in bundle["files"].values())):
        raise ValueError("Invalid runtime bundle")
    compose = bundle["compose"]
    prefix = "c" + customer_id
    web_services = {prefix + "_" + r for r in ("web", "php", "db")}
    ftp_service = prefix + "_ftp"
    services = web_services | {ftp_service} if has_ftp else web_services
    networks = {prefix + "_webnet"}
    if has_ftp:
        networks.add(prefix + "_ftpnet")
    if (not isinstance(compose, dict) or set(compose) != {"services", "volumes", "networks"}
            or not isinstance(compose["services"], dict)
            or set(compose["services"]) != services
            or any(not isinstance(compose["services"][name], dict)
                   or compose["services"][name].get("user") != f"{uid}:{gid}" for name in web_services)
            or not isinstance(compose["volumes"], dict) or set(compose["volumes"]) != {prefix + "_data"}
            or not isinstance(compose["networks"], dict) or set(compose["networks"]) != networks):
        raise ValueError("Invalid runtime compose schema")
    if has_ftp:
        ftp = compose["services"][ftp_service]
        if (not isinstance(ftp, dict) or ftp.get("user") != "0:0"
                or ftp.get("image") != bundle["ftp_state"]["image_id"]
                or not isinstance(ftp.get("environment"), dict)
                or ftp["environment"].get("PUID") != str(uid) or ftp["environment"].get("PGID") != str(gid)):
            raise ValueError("Invalid runtime FTP service identity")
    files = {name: value.encode() for name, value in bundle["files"].items()}
    files["compose.json"] = _json(compose)
    files["manifest.json"] = _json({"version": 2 if has_ftp else 1, "customer_id": customer_id, "uid": uid,
        "gid": gid, "hashes": {name: hashlib.sha256(data).hexdigest() for name, data in files.items()}, **metadata})
    return files


def _check(fd, mode, uid=0, gid=0, directory=False):
    info = os.fstat(fd)
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    if (not kind(info.st_mode) or stat.S_IMODE(info.st_mode) != mode
            or info.st_uid != uid or info.st_gid != gid
            or (not directory and info.st_nlink != 1)):
        raise ValueError("Unsafe runtime entry metadata")


def _directory(parent, name, create=False):
    if create:
        try:
            os.mkdir(name, 0o700, dir_fd=parent)
            os.fsync(parent)
        except FileExistsError:
            pass
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    try:
        _check(fd, 0o700, directory=True)
    except BaseException:
        os.close(fd)
        raise
    return fd


def _read(parent, name, mode, uid=0, gid=0):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    try:
        _check(fd, mode, uid, gid)
        with os.fdopen(fd, "rb", closefd=False) as source:
            data = source.read(1024 * 1024 + 1)
        if len(data) > 1024 * 1024:
            raise ValueError("Runtime entry too large")
        return data
    finally:
        os.close(fd)


def _write(parent, name, data, mode, uid=0, gid=0):
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                 mode, dir_fd=parent)
    try:
        os.fchown(fd, uid, gid)
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb", closefd=False) as target:
            target.write(data)
            target.flush()
        os.fsync(fd)
    finally:
        os.close(fd)
    os.fsync(parent)


def _validate(directory, expected, uid, gid, complete):
    entries = set(os.listdir(directory))
    if entries - (set(expected) | {"secrets"}):
        raise ValueError("Unexpected runtime entry")
    if complete and entries != set(expected) | {"secrets"}:
        raise ValueError("Incomplete runtime bundle")
    for name in entries - {"secrets"}:
        mode = 0o644 if name.endswith(".conf") else 0o600
        if _read(directory, name, mode) != expected[name]:
            raise ValueError("Runtime bundle drift")
    if "secrets" in entries:
        secret_fd = _directory(directory, "secrets")
        try:
            names = set(os.listdir(secret_fd))
            if names - {"db-root", "db-app"} or (complete and names != {"db-root", "db-app"}):
                raise ValueError("Unexpected runtime secret entries")
            for name in names:
                if not re.fullmatch(b"[0-9a-f]{48}", _read(secret_fd, name, 0o400, uid, gid)):
                    raise ValueError("Invalid runtime secret")
        finally:
            os.close(secret_fd)
    # A completed staging manifest requires the complete bundle too.
    if not complete and "manifest.json" in entries:
        _validate(directory, expected, uid, gid, True)


def publish_runtime(project: Path, customer_id: str, uid: int, gid: int, bundle: dict,
                    *, require_existing: bool = False) -> Path:
    """Publish once, or validate an exact retry; retain interrupted staged secrets."""
    if type(require_existing) is not bool:
        raise ValueError("Invalid existing-runtime requirement")
    expected = _expected(customer_id, uid, gid, bundle)
    if sys.platform != "linux" or os.geteuid() != 0:
        raise PermissionError("Runtime publication requires Linux root")
    import fcntl
    project = Path(project).absolute()
    parent = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in project.parts[1:]:
            next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            os.close(parent)
            parent = next_fd
        root = _directory(parent, ".hosting-runtime", create=not require_existing)
    finally:
        os.close(parent)
    try:
        lock_flags = os.O_RDONLY if require_existing else os.O_CREAT | os.O_RDWR
        lock = os.open(".publish.lock", lock_flags | os.O_NOFOLLOW | os.O_NONBLOCK,
                       0o600, dir_fd=root)
        try:
            _check(lock, 0o600)
            if not require_existing:
                os.fsync(lock)
                os.fsync(root)
            fcntl.flock(lock, fcntl.LOCK_EX)
            stage = "." + customer_id + ".staging"
            if customer_id in os.listdir(root):
                final = _directory(root, customer_id)
                try:
                    _validate(final, expected, uid, gid, True)
                finally:
                    os.close(final)
                return project / ".hosting-runtime" / customer_id
            if require_existing:
                raise ValueError("Published runtime bundle required")
            staging = _directory(root, stage, create=True)
            try:
                _validate(staging, expected, uid, gid, False)
                for name, data in expected.items():
                    if name == "manifest.json":
                        continue
                    if name not in os.listdir(staging):
                        _write(staging, name, data, 0o644 if name.endswith(".conf") else 0o600)
                secret_fd = _directory(staging, "secrets", create=True)
                try:
                    for name in ("db-root", "db-app"):
                        if name not in os.listdir(secret_fd):
                            _write(secret_fd, name, secrets.token_hex(24).encode(), 0o400, uid, gid)
                    os.fsync(secret_fd)
                finally:
                    os.close(secret_fd)
                if "manifest.json" not in os.listdir(staging):
                    _write(staging, "manifest.json", expected["manifest.json"], 0o600)
                _validate(staging, expected, uid, gid, True)
                os.fsync(staging)
                if customer_id in os.listdir(root):
                    raise ValueError("Runtime destination appeared during publication")
                os.rename(stage, customer_id, src_dir_fd=root, dst_dir_fd=root)
                os.fsync(root)
            finally:
                os.close(staging)
        finally:
            os.close(lock)
    finally:
        os.close(root)
    return project / ".hosting-runtime" / customer_id

# Replacement shares the publisher lock and derived bundle formats.
def _manifest(data, customer_id, uid, gid):
    try:
        value = json.loads(data)
    except (ValueError, UnicodeError) as exc:
        raise ValueError("Invalid runtime manifest") from exc
    if not isinstance(value, dict) or type(value.get("version")) is not int or value["version"] not in {1, 2}:
        raise ValueError("Invalid runtime manifest")
    fields = {"version", "customer_id", "uid", "gid", "hashes"}
    file_names = _WEB_FILES | {"compose.json"}
    if value["version"] == 2:
        fields.add("ftp_state")
        file_names |= _FTP_FILES
        _validate_ftp_state(value.get("ftp_state"))
    if (set(value) != fields
            or value["customer_id"] != customer_id or type(value["uid"]) is not int
            or type(value["gid"]) is not int or value["uid"] != uid or value["gid"] != gid
            or not isinstance(value["hashes"], dict)
            or set(value["hashes"]) != file_names
            or any(not isinstance(h, str) or not re.fullmatch(_SHA256, h)
                   for h in value["hashes"].values()) or _json(value) != data):
        raise ValueError("Invalid runtime manifest")
    return value


def _snapshot(directory, customer_id, uid, gid):
    manifest = _read(directory, "manifest.json", 0o600)
    recorded = _manifest(manifest, customer_id, uid, gid)
    files = {name: _read(directory, name, 0o644 if name.endswith(".conf") else 0o600)
             for name in recorded["hashes"]}
    if any(hashlib.sha256(files[n]).hexdigest() != h for n, h in recorded["hashes"].items()):
        raise ValueError("Runtime bundle drift")
    try:
        bundle = {"files": {n: data.decode() for n, data in files.items() if n != "compose.json"},
                  "compose": json.loads(files["compose.json"])}
        if recorded["version"] == 2:
            bundle["ftp_state"] = recorded["ftp_state"]
        expected = _expected(customer_id, uid, gid, bundle)
    except (ValueError, UnicodeError) as exc:
        raise ValueError("Invalid recorded runtime bundle") from exc
    if expected["manifest.json"] != manifest:
        raise ValueError("Invalid recorded runtime encoding")
    _validate(directory, expected, uid, gid, True)
    secret_fd = _directory(directory, "secrets")
    try:
        secret_data = {n: _read(secret_fd, n, 0o400, uid, gid) for n in ("db-root", "db-app")}
    finally:
        os.close(secret_fd)
    return {"files": expected, "secrets": secret_data, "manifest": recorded,
            "manifest_sha256": hashlib.sha256(manifest).hexdigest(), "compose": bundle["compose"]}


from contextlib import contextmanager


@contextmanager
def _runtime_lock(project):
    if sys.platform != "linux" or os.geteuid() != 0:
        raise PermissionError("Runtime publication requires Linux root")
    import fcntl
    project = Path(project).absolute()
    parent = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in project.parts[1:]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            os.close(parent)
            parent = child
        root = _directory(parent, ".hosting-runtime")
    finally:
        os.close(parent)
    try:
        lock = os.open(".publish.lock", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=root)
        try:
            _check(lock, 0o600)
            fcntl.flock(lock, fcntl.LOCK_EX)
            yield root
        finally:
            os.close(lock)
    finally:
        os.close(root)


def read_runtime_snapshot(project, customer_id, uid, gid):
    """Internal validated snapshot, including SQL secrets; never serialize to CLI output."""
    _identity(customer_id, uid, gid)
    with _runtime_lock(project) as root:
        directory = _directory(root, customer_id)
        try:
            return _snapshot(directory, customer_id, uid, gid)
        finally:
            os.close(directory)


def read_manifest(project, customer_id, uid, gid):
    """Return validated public manifest metadata and its optimistic revision digest."""
    snapshot = read_runtime_snapshot(project, customer_id, uid, gid)
    return dict(snapshot["manifest"], manifest_sha256=snapshot["manifest_sha256"])


def _exchange(root, first, second):
    """Linux atomic directory exchange; unsupported systems fail closed."""
    import ctypes
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    operation = libc.renameat2
    operation.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    operation.restype = ctypes.c_int
    if operation(root, os.fsencode(first), root, os.fsencode(second), 2) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))
    os.fsync(root)


def _cleanup_replaced(root, stage, recorded, secrets_data, uid, gid, *, validate_only=False):
    """Validate all surviving entries before removing exact derived files; manifest last."""
    directory = _directory(root, stage)
    try:
        expected = recorded["hashes"]
        entries = set(os.listdir(directory))
        if entries - (set(expected) | {"manifest.json", "secrets"}):
            raise ValueError("Unexpected replaced runtime entry")
        if "manifest.json" in entries:
            if _read(directory, "manifest.json", 0o600) != _json(recorded):
                raise ValueError("Replaced runtime manifest drift")
        elif entries:
            raise ValueError("Incomplete replaced runtime cleanup")
        for name in entries & set(expected):
            data = _read(directory, name, 0o644 if name.endswith(".conf") else 0o600)
            if hashlib.sha256(data).hexdigest() != expected[name]:
                raise ValueError("Replaced runtime drift")
        if "secrets" in entries:
            secret_fd = _directory(directory, "secrets")
            try:
                names = set(os.listdir(secret_fd))
                if names - set(secrets_data):
                    raise ValueError("Unexpected replaced secret")
                for name in names:
                    if _read(secret_fd, name, 0o400, uid, gid) != secrets_data[name]:
                        raise ValueError("Replaced secret drift")
                if validate_only:
                    return
                for name in sorted(names):
                    os.unlink(name, dir_fd=secret_fd)
                    os.fsync(secret_fd)
            finally:
                os.close(secret_fd)
            os.rmdir("secrets", dir_fd=directory)
            os.fsync(directory)
        if validate_only:
            return
        for name in sorted(entries & set(expected)):
            os.unlink(name, dir_fd=directory)
            os.fsync(directory)
        if "manifest.json" in entries:
            os.unlink("manifest.json", dir_fd=directory)
            os.fsync(directory)
    finally:
        os.close(directory)
    os.rmdir(stage, dir_fd=root)
    os.fsync(root)


def _candidate(parent, name, data, mode, uid=0, gid=0):
    """Validate an unpublished exact prefix; only known incomplete copies are disposable."""
    candidate = "." + name + ".pending"
    if candidate not in os.listdir(parent):
        return None
    if name in os.listdir(parent):
        raise ValueError("Runtime candidate conflicts with completed entry")
    fd = os.open(candidate, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    try:
        info = os.fstat(fd)
        # O_EXCL may have completed before fchown/fchmod; either transient root
        # metadata or the intended private-directory metadata is recoverable.
        if ((info.st_uid, info.st_gid) not in {(0, 0), (uid, gid)}
                or stat.S_IMODE(info.st_mode) not in {mode, mode & ~0o077}):
            raise ValueError("Unsafe runtime candidate metadata")
        _check(fd, stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid)
        with os.fdopen(fd, "rb", closefd=False) as source:
            partial = source.read(len(data) + 1)
    finally:
        os.close(fd)
    if not data.startswith(partial):
        raise ValueError("Runtime candidate drift")
    return candidate


def _stage_write(parent, name, data, mode, uid=0, gid=0):
    candidate = _candidate(parent, name, data, mode, uid, gid)
    if candidate is not None:
        os.unlink(candidate, dir_fd=parent)
        os.fsync(parent)
    candidate = "." + name + ".pending"
    _write(parent, candidate, data, mode, uid, gid)
    os.rename(candidate, name, src_dir_fd=parent, dst_dir_fd=parent)
    os.fsync(parent)


def _validate_stage(directory, expected, secret_data, uid, gid):
    entries = set(os.listdir(directory))
    allowed = set(expected) | {"." + n + ".pending" for n in expected} | {"secrets"}
    if entries - allowed:
        raise ValueError("Unexpected runtime staging entry")
    for name, data in expected.items():
        mode = 0o644 if name.endswith(".conf") else 0o600
        _candidate(directory, name, data, mode)
        if name in entries and _read(directory, name, mode) != data:
            raise ValueError("Runtime staging drift")
    if "secrets" in entries:
        secret_fd = _directory(directory, "secrets")
        try:
            names = set(os.listdir(secret_fd))
            allowed_secrets = set(secret_data) | {"." + n + ".pending" for n in secret_data}
            if names - allowed_secrets:
                raise ValueError("Unexpected staged secret")
            for name, data in secret_data.items():
                _candidate(secret_fd, name, data, 0o400, uid, gid)
                if name in names and _read(secret_fd, name, 0o400, uid, gid) != data:
                    raise ValueError("Replacement secret drift")
        finally:
            os.close(secret_fd)
    if "manifest.json" in entries:
        _validate(directory, expected, uid, gid, True)


def _replacement_state(root, customer_id, uid, gid):
    active_fd = _directory(root, customer_id)
    try:
        active = _snapshot(active_fd, customer_id, uid, gid)
    finally:
        os.close(active_fd)
    journal_name = "." + customer_id + ".replace.json"
    journal = None
    if journal_name in os.listdir(root):
        raw = _read(root, journal_name, 0o600)
        try:
            journal = json.loads(raw)
            if (not isinstance(journal, dict) or set(journal) != {"version", "old", "new", "old_manifest"}
                    or journal["version"] != 1 or type(journal["version"]) is not int
                    or any(not isinstance(journal[k], str) or not re.fullmatch(r"[0-9a-f]{64}", journal[k])
                           for k in ("old", "new")) or _json(journal) != raw):
                raise ValueError("Invalid replacement journal")
            old_manifest = _manifest(_json(journal["old_manifest"]), customer_id, uid, gid)
            if hashlib.sha256(_json(old_manifest)).hexdigest() != journal["old"]:
                raise ValueError("Invalid replacement journal revision")
        except (ValueError, TypeError, KeyError) as exc:
            raise ValueError("Invalid replacement journal") from exc
        if active["manifest_sha256"] not in (journal["old"], journal["new"]):
            raise ValueError("Replacement journal conflicts with active runtime")
    return active, journal


def replacement_pending(project, customer_id, uid, gid) -> bool:
    """Report whether replacement artifacts require exact retry validation."""
    _identity(customer_id, uid, gid)
    with _runtime_lock(project) as root:
        active, journal = _replacement_state(root, customer_id, uid, gid)
        if journal is not None and active["manifest_sha256"] != journal["new"]:
            return True
        prefix = "." + customer_id
        entries = os.listdir(root)
        return prefix + ".replacement" in entries or prefix + ".replace.json.candidate" in entries


def _replacement_decision(root, customer_id, uid, gid, bundle, expected, expected_manifest_sha256):
    new_digest = hashlib.sha256(expected["manifest.json"]).hexdigest()
    stage = "." + customer_id + ".replacement"
    journal_name = "." + customer_id + ".replace.json"
    completed = False
    active, journal = _replacement_state(root, customer_id, uid, gid)
    if active["manifest"]["version"] == 2 and "ftp_state" not in bundle:
        raise ValueError("Runtime replacement cannot remove managed FTP")
    if journal is not None:
        if active["manifest_sha256"] == journal["new"]:
            if journal["old"] == expected_manifest_sha256 and journal["new"] == new_digest:
                completed = True
        elif journal["old"] != expected_manifest_sha256 or journal["new"] != new_digest:
            raise ValueError("Conflicting pending runtime replacement")
    if not completed and active["manifest_sha256"] != expected_manifest_sha256:
        raise ValueError("Runtime manifest revision conflict")
    # Storage identity belongs to Compose and cannot be rebound by replacement.
    if active["compose"]["volumes"] != bundle["compose"]["volumes"]:
        raise ValueError("Runtime storage identity cannot change")
    desired = {"version": 1, "old": expected_manifest_sha256, "new": new_digest,
               "old_manifest": active["manifest"]}
    candidate = journal_name + ".candidate"
    if candidate in os.listdir(root):
        raw = _read(root, candidate, 0o600)
        # A candidate only belongs to a first/new operation before its journal is published.
        # An authoritative matching pending/completed journal never has a candidate.
        if (journal == desired or completed or stage in os.listdir(root)
                or not _json(desired).startswith(raw)):
            raise ValueError("Unexpected replacement journal candidate")
    if stage in os.listdir(root):
        if journal is None:
            raise ValueError("Unowned replacement staging directory")
        if active["manifest_sha256"] == journal["old"]:
            staging = _directory(root, stage)
            try:
                _validate_stage(staging, expected, active["secrets"], uid, gid)
            finally:
                os.close(staging)
        else:
            _cleanup_replaced(root, stage, journal["old_manifest"], active["secrets"],
                              uid, gid, validate_only=True)
    return active, journal, desired, completed


def validate_replacement(project, customer_id, uid, gid, bundle, *, expected_manifest_sha256):
    """Read-only optimistic/identity validation before any physical preparation."""
    expected = _expected(customer_id, uid, gid, bundle)
    if (not isinstance(expected_manifest_sha256, str)
            or not re.fullmatch(r"[0-9a-f]{64}", expected_manifest_sha256)):
        raise ValueError("Invalid runtime replacement precondition")
    with _runtime_lock(project) as root:
        active, _, _, _ = _replacement_decision(root, customer_id, uid, gid, bundle,
                                                expected, expected_manifest_sha256)
        return dict(active["manifest"], manifest_sha256=active["manifest_sha256"])


def replace_runtime(project: Path, customer_id: str, uid: int, gid: int, bundle: dict,
                    *, expected_manifest_sha256: str, check_idle) -> Path:
    """Replace an inactive runtime bundle atomically, preserving SQL credentials exactly.

    check_idle is a trusted, mandatory no-argument callback; it must raise if the
    engine, container references or canonical definitions forbid replacement.
    """
    expected = _expected(customer_id, uid, gid, bundle)
    if (not isinstance(expected_manifest_sha256, str)
            or not re.fullmatch(r"[0-9a-f]{64}", expected_manifest_sha256) or not callable(check_idle)):
        raise ValueError("Invalid runtime replacement precondition")
    new_digest = hashlib.sha256(expected["manifest.json"]).hexdigest()
    final_path = Path(project).absolute() / ".hosting-runtime" / customer_id
    stage = "." + customer_id + ".replacement"
    journal_name = "." + customer_id + ".replace.json"
    with _runtime_lock(project) as root:
        active, journal, desired_journal, completed = _replacement_decision(
            root, customer_id, uid, gid, bundle, expected, expected_manifest_sha256)
        check_idle()
        if journal is not None and active["manifest_sha256"] == journal["new"]:
            if stage in os.listdir(root):
                _cleanup_replaced(root, stage, journal["old_manifest"], active["secrets"], uid, gid)
            if completed:
                return final_path
        if active["manifest_sha256"] == new_digest:
            return final_path
        desired_journal = {"version": 1, "old": expected_manifest_sha256, "new": new_digest,
                           "old_manifest": active["manifest"]}
        if journal != desired_journal:
            if stage in os.listdir(root):
                raise ValueError("Unowned replacement staging directory")
            candidate = journal_name + ".candidate"
            if candidate in os.listdir(root):
                os.unlink(candidate, dir_fd=root)
                os.fsync(root)
            _write(root, candidate, _json(desired_journal), 0o600)
            os.rename(candidate, journal_name, src_dir_fd=root, dst_dir_fd=root)
            os.fsync(root)
        staging = _directory(root, stage, create=True)
        try:
            _validate_stage(staging, expected, active["secrets"], uid, gid)
            for name, data in expected.items():
                if name != "manifest.json" and name not in os.listdir(staging):
                    _stage_write(staging, name, data, 0o644 if name.endswith(".conf") else 0o600)
            secret_fd = _directory(staging, "secrets", create=True)
            try:
                for name, data in active["secrets"].items():
                    if name not in os.listdir(secret_fd):
                        _stage_write(secret_fd, name, data, 0o400, uid, gid)
                os.fsync(secret_fd)
            finally:
                os.close(secret_fd)
            if "manifest.json" not in os.listdir(staging):
                _stage_write(staging, "manifest.json", expected["manifest.json"], 0o600)
            _validate(staging, expected, uid, gid, True)
            os.fsync(staging)
            check_idle()
            _exchange(root, customer_id, stage)
        finally:
            os.close(staging)
        active_fd = _directory(root, customer_id)
        try:
            current = _snapshot(active_fd, customer_id, uid, gid)
            if current["manifest_sha256"] != new_digest or current["secrets"] != active["secrets"]:
                raise ValueError("Replacement commit validation failed")
        finally:
            os.close(active_fd)
        _cleanup_replaced(root, stage, active["manifest"], active["secrets"], uid, gid)
    return final_path

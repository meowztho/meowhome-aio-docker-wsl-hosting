"""Customer ownership and session policy for the MeowHome core.

This library has no HTTP/login adapter. Management methods, including principal
creation, password-setup issuance and issue_session, are trusted operator/issuer
actions only. Credential entrypoints authenticate, complete_password_setup and
change_password must be wrapped by a future TLS/CSRF-protected adapter.
No private-resource import or backend provisioning is implemented here.
Resource ownership is immutable. Site hostname reservations have explicit
revisioned operator operations. Immutable customer storage specifications are
operator-prepared intents only; no backend provisioning is implied. Runtime
identities are immutable paired UID/GID reservations from trusted caller collision
observations, not host allocations or permission to activate services.
Managed lifecycle intents fence policy transitions around physical work carried
out and verified by trusted operators.

The store belongs on an operator-controlled POSIX filesystem, never in a
customer-writable tree. Only customer_operation is a customer authorization
boundary. Keep the protected operation inside its context: suspension waits for
that operation to finish. This does not make external side effects transactional.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import pathlib
import re
import secrets
import sqlite3
import stat
import tempfile
import time
import uuid
from contextlib import closing, contextmanager
from dataclasses import dataclass
from typing import Callable, Iterator

if __package__:
    from . import vhost_names
    from .runtime_engine import read_env
else:
    import vhost_names
    from runtime_engine import read_env

APPLICATION_ID = 0x4D484F53  # MHOS
SCHEMA_VERSION = 8
SCRYPT_N = 131072
SCRYPT_R = 8
SCRYPT_P = 1
LOGIN_WINDOW = 60
LOGIN_ACCOUNT_LIMIT = 5
RESOURCE_ACTIONS = {
    "site": frozenset({"site.read", "file.read", "file.write"}),
    "ftp": frozenset({"ftp.read", "ftp.password", "ftp.assign"}),
    "database": frozenset({"database.read"}),
    "backup": frozenset({"backup.read", "backup.download"}),
    "log": frozenset({"log.read"}),
}
ACCESS_DENIED = "Access denied"
_STORAGE_BUDGET_KEY = "MEOWHOME_CUSTOMER_STORAGE_BUDGET_MIB"
_RUNTIME_SLOTS_KEY = "MEOWHOME_CUSTOMER_RUNTIME_SLOTS"
_MIB = 1024**2
_MAX_SQLITE_INTEGER = 2**63 - 1
CAPACITY_LIMITS = {_STORAGE_BUDGET_KEY: _MAX_SQLITE_INTEGER // _MIB, _RUNTIME_SLOTS_KEY: _MAX_SQLITE_INTEGER}
_PRIVATE_PORT_DEFAULTS = {
    "HTTP_PORT": 80,
    "HTTPS_PORT": 443,
    "PHPMYADMIN_PORT": 8080,
    "MEOWHOME_UI_PORT": 9090,
    "FTP_PORT": 21,
}
_PRIVATE_PASSIVE_DEFAULTS = {"FTP_PASV_MIN": 21000, "FTP_PASV_MAX": 21010}
_FTP_PORT_FIELDS = ("control_port", "passive_min", "passive_max")
_REQUEST_ID = re.compile(r"[A-Za-z0-9_-]{16,128}")


class HostingError(Exception):
    """Base for typed hosting-store errors."""


class StoreError(HostingError):
    pass


def capacity_limit(key: str, value: str) -> int | None:
    if not value:
        return None
    maximum = CAPACITY_LIMITS[key]
    if re.fullmatch(r"[0-9]{1,19}", value) is None or not 1 <= int(value) <= maximum:
        raise StoreError(f"{key} must be empty or a positive integer up to {maximum}")
    return int(value)


class UninitializedStore(StoreError):
    pass


class SchemaError(StoreError):
    pass


class ConflictError(HostingError):
    pass


class NotFoundError(HostingError):
    pass


class AccessDeniedError(HostingError):
    def __init__(self) -> None:
        super().__init__(ACCESS_DENIED)


@dataclass(frozen=True)
class CustomerPermit:
    customer_id: str
    principal_id: str
    resource_id: str
    kind: str
    action: str


def validate_ftp_passive_range(passive_min: int, passive_max: int) -> None:
    if (type(passive_min) is not int or type(passive_max) is not int
            or not 1024 <= passive_min <= passive_max <= 65535
            or passive_max - passive_min + 1 > 100):
        raise ValueError("Invalid FTP passive port range")


def domains_enabled(project: pathlib.Path) -> bool:
    """Explicit configuration; disabling it never hides an existing registry."""
    key = "MEOWHOME_CUSTOMER_DOMAINS_ENABLED"
    try:
        value = read_env(pathlib.Path(project) / ".env", strict_keys=(key,)).get(key, "0")
    except ValueError as exc:
        raise StoreError(f"{key} must have one direct assignment") from exc
    if value not in {"0", "1"}:
        raise StoreError("MEOWHOME_CUSTOMER_DOMAINS_ENABLED must be 0 or 1, declared once")
    return value == "1"


def domain_inventory_for_project(project: pathlib.Path) -> dict[str, tuple[str, ...]]:
    """Read without initializing/migrating; callers serialize with vhost_guard."""
    project = pathlib.Path(project)
    required = domains_enabled(project)
    store = HostingStore(project / "state/hosting.sqlite")
    # lstat distinguishes absent from unreadable and broken symlink state.
    try:
        store.path.lstat()
    except FileNotFoundError:
        if required:
            raise UninitializedStore("Customer domain registry is required but missing") from None
        return {}
    con = store._connect(readonly=True)
    try:
        return store._domain_inventory(con)
    finally:
        con.close()


class HostingStore:
    def __init__(self, path: str | os.PathLike[str], clock: Callable[[], float] | None = None):
        self.path = pathlib.Path(path).absolute()
        self._clock = clock or time.time

    def _check_path(self, *, creating: bool = False) -> None:
        if os.name != "posix":
            raise StoreError("HostingStore requires POSIX file permission enforcement")
        parent = self.path.parent
        if any(p.is_symlink() for p in (parent, *parent.parents)):
            raise StoreError("Hosting store parent must not be a symlink")
        if not parent.is_dir():
            if creating:
                parent.mkdir(parents=True, mode=0o700, exist_ok=True)
            else:
                raise UninitializedStore("Hosting store is not initialized")
        pst = parent.stat()
        if pst.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise StoreError("Hosting store parent must not be writable by group or others")
        if self.path.is_symlink():
            raise StoreError("Hosting database must not be a symlink")
        if self.path.exists():
            st = self.path.stat(follow_symlinks=False)
            if not stat.S_ISREG(st.st_mode):
                raise StoreError("Hosting database must be a regular file")
            if st.st_mode & 0o077:
                raise StoreError("Hosting database permissions must be owner-only")
        elif not creating:
            raise UninitializedStore("Hosting store is not initialized")

    def _connect(self, *, versions: tuple[int, ...] = (SCHEMA_VERSION,), readonly: bool = False) -> sqlite3.Connection:
        self._check_path()
        uri = self.path.as_uri() + ("?mode=ro" if readonly else "?mode=rw")
        con = None
        try:
            con = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
            con.row_factory = sqlite3.Row
            con.execute("PRAGMA busy_timeout=5000")
            con.execute("PRAGMA foreign_keys=ON")
            if readonly:
                con.execute("PRAGMA query_only=ON")
            if con.execute("PRAGMA application_id").fetchone()[0] != APPLICATION_ID or con.execute("PRAGMA user_version").fetchone()[0] not in versions:
                raise SchemaError("Unsupported hosting database schema")
            return con
        except BaseException:
            if con is not None:
                con.close()
            raise

    @staticmethod
    def _id() -> str:
        return uuid.uuid4().hex

    def initialize(self) -> dict:
        if os.name != "posix":
            raise StoreError("HostingStore requires POSIX file permission enforcement")
        self._check_path(creating=True)
        if self.path.exists():
            con = self._connect()
            con.close()
            return {"schema_version": SCHEMA_VERSION, "created": False}
        # Build privately and publish without overwriting a raced-in path.
        # Interrupted initialization cannot expose a partly constructed schema.
        fd, temporary_name = tempfile.mkstemp(prefix=".hosting-", suffix=".sqlite", dir=self.path.parent)
        temporary = pathlib.Path(temporary_name)
        os.close(fd)
        con = None
        try:
            con = sqlite3.connect(temporary, timeout=5, isolation_level=None)
            con.execute("PRAGMA journal_mode=DELETE")
            con.execute("PRAGMA foreign_keys=ON")
            app_id = con.execute("PRAGMA application_id").fetchone()[0]
            version = con.execute("PRAGMA user_version").fetchone()[0]
            objects = con.execute("SELECT name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'").fetchall()
            if app_id or version or objects:
                raise SchemaError("Refusing nonempty or foreign hosting database")
            con.executescript("""
                BEGIN IMMEDIATE;
                CREATE TABLE customers (
                    id TEXT PRIMARY KEY CHECK(length(id)=32),
                    display_name TEXT NOT NULL CHECK(length(trim(display_name)) BETWEEN 1 AND 120),
                    status TEXT NOT NULL DEFAULT 'suspended' CHECK(status IN ('active','suspended')),
                    revision INTEGER NOT NULL DEFAULT 1 CHECK(revision>=1),
                    session_generation INTEGER NOT NULL DEFAULT 1 CHECK(session_generation>=1)
                );
                CREATE TABLE principals (
                    id TEXT PRIMARY KEY CHECK(length(id)=32),
                    customer_id TEXT NOT NULL REFERENCES customers(id),
                    login TEXT NOT NULL UNIQUE CHECK(length(login) BETWEEN 1 AND 64),
                    enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)),
                    revision INTEGER NOT NULL DEFAULT 1 CHECK(revision>=1),
                    session_generation INTEGER NOT NULL DEFAULT 1 CHECK(session_generation>=1)
                );
                CREATE TABLE resources (
                    id TEXT PRIMARY KEY CHECK(length(id)=32),
                    customer_id TEXT NOT NULL REFERENCES customers(id),
                    kind TEXT NOT NULL CHECK(kind IN ('site','ftp','database','backup','log')),
                    revision INTEGER NOT NULL DEFAULT 1 CHECK(revision>=1)
                );
                CREATE TABLE sessions (
                    token_hash TEXT PRIMARY KEY CHECK(length(token_hash)=64),
                    principal_id TEXT NOT NULL REFERENCES principals(id),
                    principal_generation INTEGER NOT NULL,
                    customer_generation INTEGER NOT NULL,
                    expires_at REAL NOT NULL
                );
            """)
            self._create_auth_schema(con)
            self._create_domain_schema(con)
            self._create_storage_schema(con)
            self._create_runtime_schema(con)
            self._create_lifecycle_schema(con)
            self._create_ftp_endpoint_schema(con)
            con.execute(f"PRAGMA application_id={APPLICATION_ID}")
            con.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
            con.commit()
            con.close()
            con = None
            if os.geteuid() == 0:
                owner = self.path.parent.stat()
                os.chown(temporary, owner.st_uid, owner.st_gid, follow_symlinks=False)
            try:
                os.link(temporary, self.path, follow_symlinks=False)
                created = True
            except FileExistsError:
                # Another initializer may have won. Validate, never replace.
                existing = self._connect()
                existing.close()
                created = False
            return {"schema_version": SCHEMA_VERSION, "created": created}
        finally:
            if con is not None:
                con.close()
            temporary.unlink(missing_ok=True)

    @staticmethod
    def _create_auth_schema(con: sqlite3.Connection) -> None:
        # execute, not executescript: retain the caller's atomic transaction.
        con.execute("""CREATE TABLE passwords (
            principal_id TEXT PRIMARY KEY REFERENCES principals(id),
            encoded TEXT NOT NULL
        )""")
        con.execute("""CREATE TABLE password_setups (
            principal_id TEXT PRIMARY KEY REFERENCES principals(id),
            token_hash TEXT NOT NULL UNIQUE CHECK(length(token_hash)=64),
            expires_at REAL NOT NULL,
            principal_generation INTEGER NOT NULL,
            customer_generation INTEGER NOT NULL
        )""")
        con.execute("""CREATE TABLE login_attempts (
            bucket TEXT PRIMARY KEY,
            window_start REAL NOT NULL,
            attempts INTEGER NOT NULL CHECK(attempts>=1)
        )""")

    @staticmethod
    def _create_domain_schema(con: sqlite3.Connection) -> None:
        con.execute("""CREATE TABLE site_domains (
            hostname TEXT PRIMARY KEY CHECK(length(hostname) BETWEEN 1 AND 253),
            resource_id TEXT NOT NULL REFERENCES resources(id)
        )""")

    @staticmethod
    def _create_storage_schema(con: sqlite3.Connection) -> None:
        con.execute("""CREATE TABLE customer_storage (
            customer_id TEXT PRIMARY KEY REFERENCES customers(id),
            storage_id TEXT NOT NULL UNIQUE CHECK(length(storage_id)=32),
            filesystem_uuid TEXT NOT NULL UNIQUE CHECK(length(filesystem_uuid)=36),
            size_bytes INTEGER NOT NULL CHECK(typeof(size_bytes)='integer'),
            inode_limit INTEGER NOT NULL CHECK(typeof(inode_limit)='integer'),
            intent_id TEXT NOT NULL UNIQUE CHECK(length(intent_id) BETWEEN 16 AND 128),
            customer_revision INTEGER NOT NULL CHECK(customer_revision>=1)
        )""")

    @staticmethod
    def _create_runtime_schema(con: sqlite3.Connection) -> None:
        con.execute("""CREATE TABLE customer_runtime (
            customer_id TEXT PRIMARY KEY REFERENCES customer_storage(customer_id),
            uid INTEGER NOT NULL UNIQUE CHECK(typeof(uid)='integer' AND uid BETWEEN 10000 AND 60000),
            gid INTEGER NOT NULL UNIQUE CHECK(typeof(gid)='integer' AND gid=uid),
            profile_id TEXT NOT NULL CHECK(profile_id IN ('isolated-v1','isolated-v2')),
            intent_id TEXT NOT NULL UNIQUE CHECK(length(intent_id) BETWEEN 16 AND 128),
            customer_revision INTEGER NOT NULL CHECK(customer_revision>=1),
            allocation_min INTEGER NOT NULL CHECK(typeof(allocation_min)='integer' AND allocation_min BETWEEN 10000 AND 60000),
            allocation_max INTEGER NOT NULL CHECK(typeof(allocation_max)='integer' AND allocation_max BETWEEN allocation_min AND 60000),
            CHECK(uid BETWEEN allocation_min AND allocation_max)
        )""")

    @staticmethod
    def _create_lifecycle_schema(con: sqlite3.Connection) -> None:
        con.execute("""CREATE TABLE customer_lifecycle (
            request_id TEXT PRIMARY KEY,
            customer_id TEXT NOT NULL REFERENCES customer_storage(customer_id),
            action TEXT NOT NULL CHECK(action IN ('activate','suspend')),
            state TEXT NOT NULL CHECK(state IN ('pending','completed','superseded')),
            expected_revision INTEGER NOT NULL CHECK(expected_revision>=1),
            reserved_revision INTEGER NOT NULL CHECK(reserved_revision=expected_revision+1),
            source_sha256 TEXT,
            manifest_sha256 TEXT,
            ftp_generation_sha256 TEXT,
            registry_sha256 TEXT,
            CHECK(ftp_generation_sha256 IS NULL OR length(ftp_generation_sha256)=64),
            CHECK((action='activate' AND source_sha256 IS NOT NULL AND length(source_sha256)=64
                AND manifest_sha256 IS NOT NULL AND length(manifest_sha256)=64
                AND registry_sha256 IS NOT NULL AND length(registry_sha256)=64)
                OR (action='suspend' AND state!='superseded' AND source_sha256 IS NULL
                AND manifest_sha256 IS NULL AND ftp_generation_sha256 IS NULL AND registry_sha256 IS NULL)),
            UNIQUE(customer_id, reserved_revision)
        )""")
        con.execute("""CREATE UNIQUE INDEX customer_lifecycle_pending
            ON customer_lifecycle(customer_id) WHERE state='pending'""")

    @staticmethod
    def _create_ftp_endpoint_schema(con: sqlite3.Connection) -> None:
        con.execute("""CREATE TABLE customer_ftp_endpoints (
            customer_id TEXT PRIMARY KEY REFERENCES customers(id),
            revision INTEGER NOT NULL CHECK(typeof(revision)='integer' AND revision>=1),
            control_port INTEGER,
            passive_min INTEGER,
            passive_max INTEGER,
            CHECK((control_port IS NULL AND passive_min IS NULL AND passive_max IS NULL)
                OR (typeof(control_port)='integer' AND control_port BETWEEN 1 AND 65535
                    AND typeof(passive_min)='integer' AND typeof(passive_max)='integer'
                    AND passive_min BETWEEN 1024 AND passive_max AND passive_max<=65535
                    AND passive_max-passive_min<100
                    AND control_port NOT BETWEEN passive_min AND passive_max))
        )""")

    @staticmethod
    def _ftp_endpoint_record(con: sqlite3.Connection, customer_id: str) -> dict:
        row = con.execute("""SELECT customer_id,revision,control_port,passive_min,passive_max
            FROM customer_ftp_endpoints WHERE customer_id=?""", (customer_id,)).fetchone()
        if row is not None:
            return dict(row)
        return dict(customer_id=customer_id, revision=0, **dict.fromkeys(_FTP_PORT_FIELDS))

    def get_ftp_endpoint(self, customer_id: str, *, require_available: bool = False) -> dict:
        """Read the desired FTPS assignment at one registry snapshot."""
        with closing(self._connect(readonly=True)) as con:
            con.execute("BEGIN")
            self._lifecycle_customer(con, customer_id)
            endpoint = self._ftp_endpoint_record(con, customer_id)
            if require_available and endpoint["control_port"] is not None:
                self._require_ftp_endpoint_available(con, customer_id, endpoint["control_port"],
                                                     endpoint["passive_min"], endpoint["passive_max"])
            return endpoint

    def _private_ftp_endpoint_exclusions(self) -> tuple[tuple[int, int], ...]:
        defaults = {**_PRIVATE_PORT_DEFAULTS, **_PRIVATE_PASSIVE_DEFAULTS}
        values = {}
        if self.path.name == "hosting.sqlite" and self.path.parent.name == "state":
            path = self._project() / ".env"
            try:
                if path.exists() or path.is_symlink():
                    if not path.is_file():
                        raise StoreError("Project .env must be a readable regular file")
                    values = read_env(path, strict_keys=tuple(defaults))
            except (OSError, ValueError) as exc:
                raise StoreError("Cannot validate private ports in project .env") from exc
        ports = {}
        for key, default in defaults.items():
            value = values.get(key) or str(default)
            if re.fullmatch(r"[0-9]{1,5}", value) is None or not 1 <= int(value) <= 65535:
                raise StoreError(f"{key} must specify a valid private port")
            ports[key] = int(value)
        low, high = ports["FTP_PASV_MIN"], ports["FTP_PASV_MAX"]
        if not 1024 <= low <= high:
            raise StoreError("Invalid private FTP passive port range")
        control_ranges = tuple((ports[key], ports[key]) for key in _PRIVATE_PORT_DEFAULTS)
        return (*control_ranges, (low, high))

    def _require_ftp_endpoint_available(self, con, customer_id, control_port, passive_min, passive_max):
        if any(low <= control_port <= high or low <= passive_max and passive_min <= high
               for low, high in self._private_ftp_endpoint_exclusions()):
            raise ConflictError("FTP endpoint overlaps configured private ports")
        if con.execute("""SELECT 1 FROM customer_ftp_endpoints WHERE customer_id!=? AND (
                control_port=? OR control_port BETWEEN ? AND ? OR ? BETWEEN passive_min AND passive_max
                OR (passive_min<=? AND passive_max>=?)) LIMIT 1""",
                       (customer_id, control_port, passive_min, passive_max, control_port,
                        passive_max, passive_min)).fetchone():
            raise ConflictError("FTP endpoint overlaps another customer assignment")

    def set_ftp_endpoint(self, customer_id: str, expected_endpoint_revision: int,
                         control_port: int, passive_min: int, passive_max: int) -> dict:
        """Record desired ports for a suspended customer. Physical publication must recheck availability."""
        if type(control_port) is not int or not 1 <= control_port <= 65535:
            raise ValueError("Invalid FTP control port")
        validate_ftp_passive_range(passive_min, passive_max)
        if passive_min <= control_port <= passive_max:
            raise ConflictError("FTP control port overlaps its passive range")
        return self._change_ftp_endpoint(customer_id, expected_endpoint_revision,
                                         (control_port, passive_min, passive_max))

    def clear_ftp_endpoint(self, customer_id: str, expected_endpoint_revision: int) -> dict:
        """Release the desired ports while preserving the assignment revision."""
        return self._change_ftp_endpoint(customer_id, expected_endpoint_revision, (None, None, None))

    def _change_ftp_endpoint(self, customer_id: str, expected_endpoint_revision: int,
                             ports: tuple[int | None, int | None, int | None]) -> dict:
        if type(expected_endpoint_revision) is not int or expected_endpoint_revision < 0:
            raise ValueError("expected_endpoint_revision must be a nonnegative integer")
        with closing(self._connect()) as con:
            con.execute("BEGIN IMMEDIATE")
            self._require_suspended_ftp_customer(con, customer_id, "FTP endpoint changes")
            existing = self._ftp_endpoint_record(con, customer_id)
            revision = existing["revision"]
            unchanged = ports == tuple(existing[key] for key in _FTP_PORT_FIELDS)
            # A retry with its original expected revision is valid only while
            # the change it produced is still the current revision.
            if expected_endpoint_revision != revision and not (
                    unchanged and expected_endpoint_revision == revision - 1):
                raise ConflictError("FTP endpoint revision conflict")
            if ports[0] is not None:
                self._require_ftp_endpoint_available(con, customer_id, *ports)
            if unchanged:
                return existing
            con.execute("""INSERT INTO customer_ftp_endpoints VALUES (?,?,?,?,?)
                ON CONFLICT(customer_id) DO UPDATE SET revision=excluded.revision,
                    control_port=excluded.control_port, passive_min=excluded.passive_min,
                    passive_max=excluded.passive_max""", (customer_id, revision + 1, *ports))
            updated = self._ftp_endpoint_record(con, customer_id)
            con.commit()
            return updated

    def get_customer_runtime(self, customer_id: str) -> dict:
        rows = self._rows("SELECT * FROM customer_runtime WHERE customer_id=?", (customer_id,))
        if not rows:
            raise NotFoundError("Customer runtime identity not found")
        return rows[0]

    def reserve_customer_runtime(self, customer_id: str, intent_id: str,
                                 expected_customer_revision: int, *, uid_min: int,
                                 uid_max: int, unavailable_ids: set[int],
                                 profile_id: str = "isolated-v1") -> dict:
        """Reserve identity only, using trusted caller collision observations.

        Observations are not immutable intent: exact retries return the original
        reservation even if an ID is now unavailable. Physical activation must
        independently recheck collisions; this method never activates services.
        """
        self._revision(expected_customer_revision)
        if type(profile_id) is not str or profile_id not in ("isolated-v1", "isolated-v2"):
            raise ValueError("Invalid runtime profile")
        if not isinstance(intent_id, str) or re.fullmatch(r"[A-Za-z0-9_-]{16,128}", intent_id) is None:
            raise ValueError("Invalid runtime intent id")
        if (type(uid_min) is not int or type(uid_max) is not int
                or not 10000 <= uid_min <= uid_max <= 60000):
            raise ValueError("Invalid runtime allocation range")
        if (type(unavailable_ids) is not set or len(unavailable_ids) > 100000
                or any(type(value) is not int or not 0 <= value <= 2147483647
                       for value in unavailable_ids)):
            raise ValueError("Invalid unavailable identities")
        unavailable = unavailable_ids.copy()
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            existing = con.execute(
                "SELECT * FROM customer_runtime WHERE customer_id=? OR intent_id=?",
                (customer_id, intent_id)).fetchall()
            if existing:
                row = existing[0]
                if (len(existing) != 1 or row["customer_id"] != customer_id
                        or row["intent_id"] != intent_id or row["profile_id"] != profile_id
                        or row["customer_revision"] != expected_customer_revision
                        or row["allocation_min"] != uid_min or row["allocation_max"] != uid_max):
                    raise ConflictError("Customer runtime intent conflict")
                con.commit()
                return self._record(row)
            customer = con.execute("SELECT status,revision FROM customers WHERE id=?", (customer_id,)).fetchone()
            if customer is None:
                raise NotFoundError("Customer not found")
            if customer["revision"] != expected_customer_revision:
                raise ConflictError("Customer revision conflict")
            if customer["status"] != "suspended":
                raise ConflictError("Runtime reservation requires a suspended customer")
            if not con.execute("SELECT 1 FROM customer_storage WHERE customer_id=?", (customer_id,)).fetchone():
                raise ConflictError("Runtime reservation requires customer storage")
            for row in con.execute("SELECT uid,gid FROM customer_runtime"):
                unavailable.update((row["uid"], row["gid"]))
            identity = next((value for value in range(uid_min, uid_max + 1)
                             if value not in unavailable), None)
            if identity is None:
                raise ConflictError("Runtime identity range exhausted")
            con.execute("INSERT INTO customer_runtime VALUES (?,?,?,?,?,?,?,?)",
                        (customer_id, identity, identity, profile_id, intent_id,
                         expected_customer_revision, uid_min, uid_max))
            result = self._record(con.execute(
                "SELECT * FROM customer_runtime WHERE customer_id=?", (customer_id,)).fetchone())
            con.commit()
            return result
        finally:
            con.close()

    def get_customer_storage(self, customer_id: str) -> dict:
        rows = self._rows("SELECT * FROM customer_storage WHERE customer_id=?", (customer_id,))
        if not rows:
            raise NotFoundError("Customer storage not found")
        return rows[0]

    def prepare_customer_storage(self, customer_id: str, size_bytes: int,
                                inode_limit: int, intent_id: str,
                                expected_customer_revision: int) -> dict:
        """Persist immutable intent only; never create or attach customer storage."""
        self._revision(expected_customer_revision)
        if not isinstance(intent_id, str) or re.fullmatch(r"[A-Za-z0-9_-]{16,128}", intent_id) is None:
            raise ValueError("Invalid storage intent id")
        if __package__:
            from .hosting_storage import StorageSpec
        else:
            from hosting_storage import StorageSpec
        spec = StorageSpec(self._id(), str(uuid.uuid4()), size_bytes, inode_limit)
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            existing = con.execute(
                "SELECT * FROM customer_storage WHERE customer_id=? OR intent_id=?",
                (customer_id, intent_id)).fetchall()
            if existing:
                row = existing[0]
                if (len(existing) != 1 or row["customer_id"] != customer_id
                        or row["intent_id"] != intent_id or row["size_bytes"] != size_bytes
                        or row["inode_limit"] != inode_limit
                        or row["customer_revision"] != expected_customer_revision):
                    raise ConflictError("Customer storage intent conflict")
                con.commit()
                return self._record(row)
            customer = con.execute("SELECT status,revision FROM customers WHERE id=?", (customer_id,)).fetchone()
            if customer is None:
                raise NotFoundError("Customer not found")
            if customer["revision"] != expected_customer_revision:
                raise ConflictError("Customer revision conflict")
            if customer["status"] != "suspended":
                raise ConflictError("Storage preparation requires a suspended customer")
            budget_mib = self._admission_caps(_STORAGE_BUDGET_KEY)[_STORAGE_BUDGET_KEY]
            if budget_mib is not None and self._reserved_storage_bytes(con) + size_bytes > budget_mib * _MIB:
                raise ConflictError("Project customer storage reservation budget is exhausted")
            spec.format_options()
            con.execute("INSERT INTO customer_storage VALUES (?,?,?,?,?,?,?)",
                        (customer_id, spec.resource_id, spec.filesystem_uuid, size_bytes,
                         inode_limit, intent_id, expected_customer_revision))
            result = self._record(con.execute(
                "SELECT * FROM customer_storage WHERE customer_id=?", (customer_id,)).fetchone())
            con.commit()
            return result
        finally:
            con.close()

    def _project(self) -> pathlib.Path:
        if self.path.name != "hosting.sqlite" or self.path.parent.name != "state":
            raise StoreError("Domain operations require the canonical state/hosting.sqlite path")
        return self.path.parent.parent

    def _admission_caps(self, *keys: str) -> dict[str, int | None]:
        # The installed registry is the only one associated with a project .env.
        if self.path.name != "hosting.sqlite" or self.path.parent.name != "state":
            return dict.fromkeys(keys)
        try:
            values = read_env(self._project() / ".env", strict_keys=keys)
        except ValueError as exc:
            raise StoreError(str(exc)) from None
        return {key: capacity_limit(key, values.get(key, "")) for key in keys}

    @staticmethod
    def _reserved_storage_bytes(con):
        return sum(row[0] for row in con.execute("SELECT size_bytes FROM customer_storage"))

    @staticmethod
    def _occupied_runtime_slots(con):
        return con.execute("""SELECT count(*) FROM customer_storage AS storage
            JOIN customers AS customer ON customer.id=storage.customer_id
            WHERE customer.status='active' OR EXISTS (
                SELECT 1 FROM customer_lifecycle AS intent
                WHERE intent.customer_id=customer.id AND intent.state='pending')
            """).fetchone()[0]

    def capacity_usage(self) -> dict[str, int]:
        with closing(self._connect(readonly=True)) as con:
            con.execute("BEGIN")
            return {
                "reserved_storage_mib": self._reserved_storage_bytes(con) // _MIB,
                "occupied_runtime_slots": self._occupied_runtime_slots(con),
            }

    def get_capacity(self) -> dict[str, int | None]:
        """Read current project admission limits and usage without physical operations."""
        usage = self.capacity_usage()
        caps = self._admission_caps(_STORAGE_BUDGET_KEY, _RUNTIME_SLOTS_KEY)
        return {**usage, "storage_budget_mib": caps[_STORAGE_BUDGET_KEY], "runtime_slots": caps[_RUNTIME_SLOTS_KEY]}

    def _namespace_guard(self):
        if __package__:
            from .vhost_transactions import vhost_guard
        else:
            from vhost_transactions import vhost_guard
        return vhost_guard(self._project())

    def migrate(self) -> dict:
        """Explicit operator upgrade; reads and installation never migrate."""
        con = self._connect(versions=(1, 2, 3, 4, 5, 6, 7, SCHEMA_VERSION))
        try:
            with self._namespace_guard():
                con.execute("BEGIN IMMEDIATE")
                version = con.execute("PRAGMA user_version").fetchone()[0]
                if version == 1:
                    self._create_auth_schema(con)
                    # Version 1 had no password authority.
                    con.execute("DELETE FROM sessions")
                    con.execute("UPDATE principals SET revision=revision+1,session_generation=session_generation+1")
                if version in (1, 2):
                    self._create_domain_schema(con)
                if version in (1, 2, 3):
                    self._create_storage_schema(con)
                if version in (1, 2, 3, 4):
                    self._create_runtime_schema(con)
                elif version == 5:
                    # Runtime profiles are immutable reservations; preserve every
                    # field while widening only the allowed profile constraint.
                    con.execute("ALTER TABLE customer_runtime RENAME TO customer_runtime_v5")
                    self._create_runtime_schema(con)
                    con.execute("INSERT INTO customer_runtime SELECT * FROM customer_runtime_v5")
                    con.execute("DROP TABLE customer_runtime_v5")
                elif version not in (6, 7, SCHEMA_VERSION):
                    raise SchemaError("Unsupported hosting database schema")
                if version <= 6:
                    self._create_lifecycle_schema(con)
                if version < SCHEMA_VERSION:
                    self._create_ftp_endpoint_schema(con)
                    con.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
                con.commit()
                return {"from_version": version, "schema_version": SCHEMA_VERSION, "migrated": version != SCHEMA_VERSION}
        finally:
            con.close()

    @staticmethod
    def _revision(value: int) -> None:
        if type(value) is not int or value < 1:
            raise ValueError("expected_revision must be a positive integer")

    @staticmethod
    def _token_hash(token: str) -> str:
        if not isinstance(token, str) or re.fullmatch(r"[A-Za-z0-9_-]{43}", token) is None:
            raise AccessDeniedError()
        return hashlib.sha256(token.encode("ascii")).hexdigest()

    @staticmethod
    def _record(row: sqlite3.Row) -> dict:
        return dict(row)

    def _rows(self, sql: str, args: tuple = ()) -> list[dict]:
        con = self._connect(readonly=True)
        try:
            return [self._record(r) for r in con.execute(sql, args)]
        finally:
            con.close()

    def list_customers(self) -> list[dict]:
        return self._rows("SELECT id,display_name,status,revision,session_generation FROM customers ORDER BY id")

    def ftp_inventory_resources(self, customer_id: str) -> dict:
        """Read one customer's FTP reservations and site labels for the operator."""
        with closing(self._connect(readonly=True)) as con:
            con.execute("BEGIN")
            customer = self._lifecycle_customer(con, customer_id)
            reservations = [row[0] for row in con.execute(
                "SELECT id FROM resources WHERE customer_id=? AND kind='ftp' ORDER BY id", (customer_id,))]
            sites = {}
            for row in con.execute("SELECT r.id,d.hostname FROM resources r LEFT JOIN site_domains d "
                                   "ON d.resource_id=r.id WHERE r.customer_id=? AND r.kind='site' ORDER BY r.id,d.hostname",
                                   (customer_id,)):
                names = sites.setdefault(row[0], [])
                if row[1] is not None:
                    names.append(row[1])
            return {"customer_id": customer["id"], "resource_ids": reservations, "sites": sites}

    def create_customer(self, display_name: str, *, customer_id: str | None = None) -> dict:
        if not isinstance(display_name, str) or not 1 <= len(display_name.strip()) <= 120:
            raise ValueError("display_name must contain 1 to 120 characters")
        if customer_id is not None:
            self._validate_resource_id(customer_id)
        rec = {"id": customer_id or self._id(), "display_name": display_name.strip(), "status": "suspended", "revision": 1, "session_generation": 1}
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            if customer_id is not None:
                previous = con.execute("SELECT id,display_name,status,revision,session_generation FROM customers WHERE id=?",
                                       (customer_id,)).fetchone()
                if previous:
                    if previous["display_name"] != rec["display_name"]:
                        raise ConflictError("Customer creation request already used")
                    con.commit()
                    return dict(previous)
            con.execute("INSERT INTO customers(id,display_name) VALUES (?,?)", (rec["id"], rec["display_name"]))
            con.commit()
            return rec
        finally:
            con.close()

    def set_customer_status(self, customer_id: str, status: str, expected_revision: int) -> dict:
        self._revision(expected_revision)
        if status not in ("active", "suspended"):
            raise ValueError("Invalid customer status")
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            row = self._lifecycle_customer(con, customer_id)
            if self._has_customer_storage(con, customer_id):
                if status == "active":
                    raise ConflictError("Customer runtime provisioning is not available through direct status changes")
                result = self._begin_managed_suspension(con, row, None, expected_revision)
                con.commit()
                return result["customer"]
            if row["revision"] != expected_revision:
                raise ConflictError("Customer revision conflict")
            changed = status != row["status"]
            con.execute("UPDATE customers SET status=?,revision=revision+?,session_generation=session_generation+? WHERE id=?", (status, int(changed), int(changed and status == "suspended"), customer_id))
            updated = self._record(con.execute("SELECT id,display_name,status,revision,session_generation FROM customers WHERE id=?", (customer_id,)).fetchone())
            con.commit()
            return updated
        finally:
            con.close()

    @staticmethod
    def _lifecycle_customer(con, customer_id):
        customer = con.execute("SELECT * FROM customers WHERE id=?", (customer_id,)).fetchone()
        if customer is None:
            raise NotFoundError("Customer not found")
        return dict(customer)

    @staticmethod
    def _has_customer_storage(con, customer_id):
        return con.execute("SELECT 1 FROM customer_storage WHERE customer_id=?", (customer_id,)).fetchone() is not None

    @staticmethod
    def _lifecycle_request_id(request_id):
        if not isinstance(request_id, str) or _REQUEST_ID.fullmatch(request_id) is None:
            raise ValueError("Invalid managed lifecycle request id")

    @staticmethod
    def _lifecycle_record(con, customer_id, request_id):
        if request_id is None:
            row = con.execute("""SELECT * FROM customer_lifecycle WHERE customer_id=?
                ORDER BY reserved_revision DESC LIMIT 1""", (customer_id,)).fetchone()
        else:
            row = con.execute("""SELECT * FROM customer_lifecycle WHERE customer_id=? AND request_id=?""",
                              (customer_id, request_id)).fetchone()
        if row is None:
            raise NotFoundError("Managed lifecycle intent not found")
        return dict(row)

    def _lifecycle_result(self, con, customer_id, request_id):
        intent = self._lifecycle_record(con, customer_id, request_id)
        return dict(intent, customer=self._lifecycle_customer(con, customer_id))

    @staticmethod
    def _require_current_lifecycle(intent, customer):
        active = intent["state"] == "completed" and intent["action"] == "activate"
        if (intent["state"] == "superseded" or customer["revision"] != intent["reserved_revision"] + int(active)
                or customer["status"] != ("active" if active else "suspended")):
            raise ConflictError("Managed lifecycle intent is stale")

    @staticmethod
    def _is_lifecycle_retry(con, request_id, customer_id, action, expected_revision,
                            source_sha256=None, manifest_sha256=None, ftp_generation_sha256=None):
        row = con.execute("""SELECT customer_id,action,expected_revision,source_sha256,
            manifest_sha256,ftp_generation_sha256 FROM customer_lifecycle WHERE request_id=?""",
                          (request_id,)).fetchone()
        if row is None:
            return False
        if tuple(row) != (customer_id, action, expected_revision, source_sha256,
                          manifest_sha256, ftp_generation_sha256):
            raise ConflictError("Managed lifecycle request conflict")
        return True

    def get_managed_lifecycle_intent(self, customer_id: str, request_id: str | None = None) -> dict:
        """Read the latest or named receipt and current customer policy in one snapshot."""
        with closing(self._connect(readonly=True)) as con:
            con.execute("BEGIN")
            return self._lifecycle_result(con, customer_id, request_id)

    def suspension_status(self, customer_id: str) -> dict:
        """Read the policy and its current stop receipt in a single transaction."""
        with closing(self._connect(readonly=True)) as con:
            con.execute("BEGIN")
            customer = self._lifecycle_customer(con, customer_id)
            storage = con.execute("SELECT storage_id, size_bytes, inode_limit FROM customer_storage WHERE customer_id=?",
                                  (customer_id,)).fetchone()
            status = {"id": customer["id"], "name": customer["display_name"], "status": customer["status"],
                      "revision": customer["revision"], "managed": storage is not None, "stop": None,
                      "lifecycle_pending": False,
                      "storage": dict(storage) if storage is not None else None}
            try:
                intent = self._lifecycle_record(con, customer_id, None)
                status["lifecycle_pending"] = intent["state"] == "pending"
                self._require_current_lifecycle(intent, customer)
            except (NotFoundError, ConflictError):
                return status
            if intent["action"] == "suspend":
                status["stop"] = {key: intent[key] for key in ("state", "request_id", "expected_revision")}
            return status

    def _activation_snapshot(self, con, customer):
        customer_id = customer["id"]
        identity = con.execute("SELECT * FROM customer_runtime WHERE customer_id=?", (customer_id,)).fetchone()
        storage = con.execute("SELECT * FROM customer_storage WHERE customer_id=?", (customer_id,)).fetchone()
        if identity is None or storage is None or identity["profile_id"] != "isolated-v2":
            raise ConflictError("Managed activation requires isolated-v2 runtime identity and storage")
        self._domain_inventory(con)
        sites = [self._site_record(con, row[0]) for row in con.execute(
            "SELECT id FROM resources WHERE customer_id=? AND kind='site' ORDER BY id", (customer_id,))]
        return {"customer": customer, "identity": dict(identity), "storage": dict(storage), "sites": sites}

    @staticmethod
    def _registry_sha256(snapshot):
        return hashlib.sha256(json.dumps(snapshot, sort_keys=True, separators=(",", ":")).encode("ascii")).hexdigest()

    def begin_managed_activation(self, customer_id: str, request_id: str, expected_revision: int,
                                 source_sha256: str, manifest_sha256: str,
                                 ftp_generation_sha256: str | None = None) -> dict:
        """Reserve activation before physical work. The trusted caller owns external input validation."""
        self._revision(expected_revision)
        self._lifecycle_request_id(request_id)
        digests = [source_sha256, manifest_sha256]
        if ftp_generation_sha256 is not None:
            digests.append(ftp_generation_sha256)
        if any(not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{64}", value) is None for value in digests):
            raise ValueError("Invalid managed activation digest")
        with closing(self._connect()) as con:
            con.execute("BEGIN IMMEDIATE")
            customer = self._lifecycle_customer(con, customer_id)
            if not self._is_lifecycle_retry(con, request_id, customer_id, "activate", expected_revision,
                                            source_sha256, manifest_sha256, ftp_generation_sha256):
                if customer["revision"] != expected_revision:
                    raise ConflictError("Customer revision conflict")
                if customer["status"] != "suspended":
                    raise ConflictError("Managed activation requires a suspended customer")
                if con.execute("SELECT 1 FROM customer_lifecycle WHERE customer_id=? AND state='pending'",
                               (customer_id,)).fetchone():
                    raise ConflictError("Customer has pending lifecycle work")
                slots = self._admission_caps(_RUNTIME_SLOTS_KEY)[_RUNTIME_SLOTS_KEY]
                if slots is not None and self._occupied_runtime_slots(con) >= slots:
                    raise ConflictError("Project customer runtime slots are exhausted")
                customer["revision"] += 1
                registry_sha256 = self._registry_sha256(self._activation_snapshot(con, customer))
                con.execute("UPDATE customers SET revision=? WHERE id=?", (customer["revision"], customer_id))
                con.execute("""INSERT INTO customer_lifecycle VALUES (?,?,'activate','pending',?,?,?,?,?,?)""",
                            (request_id, customer_id, expected_revision, customer["revision"],
                             source_sha256, manifest_sha256, ftp_generation_sha256, registry_sha256))
            result = self._lifecycle_result(con, customer_id, request_id)
            self._require_current_lifecycle(result, result["customer"])
            con.commit()
            return result

    def _activation_candidate(self, con, intent, customer):
        if (intent["action"] != "activate" or intent["state"] != "pending"
                or customer["status"] != "suspended" or customer["revision"] != intent["reserved_revision"]):
            raise ConflictError("Managed activation is no longer pending at the reserved revision")
        snapshot = self._activation_snapshot(con, customer)
        if self._registry_sha256(snapshot) != intent["registry_sha256"]:
            raise ConflictError("Managed activation registry source changed")
        return dict(snapshot, intent=intent, target_status="active")

    def get_managed_activation_candidate(self, customer_id: str, request_id: str) -> dict:
        """Return canonical records and the explicit prospective status for a current activation."""
        self._lifecycle_request_id(request_id)
        with closing(self._connect(readonly=True)) as con:
            con.execute("BEGIN")
            intent = self._lifecycle_record(con, customer_id, request_id)
            return self._activation_candidate(con, intent, self._lifecycle_customer(con, customer_id))

    def get_managed_web_health_candidate(self, customer_id: str) -> dict:
        """Read the current completed web activation and verify its durable registry snapshot."""
        with closing(self._connect(readonly=True)) as con:
            con.execute("BEGIN")
            intent = self._lifecycle_record(con, customer_id, None)
            customer = self._lifecycle_customer(con, customer_id)
            if (intent["action"] != "activate" or intent["state"] != "completed"
                    or intent["ftp_generation_sha256"] is not None):
                raise ConflictError("No current completed web activation")
            self._require_current_lifecycle(intent, customer)
            snapshot = self._activation_snapshot(con, customer)
            reserved = dict(customer, status="suspended", revision=intent["reserved_revision"])
            if self._registry_sha256(dict(snapshot, customer=reserved)) != intent["registry_sha256"]:
                raise ConflictError("Managed activation registry source changed")
            return dict(snapshot, intent=intent, target_status="active")

    def _begin_managed_suspension(self, con, customer, request_id, expected_revision):
        customer_id = customer["id"]
        if request_id is None:
            request_id = f"legacy-suspend:{customer_id}:{expected_revision}"
        if not self._is_lifecycle_retry(con, request_id, customer_id, "suspend", expected_revision):
            if customer["revision"] != expected_revision:
                raise ConflictError("Customer revision conflict")
            if con.execute("""SELECT 1 FROM customer_lifecycle
                WHERE customer_id=? AND action='suspend' AND state='pending'""", (customer_id,)).fetchone():
                raise ConflictError("Customer already has a pending suspension")
            con.execute("""UPDATE customer_lifecycle SET state='superseded'
                WHERE customer_id=? AND action='activate' AND state='pending'""", (customer_id,))
            con.execute("""UPDATE customers SET status='suspended',revision=revision+1,
                session_generation=session_generation+1 WHERE id=?""", (customer_id,))
            con.execute("""INSERT INTO customer_lifecycle
                (request_id,customer_id,action,state,expected_revision,reserved_revision)
                VALUES (?,?,'suspend','pending',?,?)""",
                        (request_id, customer_id, expected_revision, expected_revision + 1))
        result = self._lifecycle_result(con, customer_id, request_id)
        self._require_current_lifecycle(result, result["customer"])
        return result

    def begin_managed_suspension(self, customer_id: str, request_id: str | None, expected_revision: int) -> dict:
        """Revoke policy and reserve physical stop. None selects the legacy request key."""
        self._revision(expected_revision)
        if request_id is not None:
            self._lifecycle_request_id(request_id)
        with closing(self._connect()) as con:
            con.execute("BEGIN IMMEDIATE")
            customer = self._lifecycle_customer(con, customer_id)
            if not self._has_customer_storage(con, customer_id):
                raise ConflictError("Managed suspension requires customer storage")
            result = self._begin_managed_suspension(con, customer, request_id, expected_revision)
            con.commit()
            return result

    def _complete_managed_lifecycle(self, customer_id, request_id, action):
        if not isinstance(request_id, str) or not request_id:
            raise ValueError("Managed lifecycle completion requires a request id")
        with closing(self._connect()) as con:
            con.execute("BEGIN IMMEDIATE")
            intent = self._lifecycle_record(con, customer_id, request_id)
            customer = self._lifecycle_customer(con, customer_id)
            if intent["action"] != action:
                raise ConflictError("Managed lifecycle action conflict")
            self._require_current_lifecycle(intent, customer)
            if intent["state"] == "pending":
                if action == "activate":
                    self._activation_candidate(con, intent, customer)
                    con.execute("UPDATE customers SET status='active',revision=revision+1 WHERE id=?", (customer_id,))
                con.execute("UPDATE customer_lifecycle SET state='completed' WHERE request_id=?", (request_id,))
            result = self._lifecycle_result(con, customer_id, request_id)
            con.commit()
            return result

    def complete_managed_activation(self, customer_id: str, request_id: str) -> dict:
        """Commit policy after the trusted caller verifies physical readiness and external sources."""
        return self._complete_managed_lifecycle(customer_id, request_id, "activate")

    def complete_managed_suspension(self, customer_id: str, request_id: str) -> dict:
        """Record verified physical stop supplied by the trusted caller."""
        return self._complete_managed_lifecycle(customer_id, request_id, "suspend")

    def create_principal(self, customer_id: str, login: str) -> dict:
        if not isinstance(login, str) or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", login) is None:
            raise ValueError("login must be a bounded ASCII identifier")
        login = login.lower()
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            if con.execute("SELECT 1 FROM customers WHERE id=?", (customer_id,)).fetchone() is None:
                raise NotFoundError("Customer not found")
            if con.execute("SELECT 1 FROM principals WHERE login=?", (login,)).fetchone():
                raise ConflictError("Principal login already exists")
            rec = {"id": self._id(), "customer_id": customer_id, "login": login, "enabled": 1, "revision": 1, "session_generation": 1}
            con.execute("INSERT INTO principals(id,customer_id,login) VALUES (?,?,?)", (rec["id"], customer_id, login))
            con.commit()
            return rec
        finally:
            con.close()

    def set_principal_enabled(self, principal_id: str, enabled: bool, expected_revision: int) -> dict:
        self._revision(expected_revision)
        if not isinstance(enabled, bool):
            raise ValueError("enabled must be bool")
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            row = con.execute("SELECT * FROM principals WHERE id=?", (principal_id,)).fetchone()
            if row is None:
                raise NotFoundError("Principal not found")
            if row["revision"] != expected_revision:
                raise ConflictError("Principal revision conflict")
            changed = int(enabled) != row["enabled"]
            con.execute("UPDATE principals SET enabled=?,revision=revision+?,session_generation=session_generation+? WHERE id=?", (int(enabled), int(changed), int(changed and not enabled), principal_id))
            updated = self._record(con.execute("SELECT id,customer_id,login,enabled,revision,session_generation FROM principals WHERE id=?", (principal_id,)).fetchone())
            con.commit()
            return updated
        finally:
            con.close()

    def reserve_resource(self, customer_id: str, kind: str) -> dict:
        if not isinstance(kind, str) or kind not in RESOURCE_ACTIONS:
            raise ValueError("Invalid resource kind")
        rec = {"id": self._id(), "customer_id": customer_id, "kind": kind, "revision": 1}
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            if con.execute("SELECT 1 FROM customers WHERE id=?", (customer_id,)).fetchone() is None:
                raise NotFoundError("Customer not found")
            con.execute("INSERT INTO resources(id,customer_id,kind) VALUES (?,?,?)", (rec["id"], customer_id, kind))
            con.commit()
            return rec
        finally:
            con.close()

    def get_resource(self, resource_id: str) -> dict:
        """Trusted operator query; customer requests still require customer_operation."""
        self._validate_resource_id(resource_id)
        with closing(self._connect()) as con:
            return self._require_resource(con, resource_id)

    @staticmethod
    def _validate_resource_id(resource_id: str) -> None:
        if not isinstance(resource_id, str) or re.fullmatch(r"[0-9a-f]{32}", resource_id) is None:
            raise ValueError("Invalid resource identity")

    @staticmethod
    def _require_resource(con: sqlite3.Connection, resource_id: str) -> dict:
        row = con.execute("SELECT * FROM resources WHERE id=?", (resource_id,)).fetchone()
        if row is None:
            raise NotFoundError("Resource not found")
        return dict(row)

    def _require_suspended_ftp_customer(self, con, customer_id, operation) -> None:
        customer = self._lifecycle_customer(con, customer_id)
        if customer["status"] != "suspended":
            raise ConflictError(f"{operation} require a suspended customer")
        if con.execute("SELECT 1 FROM customer_lifecycle WHERE customer_id=? AND state='pending'",
                       (customer_id,)).fetchone():
            raise ConflictError("Customer has pending lifecycle work")

    def reserve_ftp_resource(self, customer_id: str, request_id: str) -> dict:
        """Reserve the immutable FTP resource for an operator's exact request ID."""
        if not isinstance(request_id, str) or _REQUEST_ID.fullmatch(request_id) is None:
            raise ValueError("Invalid FTP resource request id")
        resource_id = hashlib.sha256(b"meowhome:hosting:ftp-resource:v1\x00" +
                                     request_id.encode("ascii")).hexdigest()[:32]
        with closing(self._connect()) as con:
            con.execute("BEGIN IMMEDIATE")
            self._require_suspended_ftp_customer(con, customer_id, "FTP resource reservations")
            existing = con.execute("SELECT * FROM resources WHERE id=?", (resource_id,)).fetchone()
            if existing is None:
                con.execute("INSERT INTO resources(id,customer_id,kind) VALUES (?,?,'ftp')",
                            (resource_id, customer_id))
                result = self._require_resource(con, resource_id)
            elif (existing["customer_id"], existing["kind"]) == (customer_id, "ftp"):
                result = dict(existing)
            else:
                raise ConflictError("FTP resource request conflict")
            con.commit()
            return result

    @contextmanager
    def suspended_ftp_resource(self, resource_id: str, expected_customer_id: str | None = None) -> Iterator[dict]:
        """Hold the suspension fence for an operator FTP database operation.

        Lock order is HostingStore then FTP database. Do not start another
        HostingStore write transaction inside the context.
        """
        self._validate_resource_id(resource_id)
        with closing(self._connect()) as con:
            con.execute("BEGIN IMMEDIATE")
            resource = self._require_resource(con, resource_id)
            if resource["kind"] != "ftp":
                raise ConflictError("Resource is not an FTP resource")
            if expected_customer_id is not None and resource["customer_id"] != expected_customer_id:
                raise ConflictError("FTP resource does not belong to the selected customer")
            self._require_suspended_ftp_customer(con, resource["customer_id"], "FTP resource changes")
            yield resource
            con.commit()

    @staticmethod
    def _domain_inventory(con: sqlite3.Connection) -> dict[str, tuple[str, ...]]:
        grouped: dict[str, list[str]] = {}
        for row in con.execute("""SELECT d.hostname,d.resource_id,r.kind FROM site_domains d
                                  LEFT JOIN resources r ON r.id=d.resource_id ORDER BY d.hostname"""):
            if row["kind"] != "site" or vhost_names.normalize_hostname(row["hostname"]) != row["hostname"]:
                raise StoreError("Invalid customer domain registry")
            grouped.setdefault("customer:" + row["resource_id"], []).append(row["hostname"])
        return {key: tuple(names) for key, names in grouped.items()}

    @staticmethod
    def _hostnames(values: list[str]) -> list[str]:
        if not isinstance(values, list) or not 1 <= len(values) <= 100:
            raise ValueError("Supply 1 to 100 concrete hostnames; use explicit release to remove all")
        return sorted({vhost_names.normalize_hostname(value) for value in values})

    @contextmanager
    def _domain_write(self):
        with self._namespace_guard():
            if not domains_enabled(self._project()):
                raise StoreError("Set MEOWHOME_CUSTOMER_DOMAINS_ENABLED=1 before reserving domains")
            con = self._connect()
            try:
                con.execute("BEGIN IMMEDIATE")
                yield con
                con.commit()
            finally:
                con.close()  # rolls back any failed operation

    def _check_domain_change(self, con: sqlite3.Connection, resource_id: str, names: list[str]) -> None:
        inventory = vhost_names.inspect_inventory(self._project())
        inventory.update(self._domain_inventory(con))
        inventory["customer:" + resource_id] = tuple(names)
        try:
            vhost_names.assert_no_conflicts(inventory)
        except vhost_names.VhostPolicyError as exc:
            raise ConflictError(str(exc)) from exc

    @staticmethod
    def _site_record(con: sqlite3.Connection, resource_id: str) -> dict:
        row = con.execute("SELECT * FROM resources WHERE id=? AND kind='site'", (resource_id,)).fetchone()
        if row is None:
            raise NotFoundError("Site resource not found")
        return {**dict(row), "hostnames": [r[0] for r in con.execute(
            "SELECT hostname FROM site_domains WHERE resource_id=? ORDER BY hostname", (resource_id,))]}

    def list_site_domains(self) -> list[dict]:
        con = self._connect(readonly=True)
        try:
            con.execute("BEGIN")
            self._domain_inventory(con)  # do not hide invalid entries
            return [self._site_record(con, row[0]) for row in con.execute(
                "SELECT id FROM resources WHERE kind='site' ORDER BY id")]
        finally:
            con.close()

    def create_site(self, customer_id: str, hostnames: list[str]) -> dict:
        """Reserve exact names atomically; this creates no files or backend."""
        names = self._hostnames(hostnames)
        resource_id = self._id()
        with self._domain_write() as con:
            if not con.execute("SELECT 1 FROM customers WHERE id=?", (customer_id,)).fetchone():
                raise NotFoundError("Customer not found")
            self._check_domain_change(con, resource_id, names)
            con.execute("INSERT INTO resources(id,customer_id,kind) VALUES (?,?,'site')", (resource_id, customer_id))
            con.executemany("INSERT INTO site_domains(hostname,resource_id) VALUES (?,?)", ((n, resource_id) for n in names))
            return self._site_record(con, resource_id)

    def _set_site_domains(self, resource_id: str, names: list[str], expected_revision: int) -> dict:
        self._revision(expected_revision)
        with self._domain_write() as con:
            current = self._site_record(con, resource_id)
            if current["revision"] != expected_revision:
                raise ConflictError("Site revision conflict")
            self._check_domain_change(con, resource_id, names)
            if current["hostnames"] != names:
                con.execute("DELETE FROM site_domains WHERE resource_id=?", (resource_id,))
                con.executemany("INSERT INTO site_domains(hostname,resource_id) VALUES (?,?)", ((n, resource_id) for n in names))
                con.execute("UPDATE resources SET revision=revision+1 WHERE id=?", (resource_id,))
            return self._site_record(con, resource_id)

    def set_site_domains(self, resource_id: str, hostnames: list[str], expected_revision: int) -> dict:
        return self._set_site_domains(resource_id, self._hostnames(hostnames), expected_revision)

    def release_site_domains(self, resource_id: str, expected_revision: int) -> dict:
        """Explicit operator release; suspension never releases a name."""
        return self._set_site_domains(resource_id, [], expected_revision)

    def issue_session(self, principal_id: str, ttl: int = 3600) -> dict:
        self._ttl(ttl)
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            result = self._insert_session(con, principal_id, ttl)
            con.commit()
            return result
        finally:
            con.close()

    @staticmethod
    def _ttl(ttl: int, maximum: int = 86400) -> None:
        if type(ttl) is not int or not 1 <= ttl <= maximum:
            raise ValueError(f"ttl must be an integer from 1 to {maximum}")

    def _insert_session(self, con: sqlite3.Connection, principal_id: str, ttl: int) -> dict:
        row = con.execute("SELECT p.id,p.enabled,p.session_generation,c.status,c.session_generation AS customer_generation FROM principals p JOIN customers c ON c.id=p.customer_id WHERE p.id=?", (principal_id,)).fetchone()
        if row is None or not row["enabled"] or row["status"] != "active":
            raise AccessDeniedError()
        now = self._clock()
        token = secrets.token_urlsafe(32)
        expires_at = now + ttl
        con.execute("DELETE FROM sessions WHERE expires_at<=?", (now,))
        con.execute("INSERT INTO sessions VALUES (?,?,?,?,?)", (self._token_hash(token), principal_id, row["session_generation"], row["customer_generation"], expires_at))
        return {"principal_id": principal_id, "expires_at": expires_at, "token": token}

    @staticmethod
    def _password_bytes(password: str, *, new: bool = False) -> bytes:
        if not isinstance(password, str) or len(password) > 1024:
            raise ValueError("Password must contain at least 15 characters and at most 1024 UTF-8 bytes")
        try:
            value = password.encode("utf-8")
        except UnicodeError:
            raise ValueError("Password must be valid UTF-8") from None
        if len(value) > 1024 or (new and len(password) < 15):
            raise ValueError("Password must contain at least 15 characters and at most 1024 UTF-8 bytes")
        return value

    @staticmethod
    def _derive_password(password: bytes, salt: bytes) -> bytes:
        # Fixed bounded parameters; never accept resource costs from a record.
        # OWASP scrypt baseline, implemented by Python/OpenSSL, no custom KDF.
        try:
            return hashlib.scrypt(password, salt=salt, n=SCRYPT_N, r=SCRYPT_R,
                                  p=SCRYPT_P, maxmem=256 * 1024 * 1024, dklen=32)
        except (ValueError, AttributeError):
            raise StoreError("Password hashing is unavailable") from None

    @classmethod
    def _encode_password(cls, password: bytes) -> str:
        salt = secrets.token_bytes(16)
        digest = cls._derive_password(password, salt)
        return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${salt.hex()}${digest.hex()}"

    @classmethod
    def _verify_password(cls, password: bytes, encoded: str | None) -> bool:
        match = re.fullmatch(r"scrypt\$131072\$8\$1\$([0-9a-f]{32})\$([0-9a-f]{64})", encoded or "")
        # Missing/disabled accounts still perform the same bounded KDF. This is
        # not a claim of constant end-to-end network timing.
        salt = bytes.fromhex(match[1]) if match else bytes(16)
        expected = bytes.fromhex(match[2]) if match else bytes(32)
        actual = cls._derive_password(password, salt)
        return hmac.compare_digest(actual, expected) and match is not None

    def _consume_login_budget(self, con: sqlite3.Connection, login: str) -> bool:
        """Called only for a known principal; unknown names create no state."""
        now = self._clock()
        con.execute("DELETE FROM login_attempts WHERE window_start<=?", (now - LOGIN_WINDOW,))
        bucket = "login:" + hashlib.sha256(login.encode("ascii")).hexdigest()
        row = con.execute("SELECT attempts FROM login_attempts WHERE bucket=?", (bucket,)).fetchone()
        if row is not None and row["attempts"] >= LOGIN_ACCOUNT_LIMIT:
            return False
        con.execute("""INSERT INTO login_attempts VALUES (?,?,1)
            ON CONFLICT(bucket) DO UPDATE SET attempts=attempts+1""", (bucket, now))
        return True

    def issue_password_setup(self, principal_id: str, expected_revision: int, ttl: int = 900) -> dict:
        """Operator reset/onboarding: revoke access now, return one secret once."""
        self._revision(expected_revision)
        self._ttl(ttl, 3600)
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            row = con.execute("SELECT p.revision,p.session_generation,c.session_generation AS cg FROM principals p JOIN customers c ON c.id=p.customer_id WHERE p.id=?", (principal_id,)).fetchone()
            if row is None:
                raise NotFoundError("Principal not found")
            if row["revision"] != expected_revision:
                raise ConflictError("Principal revision conflict")
            token = secrets.token_urlsafe(32)
            expires_at = self._clock() + ttl
            con.execute("UPDATE principals SET revision=revision+1,session_generation=session_generation+1 WHERE id=?", (principal_id,))
            con.execute("DELETE FROM passwords WHERE principal_id=?", (principal_id,))
            con.execute("DELETE FROM password_setups WHERE principal_id=?", (principal_id,))
            con.execute("INSERT INTO password_setups VALUES (?,?,?,?,?)", (principal_id, self._token_hash(token), expires_at, row["session_generation"] + 1, row["cg"]))
            con.commit()
            return {"principal_id": principal_id, "expires_at": expires_at, "token": token, "revision": row["revision"] + 1}
        finally:
            con.close()

    def complete_password_setup(self, token: str, password: str) -> None:
        digest = self._token_hash(token)
        value = self._password_bytes(password, new=True)
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            row = con.execute("""SELECT p.id AS principal_id,p.enabled,p.session_generation AS pg,
                c.status,c.session_generation AS cg,s.expires_at,s.principal_generation,s.customer_generation
                FROM password_setups s JOIN principals p ON p.id=s.principal_id
                JOIN customers c ON c.id=p.customer_id WHERE s.token_hash=?""", (digest,)).fetchone()
            if not self._session_active(row):
                raise AccessDeniedError()
            encoded = self._encode_password(value)
            con.execute("INSERT INTO passwords VALUES (?,?)", (row["principal_id"], encoded))
            con.execute("DELETE FROM password_setups WHERE principal_id=?", (row["principal_id"],))
            con.execute("UPDATE principals SET revision=revision+1,session_generation=session_generation+1 WHERE id=?", (row["principal_id"],))
            con.commit()
        finally:
            con.close()

    def authenticate(self, login: str, password: str, ttl: int = 3600) -> dict:
        """Verify credentials and issue a scoped session; denies are generic.

        Durable budgets include successful and failed attempts. The transaction
        serializes the KDF per store; an HTTP adapter must still bound its queue.
        """
        self._ttl(ttl)
        if not isinstance(login, str) or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", login) is None:
            raise AccessDeniedError()
        try:
            value = self._password_bytes(password)
        except ValueError:
            raise AccessDeniedError() from None
        login = login.lower()
        con = self._connect()
        result = None
        try:
            con.execute("BEGIN IMMEDIATE")
            row = con.execute("""SELECT p.id,p.enabled,c.status,w.encoded FROM principals p
                JOIN customers c ON c.id=p.customer_id LEFT JOIN passwords w ON w.principal_id=p.id
                WHERE p.login=?""", (login,)).fetchone()
            if row is None or self._consume_login_budget(con, login):
                verified = self._verify_password(value, row["encoded"] if row else None)
                if verified and row["enabled"] and row["status"] == "active":
                    result = self._insert_session(con, row["id"], ttl)
            # Failed attempts must survive the subsequent AccessDeniedError.
            con.commit()
        finally:
            con.close()
        if result is None:
            raise AccessDeniedError()
        return result

    def _session_active(self, row: sqlite3.Row | None) -> bool:
        return (row is not None and bool(row["enabled"]) and row["status"] == "active"
                and row["expires_at"] > self._clock() and row["pg"] == row["principal_generation"]
                and row["cg"] == row["customer_generation"])

    def change_password(self, token: str, current_password: str, new_password: str) -> None:
        digest = self._token_hash(token)
        new_value = self._password_bytes(new_password, new=True)
        try:
            current_value = self._password_bytes(current_password)
        except ValueError:
            raise AccessDeniedError() from None
        con = self._connect()
        changed = False
        try:
            con.execute("BEGIN IMMEDIATE")
            row = con.execute("""SELECT p.id AS principal_id,p.login,p.enabled,p.session_generation AS pg,
                c.status,c.session_generation AS cg,s.expires_at,s.principal_generation,s.customer_generation,w.encoded
                FROM sessions s JOIN principals p ON p.id=s.principal_id
                JOIN customers c ON c.id=p.customer_id LEFT JOIN passwords w ON w.principal_id=p.id
                WHERE s.token_hash=?""", (digest,)).fetchone()
            if row is None or self._consume_login_budget(con, row["login"]):
                verified = self._verify_password(current_value, row["encoded"] if row else None)
                if verified and self._session_active(row):
                    encoded = self._encode_password(new_value)
                    con.execute("UPDATE passwords SET encoded=? WHERE principal_id=?", (encoded, row["principal_id"]))
                    con.execute("DELETE FROM password_setups WHERE principal_id=?", (row["principal_id"],))
                    con.execute("UPDATE principals SET revision=revision+1,session_generation=session_generation+1 WHERE id=?", (row["principal_id"],))
                    changed = True
            con.commit()
        finally:
            con.close()
        if not changed:
            raise AccessDeniedError()

    def revoke_session(self, token: str) -> None:
        digest = self._token_hash(token)
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            con.execute("DELETE FROM sessions WHERE token_hash=?", (digest,))
            con.commit()
        finally:
            con.close()

    @contextmanager
    def customer_operation(self, token: str, action: str, resource_id: str) -> Iterator[CustomerPermit]:
        """Authorize backend work with lock order namespace -> SQLite.

        The callback must not invoke operator VHost/lifecycle/registry operations
        (including over HTTP). Those are separate, non-nestable transactions.
        """
        digest = self._token_hash(token)
        if (not isinstance(action, str) or len(action) > 64
                or not isinstance(resource_id, str) or re.fullmatch(r"[0-9a-f]{32}", resource_id) is None):
            raise AccessDeniedError()
        self._check_path()
        with self._namespace_guard():
            with self._customer_operation_locked(digest, action, resource_id) as permit:
                yield permit

    @contextmanager
    def _customer_operation_locked(self, digest: str, action: str, resource_id: str) -> Iterator[CustomerPermit]:
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            row = con.execute("""SELECT p.id AS principal_id,p.enabled,p.session_generation AS pg,
                c.id AS customer_id,c.status,c.session_generation AS cg,r.id AS resource_id,r.kind,
                s.principal_generation,s.customer_generation,s.expires_at
                FROM sessions s JOIN principals p ON p.id=s.principal_id
                JOIN customers c ON c.id=p.customer_id JOIN resources r ON r.customer_id=c.id
                WHERE s.token_hash=? AND r.id=?""", (digest, resource_id)).fetchone()
            if (not self._session_active(row)
                    or action not in RESOURCE_ACTIONS.get(row["kind"], ())):
                raise AccessDeniedError()
            yield CustomerPermit(row["customer_id"], row["principal_id"], row["resource_id"], row["kind"], action)
            con.commit()
        except Exception:
            if con.in_transaction:
                con.rollback()
            raise
        finally:
            con.close()

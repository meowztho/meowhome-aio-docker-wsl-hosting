#!/usr/bin/env python3
from __future__ import annotations

import getpass
import hmac
import json
import os
import pathlib
import re
import sqlite3
import stat
import subprocess
import sys
import time
from contextlib import closing
from typing import Any, Tuple

# The FTP tool is also shipped as a directly executable script. Add the shared
# tools directory so both that form and package/spec-based imports use the one
# canonical engine policy implementation.
TOOLS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if TOOLS_DIR not in sys.path:
    sys.path.insert(0, TOOLS_DIR)
from runtime_engine import EnginePolicyError, assert_engine, read_env

BASE = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
DB_PATH = os.path.join(BASE, "ftp", "users.sqlite")
HTDOCS = os.path.join(BASE, "htdocs")
ENV_PATH = os.path.join(BASE, ".env")
COMPOSE_OVERRIDE_PATH = os.path.join(BASE, "docker-compose.override.yml")
GENERATED_OVERRIDE_MARKER = "# MEOWHOME-GENERATED: ftp-domain-views-v1"
FTP_VIEW_ROOT = "/srv/meowftp/views"
USERNAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
# openssl passwd reads at most 256 password bytes from each input line.
FTP_PASSWORD_MAX_BYTES = 256


def assert_runtime_engine() -> None:
    try:
        assert_engine(pathlib.Path(BASE))
    except EnginePolicyError:
        raise SystemExit("[ERR] Docker engine policy validation failed; FTP operation refused.") from None


def sh(cmd: list[str], *, cwd: str | None = None) -> None:
    subprocess.check_call(cmd, cwd=cwd)


def sh_out(cmd: list[str], *, input_text: str | None = None) -> str:
    return subprocess.check_output(cmd, input=input_text, text=True).strip()


def host_uid_gid() -> Tuple[int, int]:
    values = read_env(pathlib.Path(ENV_PATH), strict_keys=("PUID", "PGID", "FTP_HOST_UID", "FTP_HOST_GID"),
                      allow_repeated=True)
    uid = int(values.get("PUID", values.get("FTP_HOST_UID", "1000")) or "1000")
    gid = int(values.get("PGID", values.get("FTP_HOST_GID", "1000")) or "1000")
    return uid, gid


def _ensure_db_owner(database_path=None) -> None:
    if database_path is not None:
        path = pathlib.Path(database_path)
        values = read_env(path.parent.parent / ".env", strict_keys=("PUID", "PGID"))
        ids = []
        for key in ("PUID", "PGID"):
            value = values.get(key, "")
            if not re.fullmatch(r"[0-9]{1,10}", value) or not 0 < int(value) <= 2**31 - 1:
                raise ValueError(f"{key} must specify a positive project identity")
            ids.append(int(value))
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise ValueError("FTP account database must be a regular, singly linked file")
            if stat.S_IMODE(info.st_mode) != 0o600:
                os.fchmod(fd, 0o600)
            if (info.st_uid, info.st_gid) != tuple(ids):
                os.fchown(fd, *ids)
        finally:
            os.close(fd)
        return
    try:
        os.chmod(DB_PATH, 0o600)
        if os.geteuid() == 0:
            uid, gid = host_uid_gid()
            os.chown(DB_PATH, uid, gid)
    except OSError:
        pass


def _initialize_db(con: sqlite3.Connection, *, migrate_private: bool = True) -> None:
    con.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
          username TEXT PRIMARY KEY,
          pass_hash TEXT NOT NULL,
          home_rel TEXT NOT NULL DEFAULT '',
          enabled INTEGER NOT NULL DEFAULT 1
        )
        """
    )
    columns = {row[1] for row in con.execute("PRAGMA table_info(users)")}
    if "access_mode" not in columns:
        con.execute("ALTER TABLE users ADD COLUMN access_mode TEXT NOT NULL DEFAULT 'legacy'")
    con.execute(
        """
        CREATE TABLE IF NOT EXISTS user_domains (
          username TEXT NOT NULL,
          domain TEXT NOT NULL,
          PRIMARY KEY (username, domain),
          FOREIGN KEY (username) REFERENCES users(username) ON DELETE CASCADE
        )
        """
    )
    if migrate_private:
        con.execute(
            """
            UPDATE users
               SET access_mode = CASE WHEN home_rel = '' THEN 'all' ELSE 'path' END
             WHERE access_mode IS NULL OR access_mode = '' OR access_mode = 'legacy'
            """
        )
    con.execute("""CREATE TABLE IF NOT EXISTS user_resource_bindings (
        username TEXT PRIMARY KEY REFERENCES users(username) ON DELETE CASCADE,
        resource_id TEXT NOT NULL UNIQUE)""")
    con.execute("""CREATE TABLE IF NOT EXISTS user_sites (
        username TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
        site_resource_id TEXT NOT NULL, PRIMARY KEY(username, site_resource_id))""")
    con.execute("""CREATE VIEW IF NOT EXISTS private_users AS SELECT u.* FROM users u
        WHERE NOT EXISTS (SELECT 1 FROM user_resource_bindings b WHERE b.username=u.username)""")


def db() -> sqlite3.Connection:
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    con = sqlite3.connect(DB_PATH)
    try:
        con.execute("PRAGMA foreign_keys=ON")
        with con:
            con.execute("BEGIN IMMEDIATE")
            _initialize_db(con)
        _ensure_db_owner()
        return con
    except BaseException:
        con.close()
        raise


def validate_username(username: str) -> str:
    value = username.strip()
    if not USERNAME_RE.fullmatch(value):
        raise SystemExit("Username muss 1-32 Zeichen lang sein und darf nur A-Z, a-z, 0-9, _ und - enthalten.")
    return value


def validate_ftp_password(password: str) -> None:
    if (not isinstance(password, str) or not password or any(c in password for c in "\r\n\0")
            or len(password.encode("utf-8")) > FTP_PASSWORD_MAX_BYTES):
        raise ValueError(f"Supply one FTP password of at most {FTP_PASSWORD_MAX_BYTES} UTF-8 bytes")


def hash_pw_sha512_crypt(password: str, *, salt: str | None = None) -> str:
    try:
        validate_ftp_password(password)
    except ValueError as exc:
        raise SystemExit(str(exc)) from None
    cmd = ["openssl", "passwd", "-6", "-stdin"]
    if salt is not None:
        if not re.fullmatch(r"[./A-Za-z0-9]{1,16}", salt):
            raise ValueError("Invalid FTP password salt")
        cmd.extend(["-salt", salt])
    out = sh_out(cmd, input_text=password + "\n")
    if not out.startswith("$6$"):
        raise RuntimeError("Password hash generation failed.")
    return out


def prompt_password() -> str:
    p1 = getpass.getpass("Passwort: ")
    p2 = getpass.getpass("Passwort (wiederholen): ")
    if not p1 or p1 != p2:
        raise SystemExit("Passwoerter stimmen nicht ueberein oder sind leer.")
    return p1


def stored_password_matches(password: str, encoded: str) -> bool:
    salt = re.fullmatch(r"\$6\$([./A-Za-z0-9]{1,16})\$[./A-Za-z0-9]{86}", encoded or "")
    return bool(salt and hmac.compare_digest(hash_pw_sha512_crypt(password, salt=salt[1]), encoded))


def confirm(msg: str) -> None:
    ans = input(f"{msg} (yes/no): ").strip().lower()
    if ans != "yes":
        raise SystemExit("Abgebrochen.")


def require_all_access_confirmation(home_rel: str, allow_all: bool = False) -> None:
    if home_rel or allow_all:
        return
    confirm("home_rel ist leer -> User sieht ALLE Domain-Ordner unter htdocs. Fortfahren?")


def normalize_home_rel(home_rel: str) -> str:
    raw = (home_rel or "").strip().replace("\\", "/")
    if raw in ("", ".", "./"):
        return ""
    if raw.startswith("/"):
        raise SystemExit("Ungueltiger Pfad (absolute Pfade nicht erlaubt).")
    parts = [part for part in raw.split("/") if part not in ("", ".")]
    if not parts or any(part == ".." for part in parts):
        raise SystemExit("Ungueltiger Pfad (.. nicht erlaubt).")
    normalized = "/".join(parts)
    root = pathlib.Path(HTDOCS)
    if root.is_symlink():
        raise SystemExit("FTP-Wurzel htdocs darf kein Symlink sein.")
    root = root.resolve()
    target = root
    for part in parts:
        target = target / part
        if target.is_symlink():
            raise SystemExit(f"Symlink-Komponenten sind als FTP-Wurzel nicht erlaubt: {normalized}")
    target = target.resolve()
    try:
        target.relative_to(root)
    except ValueError:
        raise SystemExit("Ungueltiger Pfad ausserhalb von htdocs.")
    return normalized


def available_domains() -> list[str]:
    root = pathlib.Path(HTDOCS)
    if not root.is_dir():
        return []
    domains: list[str] = []
    for child in root.iterdir():
        try:
            if not child.is_symlink() and child.is_dir() and not child.name.startswith("."):
                domains.append(child.name)
        except OSError:
            continue
    return sorted(domains, key=str.casefold)


def normalize_domain(domain: str, *, require_exists: bool = True) -> str:
    value = (domain or "").strip()
    if not value or value in {".", ".."} or "/" in value or "\\" in value or "\x00" in value:
        raise SystemExit(f"Ungueltige Domain/Top-Level-Ordnerzuweisung: {domain!r}")
    root = pathlib.Path(HTDOCS)
    if root.is_symlink():
        raise SystemExit("FTP-Wurzel htdocs darf kein Symlink sein.")
    root = root.resolve()
    target = root / value
    if require_exists and not target.is_dir():
        raise SystemExit(f"Domain-Ordner existiert nicht unter htdocs/: {value}")
    if target.is_symlink():
        raise SystemExit(f"Symlink-Domainordner sind als FTP-Wurzel nicht erlaubt: {value}")
    try:
        target.resolve().relative_to(root)
    except ValueError:
        raise SystemExit(f"Ungueltige Domain ausserhalb von htdocs/: {value}")
    return value


def normalize_domains(domains: list[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for raw in domains:
        value = normalize_domain(raw)
        if value not in seen:
            seen.add(value)
            out.append(value)
    if not out:
        raise SystemExit("Mindestens eine Domain muss zugewiesen werden.")
    return out


def ensure_home_dir(home_rel: str) -> None:
    home_rel = normalize_home_rel(home_rel)
    if home_rel == "":
        return
    root = pathlib.Path(HTDOCS)
    flags = os.O_DIRECTORY | os.O_NOFOLLOW
    traverse = getattr(os, "O_PATH", os.O_RDONLY) | flags
    uid, gid = host_uid_gid()
    parent = os.open(root.parent, traverse)
    try:
        for name in (root.name, *home_rel.split("/")):
            try:
                child = os.open(name, traverse, dir_fd=parent)
            except FileNotFoundError:
                try:
                    os.mkdir(name, 0o700, dir_fd=parent)
                except FileExistsError:
                    child = os.open(name, traverse, dir_fd=parent)
                else:
                    child = os.open(name, os.O_RDONLY | flags, dir_fd=parent)
                    try:
                        info = os.fstat(child)
                        if (info.st_uid, info.st_gid) != (uid, gid):
                            os.fchown(child, uid, gid)
                        os.fchmod(child, 0o2775)
                    except OSError:
                        try:
                            if os.path.samestat(os.fstat(child), os.stat(name, dir_fd=parent, follow_symlinks=False)):
                                os.rmdir(name, dir_fd=parent)
                        finally:
                            os.close(child)
                        raise
            os.close(parent)
            parent = child
        info = os.fstat(parent)
        if (info.st_uid, info.st_gid) != (uid, gid) or (info.st_mode & 0o700) != 0o700:
            print(f"[WARN] FTP-Home {home_rel!r}: bestehende Rechte "
                  f"{info.st_uid}:{info.st_gid} {stat.S_IMODE(info.st_mode):04o} beibehalten "
                  f"(FTP-Identitaet {uid}:{gid}). Diagnose: tools/meowhome.py doctor. "
                  "Explizite Reparatur des gesamten privaten htdocs: tools/permissions_hardening.sh --apply.",
                  file=sys.stderr)
    finally:
        os.close(parent)


def _domains_for(con: sqlite3.Connection, username: str) -> list[str]:
    return [row[0] for row in con.execute(
        "SELECT domain FROM user_domains WHERE username=? ORDER BY domain COLLATE NOCASE",
        (username,),
    )]


def _user_records(enabled_only: bool = False) -> list[dict[str, Any]]:
    where = " WHERE enabled=1" if enabled_only else ""
    with closing(db()) as con:
        rows = list(con.execute(
            f"SELECT username, pass_hash, home_rel, enabled, access_mode FROM private_users{where} ORDER BY username"
        ))
        result = []
        for username, pass_hash, home_rel, enabled, access_mode in rows:
            result.append({
                "username": username,
                "pass_hash": pass_hash,
                "home_rel": home_rel,
                "enabled": bool(enabled),
                "access_mode": access_mode,
                "domains": _domains_for(con, username),
            })
        return result


def _require_private(con: sqlite3.Connection, username: str) -> None:
    if con.execute("SELECT 1 FROM user_resource_bindings WHERE username=?", (username,)).fetchone():
        raise SystemExit("[ERR] Customer-bound FTP account is unavailable to private commands.")


def _private_precheck(username: str, *, require_exists: bool = False) -> None:
    with closing(db()) as con:
        _require_private(con, username)
        if require_exists and not con.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone():
            raise SystemExit("[ERR] User nicht gefunden.")


def _validate_auth_hash(pass_hash: str) -> None:
    if not isinstance(pass_hash, str) or not pass_hash.startswith("$6$") or any(c in pass_hash for c in "\r\n\0"):
        raise ValueError("Invalid FTP auth hash")


def _customer_resources(store: Any, resource_id: str, site_ids: list[str]) -> tuple[dict, list[str]]:
    if not isinstance(site_ids, (list, tuple)) or not 1 <= len(site_ids) <= 100:
        raise ValueError("One to 100 distinct site resources are required")
    if any(not isinstance(site, str) for site in site_ids) or len(set(site_ids)) != len(site_ids):
        raise ValueError("Distinct site resources are required")
    resource = store.get_resource(resource_id)
    if resource["kind"] != "ftp":
        raise ValueError("FTP resource required")
    for site_id in site_ids:
        site = store.get_resource(site_id)
        if site["kind"] != "site" or site["customer_id"] != resource["customer_id"]:
            raise ValueError("Site resource must belong to the FTP customer")
    return resource, sorted(site_ids)


def _account_database_path(database_path, *, existing: bool = True) -> pathlib.Path:
    path = pathlib.Path(database_path).absolute()
    if path.parent.is_symlink():
        raise ValueError("FTP account database directory must not be a symlink")
    try:
        info = path.lstat()
        regular = stat.S_ISREG(info.st_mode) and info.st_nlink == 1
    except FileNotFoundError:
        regular = not existing
    except OSError:
        regular = False
    if not regular:
        raise ValueError("FTP account database must be an existing regular file with a single hard link")
    return path


def _binding_columns(con: sqlite3.Connection) -> set[str]:
    return {row[1] for row in con.execute("PRAGMA table_info(user_resource_bindings)")}


def _public_customer_account(con: sqlite3.Connection, store: Any, resource_id: str,
                             *, has_revision: bool) -> dict[str, Any]:
    revision_sql = "b.revision" if has_revision else "1"
    row = con.execute(f"""SELECT b.username, u.enabled, u.access_mode, u.home_rel, {revision_sql}
        FROM user_resource_bindings b LEFT JOIN users u ON u.username=b.username
        WHERE b.resource_id=?""", (resource_id,)).fetchone()
    if row is None:
        raise ValueError("FTP resource has no bound account")
    username, enabled, mode, home, revision = row
    if (not isinstance(username, str) or not USERNAME_RE.fullmatch(username) or mode != "customer"
            or home != "" or enabled not in (0, 1) or type(revision) is not int or revision < 1):
        raise ValueError("Invalid customer FTP account")
    sites = [r[0] for r in con.execute(
        "SELECT site_resource_id FROM user_sites WHERE username=? ORDER BY site_resource_id", (username,))]
    _, sites = _customer_resources(store, resource_id, sites)
    return {"resource_id": resource_id, "username": username, "site_ids": sites,
            "enabled": bool(enabled), "revision": revision}


def customer_account_info(store: Any, resource_id: str, *, database_path) -> dict[str, Any]:
    """Read public metadata for an existing resource binding without migrating it."""
    if store.get_resource(resource_id)["kind"] != "ftp":
        raise ValueError("FTP resource required")
    path = _account_database_path(database_path)
    try:
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as con:
            con.execute("PRAGMA query_only=ON")
            con.execute("BEGIN")
            return _public_customer_account(con, store, resource_id, has_revision="revision" in _binding_columns(con))
    except sqlite3.Error:
        raise ValueError("FTP account database could not be read") from None


def customer_account_inventory(store: Any, customer_id: str, *, database_path) -> dict[str, Any]:
    """Operator view of reservations and configured accounts, without reading credential hashes."""
    def reservations(database_state):
        registry = store.ftp_inventory_resources(customer_id)
        return {"customer_id": registry["customer_id"], "sites": registry["sites"], "accounts": [],
                "unbound_resource_ids": registry["resource_ids"], "database_state": database_state}

    path = _account_database_path(database_path, existing=False)
    if not path.exists():
        return reservations("missing")
    try:
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as con:
            con.execute("PRAGMA query_only=ON")
            con.execute("BEGIN")
            tables = {row[0] for row in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            columns = {row[1] for row in con.execute("PRAGMA table_info(users)")}
            if not {"username", "pass_hash", "home_rel", "enabled"} <= columns:
                raise ValueError("FTP account database is incomplete")
            if not tables.intersection({"user_resource_bindings", "user_sites"}):
                if "access_mode" in columns and con.execute("SELECT 1 FROM users WHERE access_mode='customer' LIMIT 1").fetchone():
                    raise ValueError("FTP account bindings are missing")
                return reservations("legacy")
            if not {"user_resource_bindings", "user_sites"} <= tables:
                raise ValueError("FTP account database is incomplete")
            # A binding can only be created after its registry reservation and sites.
            # Read those immutable IDs after establishing the FTP database snapshot.
            result = reservations("ready")
            resources = result["unbound_resource_ids"]
            has_revision = "revision" in _binding_columns(con)
            bound = {row[0] for row in con.execute("SELECT resource_id FROM user_resource_bindings")}
            result["unbound_resource_ids"] = [rid for rid in resources if rid not in bound]
            result["accounts"] = [_public_customer_account(con, store, rid, has_revision=has_revision)
                                  for rid in resources if rid in bound]
            result["accounts"].sort(key=lambda item: item["username"])
            return result
    except sqlite3.Error:
        raise ValueError("FTP account database could not be read") from None


def set_customer_account_enabled(store: Any, resource_id: str, enabled: bool,
                                 expected_revision: int, *, database_path) -> dict[str, Any]:
    return update_customer_account(store, resource_id, expected_revision, database_path=database_path, enabled=enabled)


def update_customer_account(store: Any, resource_id: str, expected_revision: int, *, database_path,
                            enabled: bool | None = None, site_ids: list[str] | None = None,
                            password: str | None = None, expected_customer_id: str | None = None) -> dict[str, Any]:
    """Update the desired login, sites or password under the suspended customer's lock."""
    from hosting import ConflictError

    if type(expected_revision) is not int or expected_revision < 1:
        raise ValueError("A positive FTP account revision is required")
    if sum(value is not None for value in (enabled, site_ids, password)) != 1:
        raise ValueError("Select one FTP account change")
    if enabled is not None and type(enabled) is not bool:
        raise ValueError("A boolean enabled value is required")
    if password is not None:
        validate_ftp_password(password)
    with store.suspended_ftp_resource(resource_id, expected_customer_id):
        if site_ids is not None:
            _, site_ids = _customer_resources(store, resource_id, site_ids)
        path = _account_database_path(database_path)
        try:
            with closing(sqlite3.connect(path.as_uri() + "?mode=rw", uri=True)) as con, con:
                con.execute("PRAGMA foreign_keys=ON")
                con.execute("BEGIN IMMEDIATE")
                has_revision = "revision" in _binding_columns(con)
                account = _public_customer_account(con, store, resource_id, has_revision=has_revision)
                revision = account["revision"]
                if expected_revision not in (revision, revision - 1):
                    raise ConflictError("FTP account revision changed")
                username = account["username"]
                if password is not None:
                    encoded, = con.execute("SELECT pass_hash FROM users WHERE username=?", (username,)).fetchone()
                    if stored_password_matches(password, encoded):
                        return account
                elif account["enabled"] == enabled or account["site_ids"] == site_ids:
                    return account
                if expected_revision != revision:
                    raise ConflictError("FTP account revision changed")
                if not has_revision:
                    con.execute("ALTER TABLE user_resource_bindings ADD COLUMN revision INTEGER NOT NULL DEFAULT 1")
                binding = con.execute("""UPDATE user_resource_bindings SET revision=revision+1
                    WHERE resource_id=? AND username=? AND revision=?""", (resource_id, account["username"], revision))
                if binding.rowcount != 1:
                    raise ConflictError("FTP account revision changed")
                if password is not None:
                    con.execute("UPDATE users SET pass_hash=? WHERE username=?", (hash_pw_sha512_crypt(password), username))
                elif site_ids is not None:
                    con.execute("DELETE FROM user_sites WHERE username=?", (username,))
                    con.executemany("INSERT INTO user_sites(username, site_resource_id) VALUES(?,?)",
                                    ((username, site_id) for site_id in site_ids))
                    account["site_ids"] = site_ids
                else:
                    con.execute("UPDATE users SET enabled=? WHERE username=?", (enabled, username))
                    account["enabled"] = enabled
        except sqlite3.Error:
            raise ValueError("FTP account database could not be updated") from None
        return {**account, "revision": revision + 1}


def create_customer_account(store: Any, resource_id: str, username: str, password: str,
                            site_ids: list[str], *, database_path=None, confirm_password_on_retry=False) -> dict[str, Any]:
    """Internal inactive provisioning; resource ownership remains in HostingStore."""
    username = validate_username(username)
    validate_ftp_password(password)
    _, sites = _customer_resources(store, resource_id, site_ids)
    path = _account_database_path(DB_PATH if database_path is None else database_path, existing=False)
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        pass
    else:
        os.close(fd)
    with closing(sqlite3.connect(path.as_uri() + "?mode=rw", uri=True)) as con, con:
        con.execute("PRAGMA foreign_keys=ON")
        con.execute("BEGIN IMMEDIATE")
        columns = _binding_columns(con)
        row = con.execute("SELECT resource_id FROM user_resource_bindings WHERE username=?", (username,)).fetchone() if columns else None
        if row:
            if row[0] != resource_id:
                raise ValueError("FTP account association already exists")
            account = _public_customer_account(con, store, resource_id, has_revision="revision" in columns)
            if account["site_ids"] != sites:
                raise ValueError("FTP account association already exists")
            if confirm_password_on_retry:
                encoded, = con.execute("SELECT pass_hash FROM users WHERE username=?", (username,)).fetchone()
                if not stored_password_matches(password, encoded):
                    raise ValueError("FTP account already exists with different credentials")
            return {"username": username, "resource_id": resource_id, "site_ids": sites, "created": False}
        if columns and con.execute("SELECT 1 FROM user_resource_bindings WHERE resource_id=?", (resource_id,)).fetchone():
            raise ValueError("FTP account or resource already associated")
        if con.execute("PRAGMA table_info(users)").fetchone() and con.execute(
                "SELECT 1 FROM users WHERE username=?", (username,)).fetchone():
            raise ValueError("FTP account or resource already associated")
        _ensure_db_owner(database_path)
        _initialize_db(con, migrate_private=False)
        ph = hash_pw_sha512_crypt(password)
        con.execute("INSERT INTO users(username,pass_hash,home_rel,enabled,access_mode) VALUES(?,?,'',0,'customer')", (username, ph))
        con.execute("INSERT INTO user_resource_bindings(username,resource_id) VALUES(?,?)", (username, resource_id))
        con.executemany("INSERT INTO user_sites VALUES(?,?)", [(username, site) for site in sites])
    return {"username": username, "resource_id": resource_id, "site_ids": sites, "created": True}


def customer_account_records(customer_id: str, store: Any, *, database_path=None) -> list[dict[str, Any]]:
    """Internal credential records; fail closed on every binding, including other tenants."""
    path = _account_database_path(DB_PATH if database_path is None else database_path)

    result = []
    try:
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as con:
            con.execute("PRAGMA query_only=ON")
            con.execute("BEGIN")
            con.execute("SELECT username, site_resource_id FROM user_sites LIMIT 0")
            rows = con.execute("""SELECT b.username,b.resource_id,u.pass_hash,u.enabled,u.access_mode,u.home_rel
                FROM user_resource_bindings b LEFT JOIN users u ON u.username=b.username ORDER BY b.username""").fetchall()
            for username, resource_id, ph, enabled, mode, home in rows:
                if validate_username(username) != username or mode != "customer" or home != "" or enabled not in (0, 1):
                    raise ValueError("Invalid customer FTP account")
                _validate_auth_hash(ph)
                sites = [r[0] for r in con.execute("SELECT site_resource_id FROM user_sites WHERE username=? ORDER BY site_resource_id", (username,))]
                resource, sites = _customer_resources(store, resource_id, sites)
                if resource["customer_id"] == customer_id:
                    result.append({"username": username, "resource_id": resource_id,
                                   "customer_id": resource["customer_id"], "pass_hash": ph,
                                   "enabled": bool(enabled), "site_ids": sites})
    except sqlite3.Error:
        raise ValueError("FTP account database could not be read") from None
    return result


def render_auth(records: list[dict[str, Any]], resolved_roots: dict[str, str]) -> dict[str, Any]:
    """Pure shared auth rendering. Roots are supplied by a trusted path resolver."""
    users = []
    configs = {}
    for record in sorted(records, key=lambda r: r["username"]):
        username = record["username"]
        if validate_username(username) != username or username in configs:
            raise ValueError("Invalid or duplicate FTP username")
        ph = record["pass_hash"]
        _validate_auth_hash(ph)
        root = resolved_roots[username]
        if (not isinstance(root, str) or any(c in root for c in "\r\n\0") or
                not root.startswith("/") or root.startswith("//") or "\\" in root or str(pathlib.PurePosixPath(root)) != root or
                ".." in pathlib.PurePosixPath(root).parts):
            raise ValueError("Invalid FTP auth hash or resolved root")
        users.append(f"{username}\n{ph}\n")
        configs[username] = f"local_root={root}\n"
    return {"users.txt": "".join(users), "users.d": configs}


def _access_label(user: dict[str, Any]) -> str:
    mode = user["access_mode"]
    if mode == "all":
        return "all domains"
    if mode == "domains":
        domains = user["domains"]
        return ", ".join(domains) if domains else "INVALID: no domains"
    return user["home_rel"] or "all domains"


def cmd_list(as_json: bool = False) -> None:
    users = _user_records()
    if as_json:
        print(json.dumps({"users": [{k: v for k, v in u.items() if k != "pass_hash"} for u in users], "available_domains": available_domains()}, ensure_ascii=False, indent=2))
        return
    if not users:
        print("Keine User vorhanden.")
        return
    print(f"{'Username':<20} {'Enabled':<8} {'Mode':<10} {'Access':<50}")
    print("-" * 92)
    for user in users:
        print(f"{user['username']:<20} {'yes' if user['enabled'] else 'no':<8} {user['access_mode']:<10} {_access_label(user):<50}")


def _clear_domains(con: sqlite3.Connection, username: str) -> None:
    con.execute("DELETE FROM user_domains WHERE username=?", (username,))


def cmd_add(username: str, home_rel: str, password: str | None = None, allow_all: bool = False) -> None:
    username = validate_username(username)
    _private_precheck(username)
    home_rel = normalize_home_rel(home_rel)
    require_all_access_confirmation(home_rel, allow_all=allow_all)
    pw = prompt_password() if password is None or str(password) == "" else str(password)
    ph = hash_pw_sha512_crypt(pw)
    mode = "all" if home_rel == "" else "path"
    with closing(db()) as con:
        con.execute("BEGIN IMMEDIATE")
        _require_private(con, username)
        ensure_home_dir(home_rel)
        con.execute(
            """
            INSERT INTO users(username, pass_hash, home_rel, enabled, access_mode)
            VALUES(?,?,?,?,?)
            ON CONFLICT(username) DO UPDATE SET
              pass_hash=excluded.pass_hash,
              home_rel=excluded.home_rel,
              enabled=1,
              access_mode=excluded.access_mode
            """,
            (username, ph, home_rel, 1, mode),
        )
        _clear_domains(con, username)
        con.commit()
    print(f"[OK] User '{username}' gespeichert ({_access_label({'access_mode': mode, 'home_rel': home_rel, 'domains': []})})")
    print("[WARN] Fuehre 'meowftp.py apply' aus um Aenderungen zu aktivieren!")


def cmd_del(username: str) -> None:
    username = validate_username(username)
    _private_precheck(username)
    with closing(db()) as con:
        con.execute("BEGIN IMMEDIATE")
        _require_private(con, username)
        _clear_domains(con, username)
        cur = con.execute("DELETE FROM users WHERE username=?", (username,))
        con.commit()
        changed = cur.rowcount
    if changed == 0:
        print("[ERR] User nicht gefunden.")
    else:
        print(f"[OK] User '{username}' geloescht")
        print("[WARN] Fuehre 'meowftp.py apply' aus um Aenderungen zu aktivieren!")


def cmd_enable(username: str, enabled: int) -> None:
    username = validate_username(username)
    _private_precheck(username)
    with closing(db()) as con:
        con.execute("BEGIN IMMEDIATE")
        _require_private(con, username)
        cur = con.execute("UPDATE users SET enabled=? WHERE username=?", (enabled, username))
        con.commit()
        changed = cur.rowcount
    if changed == 0:
        print("[ERR] User nicht gefunden.")
    else:
        status = "aktiviert" if enabled else "deaktiviert"
        print(f"[OK] User '{username}' {status}")
        print("[WARN] Fuehre 'meowftp.py apply' aus um Aenderungen zu aktivieren!")


def cmd_passwd(username: str, password: str | None = None) -> None:
    username = validate_username(username)
    _private_precheck(username, require_exists=True)
    pw = prompt_password() if password is None or str(password) == "" else str(password)
    ph = hash_pw_sha512_crypt(pw)
    with closing(db()) as con:
        con.execute("BEGIN IMMEDIATE")
        _require_private(con, username)
        row = con.execute("SELECT username FROM users WHERE username=?", (username,)).fetchone()
        if not row:
            raise SystemExit("[ERR] User nicht gefunden.")
        con.execute("UPDATE users SET pass_hash=? WHERE username=?", (ph, username))
        con.commit()
    print(f"[OK] User '{username}' password updated")
    print("[WARN] Fuehre 'meowftp.py apply' aus um Aenderungen zu aktivieren!")


def cmd_home(username: str, home_rel: str, allow_all: bool = False) -> None:
    username = validate_username(username)
    _private_precheck(username)
    home_rel = normalize_home_rel(home_rel)
    require_all_access_confirmation(home_rel, allow_all=allow_all)
    mode = "all" if home_rel == "" else "path"
    with closing(db()) as con:
        con.execute("BEGIN IMMEDIATE")
        _require_private(con, username)
        ensure_home_dir(home_rel)
        cur = con.execute(
            "UPDATE users SET home_rel=?, access_mode=? WHERE username=?",
            (home_rel, mode, username),
        )
        if cur.rowcount:
            _clear_domains(con, username)
        con.commit()
        changed = cur.rowcount
    if changed == 0:
        print("[ERR] User nicht gefunden.")
    else:
        print(f"[OK] User '{username}' access='{_access_label({'access_mode': mode, 'home_rel': home_rel, 'domains': []})}'")
        print("[WARN] Fuehre 'meowftp.py apply' aus um Aenderungen zu aktivieren!")


def cmd_assign(username: str, domains: list[str]) -> None:
    username = validate_username(username)
    _private_precheck(username)
    normalized = normalize_domains(domains)
    with closing(db()) as con:
        con.execute("BEGIN IMMEDIATE")
        _require_private(con, username)
        if not con.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone():
            raise SystemExit("[ERR] User nicht gefunden.")
        con.execute("UPDATE users SET home_rel='', access_mode='domains' WHERE username=?", (username,))
        _clear_domains(con, username)
        con.executemany(
            "INSERT INTO user_domains(username, domain) VALUES(?,?)",
            [(username, domain) for domain in normalized],
        )
        con.commit()
    print(f"[OK] User '{username}' Domains: {', '.join(normalized)}")
    print("[WARN] Fuehre 'meowftp.py apply' aus um Aenderungen zu aktivieren!")


def cmd_all(username: str) -> None:
    username = validate_username(username)
    _private_precheck(username)
    with closing(db()) as con:
        con.execute("BEGIN IMMEDIATE")
        _require_private(con, username)
        cur = con.execute("UPDATE users SET home_rel='', access_mode='all' WHERE username=?", (username,))
        if cur.rowcount:
            _clear_domains(con, username)
        con.commit()
        changed = cur.rowcount
    if changed == 0:
        raise SystemExit("[ERR] User nicht gefunden.")
    print(f"[OK] User '{username}' hat Vollzugriff auf alle Domains.")
    print("[WARN] Fuehre 'meowftp.py apply' aus um Aenderungen zu aktivieren!")


def _compose_override_content(users: list[dict[str, Any]]) -> str | None:
    mounts: list[tuple[str, str]] = []
    for user in users:
        if user["access_mode"] != "domains":
            continue
        domains = normalize_domains(user["domains"])
        if len(domains) == 1:
            continue
        for domain in domains:
            normalize_domain(domain)
            source = f"${{MEOWHOME_HOST_PROJECT_DIR:-.}}/htdocs/{domain}"
            target = f"{FTP_VIEW_ROOT}/{user['username']}/{domain}"
            mounts.append((source, target))
    if not mounts:
        return None
    lines = [GENERATED_OVERRIDE_MARKER, "services:", "  ftp:", "    volumes:"]
    for source, target in mounts:
        lines.extend([
            "      - type: bind",
            f"        source: {json.dumps(source)}",
            f"        target: {json.dumps(target)}",
        ])
    lines.append("")
    return "\n".join(lines)


def write_compose_override(users: list[dict[str, Any]]) -> bool:
    content = _compose_override_content(users)
    path = pathlib.Path(COMPOSE_OVERRIDE_PATH)
    if path.exists():
        existing = path.read_text(encoding="utf-8", errors="replace")
        if not existing.startswith(GENERATED_OVERRIDE_MARKER):
            if content is not None:
                raise SystemExit(
                    "[ERR] docker-compose.override.yml existiert bereits und gehoert nicht MeowHome. "
                    "Multi-Domain-FTP kann diesen Benutzer-Override nicht sicher ueberschreiben."
                )
            return False
    if content is None:
        if path.exists() and path.read_text(encoding="utf-8", errors="replace").startswith(GENERATED_OVERRIDE_MARKER):
            path.unlink()
            return True
        return False
    path.write_text(content, encoding="utf-8")
    try:
        os.chmod(path, 0o644)
        if os.geteuid() == 0:
            uid, gid = host_uid_gid()
            os.chown(path, uid, gid)
    except OSError:
        pass
    return True


def docker_compose_cmd() -> list[str]:
    try:
        subprocess.check_call(
            ["docker", "compose", "version"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return ["docker", "compose"]
    except Exception:
        return ["docker-compose"]


def compose(args: list[str], *, check: bool = True) -> subprocess.CompletedProcess[Any]:
    return subprocess.run(docker_compose_cmd() + args, cwd=BASE, check=check)


def wait_for_container(container_id: str, max_wait: int = 90) -> None:
    print("[WAIT] Warte auf FTP Container...")
    last_err = ""
    for _ in range(max_wait):
        try:
            subprocess.run(
                ["docker", "exec", container_id, "test", "-d", "/etc/vsftpd"],
                capture_output=True,
                check=True,
                timeout=5,
            )
            print("[OK] Container ist bereit")
            return
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, FileNotFoundError) as exc:
            last_err = str(exc)
            time.sleep(1)
    try:
        logs = subprocess.run(
            ["docker", "logs", "--tail", "80", container_id],
            capture_output=True,
            text=True,
            timeout=10,
        )
        print("----- meowhome_ftp logs (tail 80) -----")
        print(logs.stdout)
        print(logs.stderr)
    except Exception:
        pass
    raise SystemExit(f"[ERR] Container startet nicht korrekt (nach {max_wait}s). Last error: {last_err}")


def _local_root_for(user: dict[str, Any]) -> str:
    mode = user["access_mode"]
    if mode == "all":
        return "/var/www"
    if mode == "domains":
        domains = normalize_domains(user["domains"])
        if len(domains) == 1:
            return f"/var/www/{domains[0]}"
        return f"{FTP_VIEW_ROOT}/{user['username']}"
    if mode != "path":
        raise SystemExit(f"[ERR] FTP User '{user['username']}' hat einen ungueltigen Zugriffsmodus: {mode}")
    home_rel = normalize_home_rel(user["home_rel"])
    if not home_rel:
        raise SystemExit(f"[ERR] FTP User '{user['username']}' hat access_mode=path ohne eingeschraenkten Pfad.")
    return f"/var/www/{home_rel}"


def _validate_user_access(user: dict[str, Any]) -> None:
    mode = user["access_mode"]
    if mode == "all":
        return
    if mode == "path":
        user["home_rel"] = normalize_home_rel(user["home_rel"])
        if not user["home_rel"]:
            raise SystemExit(f"[ERR] FTP User '{user['username']}' hat access_mode=path ohne eingeschraenkten Pfad.")
        return
    if mode == "domains":
        user["domains"] = normalize_domains(user["domains"])
        return
    raise SystemExit(f"[ERR] FTP User '{user['username']}' hat einen ungueltigen Zugriffsmodus: {mode}")


def apply() -> None:
    if os.geteuid() != 0:
        print("[WARN] apply benoetigt sudo/root")
        try:
            sudo_path = sh_out(["which", "sudo"])
        except Exception:
            sudo_path = ""
        if sudo_path:
            print("Starte erneut mit sudo...")
            os.execvp("sudo", ["sudo", sys.executable] + sys.argv)
        raise SystemExit("[ERR] sudo nicht verfuegbar. Bitte 'apply' als root ausfuehren.")

    # This check runs after privilege escalation and before FTP DB migration,
    # generated override writes, Compose calls, or container operations.
    assert_runtime_engine()

    print("=" * 60)
    print("MeowFTP Apply - Aktiviere User-Aenderungen")
    print("=" * 60)

    users = _user_records(enabled_only=True)
    print(f"1/8 Gefunden: {len(users)} aktive User")

    for user in users:
        _validate_user_access(user)
        if user["access_mode"] == "path":
            ensure_home_dir(user["home_rel"])

    auth = render_auth(users, {user["username"]: _local_root_for(user) for user in users})

    print("2/8 Erzeuge FTP-Domain-View (Compose Override)...")
    changed_override = write_compose_override(users)
    if changed_override:
        print("   docker-compose.override.yml aktualisiert")

    print("3/8 Reconcile FTP Container...")
    compose(["up", "-d", "--force-recreate", "ftp"])
    container_id = subprocess.check_output(docker_compose_cmd() + ["ps", "-q", "ftp"], cwd=BASE, text=True).strip()
    if not re.fullmatch(r"[a-f0-9]{12,64}", container_id):
        raise SystemExit("[ERR] Für dieses Projekt wurde kein eindeutiger FTP-Container gefunden.")
    wait_for_container(container_id)

    users_txt_content = auth["users.txt"]
    print("4/8 Schreibe users.txt und users.db...")
    subprocess.run(
        ["docker", "exec", "-i", container_id, "sh", "-c", "cat > /etc/vsftpd/users.txt"],
        input=users_txt_content.encode(),
        check=True,
    )
    try:
        subprocess.run(["docker", "exec", container_id, "which", "db5.3_load"], capture_output=True, check=True)
        db_cmd = "db5.3_load"
    except subprocess.CalledProcessError:
        db_cmd = "db_load"
    subprocess.run(
        ["docker", "exec", container_id, "sh", "-c", f"cd /etc/vsftpd && rm -f users.db && {db_cmd} -T -t hash -f users.txt users.db"],
        check=True,
    )

    print("5/8 Erstelle User-Configs...")
    subprocess.run(["docker", "exec", container_id, "sh", "-c", "rm -f /etc/vsftpd/users.d/*"], check=True)
    for user in users:
        subprocess.run(
            ["docker", "exec", "-i", container_id, "sh", "-c", f"cat > /etc/vsftpd/users.d/{user['username']}"],
            input=auth["users.d"][user["username"]].encode(),
            check=True,
        )

    print("6/8 Setze Permissions...")
    subprocess.run(
        [
            "docker", "exec", container_id, "sh", "-c",
            "chown root:root /etc/vsftpd/vsftpd.conf /etc/vsftpd/users.txt /etc/vsftpd/users.db; "
            "chmod 600 /etc/vsftpd/vsftpd.conf /etc/vsftpd/users.txt /etc/vsftpd/users.db; "
            "chown root:root /etc/vsftpd/users.d; chmod 755 /etc/vsftpd/users.d; "
            "find /etc/vsftpd/users.d -type f -exec chmod 600 {} \\;",
        ],
        check=True,
    )

    print("7/8 Restart FTP Service...")
    subprocess.run(["docker", "restart", container_id], check=True)
    wait_for_container(container_id)

    print("8/8 Pruefe generierten User-State...")
    expected = sorted(user["username"] for user in users)
    proc = subprocess.run(
        ["docker", "exec", container_id, "sh", "-c", "find /etc/vsftpd/users.d -maxdepth 1 -type f -printf '%f\\n' | sort"],
        capture_output=True,
        text=True,
        check=True,
    )
    actual = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    if actual != expected:
        raise SystemExit(f"[ERR] FTP User-State stimmt nicht: expected={expected}, actual={actual}")
    print(f"[OK] Apply erfolgreich. Aktive User: {len(users)}")


def usage() -> None:
    print("\n".join([
        "",
        "MeowFTP - FTP User Management",
        "=" * 50,
        "",
        "Usage:",
        "  meowftp.py list [--json]",
        "  meowftp.py add <user> <htdocs_subfolder_or_empty> [password_optional|--password-stdin] [--allow-all]",
        "  meowftp.py del <user>",
        "  meowftp.py enable <user>",
        "  meowftp.py disable <user>",
        "  meowftp.py passwd <user> [password_optional|--password-stdin]",
        "  meowftp.py home <user> <htdocs_subfolder_or_empty> [--allow-all]",
        "  meowftp.py assign <user> <domain> [domain ...]",
        "  meowftp.py all <user>",
        "  meowftp.py apply",
        "",
        "Domain semantics:",
        "  1 assigned domain  -> FTP root is that domain's contents",
        "  2+ assigned domains -> FTP root lists only the assigned domain folders",
        "  all                  -> FTP root lists all htdocs folders",
        "",
    ]))


def main() -> int:
    if len(sys.argv) < 2:
        usage()
        return 2
    cmd = sys.argv[1].lower()
    try:
        # list() calls db(), which creates/migrates schema and updates access_mode;
        # it is therefore state-writing even though its user-facing intent is a
        # query. Keep it behind the same engine guard as other CLI commands.
        if cmd in {"list", "add", "del", "enable", "disable", "passwd", "home", "assign", "all"}:
            assert_runtime_engine()
        if cmd == "list":
            extra = sys.argv[2:]
            if any(x != "--json" for x in extra):
                raise SystemExit("list: unbekanntes Argument")
            cmd_list(as_json="--json" in extra)
        elif cmd == "add":
            if len(sys.argv) < 4:
                raise SystemExit("add benoetigt: <user> <htdocs_subfolder_or_empty> [password_optional] [--allow-all]")
            extra = sys.argv[4:]
            allow_all = "--allow-all" in extra
            password_stdin = "--password-stdin" in extra
            free_args = [x for x in extra if x not in {"--allow-all", "--password-stdin"}]
            if len(free_args) > 1 or (password_stdin and free_args):
                raise SystemExit("add: Passwort entweder als Argument oder via --password-stdin uebergeben.")
            password = sys.stdin.readline().rstrip("\n") if password_stdin else (free_args[0] if free_args else None)
            cmd_add(sys.argv[2], sys.argv[3], password, allow_all=allow_all)
        elif cmd == "del":
            if len(sys.argv) < 3:
                raise SystemExit("del benoetigt: <user>")
            cmd_del(sys.argv[2])
        elif cmd == "enable":
            if len(sys.argv) < 3:
                raise SystemExit("enable benoetigt: <user>")
            cmd_enable(sys.argv[2], 1)
        elif cmd == "disable":
            if len(sys.argv) < 3:
                raise SystemExit("disable benoetigt: <user>")
            cmd_enable(sys.argv[2], 0)
        elif cmd == "passwd":
            if len(sys.argv) < 3:
                raise SystemExit("passwd benoetigt: <user> [password_optional|--password-stdin]")
            if len(sys.argv) >= 4 and sys.argv[3] == "--password-stdin":
                password = sys.stdin.readline().rstrip("\n")
            else:
                password = sys.argv[3] if len(sys.argv) >= 4 else None
            cmd_passwd(sys.argv[2], password)
        elif cmd == "home":
            if len(sys.argv) < 4:
                raise SystemExit("home benoetigt: <user> <htdocs_subfolder_or_empty> [--allow-all]")
            extra = sys.argv[4:]
            if any(x != "--allow-all" for x in extra):
                raise SystemExit("home: unbekanntes Argument")
            cmd_home(sys.argv[2], sys.argv[3], allow_all="--allow-all" in extra)
        elif cmd == "assign":
            if len(sys.argv) < 4:
                raise SystemExit("assign benoetigt: <user> <domain> [domain ...]")
            cmd_assign(sys.argv[2], sys.argv[3:])
        elif cmd == "all":
            if len(sys.argv) < 3:
                raise SystemExit("all benoetigt: <user>")
            cmd_all(sys.argv[2])
        elif cmd == "apply":
            apply()
        else:
            usage()
            return 2
        return 0
    except subprocess.CalledProcessError as exc:
        print(f"[ERR] Command failed: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

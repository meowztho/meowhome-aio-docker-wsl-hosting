#!/usr/bin/env python3
from __future__ import annotations

import base64
import hmac
import json
import os
import pathlib
import re
import subprocess
import stat
import sqlite3
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from assets.tools.vhost_names import VhostPolicyError
from assets.tools.hosting import HostingError, HostingStore, SchemaError, UninitializedStore, domains_enabled
from assets.tools.hosting_storage import InodeGeometryError, MIB
from assets.tools.vhost_transactions import apply_vhost, vhost_guard, validate_activation
from assets.tools.runtime_engine import ENGINE_ID_RE, EnginePolicyError, assert_engine, engine_policy, mariadb_settings, read_env

PROJECT_DIR = pathlib.Path(os.getenv("MEOWHOME_PROJECT_DIR", "/meowhome"))
ADMIN_TOKEN_FILE = pathlib.Path(os.getenv("MEOWHOME_CONTROL_TOKEN_FILE", "/run/secrets/meowhome-control-token"))
CERTBOT_TOKEN_FILE = pathlib.Path(os.getenv("MEOWHOME_CERTBOT_CONTROL_TOKEN_FILE", "/run/secrets/meowhome-certbot-control-token"))
MAX_BODY = 12 * 1024 * 1024
MAX_FILE_BYTES = 8 * 1024 * 1024
MAX_TEXT_BYTES = 1024 * 1024
MAX_OUTPUT = 128 * 1024
CONTAINER_BY_SERVICE = {
    "web": "meowhome_apache",
    "php": "meowhome_php",
    "mariadb": "meowhome_db",
    "phpmyadmin": "meowhome_pma",
    "certbot": "meowhome_certbot",
    "dns_updater": "meowhome_dns_updater",
    "ftp": "meowhome_ftp",
    "control": "meowhome_control",
    "ui": "meowhome_ui",
}
SERVICE_BY_CONTAINER = {name: service for service, name in CONTAINER_BY_SERVICE.items()}
RUNTIME_SERVICES = [service for service in CONTAINER_BY_SERVICE if service not in {"ui", "control"}]
LIFECYCLE_ACTIONS = {"start", "stop", "restart"}
LIFECYCLE_ACTIONS_BY_STATE = {
    "created": ["start"],
    "exited": ["start"],
    "running": ["stop", "restart"],
    "restarting": ["stop"],
}
FTP_COMMANDS = {"list", "add", "assign", "all", "passwd", "del", "enable", "disable", "apply"}
USERNAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
DOMAIN_RE = re.compile(r"^[A-Za-z0-9._-]{1,253}$")
HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
DATABASE_NAME_RE = re.compile(r"^[A-Za-z0-9_$-]{1,64}$")
DATABASE_USER_RE = re.compile(r"^[A-Za-z0-9_$-]{1,32}$")
DATABASE_PASSWORD_RE = re.compile(r"^[A-Za-z0-9_-]{20,128}$")
SYSTEM_DATABASES = {"information_schema", "mysql", "performance_schema", "sys"}


def read_token(path: pathlib.Path) -> str:
    value = path.read_text(encoding="utf-8").strip()
    if len(value) < 32:
        raise RuntimeError(f"control token is missing or too short: {path}")
    return value


def authorized_role(supplied: str) -> str | None:
    try:
        admin = "Bearer " + read_token(ADMIN_TOKEN_FILE)
        certbot = "Bearer " + read_token(CERTBOT_TOKEN_FILE)
    except Exception:
        return None
    if hmac.compare_digest(supplied, admin):
        return "admin"
    if hmac.compare_digest(supplied, certbot):
        return "certbot"
    return None


def run(cmd: list[str], *, timeout: int = 120, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
    if cmd and cmd[0] == "docker":
        assert_engine(PROJECT_DIR)
    return subprocess.run(cmd, cwd=PROJECT_DIR, text=True, capture_output=True, input=input_text, timeout=timeout, check=False)


def compose(args: list[str], timeout: int = 900, *, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
    return run(["docker", "compose", "--project-name", compose_project_name(), *args], timeout=timeout,
               input_text=input_text)


def compose_project_name() -> str:
    project_name = os.getenv("COMPOSE_PROJECT_NAME", "")
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]*", project_name):
        raise ValueError("The control adapter requires a valid COMPOSE_PROJECT_NAME")
    return project_name


def container_inventory(output: str, project_name: str) -> list[dict]:
    # Compose versions emit either JSON Lines or a JSON array.
    output = output.strip()
    entries = json.loads(output) if output.startswith("[") else [json.loads(line) for line in output.splitlines() if line.strip()]
    rows = []
    for row in entries:
        if not isinstance(row, dict):
            raise ValueError("Invalid Compose container listing")
        service = row.get("Service")
        if row.get("Project") != project_name or service not in CONTAINER_BY_SERVICE:
            continue
        labels = row.get("Labels") or {}
        if isinstance(labels, str):
            labels = dict(label.split("=", 1) for label in labels.split(",") if "=" in label)
        if not isinstance(labels, dict) or str(labels.get("com.docker.compose.oneoff", "")).lower() != "false":
            continue
        state = row.get("State", "")
        rows.append({
            "name": CONTAINER_BY_SERVICE[service],
            "status": state,
            "actions": LIFECYCLE_ACTIONS_BY_STATE.get(state, []) if service in RUNTIME_SERVICES else [],
            "health": row.get("Health") or row.get("Status", ""),
            "image": row.get("Image", ""),
            "started_at": "",
            "restart_count": "",
        })
    return sorted(rows, key=lambda row: row["name"])


def clipped(text: str) -> str:
    data = text or ""
    if len(data) <= MAX_OUTPUT:
        return data
    return data[-MAX_OUTPUT:] + "\n[output truncated]"


def proc_result(proc: subprocess.CompletedProcess[str]) -> dict:
    return {"ok": proc.returncode == 0, "returncode": proc.returncode, "stdout": clipped(proc.stdout), "stderr": clipped(proc.stderr)}


def admin_hosting_store() -> HostingStore:
    if engine_policy(PROJECT_DIR)["mode"] != "multi":
        raise HostingError("Bitte zuerst den Mehrkundenmodus im Dashboard aktivieren.")
    return HostingStore(PROJECT_DIR / "state/hosting.sqlite")


def customer_overview() -> dict:
    store = admin_hosting_store()
    try:
        customers = store.list_customers()
    except UninitializedStore:
        return {"ok": True, "customers": [], "sites": [], "domains_enabled": False}
    except SchemaError:
        return {"ok": True, "migration_required": True}
    return {"ok": True, "customers": customers, "sites": store.list_site_domains(), "usage": store.capacity_usage(),
            "domains_enabled": domains_enabled(PROJECT_DIR)}


def customer_admin_change(path: str, body: dict) -> dict:
    store = admin_hosting_store()
    if path == "/v1/hosting/customers" and set(body) == {"name", "customer_id"}:
        name, key = body["name"], body["customer_id"]
        if (not isinstance(name, str) or not 1 <= len(name.strip()) <= 120 or not name.strip().isprintable()
                or not isinstance(key, str) or not re.fullmatch("[0-9a-f]{32}", key)):
            raise ValueError("Ungültiger Kundenname oder Formularschlüssel.")
        store.initialize()
        return {"ok": True, "id": store.create_customer(name, customer_id=key)["id"]}
    if path == "/v1/hosting/migrate" and not body:
        store.migrate()
        return {"ok": True}
    for key in ("customer_id", "site_id"):
        if key in body and (not isinstance(body[key], str) or not re.fullmatch("[0-9a-f]{32}", body[key])):
            raise ValueError("Ungültige Zuordnung.")
    names = body.get("hostnames")
    if not isinstance(names, list) or not 1 <= len(names) <= 100 or any(not isinstance(n, str) for n in names):
        raise ValueError("Mindestens einen gültigen Hostnamen angeben.")
    if path == "/v1/hosting/sites" and set(body) == {"customer_id", "hostnames"}:
        site = store.create_site(body["customer_id"], body["hostnames"])
        return {"ok": True, "id": site["id"]}
    if path == "/v1/hosting/site-domains" and set(body) == {"site_id", "hostnames", "revision"}:
        site = store.set_site_domains(body["site_id"], body["hostnames"], body["revision"])
        return {"ok": True, "id": site["id"]}
    raise ValueError("Ungültige Felder für die Kundenverwaltung.")


def customer_storage_prepare(body: dict) -> dict:
    if set(body) != {"customer_id", "storage_id"} or any(
        not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{32}", value) for value in body.values()
    ):
        raise ValueError("Ungültige Speicherreservierung.")
    customer_id, storage_id = body["customer_id"], body["storage_id"]
    definition = admin_hosting_store().get_customer_storage(customer_id)
    refused = {"ok": False, "error": "Speichervorbereitung nicht bestätigt."}
    if definition["storage_id"] != storage_id:
        return refused
    try:
        proc = run(["python3", str(PROJECT_DIR / "tools/meowhome.py"), "--project", str(PROJECT_DIR),
                    "hosting", "storage-prepare", customer_id, "--expected-storage-id", storage_id, "--json"],
                   timeout=2000)
        if proc.returncode:
            return refused
        receipt = json.loads(proc.stdout)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return refused
    if (not isinstance(receipt, dict) or receipt.get("prepared") is not True
            or receipt.get("customer_id") != customer_id or receipt.get("storage_id") != storage_id
            or receipt.get("filesystem_uuid") != definition["filesystem_uuid"]
            or type(receipt.get("size_bytes")) is not int or receipt["size_bytes"] != definition["size_bytes"]
            or type(receipt.get("inode_count")) is not int or not 1 <= receipt["inode_count"] <= definition["inode_limit"]):
        return refused
    return {"ok": True, "size_bytes": receipt["size_bytes"], "inode_count": receipt["inode_count"]}


def customer_suspension(body: dict) -> dict:
    if set(body) != {"customer_id", "revision"} or type(body["revision"]) is not int or body["revision"] < 1:
        raise ValueError("Ungültiger Sperrauftrag.")
    cid = body["customer_id"]
    if not isinstance(cid, str) or not re.fullmatch(r"[0-9a-f]{32}", cid):
        raise ValueError("Ungültige Kunden-ID.")
    store = admin_hosting_store()
    before = store.suspension_status(cid)
    if before["revision"] != body["revision"]:
        return {"ok": False, "error": "Der Kundenstatus hat sich geändert. Seite neu laden."}
    stop = before["stop"]
    args = ["suspend", cid, "--revision", str(before["revision"])]
    if stop and stop["state"] == "pending":
        args = ["suspend", cid, "--revision", str(stop["expected_revision"])]
        if not stop["request_id"].startswith("legacy-suspend:"):
            args = ["runtime-stop", cid, "--revision", str(stop["expected_revision"]),
                    "--request-id=" + stop["request_id"]]
    # The installed CLI revokes access before checking the pinned Docker engine.
    # A retry must reuse the receipt, including one originally issued from the CLI.
    proc = run(["python3", str(PROJECT_DIR / "tools/meowhome.py"), "--project", str(PROJECT_DIR),
                "hosting", *args, "--json"], timeout=360)
    after = store.suspension_status(cid)
    confirmed = after["status"] == "suspended" and (not after["managed"]
                or (after["stop"] is not None and after["stop"]["state"] == "completed"))
    return {"ok": proc.returncode == 0 and confirmed, "result": after}


def hosting_ftp_inventory(customer_id: str | None) -> dict:
    """Fixed admin read operations, exposing only public account metadata."""
    unavailable = {"ok": False, "error": "Customer FTP inventory is unavailable"}
    if customer_id is not None and not re.fullmatch(r"[0-9a-f]{32}", customer_id):
        raise ValueError("Invalid customer ID")
    try:
        if engine_policy(PROJECT_DIR)["mode"] != "multi":
            return {"ok": False, "error": "Customer FTP inventory requires multi hosting mode"}
        command = ["list"] if customer_id is None else ["ftp-accounts", customer_id]
        proc = run(["python3", str(PROJECT_DIR / "tools/meowhome.py"), "--project", str(PROJECT_DIR),
                    "hosting", *command, "--json"], timeout=20)
        if proc.returncode:
            return unavailable
        data = json.loads(proc.stdout)
        if customer_id is None:
            result = [{key: row[key] for key in ("id", "display_name", "status")} for row in data]
        else:
            if data["customer_id"] != customer_id or data["database_state"] not in {"ready", "missing", "legacy"}:
                return unavailable
            result = {key: data[key] for key in ("customer_id", "database_state", "sites", "unbound_resource_ids")}
            result["accounts"] = [{key: row[key] for key in ("resource_id", "username", "site_ids", "enabled", "revision")}
                                  for row in data["accounts"]]
        return {"ok": True, "result": result}
    except (KeyError, TypeError, ValueError, OSError, subprocess.TimeoutExpired):
        return unavailable


FTP_ACCOUNT_CHANGES = {
    "ftp-account-sites": {"revision", "site_ids"},
    "ftp-account-create": {"username", "password", "site_ids"},
    "ftp-account-enable": {"revision"},
    "ftp-account-disable": {"revision"},
    "ftp-account-passwd": {"revision", "password"},
}


def hosting_ftp_account_change(operation: str, body: dict) -> dict:
    if set(body) != FTP_ACCOUNT_CHANGES[operation] | {"customer_id", "resource_id"}:
        raise ValueError("Invalid FTP account fields")
    customer, resource = body["customer_id"], body["resource_id"]
    sites = body.get("site_ids", [])
    if (not isinstance(sites, list) or len(sites) > 100 or ("site_ids" in body and not sites)
            or any(not isinstance(key, str) or not re.fullmatch(r"[0-9a-f]{32}", key)
                   for key in (customer, resource, *sites)) or len(set(sites)) != len(sites)):
        raise ValueError("Invalid FTP account or site")
    revision = body.get("revision")
    if "revision" in body and (type(revision) is not int or not 1 <= revision <= 2**63 - 1):
        raise ValueError("Invalid FTP account revision")
    username = body.get("username")
    if "username" in body and (not isinstance(username, str) or not USERNAME_RE.fullmatch(username)):
        raise ValueError("Invalid FTP username")
    password = body.get("password")
    if "password" in body and (not isinstance(password, str) or not password or any(c in password for c in "\r\n\0")):
        raise ValueError("Invalid FTP password")

    args = ["--json", "--customer-id", customer]
    if revision is not None:
        args += ["--revision", str(revision)]
    if password is not None:
        args.append("--password-stdin")
    # A valid FTP username can start with '-'.
    args.extend(["--", resource])
    if username is not None:
        args.append(username)
    args.extend(sites)
    command = ["python3", str(PROJECT_DIR / "tools/meowhome.py"), "--project", str(PROJECT_DIR),
               "hosting", operation, *args]
    refused = {"ok": False, "error": "FTP account change could not be confirmed"}
    try:
        proc = run(command, timeout=30, input_text=None if password is None else password + "\n")
        if proc.returncode:
            return refused
        receipt = json.loads(proc.stdout)
        if (not isinstance(receipt, dict) or receipt.get("resource_id") != resource
                or type(receipt.get("revision")) is not int or receipt["revision"] < 1
                or (revision is not None and receipt["revision"] not in (revision, revision + 1))
                or (sites and receipt.get("site_ids") != sorted(sites))
                or (username is not None and receipt.get("username") != username)
                or (operation == "ftp-account-enable" and receipt.get("enabled") is not True)
                or (operation == "ftp-account-disable" and receipt.get("enabled") is not False)):
            return refused
        return {"ok": True}
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return refused


def hosting_mode_operation(*, engine_id: str | None = None) -> dict:
    """Read or explicitly enable multi-hosting through its installed CLI owner."""
    enabling = engine_id is not None
    command = ["enable-multi", f"--engine-id={engine_id}"] if enabling else ["mode"]
    failure = {"ok": False, "error": "Hosting mode could not be enabled" if enabling else "Hosting mode is unavailable"}
    try:
        proc = run(["python3", str(PROJECT_DIR / "tools/meowhome.py"), "--project", str(PROJECT_DIR),
                    "hosting", *command, "--json"], timeout=30)
        if proc.returncode:
            return failure
        result = json.loads(proc.stdout)
    except (OSError, ValueError, TypeError, subprocess.TimeoutExpired):
        return failure
    fields = {"mode", "engine_id", "selected_engine", "engine_matches"}
    if enabling:
        fields.add("changed")
    if not isinstance(result, dict) or set(result) != fields:
        return failure
    selected = result["selected_engine"]
    pinned = result["engine_id"]
    if (result["mode"] not in ("single", "multi") or not isinstance(pinned, str)
            or (pinned and not ENGINE_ID_RE.fullmatch(pinned)) or (result["mode"] == "multi" and not pinned)
            or type(result["engine_matches"]) is not bool or not isinstance(selected, dict)
            or set(selected) != {"id", "name", "desktop"} or not isinstance(selected["id"], str)
            or not ENGINE_ID_RE.fullmatch(selected["id"]) or not isinstance(selected["name"], str)
            or type(selected["desktop"]) is not bool or (selected["desktop"] and selected["name"] != "docker-desktop")):
        return failure
    if result["engine_matches"] != (pinned == selected["id"]):
        return failure
    if enabling and (result["mode"] != "multi" or pinned != engine_id
                     or not result["engine_matches"] or not selected["desktop"] or type(result["changed"]) is not bool):
        return failure
    selected["name"] = "docker-desktop" if selected["desktop"] else ""
    return {"ok": True, "result": result}


def hosting_runtime_operation(operation: str, body: dict) -> dict:
    """Fixed admin adapter; the installed CLI remains the provisioning owner."""
    fields = {
        "prepare": {"customer_id", "request_id", "revision"},
        "stop": {"customer_id", "request_id", "revision"},
        "update": {"customer_id", "revision", "expected_manifest"},
        "recover": {"customer_id"}, "config": {"customer_id"},
    }
    if operation not in fields or not isinstance(body, dict) or set(body) != fields[operation]:
        raise ValueError("Invalid customer runtime request fields")
    customer_id = body["customer_id"]
    if not isinstance(customer_id, str) or not re.fullmatch(r"[0-9a-f]{32}", customer_id):
        raise ValueError("Invalid customer identifier")
    args = ["runtime-" + operation, customer_id]
    if "revision" in body:
        revision = body["revision"]
        if type(revision) is not int or not 1 <= revision <= 2**63 - 1:
            raise ValueError("Invalid customer revision")
        args += ["--revision", str(revision)]
    if operation in {"prepare", "stop"}:
        intent = body["request_id"]
        if not isinstance(intent, str) or not re.fullmatch(r"[A-Za-z0-9_-]{16,128}", intent):
            raise ValueError("Invalid runtime request identifier")
        args.append("--request-id=" + intent)
    if operation == "update":
        manifest = body["expected_manifest"]
        if not isinstance(manifest, str) or not re.fullmatch(r"[0-9a-f]{64}", manifest):
            raise ValueError("Invalid runtime manifest expectation")
        args += ["--expected-manifest", manifest]
    if operation != "stop":
        assert_engine(PROJECT_DIR, required=True)
    proc = run(["python3", str(PROJECT_DIR / "tools/meowhome.py"), "--project", str(PROJECT_DIR),
                "hosting", *args, "--json"], timeout=3900 if operation != "config" else 30)
    if operation == "stop":
        try:
            result = json.loads(proc.stdout)
        except (TypeError, json.JSONDecodeError):
            result = None
        required = {"customer_id", "request_id", "customer_status", "revision", "services_stopped", "stop_pending"}
        if (not isinstance(result, dict) or set(result) not in (required, required | {"error"})
                or result.get("customer_id") != customer_id or result.get("request_id") != intent
                or result.get("customer_status") not in ("suspended", "active") or type(result.get("revision")) is not int
                or result["revision"] < 1 or type(result.get("services_stopped")) is not bool
                or type(result.get("stop_pending")) is not bool
                or ((result["services_stopped"] or result["stop_pending"]) and result["customer_status"] != "suspended")
                or (result["services_stopped"] and (result["stop_pending"] or proc.returncode != 0))
                or (not result["services_stopped"] and proc.returncode != 1)):
            return {"ok": False, "error": "Customer suspension result could not be verified; inspect the request with the local CLI"}
        # Keep the committed policy visible even when physical shutdown failed;
        # never return subprocess diagnostics or an arbitrary error string.
        result.pop("error", None)
        if not result["services_stopped"]:
            result["error"] = ("Physical shutdown is unverified; " +
                               ("retry the same request" if result["stop_pending"] else "submit a new suspension"))
        return {"ok": result["services_stopped"], "result": result}
    if proc.returncode:
        # Subprocess diagnostics are not an API payload: retain no credential or
        # Docker output, including on partial/ambiguous completion. Same intent
        # and expected manifest can be retried through the canonical CLI.
        return {"ok": False, "error": "Customer runtime operation refused; inspect the same request with the local CLI"}
    try:
        result = json.loads(proc.stdout)
    except (TypeError, json.JSONDecodeError):
        raise ValueError("Customer runtime result could not be verified; retry the same request") from None
    if not isinstance(result, dict) or result.get("customer_id") != customer_id:
        raise ValueError("Customer runtime result could not be verified; retry the same request")
    return {"ok": True, "result": result}


def apache_reload() -> dict:
    with vhost_guard(PROJECT_DIR):
        validate_activation(PROJECT_DIR)
        return _apache_reload_unlocked()


def _apache_reload_unlocked() -> dict:
    test = compose(["exec", "-T", "web", "apachectl", "-t"], timeout=30)
    if test.returncode != 0:
        return {"ok": False, "step": "apachectl -t", **proc_result(test)}
    reloadp = compose(["exec", "-T", "web", "apachectl", "-k", "graceful"], timeout=30)
    if reloadp.returncode == 0:
        return {"ok": True, "step": "apachectl -k graceful", **proc_result(reloadp)}
    restart = compose(["restart", "--no-deps", "web"], timeout=60)
    merged = {
        "ok": restart.returncode == 0,
        "step": "compose restart fallback",
        "returncode": restart.returncode,
        "stdout": clipped("\n".join(x for x in (reloadp.stdout, restart.stdout) if x)),
        "stderr": clipped("\n".join(x for x in (reloadp.stderr, restart.stderr) if x)),
    }
    return merged



def project_env() -> dict[str, str]:
    values: dict[str, str] = {}
    path = PROJECT_DIR / ".env"
    try:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or "=" not in stripped:
                continue
            key, value = stripped.split("=", 1)
            values[key.strip()] = value.strip()
    except OSError:
        pass
    return values


def mariadb_model() -> dict:
    config = compose(["config", "--format", "json", "mariadb"], timeout=15)
    if config.returncode:
        raise ValueError("MariaDB configuration is unavailable")
    return json.loads(config.stdout)["services"]["mariadb"]


def mariadb_sql(sql: str, *, timeout: int = 30) -> subprocess.CompletedProcess[str]:
    # Compose resolves variable references and escapes each dollar in its JSON output.
    password = mariadb_settings(mariadb_model())["DB_ROOT_PASSWORD"]
    if any(c in password for c in "\r\n\0"):
        raise ValueError("MariaDB configuration is unavailable")
    # An existing container may have been started with a shell-supplied override.
    # Choose the credential before executing SQL, so a failed mutation is never replayed.
    script = """IFS= read -r MYSQL_PWD || exit 1
export MYSQL_PWD
bootstrap=${MARIADB_ROOT_PASSWORD:-$MYSQL_ROOT_PASSWORD}
if [ "$MYSQL_PWD" != "$bootstrap" ] && ! mariadb -uroot -Nse 'SELECT 1' >/dev/null 2>&1; then
    MYSQL_PWD=$bootstrap
fi
exec mariadb -uroot --batch --skip-column-names --raw"""
    return compose(["exec", "-T", "mariadb", "sh", "-lc", script], timeout=timeout,
                   input_text=password + "\n" + sql + "\n")


def database_list() -> tuple[list[str], subprocess.CompletedProcess[str]]:
    proc = mariadb_sql("SHOW DATABASES")
    rows = []
    if proc.returncode == 0:
        rows = sorted(x.strip() for x in proc.stdout.splitlines() if x.strip() and x.strip() not in SYSTEM_DATABASES)
    return rows, proc


def grant_scope(pattern: str) -> tuple[str, bool]:
    # MariaDB stores its grant pattern in TABLE_SCHEMA, including backslashes
    # used to quote literal wildcard characters in database-level grants.
    literal = []
    escaped = False
    for char in pattern:
        if escaped:
            literal.append(char)
            escaped = False
        elif char == "\\":
            escaped = True
        elif char in "_%":
            return pattern, True
        else:
            literal.append(char)
    return ("".join(literal), False) if not escaped else (pattern, True)


def database_user_list() -> tuple[list[dict], subprocess.CompletedProcess[str]]:
    sql = (
        "SELECT GRANTEE,TABLE_SCHEMA,GROUP_CONCAT(PRIVILEGE_TYPE ORDER BY PRIVILEGE_TYPE SEPARATOR ',') "
        "FROM information_schema.SCHEMA_PRIVILEGES "
        "WHERE TABLE_SCHEMA NOT IN ('information_schema','mysql','performance_schema','sys') "
        "GROUP BY GRANTEE,TABLE_SCHEMA ORDER BY TABLE_SCHEMA,GRANTEE"
    )
    proc = mariadb_sql(sql)
    rows: list[dict] = []
    if proc.returncode == 0:
        for line in proc.stdout.splitlines():
            parts = line.split("\t", 2)
            if len(parts) != 3:
                continue
            match = re.fullmatch(r"'([^']+)'@'([^']+)'", parts[0].strip())
            if not match:
                continue
            user, host = match.groups()
            if user in {"root", "mysql", "mariadb.sys"}:
                continue
            database, is_pattern = grant_scope(parts[1])
            rows.append({"user": user, "host": host, "database": database, "is_pattern": is_pattern,
                         "privileges": parts[2].split(",") if parts[2] else []})
    return rows, proc


def validate_database_user(user: str, password: str | None = None) -> str:
    user = (user or "").strip()
    if not DATABASE_USER_RE.fullmatch(user) or user in {"root", "mysql", "mariadb.sys"}:
        raise ValueError("invalid database user")
    if password is not None and not DATABASE_PASSWORD_RE.fullmatch(password):
        raise ValueError("invalid database password")
    return user


def create_database_user(body: dict) -> dict:
    if set(body) != {"database", "user", "password"} or any(not isinstance(value, str) for value in body.values()):
        raise ValueError("invalid database account fields")
    database = body["database"]
    if not DATABASE_NAME_RE.fullmatch(database) or database.lower() in SYSTEM_DATABASES:
        raise ValueError("invalid database name")
    scope = database.replace("_", r"\_")
    # MariaDB 10.11 can silently truncate the escaped pattern in mysql.db.Db.
    # A truncated pattern could grant a different schema.
    if len(scope) > 64:
        return {"ok": False, "code": "schema_grant_too_long",
                "error": "Der exakte Datenbankname ist für eine MariaDB-Schemafreigabe zu lang."}
    user = validate_database_user(body["user"], body["password"])
    databases, probe = database_list()
    if probe.returncode or database not in databases:
        raise ValueError("database is unavailable")
    account = f"'{user}'@'%'"
    # The handler is entered only after this request created the new account.
    # A name conflict cannot grant privileges to, or remove, the existing user.
    sql = f"""DELIMITER //
BEGIN NOT ATOMIC
    CREATE USER {account} IDENTIFIED BY '{body['password']}' ACCOUNT LOCK;
    BEGIN
        DECLARE EXIT HANDLER FOR SQLEXCEPTION BEGIN DROP USER {account}; RESIGNAL; END;
        GRANT ALL PRIVILEGES ON `{scope}`.* TO {account};
        IF NOT EXISTS (SELECT 1 FROM mysql.db WHERE User='{user}' AND Host='%'
                       AND BINARY Db=0x{scope.encode("ascii").hex()}) THEN
            SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='Exact schema grant unavailable';
        END IF;
        ALTER USER {account} ACCOUNT UNLOCK;
    END;
END//
DELIMITER ;"""
    proc = mariadb_sql(sql)
    if proc.returncode:
        return {"ok": False, "error": "Datenbankkonto konnte nicht angelegt werden. Benutzernamen und Datenbank prüfen."}
    return {"ok": True}


def confirm_database_settings(changes: dict) -> bool:
    """Verify bootstrap configuration before the setup form persists it."""
    keys = ("DB_ROOT_PASSWORD", "DB_NAME", "DB_USER", "DB_PASSWORD")
    if not changes or changes.keys() - set(keys) or any(
        not isinstance(value, str) or not value or len(value) > 1024 or any(c in value for c in "\r\n\0")
        for value in changes.values()
    ):
        return False
    service = mariadb_model()
    desired = mariadb_settings(service)
    desired.update(changes)
    if changes.keys() & {"DB_NAME", "DB_USER", "DB_PASSWORD"} and (
        not DATABASE_NAME_RE.fullmatch(desired.get("DB_NAME", "")) or desired["DB_NAME"].lower() in SYSTEM_DATABASES
        or not DATABASE_USER_RE.fullmatch(desired.get("DB_USER", "")) or desired["DB_USER"] in {"root", "mysql", "mariadb.sys"}
        or not desired.get("DB_PASSWORD")
    ):
        return False
    inventory = compose(["ps", "-a", "-q", "mariadb"], timeout=10)
    if inventory.returncode:
        return False
    if not inventory.stdout.strip():
        # A stopped/absent container alone does not prove a new database.
        data = PROJECT_DIR / "db"
        key = "MEOWHOME_HOST_PROJECT_DIR"
        host = read_env(PROJECT_DIR / ".env", strict_keys=(key,), allow_repeated=True).get(key)
        if not host or not data.is_dir() or data.is_symlink() or any(data.iterdir()):
            return False
        mounts = [mount for mount in service.get("volumes", []) if mount.get("target") == "/var/lib/mysql"]
        return (len(mounts) == 1 and mounts[0].get("type") == "bind"
                and mounts[0].get("source", "").replace("$$", "$") == str(pathlib.Path(host) / "db"))

    def authenticates(user: str, password: str, database: str, protocol: str) -> bool:
        if not password or any(c in password for c in "\r\n\0"):
            return False
        # Avoid root's Unix-socket OS authentication while checking a password.
        script = ('IFS= read -r MYSQL_PWD || exit 1; export MYSQL_PWD; '
                  'exec mariadb --batch --skip-column-names "$@" -e "SELECT CURRENT_USER()"')
        args = ["exec", "-T", "--user", "65534:65534", "mariadb", "sh", "-c", script, "meowhome-db",
                "--protocol=" + protocol, "--user=" + user]
        if protocol == "tcp":
            args.append("--host=mariadb")
        if database:
            args.append("--database=" + database)
        login = compose(args, input_text=password + "\n", timeout=10)
        return not login.returncode and login.stdout.strip().partition("@")[0] == user

    if "DB_ROOT_PASSWORD" in changes and not all(
        authenticates("root", changes["DB_ROOT_PASSWORD"], "", protocol) for protocol in ("socket", "tcp")
    ):
        return False
    if changes.keys() & {"DB_NAME", "DB_USER", "DB_PASSWORD"}:
        return bool(desired.get("DB_NAME")) and authenticates(
            desired.get("DB_USER", ""), desired.get("DB_PASSWORD", ""), desired["DB_NAME"], "tcp")
    return True


def _site_root(host: str) -> pathlib.Path:
    host = (host or "").strip().lower().rstrip(".")
    if not HOSTNAME_RE.fullmatch(host):
        raise ValueError("invalid host")
    htdocs = PROJECT_DIR / "htdocs"
    if htdocs.is_symlink():
        raise ValueError("webroot base must not be a symlink")
    root = htdocs / host
    if not root.exists():
        raise ValueError("site webroot does not exist")
    if root.is_symlink() or not root.is_dir():
        raise ValueError("site webroot must be a real directory")
    return root


def safe_site_path(host: str, rel: str = "", *, must_exist: bool = True) -> tuple[pathlib.Path, pathlib.Path]:
    root = _site_root(host)
    raw = (rel or "").strip().replace("\\", "/")
    pure = pathlib.PurePosixPath(raw or ".")
    if pure.is_absolute() or ".." in pure.parts or "\x00" in raw:
        raise ValueError("invalid site path")
    candidate = root
    parts = [p for p in pure.parts if p not in {"", "."}]
    for index, part in enumerate(parts):
        candidate = candidate / part
        if candidate.is_symlink():
            raise ValueError("symlink paths are not supported by the file manager")
        if must_exist or index < len(parts) - 1:
            candidate.stat()
    return root, candidate


@contextmanager
def site_parent(host: str, rel: str, *, must_exist: bool = True):
    """Anchor operations to directory descriptors, including across path swaps.

    The pathname check provides useful errors; O_NOFOLLOW on every open is the
    actual boundary. Never resolve a symlink and then operate on its referent.
    """
    root, path = safe_site_path(host, rel, must_exist=must_exist)
    parts = path.relative_to(root).parts
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    descriptors = []
    try:
        base_fd = os.open(PROJECT_DIR / "htdocs", flags)
        descriptors.append(base_fd)
        fd = os.open(root.name, flags, dir_fd=base_fd)
        descriptors.append(fd)
        for part in parts[:-1]:
            fd = os.open(part, flags, dir_fd=fd)
            descriptors.append(fd)
        yield root, path, fd, parts[-1] if parts else "."
    finally:
        for fd in reversed(descriptors):
            os.close(fd)


def set_content_metadata(fd: int, mode: int) -> None:
    env = project_env()
    uid, gid = int(env.get("PUID", "1000")), int(env.get("PGID", "1000"))
    current = os.fstat(fd)
    if (current.st_uid, current.st_gid) != (uid, gid):
        os.fchown(fd, uid, gid)
    os.fchmod(fd, mode)


def relative_site_path(root: pathlib.Path, path: pathlib.Path) -> str:
    rel = path.relative_to(root).as_posix()
    return "" if rel == "." else rel


def list_site_files(host: str, rel: str) -> dict:
    entries = []
    with site_parent(host, rel) as (root, path, parent_fd, name):
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
        try:
            with os.scandir(fd) as children:
                for entry in children:
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except FileNotFoundError:
                        continue
                    kind = "symlink" if stat.S_ISLNK(st.st_mode) else "dir" if stat.S_ISDIR(st.st_mode) else "file" if stat.S_ISREG(st.st_mode) else "other"
                    entries.append({"name": entry.name, "path": relative_site_path(root, path / entry.name), "kind": kind, "size": st.st_size, "mtime": int(st.st_mtime)})
        finally:
            os.close(fd)
    entries.sort(key=lambda item: (item["kind"] != "dir", item["name"].lower()))
    current = relative_site_path(root, path)
    parent = relative_site_path(root, path.parent) if path != root else ""
    return {"ok": True, "host": host, "path": current, "parent": parent, "entries": entries}


def read_site_file(host: str, rel: str) -> dict:
    with site_parent(host, rel) as (root, path, parent_fd, name):
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent_fd)
        with os.fdopen(fd, "rb") as stream:
            st = os.fstat(stream.fileno())
            if not stat.S_ISREG(st.st_mode):
                raise ValueError("path is not a regular file")
            data = stream.read(MAX_TEXT_BYTES + 1)
    if len(data) > MAX_TEXT_BYTES:
        raise ValueError("file is too large for text editor")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("file is not UTF-8 text") from exc
    return {"ok": True, "path": relative_site_path(root, path), "content": text, "size": len(data)}


def store_site_file(host: str, rel: str, data: bytes, *, overwrite: bool) -> dict:
    with site_parent(host, rel, must_exist=False) as (root, path, parent_fd, name):
        flags = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
        if not overwrite:
            flags |= os.O_EXCL
        fd = os.open(name, flags, 0o600, dir_fd=parent_fd)
        with os.fdopen(fd, "wb") as stream:
            st = os.fstat(stream.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                raise ValueError("target must be a regular file without hard links")
            set_content_metadata(stream.fileno(), 0o664)
            stream.truncate(0)
            stream.write(data)
    return {"ok": True, "path": relative_site_path(root, path), "size": len(data)}


def write_site_file(host: str, rel: str, content: str) -> dict:
    if not isinstance(content, str) or len(content.encode("utf-8")) > MAX_TEXT_BYTES:
        raise ValueError("text file is too large")
    return store_site_file(host, rel, content.encode("utf-8"), overwrite=True)


def upload_site_file(host: str, directory: str, name: str, data_b64: str, overwrite: bool) -> dict:
    if not name or name in {".", ".."} or "/" in name or "\\" in name or "\x00" in name:
        raise ValueError("invalid file name")
    try:
        data = base64.b64decode(data_b64.encode("ascii"), validate=True)
    except Exception as exc:
        raise ValueError("invalid upload data") from exc
    if len(data) > MAX_FILE_BYTES:
        raise ValueError("file exceeds upload limit")
    rel = str(pathlib.PurePosixPath(directory or ".") / name)
    return store_site_file(host, rel, data, overwrite=overwrite)


def mkdir_site(host: str, directory: str, name: str) -> dict:
    if not name or name in {".", ".."} or "/" in name or "\\" in name or "\x00" in name:
        raise ValueError("invalid directory name")
    rel = str(pathlib.PurePosixPath(directory or ".") / name)
    with site_parent(host, rel, must_exist=False) as (root, path, parent_fd, leaf):
        os.mkdir(leaf, mode=0o700, dir_fd=parent_fd)
        fd = os.open(leaf, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
        try:
            set_content_metadata(fd, 0o2775)
        finally:
            os.close(fd)
    return {"ok": True, "path": relative_site_path(root, path)}


def delete_site_path(host: str, rel: str) -> dict:
    with site_parent(host, rel) as (root, path, parent_fd, name):
        if path == root:
            raise ValueError("webroot cannot be deleted")
        st = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        if stat.S_ISDIR(st.st_mode):
            os.rmdir(name, dir_fd=parent_fd)
        elif stat.S_ISREG(st.st_mode):
            os.unlink(name, dir_fd=parent_fd)
        else:
            raise ValueError("unsupported path type (symlinks cannot be deleted)")
    return {"ok": True, "path": rel}


def ensure_webroot(host: str, create_index: bool) -> dict:
    if not HOSTNAME_RE.fullmatch(host or ""):
        raise ValueError("invalid host")
    base = PROJECT_DIR / "htdocs"
    path = base / host
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    base_fd = os.open(base, flags)
    created = False
    try:
        try:
            os.mkdir(host, mode=0o700, dir_fd=base_fd)
            created = True
        except FileExistsError:
            pass
        fd = os.open(host, flags, dir_fd=base_fd)
        try:
            if created:
                set_content_metadata(fd, 0o2775)
            if create_index:
                try:
                    index_fd = os.open("index.html", os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600, dir_fd=fd)
                except FileExistsError:
                    pass  # Existing content, including links, is never overwritten.
                else:
                    with os.fdopen(index_fd, "w", encoding="utf-8") as stream:
                        set_content_metadata(stream.fileno(), 0o664)
                        stream.write(f"<!doctype html><meta charset=\"utf-8\"><title>{host}</title><h1>{host}</h1><p>Website bereitgestellt mit MeowHome.</p>\n")
        finally:
            os.close(fd)
    finally:
        os.close(base_fd)
    return {"ok": True, "path": str(path), "created": created}

def validate_ftp_args(args: object, input_text: object) -> tuple[list[str], str | None]:
    if not isinstance(args, list) or not args or not all(isinstance(x, str) for x in args):
        raise ValueError("invalid ftp args")
    cmd = args[0]
    if cmd not in FTP_COMMANDS or len(args) > 64:
        raise ValueError("ftp command is not allowed")
    if cmd in {"add", "passwd", "del", "enable", "disable", "assign", "all"}:
        if len(args) < 2 or not USERNAME_RE.fullmatch(args[1]):
            raise ValueError("invalid ftp username")
    if cmd == "assign":
        for domain in args[2:]:
            if not DOMAIN_RE.fullmatch(domain):
                raise ValueError("invalid ftp domain")
    stdin = None
    if input_text is not None:
        if cmd not in {"add", "passwd"} or not isinstance(input_text, str) or len(input_text) > 1024:
            raise ValueError("stdin is not allowed for this ftp command")
        stdin = input_text
    return args, stdin


class Handler(BaseHTTPRequestHandler):
    server_version = "MeowHomeControl/1.0"

    def log_message(self, fmt: str, *args) -> None:
        # Keep the adapter quiet; actionable failures are returned to the caller.
        return

    def _json(self, status: int, payload: dict) -> None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _role(self) -> str | None:
        return authorized_role(self.headers.get("Authorization", ""))

    def _body(self) -> dict:
        raw_len = self.headers.get("Content-Length", "0")
        try:
            length = int(raw_len)
        except ValueError:
            raise ValueError("invalid content length")
        if length < 0 or length > MAX_BODY:
            raise ValueError("request too large")
        raw = self.rfile.read(length) if length else b"{}"
        value = json.loads(raw.decode("utf-8"))
        if not isinstance(value, dict):
            raise ValueError("JSON object required")
        return value

    def _guard(self, *, admin_only: bool = False, allow_certbot_reload: bool = False) -> str | None:
        role = self._role()
        if role is None:
            self._json(401, {"ok": False, "error": "unauthorized"})
            return None
        if admin_only and role != "admin":
            self._json(403, {"ok": False, "error": "forbidden"})
            return None
        if not admin_only and not allow_certbot_reload and role != "admin":
            self._json(403, {"ok": False, "error": "forbidden"})
            return None
        return role

    def do_GET(self) -> None:
        if not self._guard(admin_only=True):
            return
        parts = urlsplit(self.path)
        query = parse_qs(parts.query)
        try:
            if parts.path == "/v1/hosting/customers" and not parts.query:
                self._json(200, customer_overview())
                return
            if parts.path == "/v1/hosting/customer-status":
                fields = parse_qs(parts.query, keep_blank_values=True)
                ids = fields.get("customer_id", [])
                if set(fields) != {"customer_id"} or len(ids) != 1 or not re.fullmatch(r"[0-9a-f]{32}", ids[0]):
                    raise ValueError("Ungültige Kunden-ID.")
                self._json(200, {"ok": True, "result": admin_hosting_store().suspension_status(ids[0])})
                return
            if parts.path == "/v1/hosting/ftp-accounts":
                fields = parse_qs(parts.query, keep_blank_values=True)
                if fields and (set(fields) != {"customer_id"} or len(fields["customer_id"]) != 1):
                    raise ValueError("Invalid customer selector")
                customer_id = fields["customer_id"][0] if fields else None
                result = hosting_ftp_inventory(customer_id)
                self._json(200 if result["ok"] else 409, result)
                return
            if parts.path == "/v1/hosting/mode":
                result = hosting_mode_operation()
                self._json(200 if result["ok"] else 503, result); return
            if parts.path == "/v1/ping":
                proc = run(["docker", "info", "--format", "{{json .}}"], timeout=15)
                if proc.returncode != 0:
                    self._json(503, {"ok": False, **proc_result(proc)})
                    return
                info = json.loads(proc.stdout)
                self._json(200, {"ok": True, "name": info.get("Name", ""), "server_version": info.get("ServerVersion", "")})
                return
            if parts.path == "/v1/containers":
                proc = compose(["ps", "-a", "--orphans=false", "--format", "json"], timeout=20)
                rows = container_inventory(proc.stdout, compose_project_name()) if proc.returncode == 0 else []
                self._json(200 if proc.returncode == 0 else 503, {"ok": proc.returncode == 0, "containers": rows, **({} if proc.returncode == 0 else proc_result(proc))})
                return
            if parts.path == "/v1/doctor":
                proc = run(["python3", str(PROJECT_DIR / "tools/meowhome.py"), "--project", str(PROJECT_DIR), "doctor", "--json"], timeout=30)
                if proc.returncode not in {0, 1}:
                    self._json(503, {"ok": False, **proc_result(proc)}); return
                try:
                    report = json.loads(proc.stdout)
                except json.JSONDecodeError:
                    self._json(503, {"ok": False, "error": "doctor returned invalid JSON"}); return
                self._json(200, {"ok": True, "report": report}); return
            if parts.path == "/v1/access-review" and not parts.query:
                command = ["python3", str(PROJECT_DIR / "tools/meowhome.py"),
                           "--project", str(PROJECT_DIR), "access-review", "--json"]
                try:
                    proc = run(command, timeout=30)
                    report = json.loads(proc.stdout) if proc.returncode == 0 else None
                except (OSError, json.JSONDecodeError, subprocess.TimeoutExpired):
                    report = None
                if not isinstance(report, dict):
                    self._json(503, {"ok": False, "error": "FTP-Zugriffsprüfung fehlgeschlagen."})
                    return
                self._json(200, {"ok": True, "report": report})
                return
            if parts.path == "/v1/databases":
                rows, proc = database_list()
                self._json(200 if proc.returncode == 0 else 503, {"ok": proc.returncode == 0, "databases": rows, **({} if proc.returncode == 0 else proc_result(proc))}); return
            if parts.path == "/v1/database-users":
                rows, proc = database_user_list()
                self._json(200 if proc.returncode == 0 else 503, {"ok": proc.returncode == 0, "users": rows, **({} if proc.returncode == 0 else proc_result(proc))}); return
            if parts.path == "/v1/files":
                host = (query.get("host") or [""])[0]
                rel = (query.get("path") or [""])[0]
                self._json(200, list_site_files(host, rel)); return
            if parts.path == "/v1/file-read":
                host = (query.get("host") or [""])[0]
                rel = (query.get("path") or [""])[0]
                self._json(200, read_site_file(host, rel)); return
            if parts.path == "/v1/logs":
                name = (query.get("name") or [""])[0]
                service = SERVICE_BY_CONTAINER.get(name)
                if service is None:
                    raise ValueError("container is not allowed")
                try:
                    lines = int((query.get("lines") or ["200"])[0])
                except ValueError:
                    lines = 200
                lines = min(max(lines, 10), 5000)
                proc = compose(["logs", "--no-color", "--tail", str(lines), service], timeout=30)
                self._json(200 if proc.returncode == 0 else 400, {"ok": proc.returncode == 0, "text": clipped((proc.stdout or "") + (proc.stderr or ""))})
                return
            self._json(404, {"ok": False, "error": "not found"})
        except (HostingError, EnginePolicyError, sqlite3.Error):
            self._json(409, {"ok": False, "error": "Kundenregister oder Betriebsmodus nicht verfügbar."})
        except (ValueError, OSError, json.JSONDecodeError, subprocess.TimeoutExpired) as exc:
            self._json(400, {"ok": False, "error": str(exc)})

    def do_POST(self) -> None:
        parts = urlsplit(self.path)
        if parts.path == "/v1/apache-reload":
            if not self._guard(allow_certbot_reload=True):
                return
        elif not self._guard(admin_only=True):
            return
        if parts.path == "/v1/hosting/enable-multi":
            try:
                body = self._body()
            except ValueError:
                body = {}
            engine_id = body.get("engine_id")
            if set(body) != {"engine_id"} or not isinstance(engine_id, str) or not ENGINE_ID_RE.fullmatch(engine_id):
                self._json(400, {"ok": False, "error": "A valid engine_id is required"}); return
            result = hosting_mode_operation(engine_id=engine_id)
            self._json(200 if result["ok"] else 409, result); return
        try:
            body = self._body()
            # Check before any local write as well as before Docker operations.
            # A mismatched control socket must not publish state for another engine.
            if parts.path not in {"/v1/hosting/runtime-stop", "/v1/hosting/customer-suspend"}:
                assert_engine(PROJECT_DIR)
            if parts.path == "/v1/hosting/customer-suspend":
                result = customer_suspension(body)
                self._json(200 if result["ok"] else 409, result)
                return
            if parts.path == "/v1/hosting/storage-reserve":
                if (set(body) != {"customer_id", "request_id", "revision", "size_mib", "inode_limit"}
                        or not isinstance(body["customer_id"], str)
                        or not re.fullmatch(r"[0-9a-f]{32}", body["customer_id"])
                        or type(body["size_mib"]) is not int):
                    raise ValueError("Ungültige Speicherreservierung.")
                try:
                    admin_hosting_store().prepare_customer_storage(
                        body["customer_id"], body["size_mib"] * MIB, body["inode_limit"],
                        body["request_id"], body["revision"])
                except InodeGeometryError:
                    self._json(400, {"ok": False, "reason": "inode_geometry"})
                    return
                self._json(200, {"ok": True})
                return
            if parts.path == "/v1/hosting/storage-prepare":
                result = customer_storage_prepare(body)
                self._json(200 if result["ok"] else 409, result)
                return
            if parts.path in {"/v1/hosting/customers", "/v1/hosting/migrate", "/v1/hosting/sites", "/v1/hosting/site-domains"}:
                self._json(200, customer_admin_change(parts.path, body))
                return
            if parts.path == "/v1/domain-automation/apply" and not body:
                proc = compose(["up", "-d", "--no-deps", "certbot", "dns_updater"], timeout=240)
                self._json(200 if proc.returncode == 0 else 503, {"ok": proc.returncode == 0})
                return
            if parts.path == "/v1/hosting/ftp-resource-reserve":
                if set(body) != {"customer_id", "request_id"} or any(
                    not isinstance(key, str) or not re.fullmatch(r"[0-9a-f]{32}", key) for key in body.values()
                ):
                    raise ValueError("Invalid FTP reservation")
                admin_hosting_store().reserve_ftp_resource(body["customer_id"], body["request_id"])
                self._json(200, {"ok": True})
                return
            operation = parts.path.removeprefix("/v1/hosting/")
            if operation in FTP_ACCOUNT_CHANGES:
                result = hosting_ftp_account_change(operation, body)
                self._json(200 if result["ok"] else 409, result)
                return
            hosting_routes = {"/v1/hosting/runtime-" + name: name
                              for name in ("prepare", "update", "recover", "config", "stop")}
            if parts.path in hosting_routes:
                result = hosting_runtime_operation(hosting_routes[parts.path], body)
                self._json(200 if result["ok"] else 409, result); return
            if parts.path == "/v1/container-action":
                name = str(body.get("name", ""))
                action = str(body.get("action", "")).lower()
                service = SERVICE_BY_CONTAINER.get(name)
                if service not in RUNTIME_SERVICES or action not in LIFECYCLE_ACTIONS:
                    raise ValueError("container action is not allowed")
                args = ["restart", "--no-deps", service] if action == "restart" else [action, service]
                if service == "web" and action in {"start", "restart"}:
                    with vhost_guard(PROJECT_DIR):
                        validate_activation(PROJECT_DIR)
                        proc = compose(args, timeout=90)
                else:
                    proc = compose(args, timeout=90)
                self._json(200 if proc.returncode == 0 else 400, proc_result(proc)); return
            if parts.path == "/v1/compose-action":
                action = str(body.get("action", "")).lower()
                commands = {
                    "up": ["up", "-d", *RUNTIME_SERVICES],
                    "pull": ["pull"],
                    "build": ["build", "--pull"],
                    "recreate": ["up", "-d", "--force-recreate", *RUNTIME_SERVICES],
                }
                if action not in commands:
                    raise ValueError("compose action is not allowed")
                if action in {"up", "recreate"}:
                    with vhost_guard(PROJECT_DIR):
                        validate_activation(PROJECT_DIR)
                        proc = compose(commands[action], timeout=900)
                else:
                    proc = compose(commands[action], timeout=900)
                self._json(200 if proc.returncode == 0 else 400, proc_result(proc)); return
            if parts.path == "/v1/apache-reload":
                result = apache_reload(); self._json(200 if result.get("ok") else 400, result); return
            if parts.path == "/v1/vhost-apply":
                if set(body) != {"file", "revision", "content"}:
                    raise ValueError("vhost-apply requires file, revision and content only")
                result = apply_vhost(PROJECT_DIR, body["file"], body["revision"], body["content"],
                                     reload=_apache_reload_unlocked)
                self._json(200, result); return
            if parts.path == "/v1/backup-create":
                cmd = [str(PROJECT_DIR / "tools/backup/backup.sh")]
                if bool(body.get("with_htdocs")):
                    cmd.append("--with-htdocs")
                proc = run(cmd, timeout=3600)
                self._json(200 if proc.returncode == 0 else 400, proc_result(proc)); return
            if parts.path == "/v1/ftp":
                args, stdin = validate_ftp_args(body.get("args"), body.get("input"))
                proc = run(["python3", str(PROJECT_DIR / "tools/ftp/meowftp.py"), *args], timeout=600, input_text=stdin)
                self._json(200 if proc.returncode == 0 else 400, proc_result(proc)); return
            if parts.path == "/v1/certbot-renew":
                proc = compose(["exec", "-T", "certbot", "certbot", "renew", "--non-interactive"], timeout=240)
                payload = proc_result(proc)
                if proc.returncode == 0:
                    payload["apache"] = apache_reload()
                    payload["ok"] = bool(payload["apache"].get("ok"))
                self._json(200 if payload.get("ok") else 400, payload); return
            if parts.path == "/v1/dns-run":
                proc = compose(["restart", "--no-deps", "dns_updater"], timeout=60)
                self._json(200 if proc.returncode == 0 else 400, proc_result(proc)); return
            if parts.path == "/v1/webroot-ensure":
                host = str(body.get("host", "")).strip().lower().rstrip(".")
                result = ensure_webroot(host, bool(body.get("create_index")))
                self._json(200, result); return
            if parts.path == "/v1/database-create":
                name = str(body.get("name", "")).strip()
                if not DATABASE_NAME_RE.fullmatch(name) or name in SYSTEM_DATABASES:
                    raise ValueError("invalid database name")
                proc = mariadb_sql(f"CREATE DATABASE `{name}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci")
                self._json(200 if proc.returncode == 0 else 400, proc_result(proc)); return
            if parts.path == "/v1/database-drop":
                name = str(body.get("name", "")).strip()
                if not DATABASE_NAME_RE.fullmatch(name) or name in SYSTEM_DATABASES:
                    raise ValueError("invalid database name")
                proc = mariadb_sql(f"DROP DATABASE `{name}`")
                self._json(200 if proc.returncode == 0 else 400, proc_result(proc)); return
            if parts.path == "/v1/database-user-create":
                result = create_database_user(body)
                self._json(200 if result["ok"] else 409, result); return
            if parts.path == "/v1/database-settings-check":
                verified = confirm_database_settings(body)
                self._json(200 if verified else 409, {"ok": verified}); return
            if parts.path == "/v1/database-user-drop":
                user = validate_database_user(str(body.get("user", "")))
                proc = mariadb_sql(f"DROP USER '{user}'@'%'")
                self._json(200 if proc.returncode == 0 else 400, proc_result(proc)); return
            if parts.path == "/v1/file-write":
                self._json(200, write_site_file(str(body.get("host", "")), str(body.get("path", "")), str(body.get("content", "")))); return
            if parts.path == "/v1/file-upload":
                self._json(200, upload_site_file(str(body.get("host", "")), str(body.get("directory", "")), str(body.get("name", "")), str(body.get("data", "")), bool(body.get("overwrite")))); return
            if parts.path == "/v1/file-mkdir":
                self._json(200, mkdir_site(str(body.get("host", "")), str(body.get("directory", "")), str(body.get("name", "")))); return
            if parts.path == "/v1/file-delete":
                self._json(200, delete_site_path(str(body.get("host", "")), str(body.get("path", "")))); return
            if parts.path == "/v1/repair-control-plane":
                proc = run(["python3", str(PROJECT_DIR / "tools/meowhome.py"), "--project", str(PROJECT_DIR), "repair-control-plane", "--json"], timeout=30)
                self._json(200 if proc.returncode == 0 else 400, proc_result(proc)); return
            self._json(404, {"ok": False, "error": "not found"})
        except EnginePolicyError as exc:
            self._json(409, {"ok": False, "error": str(exc)})
        except (HostingError, sqlite3.Error):
            self._json(409, {"ok": False, "error": "Auftrag abgelehnt. Register, Domainbelegung und Revision prüfen."})
        except VhostPolicyError as exc:
            self._json(exc.status, {"ok": False, "status": exc.status, "error": str(exc)})
        except (ValueError, OSError, json.JSONDecodeError, subprocess.TimeoutExpired) as exc:
            self._json(400, {"ok": False, "error": str(exc)})


if __name__ == "__main__":
    for required in (ADMIN_TOKEN_FILE, CERTBOT_TOKEN_FILE):
        if not required.is_file():
            raise SystemExit(f"missing control token: {required}")
    ThreadingHTTPServer(("0.0.0.0", 8765), Handler).serve_forever()

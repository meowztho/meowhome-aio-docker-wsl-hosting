#!/usr/bin/env python3
"""MeowHome operational CLI.

This module is intentionally stdlib-only so it remains usable on a fresh host
before optional Python dependencies are installed.
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import shutil
import stat
import tempfile
import time
import subprocess
import sys
from contextlib import closing
from dataclasses import asdict, dataclass
from typing import Any, Iterable

if __package__:
    from .runtime_engine import (EnginePolicyError, assert_engine, duplicate_env_keys, enable_multi,
                                 engine_policy, env_assignments, env_key_counts, hosting_mode, locked_env_file, read_env)
else:
    from runtime_engine import (EnginePolicyError, assert_engine, duplicate_env_keys, enable_multi,
                                engine_policy, env_assignments, env_key_counts, hosting_mode, locked_env_file, read_env)

VERSION = "2.9.7-dev.1"
SERVICE_NAMES = (
    "web",
    "php",
    "mariadb",
    "phpmyadmin",
    "certbot",
    "dns_updater",
    "ftp",
    "control",
    "ui",
)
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
CORE_PATHS = (
    "docker-compose.yml",
    ".env",
    "apache/vhosts",
    "htdocs",
    "tools/ftp/meowftp.py",
    "tools/hosting.py",
    "tools/vhost_names.py",
    "tools/vhost_transactions.py",
    "tools/runtime_engine.py",
    "tools/backup/backup.sh",
    "tools/backup/restore.sh",
)
PLACEHOLDER_VALUES = {
    "change-me",
    "admin",
    "PASTE_TOKEN_HERE",
    "CHANGE-ME.example.com",
}


@dataclass(frozen=True)
class Issue:
    severity: str
    code: str
    message: str
    remediation: str = ""


def project_path(value: str | None = None) -> pathlib.Path:
    if value:
        return pathlib.Path(value).expanduser().resolve()
    env_value = os.environ.get("MEOWHOME_PROJECT_DIR")
    if env_value:
        return pathlib.Path(env_value).expanduser().resolve()
    installed_candidate = pathlib.Path(__file__).resolve().parent.parent
    if (installed_candidate / "docker-compose.yml").is_file():
        return installed_candidate
    return pathlib.Path(os.path.expanduser("~/meowhome")).resolve()


def bool_value(value: str, default: bool = False) -> bool:
    if value == "":
        return default
    return value.strip().lower() in {"1", "true", "yes", "on", "yes"}


def compose_command(project: pathlib.Path) -> list[str] | None:
    docker = shutil.which("docker")
    if docker:
        try:
            proc = subprocess.run(
                [docker, "compose", "version"],
                cwd=project if project.is_dir() else None,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=10,
                check=False,
            )
            if proc.returncode == 0:
                return [docker, "compose"]
        except (OSError, subprocess.SubprocessError):
            pass
    standalone = shutil.which("docker-compose")
    if standalone:
        return [standalone]
    return None


def run(cmd: list[str], project: pathlib.Path, timeout: int = 60) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=project,
        text=True,
        capture_output=True,
        timeout=timeout,
        check=False,
    )


def _int_range(env: dict[str, str], key: str, low: int, high: int, issues: list[Issue]) -> int | None:
    raw = env.get(key, "")
    if raw == "":
        return None
    try:
        value = int(raw)
    except ValueError:
        issues.append(Issue("error", "numeric_value", f"{key} must be an integer."))
        return None
    if not (low <= value <= high):
        issues.append(Issue("error", "numeric_range", f"{key}={value} is outside {low}..{high}."))
    return value


def canonical_host_ids(project: pathlib.Path) -> tuple[int, int] | None:
    try:
        env = read_env(project / ".env", strict_keys=("PUID", "PGID"), allow_repeated=True)
    except ValueError:
        return None
    puid = env.get("PUID", "")
    pgid = env.get("PGID", "")
    if not (puid.isdigit() and pgid.isdigit()):
        return None
    return int(puid), int(pgid)


def _set_control_plane_metadata(path: pathlib.Path, mode: int, ids: tuple[int, int]) -> None:
    os.chmod(path, mode)
    st = path.stat()
    if (st.st_uid, st.st_gid) == ids:
        return
    if os.geteuid() != 0:
        raise PermissionError(
            f"{path} is owned by {st.st_uid}:{st.st_gid}; root is required to change it to {ids[0]}:{ids[1]}"
        )
    os.chown(path, ids[0], ids[1])


LEGACY_FTP_ENV_KEYS = frozenset({"FTP_ENABLED", "FTP_HOST_UID", "FTP_HOST_GID"})


def cleanup_legacy_ftp_env(project: pathlib.Path, apply: bool = False) -> dict[str, Any]:
    """Remove obsolete compatibility env entries without touching canonical IDs.

    Preview is read-only. Apply is atomic and stores a private exact-byte backup.
    Never changes FTP SQLite identities, running containers, webroots or credentials.
    """
    env_path = project / ".env"
    if env_path.is_symlink() or not env_path.is_file():
        raise ValueError("Missing or symlink .env; refuse to migrate")
    raw = env_path.read_bytes()
    bom = b"\xef\xbb\xbf" if raw.startswith(b"\xef\xbb\xbf") else b""
    content = raw[len(bom):]
    assignments = env_assignments(content, ("PUID", "PGID", *LEGACY_FTP_ENV_KEYS))
    for key in ("PUID", "PGID"):
        entries = assignments.get(key, [])
        if (len(entries) != 1 or entries[0].exported or entries[0].separator != "="
                or not entries[0].value.isdigit()):
            raise ValueError("Canonical PUID/PGID must each have one direct numeric assignment")
    removed = {entry.line for key in LEGACY_FTP_ENV_KEYS for entry in assignments.get(key, [])}
    result = {"changed": bool(removed), "keys": sorted(LEGACY_FTP_ENV_KEYS.intersection(assignments)), "applied": False}
    if not apply or not removed:
        return result
    if os.geteuid() != env_path.stat().st_uid:
        raise PermissionError("Migration requires the owning host user")
    st = env_path.stat()
    if stat.S_IMODE(st.st_mode) != 0o600:
        raise PermissionError(".env must be owner-only mode 0600 before migrating")
    # Backups remain outside project and out of archives/Compose build contexts.
    backup_root = project.parent / ".meowhome-upgrade"
    if not backup_root.is_dir() or backup_root.is_symlink():
        raise ValueError("Expected upgrade directory missing")
    backup_dir = backup_root / "private-config-backups"
    if backup_dir.is_symlink():
        raise PermissionError("Private backup directory must not be a symlink")
    backup_dir.mkdir(mode=0o700, exist_ok=True)
    if stat.S_IMODE(backup_dir.stat().st_mode) != 0o700 or backup_dir.stat().st_uid != os.geteuid():
        raise PermissionError("Private backup directory must be mode 0700 and owned by the current user")
    marker = str(time.time_ns())
    backup = backup_dir / ("legacy-ftp-env-" + marker + ".backup")
    fd = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
    except BaseException:
        backup.unlink(missing_ok=True)
        raise
    fd, temp = tempfile.mkstemp(prefix=".env-migrate-", dir=project)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(bom + b"\n".join(line for i, line in enumerate(content.split(b"\n")) if i not in removed))
        os.chmod(temp, 0o600)
        if env_path.read_bytes() != raw:
            raise RuntimeError(".env changed during migration, aborting")
        os.replace(temp, env_path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)
    result["applied"] = True
    result["backup"] = str(backup)
    return result


def _private_ftp_table(connection) -> str:
    """Use the FTP owner's scoped view, retaining pre-binding database support."""
    schema = dict(connection.execute("SELECT name,type FROM sqlite_master WHERE type IN ('table','view')"))
    if "user_resource_bindings" in schema:
        if schema.get("private_users") != "view":
            raise ValueError("FTP private-account projection is missing")
        return "private_users"
    return "users"


def webroot_permissions(entry: pathlib.Path, info: os.stat_result, owner: tuple[int, int]) -> dict | None:
    """Assess directory mode bits for PHP/FTP's configured UID and primary GID."""
    mode = stat.S_IMODE(info.st_mode)
    row = {"name": entry.name, "owner": f"{info.st_uid}:{info.st_gid}", "mode": f"{mode:04o}"}
    if info.st_uid == owner[0]:
        mode_class, shift = "owner", 6
    else:
        # A named user or group ACL can override what the group bits suggest.
        try:
            if "system.posix_acl_access" in os.listxattr(entry, follow_symlinks=False):
                return {**row, "reason": "acl"}
        except (AttributeError, OSError):
            return {**row, "reason": "acl_unknown"}
        mode_class, shift = ("group", 3) if info.st_gid == owner[1] else ("other", 0)
    bits = mode >> shift
    missing = [key for bit, key in ((4, "list"), (2, "write"), (1, "traverse")) if not bits & bit]
    return {**row, "reason": "mode", "class": mode_class, "missing": missing} if missing else None


def access_review(project: pathlib.Path) -> dict[str, Any]:
    """Report configuration and resource metadata; no secrets or mutations."""
    path = project / ".env"
    declared = {}
    if path.is_file():
        with locked_env_file(path) as source:
            declared = env_key_counts(source.read())
    owner = canonical_host_ids(project)
    report: dict[str, Any] = {"expected_owner": ":".join(map(str, owner)) if owner else None,
                               "ftp_all_domain_users": [], "webroot_owner_mismatches": [],
                               "webroot_permission_issues": []}
    db_path = project / "ftp/users.sqlite"
    if db_path.is_file():
        import sqlite3
        with closing(sqlite3.connect(db_path.absolute().as_uri() + "?mode=ro", uri=True)) as conn:
            source = _private_ftp_table(conn)
            cols = {r[1] for r in conn.execute("PRAGMA table_info(users)")}
            if "access_mode" in cols:
                users = conn.execute(f"SELECT username FROM {source} WHERE enabled=1 AND access_mode='all' ORDER BY username")
            else:
                users = conn.execute(f"SELECT username FROM {source} WHERE enabled=1 AND home_rel='' ORDER BY username")
            report["ftp_all_domain_users"] = [r[0] for r in users]
    webroots = project / "htdocs"
    if owner and webroots.is_dir():
        for entry in sorted(webroots.iterdir()):
            try:
                st = entry.lstat()
            except FileNotFoundError:
                continue
            if not stat.S_ISDIR(st.st_mode):
                continue
            permissions = webroot_permissions(entry, st, owner)
            if permissions:
                report["webroot_permission_issues"].append(permissions)
            if (st.st_uid, st.st_gid) != owner:
                report["webroot_owner_mismatches"].append({
                    "name": entry.name, "owner": f"{st.st_uid}:{st.st_gid}",
                    "mode": f"{stat.S_IMODE(st.st_mode):04o}",
                    "suggestion": "Check app/file-manager write paths before non-recursive owner change"
                })
    report["legacy_env_keys"] = sorted(LEGACY_FTP_ENV_KEYS.intersection(declared))
    return report


def repair_control_plane_permissions(project: pathlib.Path) -> dict[str, Any]:
    """Normalize only MeowHome-owned Apache control-plane metadata.

    This deliberately does not recurse into htdocs, database data, certificates,
    or user content. Active vhost files are editable configuration owned by the
    canonical host identity from PUID/PGID.
    """
    ids = canonical_host_ids(project)
    if ids is None:
        raise RuntimeError("PUID/PGID must be numeric before repairing control-plane permissions")

    changed: list[str] = []
    targets: list[tuple[pathlib.Path, int]] = []
    vhost_dir = project / "apache/vhosts"
    snippets_dir = project / "apache/snippets"
    if vhost_dir.is_dir():
        targets.append((vhost_dir, 0o2775))
        targets.extend((p, 0o664) for p in sorted(vhost_dir.glob("*.conf")) if p.is_file())
    if snippets_dir.is_dir():
        targets.append((snippets_dir, 0o755))
        for name in (
            "php-fpm.conf",
            "ssl-common.conf",
            "cf-safe-redirect.conf",
            "cloudflare-origin-pull-ca.pem",
        ):
            candidate = snippets_dir / name
            if candidate.is_file():
                targets.append((candidate, 0o644))

    for path, mode in targets:
        before = path.stat()
        _set_control_plane_metadata(path, mode, ids)
        after = path.stat()
        if (before.st_uid, before.st_gid, stat.S_IMODE(before.st_mode)) != (
            after.st_uid, after.st_gid, stat.S_IMODE(after.st_mode)
        ):
            changed.append(str(path.relative_to(project)))

    return {
        "project": str(project),
        "owner": f"{ids[0]}:{ids[1]}",
        "changed": changed,
    }


def validate_config(project: pathlib.Path) -> list[Issue]:
    issues: list[Issue] = []
    env_path = project / ".env"
    try:
        env = read_env(env_path, strict_keys=("PUID", "PGID"), allow_repeated=True)
        duplicates = duplicate_env_keys(env_path)
    except ValueError:
        return [Issue("error", "env_syntax", "Check .env syntax and the direct PUID/PGID assignments.")]

    for rel in CORE_PATHS:
        if not (project / rel).exists():
            issues.append(Issue("error", "missing_core_path", f"Missing core path: {rel}"))

    if not env:
        issues.append(Issue("error", "env_missing", f"Missing or empty configuration: {env_path}"))
        return issues

    # The same read-only projection used by activation; no implicit migration.
    import sqlite3
    if __package__:
        from .hosting import domain_inventory_for_project, HostingError
    else:
        from hosting import domain_inventory_for_project, HostingError
    try:
        domain_inventory_for_project(project)
    except (HostingError, OSError, ValueError, sqlite3.Error):
        issues.append(Issue("error", "customer_domains_unavailable",
            "Customer domain configuration or registry cannot be verified.",
            "Check MEOWHOME_CUSTOMER_DOMAINS_ENABLED and restore the required registry; use explicit hosting migrate for an older schema."))

    # Newer published-port keys have stable Compose defaults so older .env files
    # remain valid until the installer persists the explicit values.
    for key, default in {
        "HTTP_BIND": "0.0.0.0", "HTTP_PORT": "80",
        "HTTPS_BIND": "0.0.0.0", "HTTPS_PORT": "443",
        "PHPMYADMIN_BIND": "127.0.0.1", "PHPMYADMIN_PORT": "8080",
        "FTP_BIND": "0.0.0.0", "FTP_PORT": "21",
        "MEOWHOME_UI_BIND": "127.0.0.1", "MEOWHOME_UI_PORT": "9090",
    }.items():
        env.setdefault(key, default)

    for key, count in sorted(duplicates.items()):
        severity = "error" if key in {"PUID", "PGID"} else "warning"
        issues.append(Issue(
            severity,
            "duplicate_env_key",
            f".env contains {count} assignments for {key}; the last value wins.",
            "Keep exactly one assignment for each configuration key.",
        ))

    if os.name == "posix":
        sensitive_paths = [project / ".env", project / "ftp/users.sqlite", project / "control/control.token", project / "control/certbot.token"]
        for pattern in (".env.bak.*", ".env.pre-*", ".env.backup*"):
            sensitive_paths.extend(project.glob(pattern))
        seen_sensitive: set[pathlib.Path] = set()
        for sensitive in sensitive_paths:
            if sensitive in seen_sensitive or not sensitive.is_file():
                continue
            seen_sensitive.add(sensitive)
            mode = stat.S_IMODE(sensitive.stat().st_mode)
            if mode & 0o077:
                rel = str(sensitive.relative_to(project))
                issues.append(Issue(
                    "warning",
                    "sensitive_permissions",
                    f"{rel} is readable/writable by group or others (mode {mode:04o}).",
                    f"Review ownership, then run: chmod 600 {rel}",
                ))
        for token_name in ("control.token", "certbot.token"):
            control_token = project / "control" / token_name
            if not control_token.is_file() or control_token.stat().st_size < 32:
                issues.append(Issue(
                    "error",
                    "control_token_missing",
                    f"The private MeowHome control adapter token control/{token_name} is missing or too short.",
                    "Run the current init-meowhome.sh upgrade to create private control tokens.",
                ))

    for key in ("PUID", "PGID"):
        raw = env.get(key, "")
        if not raw.isdigit():
            issues.append(Issue("error", "numeric_value", f"{key} must be a numeric host id."))

    for role in ("WEB", "PHP", "DB", "FTP"):
        key = "MEOWHOME_CUSTOMER_" + role + "_IMAGE"
        if env.get(key) and not re.fullmatch(r"sha256:[0-9a-f]{64}", env[key]):
            issues.append(Issue("error", "customer_image_id", f"{key} must be an immutable local image ID."))
    limits = [env.get("MEOWHOME_CUSTOMER_UID_MIN", "23000"), env.get("MEOWHOME_CUSTOMER_UID_MAX", "59999")]
    if (any(re.fullmatch(r"[0-9]{1,5}", v) is None for v in limits)
            or not 10000 <= int(limits[0]) <= int(limits[1]) <= 60000):
        issues.append(Issue("error", "customer_uid_range", "Customer UID/GID range must stay within 10000 through 60000."))

    host_project = env.get("MEOWHOME_HOST_PROJECT_DIR", "").strip()
    if not host_project:
        issues.append(Issue(
            "error",
            "host_project_dir_missing",
            "MEOWHOME_HOST_PROJECT_DIR is required so container-initiated Compose actions bind the real host project path.",
            "Run the current init-meowhome.sh against this installation to persist its absolute host path.",
        ))
    elif not pathlib.Path(host_project).expanduser().is_absolute():
        issues.append(Issue(
            "error",
            "host_project_dir_relative",
            "MEOWHOME_HOST_PROJECT_DIR must be an absolute host path.",
            "Run the current init-meowhome.sh against this installation.",
        ))


    docker_socket = env.get("MEOWHOME_DOCKER_SOCKET", "/var/run/docker.sock") or "/var/run/docker.sock"
    if not pathlib.Path(docker_socket).is_absolute():
        issues.append(Issue("error", "docker_socket_relative", "MEOWHOME_DOCKER_SOCKET must be an absolute host socket path."))

    external_networks = [x.strip() for x in env.get("MEOWHOME_WEB_EXTERNAL_NETWORKS", "").split(",") if x.strip()]
    invalid_networks = [n for n in external_networks if not re.fullmatch(r"[A-Za-z0-9_.-]+", n)]
    if invalid_networks:
        issues.append(Issue("error", "external_network_name", "Invalid MEOWHOME_WEB_EXTERNAL_NETWORKS entries: " + ", ".join(invalid_networks)))
    if len(set(external_networks)) != len(external_networks):
        issues.append(Issue("warning", "external_network_duplicate", "MEOWHOME_WEB_EXTERNAL_NETWORKS contains duplicate names."))

    cert_enabled = bool_value(env.get("CERTBOT_ENABLED", "true"), True)
    dns_enabled = bool_value(env.get("DNS_UPDATER_ENABLED", "true"), True)
    domains = [x.strip().lower() for x in env.get("DOMAINS", "").split(",") if x.strip()]
    if ((cert_enabled or dns_enabled) and not domains) or any(re.search(r"[\s/]", d) for d in domains):
        issues.append(Issue("error", "domains_invalid", "DOMAINS must contain valid comma-separated hostnames."))

    overrides = env.get("PROXIED_OVERRIDES", "")
    for raw_pair in [x.strip() for x in overrides.split(",") if x.strip()]:
        if "=" not in raw_pair:
            issues.append(Issue("warning", "proxied_override_invalid", f"Invalid PROXIED_OVERRIDES entry: {raw_pair}"))
            continue
        host_name, raw_value = raw_pair.split("=", 1)
        host_name = host_name.strip().lower()
        raw_value = raw_value.strip().lower()
        if raw_value not in {"true", "false", "1", "0", "yes", "no", "on", "off"}:
            issues.append(Issue("warning", "proxied_override_invalid", f"Invalid proxy boolean for {host_name}: {raw_value}"))
        if domains and not any(host_name == zone or host_name.endswith("." + zone) for zone in domains):
            issues.append(Issue(
                "warning",
                "proxied_override_outside_domains",
                f"PROXIED_OVERRIDES host {host_name!r} is not inside configured DOMAINS.",
                "Check the hostname for typos before the DNS updater is allowed to manage it.",
            ))

    for zone in domains:
        slug = re.sub(r"[^A-Za-z0-9]", "_", zone)
        if bool_value(env.get(f"SPF_UPDATE_{slug}", "false"), False):
            template = env.get(f"SPF_TEMPLATE_{slug}", "").strip()
            if not template:
                issues.append(Issue(
                    "error",
                    "spf_template_missing",
                    f"SPF_UPDATE_{slug}=true but SPF_TEMPLATE_{slug} is empty.",
                    "Define the complete desired SPF record; MeowHome no longer appends historical IP mechanisms.",
                ))
            elif not template.lower().startswith("v=spf1"):
                issues.append(Issue("error", "spf_template_invalid", f"SPF_TEMPLATE_{slug} must start with v=spf1."))

    challenge = env.get("ACME_CHALLENGE", "dns").lower()
    if challenge not in {"dns", "http"}:
        issues.append(Issue("error", "acme_challenge", "ACME_CHALLENGE must be 'dns' or 'http'."))

    if cert_enabled and not env.get("LE_EMAIL", ""):
        issues.append(Issue("error", "le_email_missing", "LE_EMAIL is required while Certbot is enabled."))

    provider = env.get("DNS_PROVIDER", "cloudflare").lower()
    needs_cf = dns_enabled or (cert_enabled and challenge == "dns" and provider == "cloudflare")
    token = env.get("CLOUDFLARE_API_TOKEN", "")
    if needs_cf and (not token or token == "PASTE_TOKEN_HERE"):
        issues.append(Issue("error", "cloudflare_token_missing", "Cloudflare API token is required for the enabled DNS workflow."))
    if cert_enabled and challenge == "dns" and provider != "cloudflare":
        issues.append(Issue("error", "dns_provider_unsupported", f"DNS_PROVIDER={provider!r} is not implemented for Certbot."))

    for key in ("DB_ROOT_PASSWORD", "DB_PASSWORD"):
        value = env.get(key, "")
        if not value or value == "change-me":
            issues.append(Issue("error", "default_secret", f"{key} still uses the shipped placeholder."))

    bind = env.get("MEOWHOME_UI_BIND", "127.0.0.1")
    ui_pass = env.get("MEOWHOME_UI_PASS", "admin")
    ui_default = not ui_pass or ui_pass in {"admin", "GENERATED_ON_INSTALL"}
    if ui_default:
        severity = "warning" if bind in {"127.0.0.1", "localhost", "::1"} else "error"
        issues.append(Issue(severity, "ui_default_password", "MEOWHOME_UI_PASS still uses the default password."))

    for key in ("HTTP_PORT", "HTTPS_PORT", "PHPMYADMIN_PORT", "FTP_PORT", "MEOWHOME_UI_PORT"):
        _int_range(env, key, 1, 65535, issues)

    for key in ("HTTP_BIND", "HTTPS_BIND", "PHPMYADMIN_BIND", "FTP_BIND", "MEOWHOME_UI_BIND"):
        value = env.get(key, "").strip()
        if not value or any(ch.isspace() for ch in value) or ":" in value:
            issues.append(Issue("error", "bind_invalid", f"{key} must contain a non-empty IPv4/hostname bind value without whitespace or ':'."))

    host = env.get("FTP_PUBLIC_HOST", "")
    if not host or host == "CHANGE-ME.example.com":
        issues.append(Issue("warning", "ftp_public_host", "FTP_PUBLIC_HOST still uses a placeholder or is empty."))

    tls = env.get("FTP_TLS", "NO").upper()
    if tls not in {"YES", "NO"}:
        issues.append(Issue("error", "ftp_tls", "FTP_TLS must be YES or NO."))

    pasv_min = _int_range(env, "FTP_PASV_MIN", 1024, 65535, issues)
    pasv_max = _int_range(env, "FTP_PASV_MAX", 1024, 65535, issues)
    if pasv_min is not None and pasv_max is not None and pasv_min > pasv_max:
        issues.append(Issue("error", "ftp_pasv_range", "FTP_PASV_MIN must be <= FTP_PASV_MAX."))

    for key, low, high in (
        ("CF_PROPAGATION_SECONDS", 0, 3600),
        ("CHECK_INTERVAL_SECONDS", 10, 86400),
        ("RETRY_INTERVAL_SECONDS", 10, 86400),
        ("FORCE_UPDATE_HOUR", 0, 23),
        ("CERTBOT_RETRY_SECONDS", 60, 86400),
    ):
        _int_range(env, key, low, high, issues)

    # FTP canonical/generated state consistency. SQLite is authoritative; users.d
    # is derived and must not contain stale virtual users.
    ftp_db = project / "ftp/users.sqlite"
    users_dir = project / "ftp/data/users.d"
    if ftp_db.is_file():
        try:
            import sqlite3
            con = sqlite3.connect(ftp_db.absolute().as_uri() + "?mode=ro", uri=True)
            try:
                source = _private_ftp_table(con)
                columns = {row[1] for row in con.execute("PRAGMA table_info(users)")}
                enabled_users = {
                    row[0] for row in con.execute(
                        f"SELECT username FROM {source} WHERE enabled=1 ORDER BY username"
                    )
                }
                if "access_mode" in columns:
                    all_domain_users = {
                        row[0] for row in con.execute(
                            f"SELECT username FROM {source} WHERE enabled=1 AND access_mode='all' ORDER BY username"
                        )
                    }
                    multi_domain_users = {
                        row[0] for row in con.execute(
                            f"SELECT username FROM {source} AS users WHERE enabled=1 AND access_mode='domains' "
                            "AND (SELECT COUNT(*) FROM user_domains d WHERE d.username=users.username) > 1 ORDER BY username"
                        )
                    } if "user_domains" in {row[0] for row in con.execute("SELECT name FROM sqlite_master WHERE type='table'")} else set()
                else:
                    all_domain_users = {
                        row[0] for row in con.execute(
                            f"SELECT username FROM {source} WHERE enabled=1 AND home_rel='' ORDER BY username"
                        )
                    }
                    multi_domain_users = set()
                    issues.append(Issue(
                        "warning",
                        "ftp_schema_legacy",
                        "FTP user database still uses the pre-2.5 access schema.",
                        "Run ./tools/ftp/meowftp.py list once to apply the additive schema migration.",
                    ))
            finally:
                con.close()
            if all_domain_users:
                issues.append(Issue(
                    "warning",
                    "ftp_all_domains",
                    "Enabled FTP users with access to all htdocs domains: " + ", ".join(sorted(all_domain_users)),
                    "In the MeowHome FTP UI, assign only the intended domains and save; retaining all-domain access is a security-relevant operator choice.",
                ))
            override = project / "docker-compose.override.yml"
            generated_override = False
            if override.is_file():
                try:
                    generated_override = override.read_text(encoding="utf-8", errors="replace").startswith(
                        "# MEOWHOME-GENERATED: ftp-domain-views-v1"
                    )
                except OSError:
                    pass
            if multi_domain_users and not generated_override:
                issues.append(Issue(
                    "warning",
                    "ftp_domain_override_missing",
                    "Multi-domain FTP assignments need the generated Compose override for isolated domain views.",
                    "Run: sudo ./tools/ftp/meowftp.py apply",
                ))
            elif generated_override and not multi_domain_users:
                issues.append(Issue(
                    "warning",
                    "ftp_domain_override_stale",
                    "Generated FTP domain-view Compose override is no longer required.",
                    "Run: sudo ./tools/ftp/meowftp.py apply",
                ))

            if users_dir.is_dir():
                generated = {p.name for p in users_dir.iterdir() if p.is_file()}
                if generated != enabled_users:
                    stale = sorted(generated - enabled_users)
                    missing = sorted(enabled_users - generated)
                    details = []
                    if stale:
                        details.append("stale=" + ",".join(stale))
                    if missing:
                        details.append("missing=" + ",".join(missing))
                    issues.append(Issue(
                        "warning",
                        "ftp_generated_state_drift",
                        "Generated FTP user configs differ from ftp/users.sqlite (" + "; ".join(details) + ").",
                        "Run: sudo ./tools/ftp/meowftp.py apply",
                    ))
        except (OSError, ValueError, sqlite3.DatabaseError, sqlite3.OperationalError) as exc:
            issues.append(Issue("warning", "ftp_user_db", f"Could not inspect ftp/users.sqlite: {exc}"))

    if os.name == "posix":
        puid = env.get("PUID", "")
        pgid = env.get("PGID", "")
        if puid.isdigit() and pgid.isdigit():
            expected = (int(puid), int(pgid))
            htdocs = project / "htdocs"
            if htdocs.is_dir():
                drift = []
                try:
                    for child in htdocs.iterdir():
                        if not child.is_dir():
                            continue
                        st = child.stat()
                        if (st.st_uid, st.st_gid) != expected:
                            drift.append(f"{child.name}={st.st_uid}:{st.st_gid}")
                except OSError:
                    drift = []
                if drift:
                    issues.append(Issue(
                        "warning",
                        "webroot_owner_drift",
                        f"Top-level htdocs ownership differs from PUID:PGID {expected[0]}:{expected[1]}: " + ", ".join(sorted(drift)),
                        "Run ./tools/meowhome.py access-review --json. Verify each webroot owner with its app/operator; do not chown recursively.",
                    ))

                vhost_dir = project / "apache/vhosts"
                if vhost_dir.is_dir():
                    control_drift = []
                    try:
                        dir_st = vhost_dir.stat()
                        if (dir_st.st_uid, dir_st.st_gid) != expected or stat.S_IMODE(dir_st.st_mode) != 0o2775:
                            control_drift.append(
                                f"apache/vhosts={dir_st.st_uid}:{dir_st.st_gid}/{stat.S_IMODE(dir_st.st_mode):04o}"
                            )
                        for conf in sorted(vhost_dir.glob("*.conf")):
                            if not conf.is_file():
                                continue
                            st = conf.stat()
                            mode = stat.S_IMODE(st.st_mode)
                            if (st.st_uid, st.st_gid) != expected or mode != 0o664:
                                control_drift.append(f"{conf.name}={st.st_uid}:{st.st_gid}/{mode:04o}")
                    except OSError:
                        control_drift = []
                    if control_drift:
                        issues.append(Issue(
                            "warning",
                            "apache_control_plane_owner_drift",
                            f"Apache VHost control-plane metadata differs from PUID:PGID {expected[0]}:{expected[1]} and canonical modes: "
                            + ", ".join(control_drift),
                            "Run: sudo ./tools/meowhome.py repair-control-plane (or open VHosts in the MeowHome UI, which runs the same repair).",
                        ))

    aop_ca = project / "apache/snippets/cloudflare-origin-pull-ca.pem"
    vhost_dir = project / "apache/vhosts"
    if vhost_dir.is_dir():
        aop_referenced = False
        try:
            for conf in vhost_dir.glob("*.conf"):
                if not conf.is_file():
                    continue
                text = conf.read_text(encoding="utf-8", errors="replace")
                if "/etc/apache2/snippets/cloudflare-origin-pull-ca.pem" in text:
                    aop_referenced = True
                    break
        except OSError:
            pass
        if aop_referenced and (not aop_ca.is_file() or aop_ca.stat().st_size == 0):
            issues.append(Issue(
                "error",
                "cloudflare_aop_ca_missing",
                "A VHost references the managed Cloudflare Authenticated Origin Pull CA, but apache/snippets/cloudflare-origin-pull-ca.pem is missing or empty.",
                "Run the current init-meowhome.sh upgrade before enabling SSLVerifyClient require.",
            ))

    if "FTP_ENABLED" in env:
        issues.append(Issue("warning", "legacy_ftp_enabled", "FTP_ENABLED is no longer used; remove it from .env."))
    legacy_uid = env.get("FTP_HOST_UID", "")
    legacy_gid = env.get("FTP_HOST_GID", "")
    if legacy_uid and legacy_uid != env.get("PUID", ""):
        issues.append(Issue("warning", "legacy_uid_drift", "FTP_HOST_UID differs from PUID; PUID is authoritative."))
    if legacy_gid and legacy_gid != env.get("PGID", ""):
        issues.append(Issue("warning", "legacy_gid_drift", "FTP_HOST_GID differs from PGID; PGID is authoritative."))

    compose_file = project / "docker-compose.yml"
    if compose_file.is_file():
        try:
            compose_text = compose_file.read_text(encoding="utf-8", errors="replace")
            for service in ("ui", "certbot"):
                match = re.search(rf"(?ms)^  {service}:\n(.*?)(?=^  [A-Za-z0-9_-]+:|^networks:|\Z)", compose_text)
                if match and "/var/run/docker.sock" in match.group(1):
                    issues.append(Issue(
                        "error",
                        "docker_socket_exposure",
                        f"{service} still mounts /var/run/docker.sock directly.",
                        "Upgrade to the private meowhome_control adapter; only that internal service should own the Docker socket.",
                    ))
        except OSError:
            pass

    return issues


def runtime_status(project: pathlib.Path) -> tuple[dict[str, Any], list[Issue]]:
    try:
        assert_engine(project)
    except EnginePolicyError as exc:
        return {"available": False}, [Issue("error", "docker_engine_policy", str(exc))]
    issues: list[Issue] = []
    compose = compose_command(project)
    if not compose:
        return {"available": False, "services": []}, [Issue("error", "compose_missing", "Docker Compose v2/compatible command not found.")]

    proc = run(compose + ["ps", "--format", "json"], project, timeout=30)
    if proc.returncode != 0:
        return {
            "available": True,
            "command": compose,
            "error": (proc.stderr or proc.stdout).strip(),
            "services": [],
        }, [Issue("error", "compose_status", "docker compose ps failed.")]

    services: list[dict[str, Any]] = []
    raw = proc.stdout.strip()
    if raw:
        try:
            parsed = json.loads(raw)
            services = parsed if isinstance(parsed, list) else [parsed]
        except json.JSONDecodeError:
            for line in raw.splitlines():
                try:
                    services.append(json.loads(line))
                except json.JSONDecodeError:
                    issues.append(Issue("warning", "compose_status_parse", "Could not parse docker compose ps JSON output."))
                    services = []
                    break

    mount_probe = run(compose + ["exec", "-T", "web", "sh", "-lc", "test -d /var/www && test -d /etc/letsencrypt"], project, timeout=15)
    if mount_probe.returncode != 0:
        issues.append(Issue(
            "error",
            "wsl_bind_mount_unavailable",
            "Apache cannot see expected WSL-backed bind mounts (/var/www and/or /etc/letsencrypt).",
            "Check Docker Desktop WSL integration/mount state before changing Unix ownership or permissions; recreate the affected container after integration is healthy.",
        ))

    env = read_env(project / ".env")
    expected_networks = [x.strip() for x in env.get("MEOWHOME_WEB_EXTERNAL_NETWORKS", "").split(",") if x.strip()]
    if expected_networks:
        web_ids = [s.get("ID", "") for s in services if s.get("Service") == "web"]
        inspect = None
        if len(web_ids) == 1 and re.fullmatch(r"[a-f0-9]{12,64}", web_ids[0]):
            inspect = run(["docker", "inspect", "--format", "{{json .NetworkSettings.Networks}}", web_ids[0]], project, timeout=15)
        if inspect is not None and inspect.returncode == 0:
            try:
                attached = set(json.loads(inspect.stdout.strip() or "{}").keys())
                missing = [n for n in expected_networks if n not in attached]
                if missing:
                    issues.append(Issue("error", "web_external_network_missing", "Apache is missing configured external Docker networks: " + ", ".join(missing), "Recreate web from the declared Compose model; do not use one-time docker network connect as the durable fix."))
            except json.JSONDecodeError:
                issues.append(Issue("warning", "network_status_parse", "Could not parse Apache Docker network membership."))
        else:
            issues.append(Issue("warning", "network_status", "Could not inspect Apache Docker network membership."))

    return {"available": True, "command": compose, "services": services}, issues


def doctor(project: pathlib.Path, include_runtime: bool = True) -> dict[str, Any]:
    issues = validate_config(project)
    if not include_runtime:
        try:
            engine_policy(project)
        except EnginePolicyError as exc:
            issues.append(Issue("error", "docker_engine_policy", str(exc)))
    runtime: dict[str, Any] = {"skipped": True}
    if include_runtime:
        runtime, runtime_issues = runtime_status(project)
        issues.extend(runtime_issues)

    errors = sum(i.severity == "error" for i in issues)
    warnings = sum(i.severity == "warning" for i in issues)
    return {
        "ok": errors == 0,
        "version": VERSION,
        "project": str(project),
        "summary": {"errors": errors, "warnings": warnings},
        "issues": [asdict(i) for i in issues],
        "runtime": runtime,
    }


def schema() -> dict[str, Any]:
    return {
        "schema_version": 1,
        "meowhome_version": VERSION,
        "services": list(SERVICE_NAMES),
        "containers": CONTAINER_BY_SERVICE,
        "sources_of_truth": {
            "configuration": ".env",
            "orchestration": "docker-compose.yml",
            "ftp_users": "ftp/users.sqlite",
            "web_content": "htdocs/",
            "apache_vhosts": "apache/vhosts/",
            "certificates": "letsencrypt/",
            "runtime_state": "state/",
            "customer_ownership": "state/hosting.sqlite (explicit initialization; no provisioning)",
        },
        "generated": ["ftp/data/", "docker-compose.override.yml (only for multi-domain FTP views)"],
    }


def print_value(value: Any, as_json: bool) -> None:
    if as_json:
        print(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True))
        return
    if isinstance(value, dict):
        print(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True))
    else:
        print(value)


def require_compose(project: pathlib.Path) -> list[str]:
    cmd = compose_command(project)
    if not cmd:
        raise SystemExit("Docker Compose v2/compatible command not found.")
    return cmd


def hosting_ftp_account(project: pathlib.Path, store, args) -> dict:
    from ftp import meowftp

    database = project / "ftp" / "users.sqlite"
    if args.hosting_command == "ftp-account":
        return meowftp.customer_account_info(store, args.resource_id, database_path=database)
    if engine_policy(project)["mode"] != "multi":
        raise ValueError("Customer FTP account changes require multi hosting mode")
    assert_engine(project, required=True)
    if args.hosting_command in {"ftp-account-enable", "ftp-account-disable"}:
        return meowftp.update_customer_account(store, args.resource_id, args.revision, database_path=database,
                                               enabled=args.hosting_command == "ftp-account-enable",
                                               expected_customer_id=args.customer_id)
    if args.hosting_command == "ftp-account-sites":
        return meowftp.update_customer_account(store, args.resource_id, args.revision, database_path=database,
                                               site_ids=args.site_ids, expected_customer_id=args.customer_id)

    if args.password_stdin:
        limit = meowftp.FTP_PASSWORD_MAX_BYTES
        data = sys.stdin.buffer.read(limit + 3)
        if data.endswith(b"\r\n"):
            data = data[:-2]
        elif data.endswith(b"\n"):
            data = data[:-1]
        if len(data) > limit:
            raise ValueError(f"Supply one FTP password of at most {limit} UTF-8 bytes")
        try:
            password = data.decode("utf-8")
        except UnicodeDecodeError:
            raise ValueError("FTP password must be UTF-8") from None
    elif sys.stdin.isatty():
        password = meowftp.prompt_password()
    else:
        raise ValueError("Use --password-stdin when running without a terminal")
    if args.hosting_command == "ftp-account-passwd":
        return meowftp.update_customer_account(store, args.resource_id, args.revision, database_path=database,
                                               password=password, expected_customer_id=args.customer_id)
    with store.suspended_ftp_resource(args.resource_id, args.customer_id):
        binding = meowftp.create_customer_account(store, args.resource_id, args.username, password,
                                                   args.site_ids, database_path=database, confirm_password_on_retry=True)
        return {**meowftp.customer_account_info(store, args.resource_id, database_path=database),
                "created": binding["created"]}


def prepare_storage_image(project: pathlib.Path, store, customer_id: str, *, expected_storage_id: str | None = None) -> dict:
    """Trusted WSL operator operation; prepares storage without activating it."""
    if os.name != "posix" or os.geteuid() != 0:
        raise ValueError("Storage preparation requires the WSL operator running as root")
    if engine_policy(project)["mode"] != "multi":
        raise ValueError("Storage preparation requires MEOWHOME_HOSTING_MODE=multi")
    assert_engine(project, required=True)
    values = read_env(project / ".env", strict_keys=("MEOWHOME_HOST_PROJECT_DIR",))
    if __package__:
        from .hosting_preflight import configured_host_project, runtime_compose_environment
    else:
        from hosting_preflight import configured_host_project, runtime_compose_environment
    host_path = configured_host_project(project, values)
    definition = store.get_customer_storage(customer_id)
    if expected_storage_id is not None and definition["storage_id"] != expected_storage_id:
        raise ValueError("Customer storage reservation changed")
    if not any(c["id"] == customer_id and c["status"] == "suspended" for c in store.list_customers()):
        raise ValueError("Storage preparation requires a suspended customer")
    if __package__:
        from .hosting import NotFoundError
    else:
        from hosting import NotFoundError
    try:
        lifecycle = store.get_managed_lifecycle_intent(customer_id)
    except NotFoundError:
        pass
    else:
        if lifecycle["state"] == "pending":
            raise ValueError("Customer has pending lifecycle work; finish suspension before preparing storage")
    if __package__:
        from .hosting_storage import StorageAdapter, StorageSpec, StorageError
    else:
        from hosting_storage import StorageAdapter, StorageSpec, StorageError
    spec = StorageSpec(definition["storage_id"], definition["filesystem_uuid"],
                       definition["size_bytes"], definition["inode_limit"])
    storage = project / ".hosting-storage"
    storage.mkdir(mode=0o700, exist_ok=True)
    st = storage.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o077:
        raise ValueError("Storage directory must be a real root-owned private directory")
    compose = require_compose(project)
    assert_engine(project, required=True)
    # Use only the installed service definition; personal overrides and inherited
    # Compose file selections must not change this privileged helper operation.
    command = compose + ["--file", str(project / "docker-compose.yml"), "--project-directory", str(project),
                         "run", "--rm", "--no-deps", "--build", "-T", "storage", "prepare"]
    env = runtime_compose_environment(project, host_path)
    try:
        result = subprocess.run(command, cwd=project, env=env, input=json.dumps(asdict(spec)),
                                text=True, capture_output=True, timeout=1900, check=False)
        # Build progress can precede the helper's single response line.
        response = json.loads(result.stdout.rstrip().splitlines()[-1])
        if (result.returncode != 0 or response.get("ok") is not True
                or response.get("result") != "/storage/" + spec.resource_id + ".ext4"):
            raise ValueError("Storage preparation did not complete; retry retains existing data")
        inspected = StorageAdapter(storage).inspect(spec)
    except (OSError, subprocess.SubprocessError, StorageError, IndexError, AttributeError, json.JSONDecodeError):
        raise ValueError("Storage preparation could not be verified; inspect and retry the same customer") from None
    return {"customer_id": customer_id, "storage_id": spec.resource_id, "prepared": True,
            "filesystem_uuid": inspected["filesystem_uuid"], "size_bytes": inspected["size_bytes"],
            "inode_count": inspected["inode_count"], "customer_status": "suspended"}


def valid_service(name: str) -> str:
    if name not in SERVICE_NAMES:
        raise SystemExit(f"Unknown service {name!r}. Expected one of: {', '.join(SERVICE_NAMES)}")
    return name


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="MeowHome operational interface")
    parser.add_argument("--project", help="MeowHome runtime directory (default: MEOWHOME_PROJECT_DIR, installed runtime root, or ~/meowhome)")
    sub = parser.add_subparsers(dest="command", required=True)

    for name in ("schema", "status", "doctor"):
        p = sub.add_parser(name)
        p.add_argument("--json", action="store_true")
        if name == "doctor":
            p.add_argument("--no-runtime", action="store_true", help="Validate files/config without calling Docker")

    p = sub.add_parser("up")
    p.add_argument("--build", action="store_true")

    p = sub.add_parser("restart")
    p.add_argument("service")

    p = sub.add_parser("logs")
    p.add_argument("service")
    p.add_argument("--lines", type=int, default=200)
    p.add_argument("--follow", action="store_true")

    p = sub.add_parser("cleanup-legacy-ftp-env",
                       help="Review obsolete FTP env keys, with --apply to remove them safely")
    p.add_argument("--apply", action="store_true")
    p.add_argument("--json", action="store_true")

    p = sub.add_parser("access-review", help="Read-only report of FTP scope and top-level webroot ownership")
    p.add_argument("--json", action="store_true")

    p = sub.add_parser("repair-control-plane")
    p.add_argument("--json", action="store_true")

    p = sub.add_parser("hosting", help="Local operator commands for customer definitions and managed runtimes")
    hosting_sub = p.add_subparsers(dest="hosting_command", required=True)
    hp = hosting_sub.add_parser("mode", help="Report hosting mode and the selected Docker engine")
    hp.add_argument("--json", action="store_true")
    hp = hosting_sub.add_parser("enable-multi", help="Enable multi mode on the explicitly confirmed Docker Desktop engine")
    hp.add_argument("--engine-id", required=True)
    hp.add_argument("--json", action="store_true")
    for action in ("init", "migrate", "list", "capacity", "create", "suspend"):
        hp = hosting_sub.add_parser(action)
        hp.add_argument("--json", action="store_true")
        if action == "create":
            hp.add_argument("name", help="Display name; creates a suspended definition only")
        if action == "suspend":
            hp.add_argument("customer_id")
            hp.add_argument("--revision", type=int, required=True)
    for action in ("domains", "site-create", "site-domains", "site-release-domains"):
        hp = hosting_sub.add_parser(action)
        hp.add_argument("--json", action="store_true")
        if action == "site-create":
            hp.add_argument("customer_id")
            hp.add_argument("hostnames", nargs="+")
        elif action in {"site-domains", "site-release-domains"}:
            hp.add_argument("site_id")
            hp.add_argument("--revision", type=int, required=True)
            if action == "site-domains":
                hp.add_argument("hostnames", nargs="+")
    for action, help_text in (
        ("ftp-endpoint", "Show the desired FTPS ports and their revision"),
        ("ftp-endpoint-check", "Check assigned FTPS ports against configured and running Docker TCP bindings"),
        ("ftp-endpoint-set", "Assign FTPS ports to a suspended customer without opening listeners"),
        ("ftp-endpoint-clear", "Release a suspended customer's desired FTPS ports"),
    ):
        hp = hosting_sub.add_parser(action, help=help_text)
        hp.add_argument("customer_id")
        hp.add_argument("--json", action="store_true")
        if action in {"ftp-endpoint-set", "ftp-endpoint-clear"}:
            hp.add_argument("--revision", type=int, required=True, help="Endpoint revision shown by ftp-endpoint")
        if action == "ftp-endpoint-set":
            hp.add_argument("--control-port", type=int, required=True)
            hp.add_argument("--passive-min", type=int, required=True)
            hp.add_argument("--passive-max", type=int, required=True)
    hp = hosting_sub.add_parser("ftp-resource-reserve", help="Reserve an FTP resource for a suspended customer")
    hp.add_argument("customer_id")
    hp.add_argument("--request-id", required=True, help="Reuse this ID when retrying the same reservation")
    hp.add_argument("--json", action="store_true")
    hp = hosting_sub.add_parser("ftp-accounts", help="List a customer's FTP logins, sites and unbound reservations")
    hp.add_argument("customer_id")
    hp.add_argument("--json", action="store_true")
    for action, help_text in (
        ("ftp-account", "Read the account's site assignments, desired login state and revision"),
        ("ftp-account-create", "Create a disabled FTP account for the resource and its assigned sites"),
        ("ftp-account-enable", "Enable the account for future FTP provisioning"),
        ("ftp-account-disable", "Disable the account for future FTP provisioning"),
        ("ftp-account-sites", "Replace the account's assigned sites within the same customer"),
        ("ftp-account-passwd", "Replace the password of a suspended customer's FTP account"),
    ):
        hp = hosting_sub.add_parser(action, help=help_text)
        hp.add_argument("resource_id", help="FTP resource ID returned by ftp-resource-reserve")
        hp.add_argument("--json", action="store_true")
        if action == "ftp-account-create":
            hp.add_argument("username")
        if action in {"ftp-account-create", "ftp-account-sites"}:
            hp.add_argument("site_ids", nargs="+", help="Site resource IDs belonging to the same customer")
        if action != "ftp-account":
            hp.add_argument("--customer-id", help="Require the resource to belong to this selected customer")
        if action in {"ftp-account-create", "ftp-account-passwd"}:
            hp.add_argument("--password-stdin", action="store_true", help="Read the FTP password from one UTF-8 input line")
        if action not in {"ftp-account", "ftp-account-create"}:
            hp.add_argument("--revision", required=True, type=int, help="Account revision shown by ftp-account")
    for action in ("storage", "storage-reserve", "storage-prepare"):
        help_text = ("Prepare a reserved image through Compose; requires WSL root and a pinned engine"
                     if action == "storage-prepare" else "Customer storage definition only; creates no image or service")
        hp = hosting_sub.add_parser(action, help=help_text)
        hp.add_argument("customer_id")
        hp.add_argument("--json", action="store_true")
        if action == "storage-reserve":
            hp.add_argument("--size-mib", type=int, required=True)
            hp.add_argument("--inodes", type=int, required=True)
            hp.add_argument("--request-id", required=True, help="Reuse this ID when retrying the same request")
            hp.add_argument("--revision", type=int, required=True)
        elif action == "storage-prepare":
            hp.add_argument("--expected-storage-id", help="Prepare only this previously observed reservation")
    for action in ("runtime", "runtime-state", "runtime-config", "runtime-prepare", "runtime-recover", "runtime-update", "runtime-stop"):
        hp = hosting_sub.add_parser(action, help="Customer runtime identity/preparation; does not start services")
        hp.add_argument("customer_id")
        hp.add_argument("--json", action="store_true")
        if action in {"runtime-prepare", "runtime-update"}:
            hp.add_argument("--web-only", action="store_true",
                            help="Prepare this customer with web, PHP and database only")
        if action in {"runtime-prepare", "runtime-stop"}:
            hp.add_argument("--request-id", required=True, help="Reuse this ID when retrying the same request")
            hp.add_argument("--revision", type=int, required=True)
        elif action == "runtime-update":
            hp.add_argument("--revision", type=int, required=True)
            hp.add_argument("--expected-manifest", required=True,
                            help="Current manifest_sha256 from runtime-config; retain it for an exact retry")
    check_help = "Read-only pre-start configuration and network check for a web-only runtime (WSL root)"
    hp = hosting_sub.add_parser("runtime-check-web", help=check_help, description=check_help)
    hp.add_argument("customer_id")
    hp.add_argument("--revision", type=int, required=True)
    hp.add_argument("--json", action="store_true")
    start_help = "Start a prepared web-only runtime and verify its isolated services (WSL root)"
    hp = hosting_sub.add_parser("runtime-start-web", help=start_help, description=start_help)
    hp.add_argument("customer_id")
    hp.add_argument("--request-id", required=True, help="Reuse this ID when retrying the same request")
    hp.add_argument("--revision", type=int, required=True)
    hp.add_argument("--json", action="store_true")
    health_help = "Verify an active web-only runtime and its live services (WSL root)"
    hp = hosting_sub.add_parser("runtime-health-web", help=health_help, description=health_help)
    hp.add_argument("customer_id")
    hp.add_argument("--json", action="store_true")
    return parser


def main(argv: Iterable[str] | None = None) -> int:
    args = build_parser().parse_args(list(argv) if argv is not None else None)
    project = project_path(args.project)

    if args.command in {"up", "restart", "logs", "repair-control-plane"}:
        try:
            assert_engine(project)
        except EnginePolicyError as exc:
            print(f"Operation refused: {exc}", file=sys.stderr)
            return 1

    if args.command == "hosting" and args.hosting_command in {"mode", "enable-multi"}:
        try:
            if not (project / "docker-compose.yml").is_file():
                raise EnginePolicyError("Select an existing MeowHome runtime with --project")
            if args.hosting_command == "mode":
                result = hosting_mode(project)
            else:
                result = enable_multi(project, args.engine_id)
        except EnginePolicyError as exc:
            print(f"Hosting operation refused: {exc}", file=sys.stderr)
            return 1
        print_value(result, args.json)
        return 0

    if args.command == "hosting":
        # Loaded only here: installing the core does not initialize customer data
        # or add a public authentication/provisioning path.
        import sqlite3
        from hosting import HostingError, HostingStore
        try:
            if not (project / "docker-compose.yml").is_file():
                raise ValueError("Select an existing MeowHome runtime with --project")
            store = HostingStore(project / "state" / "hosting.sqlite")
            if args.hosting_command == "init":
                result = store.initialize()
            elif args.hosting_command == "migrate":
                result = store.migrate()
            elif args.hosting_command == "list":
                result = store.list_customers()
            elif args.hosting_command == "capacity":
                result = store.get_capacity()
            elif args.hosting_command == "create":
                result = store.create_customer(args.name)
            elif args.hosting_command == "suspend":
                from hosting_lifecycle import suspend_customer
                result = suspend_customer(project, store, args.customer_id, args.revision)
            elif args.hosting_command == "domains":
                result = store.list_site_domains()
            elif args.hosting_command == "site-create":
                result = store.create_site(args.customer_id, args.hostnames)
            elif args.hosting_command == "site-domains":
                result = store.set_site_domains(args.site_id, args.hostnames, args.revision)
            elif args.hosting_command == "ftp-endpoint":
                result = store.get_ftp_endpoint(args.customer_id)
            elif args.hosting_command == "ftp-endpoint-check":
                from hosting_provision import check_ftp_endpoint
                result = check_ftp_endpoint(project, store, args.customer_id)
            elif args.hosting_command == "ftp-endpoint-set":
                result = store.set_ftp_endpoint(args.customer_id, args.revision, args.control_port,
                                                args.passive_min, args.passive_max)
            elif args.hosting_command == "ftp-endpoint-clear":
                result = store.clear_ftp_endpoint(args.customer_id, args.revision)
            elif args.hosting_command == "ftp-resource-reserve":
                result = store.reserve_ftp_resource(args.customer_id, args.request_id)
            elif args.hosting_command == "ftp-accounts":
                from ftp.meowftp import customer_account_inventory
                result = customer_account_inventory(store, args.customer_id, database_path=project / "ftp/users.sqlite")
            elif args.hosting_command in {"ftp-account", "ftp-account-create", "ftp-account-enable",
                                          "ftp-account-disable", "ftp-account-sites", "ftp-account-passwd"}:
                result = hosting_ftp_account(project, store, args)
            elif args.hosting_command == "storage":
                result = store.get_customer_storage(args.customer_id)
            elif args.hosting_command == "storage-reserve":
                result = store.prepare_customer_storage(args.customer_id, args.size_mib * 1024 * 1024,
                                                        args.inodes, args.request_id, args.revision)
            elif args.hosting_command == "storage-prepare":
                result = prepare_storage_image(project, store, args.customer_id, expected_storage_id=args.expected_storage_id)
            elif args.hosting_command == "runtime":
                result = store.get_customer_runtime(args.customer_id)
            elif args.hosting_command == "runtime-state":
                result = store.get_managed_lifecycle_intent(args.customer_id)
            elif args.hosting_command == "runtime-config":
                from hosting_runtime_files import read_manifest
                identity = store.get_customer_runtime(args.customer_id)
                result = read_manifest(project, args.customer_id, identity["uid"], identity["gid"])
            elif args.hosting_command == "runtime-prepare":
                from hosting_provision import prepare_runtime
                result = prepare_runtime(project, store, args.customer_id, args.request_id, args.revision,
                                         web_only=args.web_only)
            elif args.hosting_command == "runtime-recover":
                from hosting_provision import recover_runtime
                result = recover_runtime(project, store, args.customer_id)
            elif args.hosting_command == "runtime-update":
                from hosting_provision import update_runtime
                result = update_runtime(project, store, args.customer_id, args.revision, args.expected_manifest,
                                        web_only=args.web_only)
            elif args.hosting_command == "runtime-stop":
                from hosting_lifecycle import stop_runtime
                result = stop_runtime(project, store, args.customer_id, args.request_id, args.revision)
            elif args.hosting_command == "runtime-check-web":
                from hosting_activation import plan_web_activation
                result = plan_web_activation(project, store, args.customer_id, args.revision)
            elif args.hosting_command == "runtime-start-web":
                from hosting_activation import start_web_runtime
                result = start_web_runtime(project, store, args.customer_id, args.request_id, args.revision)
            elif args.hosting_command == "runtime-health-web":
                from hosting_web_health import verify_web_health
                result = verify_web_health(project, store, args.customer_id)
            else:
                result = store.release_site_domains(args.site_id, args.revision)
        except (HostingError, OSError, ValueError, sqlite3.Error) as exc:
            if args.hosting_command == "runtime-health-web":
                from hosting_web_health import WEB_HEALTH_REFUSED
                print_value(WEB_HEALTH_REFUSED, args.json)
            else:
                detail = "database unavailable" if isinstance(exc, sqlite3.Error) else str(exc)
                print(f"Hosting operation refused: {detail}", file=sys.stderr)
            return 1
        print_value(result, args.json)
        if args.hosting_command == "ftp-endpoint-check":
            return int(bool(result["docker_tcp_conflicts"]))
        return 1 if isinstance(result, dict) and (result.get("services_stopped") is False
              or args.hosting_command == "runtime-start-web" and result.get("error")) else 0

    if args.command == "schema":
        print_value(schema(), args.json)
        return 0
    if args.command == "doctor":
        report = doctor(project, include_runtime=not args.no_runtime)
        print_value(report, args.json)
        return 0 if report["ok"] else 1
    if args.command == "status":
        runtime, issues = runtime_status(project)
        result = {"project": str(project), "runtime": runtime, "issues": [asdict(i) for i in issues]}
        print_value(result, args.json)
        return 0 if not any(i.severity == "error" for i in issues) else 1
    if args.command == "cleanup-legacy-ftp-env":
        try:
            result = cleanup_legacy_ftp_env(project, apply=args.apply)
        except (OSError, ValueError, RuntimeError) as exc:
            print(f"Legacy FTP cleanup refused: {exc}", file=sys.stderr)
            return 1
        print_value(result, args.json)
        return 0
    if args.command == "access-review":
        try:
            result = access_review(project)
        except (OSError, ValueError) as exc:
            print(f"Access review failed: {exc}", file=sys.stderr)
            return 1
        print_value(result, args.json)
        return 0
    if args.command == "repair-control-plane":
        from vhost_transactions import vhost_guard
        try:
            with vhost_guard(project):
                result = repair_control_plane_permissions(project)
        except (OSError, RuntimeError, ValueError) as exc:
            print(f"repair-control-plane failed: {exc}", file=sys.stderr)
            return 1
        print_value(result, args.json)
        return 0

    compose = require_compose(project)
    if args.command == "up":
        from vhost_transactions import vhost_guard, validate_activation, VhostPolicyError
        cmd = compose + ["up", "-d"]
        if args.build:
            cmd.append("--build")
        try:
            with vhost_guard(project):
                validate_activation(project)
                proc = subprocess.run(cmd, cwd=project, check=False)
        except (VhostPolicyError, OSError) as exc:
            print(f"Activation refused: {exc}", file=sys.stderr)
            return 1
        return proc.returncode
    if args.command == "restart":
        service = valid_service(args.service)
        if service == "web":
            from vhost_transactions import vhost_guard, validate_activation, VhostPolicyError
            try:
                with vhost_guard(project):
                    validate_activation(project)
                    proc = subprocess.run(compose + ["restart", service], cwd=project, check=False)
            except (VhostPolicyError, OSError) as exc:
                print(f"Activation refused: {exc}", file=sys.stderr)
                return 1
        else:
            proc = subprocess.run(compose + ["restart", service], cwd=project, check=False)
        return proc.returncode
    if args.command == "logs":
        service = valid_service(args.service)
        lines = min(max(args.lines, 10), 10000)
        cmd = compose + ["logs", "--tail", str(lines)]
        if args.follow:
            cmd.append("-f")
        cmd.append(service)
        proc = subprocess.run(cmd, cwd=project, check=False)
        return proc.returncode

    return 2


if __name__ == "__main__":
    raise SystemExit(main())

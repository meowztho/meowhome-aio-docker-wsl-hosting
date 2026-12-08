"""Pure, inactive isolated runtime rendering; no allocation or activation.

The caller must validate layout/engine/ownership and create protected configuration,
secret and site directories before using this output.
"""
from __future__ import annotations

from copy import deepcopy
import hashlib
import ipaddress
import json
from pathlib import PurePosixPath
import re

if __package__:
    from .hosting import validate_ftp_passive_range
    from .hosting_storage import StorageSpec
    from .vhost_names import normalize_hostname
else:
    from hosting import validate_ftp_passive_range
    from hosting_storage import StorageSpec
    from vhost_names import normalize_hostname


def _id(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{32}", value):
        raise ValueError("Invalid runtime record identity")
    return value


def runtime_project_name(customer_id: str, host_project_dir: str) -> str:
    """Stable Compose scope; the caller validates the canonical host project."""
    return "meowhome-c" + _id(customer_id) + "-" + hashlib.sha256(host_project_dir.encode()).hexdigest()[:12]


def _runtime_records(customer, identity, storage, sites, host_project_dir):
    cid = _id(customer.get("id"))
    for record in (identity, storage):
        if _id(record.get("customer_id")) != cid:
            raise ValueError("Foreign customer binding")
    uid, gid = identity.get("uid"), identity.get("gid")
    if (type(uid) is not int or type(gid) is not int or not 10000 <= uid <= 60000
            or gid != uid or identity.get("profile_id") not in {"isolated-v1", "isolated-v2"}):
        raise ValueError("Invalid isolated runtime identity")
    spec = StorageSpec(storage.get("storage_id"), storage.get("filesystem_uuid"),
                       storage.get("size_bytes"), storage.get("inode_limit"))
    if (not isinstance(host_project_dir, str) or not host_project_dir.startswith("/")
            or any(c in host_project_dir for c in "\\\x00$\r\n")
            or str(PurePosixPath(host_project_dir)) != host_project_dir
            or ".." in PurePosixPath(host_project_dir).parts or host_project_dir == "/"):
        raise ValueError("Host project must be an absolute canonical POSIX directory")
    if not isinstance(sites, list):
        raise ValueError("Invalid sites")
    validated = []
    seen_ids, seen_names = set(), set()
    for site in sites:
        sid = _id(site.get("id"))
        if (_id(site.get("customer_id")) != cid or site.get("kind") != "site"
                or sid in seen_ids):
            raise ValueError("Invalid site binding")
        seen_ids.add(sid)
        names = site.get("hostnames")
        if not isinstance(names, list) or len(names) > 100:
            raise ValueError("Invalid site hostnames")
        for name in names:
            if normalize_hostname(name) != name or name in seen_names:
                raise ValueError("Hostnames must be unique and canonical")
            seen_names.add(name)
        validated.append((sid, sorted(names)))

    return cid, uid, gid, spec, validated


def render_runtime(customer: dict, identity: dict, storage: dict,
                   sites: list[dict], images: dict, host_project_dir: str) -> dict:
    """Render only fixed semantic configuration from canonical registry records."""
    cid, uid, gid, spec, validated = _runtime_records(
        customer, identity, storage, sites, host_project_dir)
    if (not isinstance(images, dict) or set(images) != {"web", "php", "db"}
            or any(not isinstance(v, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", v)
                   for v in images.values())):
        raise ValueError("Three immutable image identities required")

    config = host_project_dir + "/.hosting-runtime/" + cid
    volume = "c" + cid + "_data"
    network = "c" + cid + "_webnet"

    def data(subpath, target, readonly=False):
        return {"type": "volume", "source": volume, "target": target,
                "read_only": readonly, "volume": {"subpath": subpath, "nocopy": True}}

    def bind(filename, target):
        return {"type": "bind", "source": config + "/" + filename, "target": target,
                "read_only": True, "bind": {"create_host_path": False}}

    def service(role, memory):
        return {"image": images[role], "pull_policy": "never", "restart": "no",
                "user": f"{uid}:{gid}", "read_only": True, "cap_drop": ["ALL"],
                "security_opt": ["no-new-privileges"], "mem_limit": memory,
                "memswap_limit": memory, "cpus": 0.5, "pids_limit": 64,
                "shm_size": "16m", "logging": {"driver": "local", "options": {
                    "max-size": "1m", "max-file": "2"}},
                "tmpfs": [f"/tmp:rw,nosuid,nodev,noexec,size=8m,mode=1770,uid={uid},gid={gid}"]}

    web, php, db = service("web", "96m"), service("php", "96m"), service("db", "256m")
    web.update(networks=[network], expose=["8080"], dns=["127.0.0.1"],
               command=["apache2", "-f", "/meowhome-config/httpd.conf", "-DFOREGROUND"],
               volumes=[data("web", "/var/www", True), data("run/fpm", "/run/fpm", True),
                        data("logs/web", "/var/log/meowhome"),
                        bind("httpd.conf", "/meowhome-config/httpd.conf")])
    php.update(network_mode="none", command=["php-fpm", "-F", "-y", "/meowhome-config/fpm.conf"],
               volumes=[data("web", "/var/www"), data("run/fpm", "/run/fpm"),
                        data("run/sql", "/run/sql", True), data("logs/php", "/var/log/meowhome"),
                        bind("fpm.conf", "/meowhome-config/fpm.conf"),
                        bind("secrets/db-app", "/run/secrets/db-app")])
    db.update(network_mode="none", command=["--skip-networking", "--socket=/run/mysqld/mysqld.sock",
                                             "--innodb-buffer-pool-size=64M",
                                             "--log-error=/var/log/meowhome/error.log"],
              environment={"MYSQL_ROOT_PASSWORD_FILE": "/run/secrets/db-root", "MYSQL_DATABASE": "app",
                           "MYSQL_USER": "app", "MYSQL_PASSWORD_FILE": "/run/secrets/db-app"},
              volumes=[data("db", "/var/lib/mysql"), data("run/sql", "/run/mysqld"),
                       data("logs/db", "/var/log/meowhome"), bind("secrets/db-root", "/run/secrets/db-root"),
                       bind("secrets/db-app", "/run/secrets/db-app")])
    apache = '''ServerRoot /etc/apache2
ServerName default.invalid
PidFile /tmp/apache.pid
DefaultRuntimeDir /tmp
ErrorLog /var/log/meowhome/error.log
LogLevel warn
Include /etc/apache2/mods-enabled/*.load
TypesConfig /etc/mime.types
StartServers 1
ServerLimit 2
ThreadsPerChild 8
MinSpareThreads 2
MaxSpareThreads 10
MaxRequestWorkers 16
ProxyRequests Off
Listen 8080
DirectoryIndex index.php index.html
CustomLog /var/log/meowhome/access.log "%h %l %u %t \\"%r\\" %>s %b"
<Directory />
Require all denied
AllowOverride None
Options None
</Directory>
<VirtualHost *:8080>
ServerName default.invalid
<Location />
Require all denied
</Location>
</VirtualHost>
'''
    for sid, names in sorted(validated):
        if not names:
            continue
        apache += f"<VirtualHost *:8080>\nServerName {names[0]}\n"
        if len(names) > 1:
            apache += "ServerAlias " + " ".join(names[1:]) + "\n"
        apache += f'''DocumentRoot /var/www/{sid}
<Directory /var/www/{sid}>
Require all granted
AllowOverride All
Options -Indexes +FollowSymLinks
</Directory>
<FilesMatch "\\.php$">
SetHandler "proxy:unix:/run/fpm/app.sock|fcgi://localhost/"
</FilesMatch>
</VirtualHost>
'''
    fpm = f'''[global]
daemonize=no
error_log=/var/log/meowhome/error.log
[www]
user={uid}
group={gid}
listen=/run/fpm/app.sock
listen.mode=0660
pm=static
pm.max_children=2
clear_env=yes
catch_workers_output=yes
security.limit_extensions=.php
php_admin_value[session.save_path]=/tmp
php_admin_value[upload_tmp_dir]=/tmp
php_admin_flag[log_errors]=on
php_admin_value[error_log]=/var/log/meowhome/php-error.log
php_admin_value[pdo_mysql.default_socket]=/run/sql/mysqld.sock
php_admin_value[mysqli.default_socket]=/run/sql/mysqld.sock
'''
    return {"compose": {"services": {"c" + cid + "_" + role: value
                                      for role, value in (("web", web), ("php", php), ("db", db))},
                        "volumes": {volume: {"external": True, "name": "meowhome-" + spec.resource_id}},
                        "networks": {network: {"driver": "bridge", "internal": True, "enable_ipv6": True,
                            "driver_opts": {"com.docker.network.bridge.gateway_mode_ipv4": "isolated",
                                            "com.docker.network.bridge.gateway_mode_ipv6": "isolated"}}}},
            "files": {"httpd.conf": apache, "fpm.conf": fpm}}


def render_ftp_runtime(customer: dict, identity: dict, storage: dict,
                       sites: list[dict], accounts: list[dict], image: str,
                       host_project_dir: str, passive_address: str,
                       passive_min: int = 21000, passive_max: int = 21010) -> dict:
    """Render inactive v2 FTP projection; caller verifies protected storage roots.

    Authentication material is separate from public files and must be published
    privately into ftp-etc by the caller. This performs no I/O or activation.
    """
    if __package__:
        from .ftp.meowftp import render_auth
    else:
        from ftp.meowftp import render_auth

    cid, uid, gid, spec, validated = _runtime_records(
        customer, identity, storage, sites, host_project_dir)
    if identity.get("profile_id") != "isolated-v2":
        raise ValueError("FTP requires protected isolated-v2 site roots")
    if customer.get("status") not in {"active", "suspended"}:
        raise ValueError("Invalid FTP customer status")
    if not isinstance(image, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
        raise ValueError("Immutable FTP image identity required")
    try:
        address = str(ipaddress.IPv4Address(passive_address))
    except (ValueError, TypeError):
        raise ValueError("Canonical IPv4 passive address required") from None
    if address != passive_address:
        raise ValueError("Canonical IPv4 passive address required")
    validate_ftp_passive_range(passive_min, passive_max)
    if not isinstance(accounts, list) or len(accounts) > 1000:
        raise ValueError("Invalid FTP accounts")
    site_ids = {sid for sid, names in validated}
    roots, resources, usernames = {}, set(), set()
    checked = []
    for account in accounts:
        if not isinstance(account, dict):
            raise ValueError("Invalid FTP account")
        rid = _id(account.get("resource_id"))
        username = account.get("username")
        assigned = account.get("site_ids")
        if (_id(account.get("customer_id")) != cid or rid in resources
                or not isinstance(username, str) or username in usernames
                or type(account.get("enabled")) is not bool or "pass_hash" not in account
                or not isinstance(assigned, list) or not 1 <= len(assigned) <= 100):
            raise ValueError("Invalid FTP account binding")
        assigned = [_id(sid) for sid in assigned]
        if len(set(assigned)) != len(assigned) or not set(assigned) <= site_ids:
            raise ValueError("Invalid FTP account site binding")
        resources.add(rid)
        usernames.add(username)
        roots[username] = "/srv/meowftp/views/" + rid
        checked.append(account)
    # Validate disabled credentials too, using the sole shared auth renderer.
    try:
        render_auth(checked, roots)
    except SystemExit:
        raise ValueError("Invalid FTP username") from None
    projected = sorted((a for a in checked if a["enabled"] and customer["status"] == "active"),
                       key=lambda a: a["resource_id"])
    volume = "c" + cid + "_data"
    network = "c" + cid + "_ftpnet"
    config = host_project_dir + "/.hosting-runtime/" + cid

    def data(subpath, target):
        return {"type": "volume", "source": volume, "target": target,
                "read_only": False, "volume": {"subpath": subpath, "nocopy": True}}

    mounts = [data("ftp-etc/root", "/etc"), data("logs/ftp", "/var/log")]
    for account in projected:
        assigned = sorted(account["site_ids"])
        root = roots[account["username"]]
        for sid in assigned:
            mounts.append(data("web/" + sid, root if len(assigned) == 1 else root + "/" + sid))
    for filename, target in (("hosts", "/etc/hosts"), ("hostname", "/etc/hostname"),
                             ("resolv.conf", "/etc/resolv.conf"),
                             ("vsftpd.pem", "/etc/ssl/private/vsftpd.pem")):
        mounts.append({"type": "bind", "source": config + "/ftp-" + filename,
                       "target": target, "read_only": True,
                       "bind": {"create_host_path": False}})
    service = {"image": image, "pull_policy": "never", "restart": "no",
               "user": "0:0", "init": True, "read_only": True, "cap_drop": ["ALL"],
               "cap_add": ["CHOWN", "DAC_OVERRIDE", "FOWNER", "SETUID", "SETGID",
                           "SYS_CHROOT", "NET_BIND_SERVICE", "AUDIT_WRITE"],
               "security_opt": ["no-new-privileges"], "mem_limit": "96m",
               "memswap_limit": "96m", "cpus": 0.25, "pids_limit": 32, "shm_size": "1m",
               "logging": {"driver": "local", "options": {"max-size": "1m", "max-file": "2"}},
               "environment": {"PUID": str(uid), "PGID": str(gid), "FTP_TLS": "YES",
                               "FTP_PUBLIC_HOST": address, "FTP_PASV_MIN": str(passive_min),
                               "FTP_PASV_MAX": str(passive_max)},
               "dns": ["127.0.0.1"], "networks": [network], "volumes": mounts,
               "tmpfs": ["/tmp:rw,nosuid,nodev,noexec,size=4m,mode=1777",
                         "/run:rw,nosuid,nodev,noexec,size=1m,mode=0755",
                         "/srv/ftp:rw,nosuid,nodev,noexec,size=1m,mode=0755",
                         "/srv/meowftp/views:rw,nosuid,nodev,noexec,size=1m,mode=0755,uid=0,gid=0"]}
    return {"compose": {"services": {"c" + cid + "_ftp": service},
                        "volumes": {volume: {"external": True, "name": "meowhome-" + spec.resource_id}},
                        "networks": {network: {"driver": "bridge", "internal": True,
                            "enable_ipv6": False,
                            "driver_opts": {"com.docker.network.bridge.gateway_mode_ipv4": "isolated"}}}},
            "files": {"hosts": "127.0.0.1 localhost\n", "hostname": "localhost\n",
                      "resolv.conf": "nameserver 127.0.0.1\n"},
            "auth": render_auth(projected, roots)}


def with_ftp_runtime(bundle: dict, projection: dict, state: dict, certificate_pem: str) -> dict:
    """Compose trusted renderer outputs with the completed offline FTP state."""
    if (not isinstance(state, dict) or
            state.keys() != {"ready", "image_id", "uid", "gid", "auth_sha256", "generation_sha256"} or
            state["ready"] is not True or not isinstance(state["image_id"], str) or
            not re.fullmatch(r"sha256:[0-9a-f]{64}", state["image_id"]) or
            type(state["uid"]) is not int or type(state["gid"]) is not int or
            not 10000 <= state["uid"] <= 60000 or state["uid"] != state["gid"] or
            any(not isinstance(state[key], str) or not re.fullmatch(r"[0-9a-f]{64}", state[key])
                for key in ("auth_sha256", "generation_sha256"))):
        raise ValueError("Invalid completed FTP state")
    if (not isinstance(certificate_pem, str) or not certificate_pem or
            len(certificate_pem) > 1024 * 1024 or len(certificate_pem.encode("utf-8")) > 1024 * 1024):
        raise ValueError("Invalid FTP certificate material")

    web, ftp = bundle["compose"], projection["compose"]
    if (web["volumes"] != ftp["volumes"] or
            any(web[key].keys() & ftp[key].keys() for key in ("services", "networks"))):
        raise ValueError("Incompatible web and FTP projections")
    ftp_services = ftp["services"]
    if len(ftp_services) != 1:
        raise ValueError("Expected one FTP service")
    service = next(iter(ftp_services.values()))
    environment = service["environment"]
    if (state["image_id"] != service["image"] or str(state["uid"]) != environment["PUID"] or
            str(state["gid"]) != environment["PGID"]):
        raise ValueError("FTP state identity mismatch")
    auth = json.dumps(projection["auth"], sort_keys=True, separators=(",", ":")).encode()
    if hashlib.sha256(auth).hexdigest() != state["auth_sha256"]:
        raise ValueError("FTP state authentication mismatch")

    files = {"ftp-" + name: projection["files"][name] for name in ("hosts", "hostname", "resolv.conf")}
    files["ftp-vsftpd.pem"] = certificate_pem
    if bundle["files"].keys() & files.keys():
        raise ValueError("Conflicting FTP bundle files")
    return {
        "files": {**bundle["files"], **files},
        "compose": deepcopy({
            "services": {**web["services"], **ftp_services},
            "networks": {**web["networks"], **ftp["networks"]},
            "volumes": web["volumes"],
        }),
        "ftp_state": {key: state[key] for key in ("image_id", "auth_sha256", "generation_sha256")},
    }

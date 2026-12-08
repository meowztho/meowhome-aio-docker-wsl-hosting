#!/usr/bin/env bash
set -euo pipefail

# ============================================================
# MeowHome Bootstrapper (Core + Tools + FTP Virtual Users)
# Version: 2.9.7-dev.1 (resource-oriented hosting control panel)
# - erstellt ~/meowhome komplett
# - Tools unter ./tools (modular erweiterbar)
# - FTP: vsftpd Virtual Users + Tool (SQLite auf Host)
# - phpMyAdmin nur auf 127.0.0.1 gebunden
# - kopiert DNSUpdatecloudflare.py wenn neben Script vorhanden
#
# FIX (Permissions / Ownership):
# - verhindert dass FTP/Container den Host-Bind-Mount htdocs "uebernimmt"
# - setzt PUID/PGID in .env und nutzt sie in docker-compose (web/php)
# - setzt vsftpd umask auf 002 (group-writable Uploads)
# - entfernt chown -R ftp:ftp /var/www (zerstoert Host-Ownership bei Bind-Mounts)
# - Tool: ./tools/permissions_hardening.sh (nur explizit; Upgrades aendern htdocs-Rechte nicht)
#
# NEW (Certbot/DNS optional):
# - CERTBOT_ENABLED / DNS_UPDATER_ENABLED toggles (container idles when disabled)
# - ACME_CHALLENGE=dns (default, Cloudflare DNS-01, wildcard) or ACME_CHALLENGE=http (HTTP-01 fallback, no wildcard)
# ============================================================

usage() {
  printf '%s\n' 'Usage: bash init-meowhome.sh [--start] [PROJECT_DIR]' \
    'Install or update MeowHome (default: ~/meowhome).' \
    '--start    Build and start the installed stack using the selected Docker engine.'
}

START=0
PROJECT_DIR=""
while (( $# )); do
  case "$1" in
    --start) START=1 ;;
    -h|--help) usage; exit 0 ;;
    --) shift; break ;;
    -*) usage >&2; exit 2 ;;
    *)
      if [[ -n "$PROJECT_DIR" || -z "$1" ]]; then
        usage >&2
        exit 2
      fi
      PROJECT_DIR="$1"
      ;;
  esac
  shift
done
if (( $# )); then
  if [[ -n "$PROJECT_DIR" || $# != 1 || -z "$1" ]]; then
    usage >&2
    exit 2
  fi
  PROJECT_DIR="$1"
fi
PROJECT_DIR="${PROJECT_DIR:-$HOME/meowhome}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Validate the complete installer package before touching the destination. The
# runtime depends on these sources being present together; a partial checkout
# must not leave a half-upgraded installation behind.
REQUIRED_SOURCES=(
  AGENTS.md ARCHITECTURE.md CHANGELOG.md VERSION
  assets/tools/warmup.sh assets/tools/backup/restore.sh assets/tools/backup/backup.sh
  assets/tools/backup/ftp_snapshot.py
  assets/tools/permissions_hardening.sh assets/tools/meowhome.py assets/tools/hosting.py
  assets/tools/hosting_storage.py
  assets/tools/hosting_runtime.py assets/tools/hosting_runtime_files.py
  assets/tools/hosting_preflight.py assets/tools/hosting_provision.py assets/tools/hosting_lifecycle.py
  assets/tools/hosting_activation.py assets/tools/hosting_web_network.py assets/tools/hosting_web_health.py
  assets/tools/hosting_web_boundary.py assets/tools/hosting_web_readiness.py assets/tools/hosting_web_mounts.py
  assets/tools/vhost_names.py assets/tools/vhost_transactions.py assets/tools/runtime_engine.py
  assets/root/.gitignore assets/root/.env.example
  assets/htdocs/example.com/index.php
  assets/apache/snippets/php-fpm.conf assets/apache/snippets/ssl-common.conf
  assets/apache/snippets/cf-safe-redirect.conf assets/apache/snippets/cloudflare-origin-pull-ca.pem
  assets/apache/vhosts/10-example.conf assets/apache/vhosts/20-templates.conf
  assets/ftp/Dockerfile assets/ftp/entrypoint.sh assets/ftp/build-ftps-pem.sh
  assets/tools/ftp/meowftp.py assets/tools/ftp/runtime_state.py assets/tools/ftp/debug-ftp.sh assets/tools/ftp/fix-permissions.sh
  assets/tools/ftp/tls.py
  assets/root/docker-compose.yml assets/web/Dockerfile assets/php/Dockerfile assets/php/custom.ini
  assets/certbot/Dockerfile assets/certbot/run.sh assets/dns-updater/Dockerfile assets/dns-updater/run.sh
  meowhome-control/Dockerfile meowhome-control/server.py
  meowhome-storage/Dockerfile meowhome-storage/helper.py
)
for source in "${REQUIRED_SOURCES[@]}"; do
  if [[ ! -f "$SCRIPT_DIR/$source" ]]; then
    echo "ERROR: incomplete installer package; missing $source" >&2
    exit 1
  fi
done
if [[ -d "$SCRIPT_DIR/meowhome-ui" && ( ! -f "$SCRIPT_DIR/meowhome-ui/Dockerfile" || ! -f "$SCRIPT_DIR/meowhome-ui/app/main.py" ) ]]; then
  echo "ERROR: incomplete installer package; meowhome-ui needs Dockerfile and app/main.py" >&2
  exit 1
fi

# A root-run installer is supported through sudo, where the invoking host
# identity is explicit. Refuse direct root installs that would configure PHP
# and FTP to run as UID/GID 0.
if [[ "$(id -u)" == "0" ]]; then
  if [[ -z "${SUDO_UID:-}" || -z "${SUDO_GID:-}" ]]; then
    echo "ERROR: run as a regular host user, or invoke through sudo so SUDO_UID/SUDO_GID identify that user" >&2
    exit 1
  fi
  HOST_UID="$SUDO_UID"
  HOST_GID="$SUDO_GID"
else
  HOST_UID="$(id -u)"
  HOST_GID="$(id -g)"
fi
for host_id in "$HOST_UID" "$HOST_GID"; do
  if [[ ! "$host_id" =~ ^[0-9]{1,10}$ ]] || (( 10#$host_id < 1 || 10#$host_id > 4294967294 )); then
    echo "ERROR: the invoking host user and group must both have valid non-root Linux IDs" >&2
    exit 1
  fi
done
HOST_UID="$((10#$HOST_UID))"
HOST_GID="$((10#$HOST_GID))"

# Only an absent or genuinely empty target is a clean installation. This
# boundary allows sudo to hand off files created by a clean install without
# changing ownership of any existing project data during upgrades.
CLEAN_INSTALL=0
if [[ ! -e "$PROJECT_DIR" ]]; then
  CLEAN_INSTALL=1
elif [[ ! -d "$PROJECT_DIR" ]]; then
  echo "ERROR: installation target exists and is not a directory: $PROJECT_DIR" >&2
  exit 1
else
  if ! existing_entry="$(find "$PROJECT_DIR" -mindepth 1 -maxdepth 1 -print -quit)"; then
    echo "ERROR: cannot inspect installation target: $PROJECT_DIR" >&2
    exit 1
  fi
  [[ -n "$existing_entry" ]] || CLEAN_INSTALL=1
fi

mkdir -p "$PROJECT_DIR"
PROJECT_DIR="$(cd "$PROJECT_DIR" && pwd -P)"

# ----------------------------
# Struktur
# ----------------------------
mkdir -p \
  "$PROJECT_DIR/web" \
  "$PROJECT_DIR/php" \
  "$PROJECT_DIR/certbot" \
  "$PROJECT_DIR/dns-updater" \
  "$PROJECT_DIR/control" \
  "$PROJECT_DIR/tools/ftp" \
  "$PROJECT_DIR/tools/backup" \
  "$PROJECT_DIR/tools/apache" \
  "$PROJECT_DIR/db" \
  "$PROJECT_DIR/legacy"

chmod 700 "$PROJECT_DIR/control"

# ----------------------------
# Tools: Warmup (WSL Mount Race Fix)
# ----------------------------
cp "$SCRIPT_DIR/assets/tools/warmup.sh" "$PROJECT_DIR/tools/warmup.sh"
chmod +x "$PROJECT_DIR/tools/warmup.sh"

# ----------------------------
# Tools: Restore
# ----------------------------
cp "$SCRIPT_DIR/assets/tools/backup/restore.sh" "$PROJECT_DIR/tools/backup/restore.sh"
chmod +x "$PROJECT_DIR/tools/backup/restore.sh"

# ----------------------------
# Tools: Backup
# ----------------------------
cp "$SCRIPT_DIR/assets/tools/backup/backup.sh" "$PROJECT_DIR/tools/backup/backup.sh"
cp "$SCRIPT_DIR/assets/tools/backup/ftp_snapshot.py" "$PROJECT_DIR/tools/backup/ftp_snapshot.py"
chmod +x "$PROJECT_DIR/tools/backup/backup.sh"

# ----------------------------
# Tools: Permissions Hardening
# ----------------------------
cp "$SCRIPT_DIR/assets/tools/permissions_hardening.sh" "$PROJECT_DIR/tools/permissions_hardening.sh"
chmod +x "$PROJECT_DIR/tools/permissions_hardening.sh"

# Core operational interface + contract docs
cp "$SCRIPT_DIR/assets/tools/meowhome.py" "$PROJECT_DIR/tools/meowhome.py"
cp "$SCRIPT_DIR/assets/tools/hosting.py" "$PROJECT_DIR/tools/hosting.py"
cp "$SCRIPT_DIR/assets/tools/hosting_storage.py" "$PROJECT_DIR/tools/hosting_storage.py"
for module in hosting_runtime hosting_runtime_files hosting_preflight hosting_provision hosting_lifecycle \
  hosting_activation hosting_web_network hosting_web_boundary hosting_web_readiness hosting_web_mounts hosting_web_health; do
  cp "$SCRIPT_DIR/assets/tools/$module.py" "$PROJECT_DIR/tools/$module.py"
done
cp "$SCRIPT_DIR/assets/tools/vhost_names.py" "$PROJECT_DIR/tools/vhost_names.py"
cp "$SCRIPT_DIR/assets/tools/vhost_transactions.py" "$PROJECT_DIR/tools/vhost_transactions.py"
install -m 0755 "$SCRIPT_DIR/assets/tools/runtime_engine.py" "$PROJECT_DIR/tools/runtime_engine.py"
chmod +x "$PROJECT_DIR/tools/meowhome.py"
cp "$SCRIPT_DIR/ARCHITECTURE.md" "$PROJECT_DIR/ARCHITECTURE.md"
cp "$SCRIPT_DIR/AGENTS.md" "$PROJECT_DIR/AGENTS.md"
cp "$SCRIPT_DIR/CHANGELOG.md" "$PROJECT_DIR/CHANGELOG.md"
cp "$SCRIPT_DIR/VERSION" "$PROJECT_DIR/VERSION"

# ----------------------------
# .gitignore
# ----------------------------
cp "$SCRIPT_DIR/assets/root/.gitignore" "$PROJECT_DIR/.gitignore"

# ----------------------------
# .env.example
# ----------------------------
cp "$SCRIPT_DIR/assets/root/.env.example" "$PROJECT_DIR/.env.example"

# ----------------------------
# .env anlegen, falls nicht vorhanden
# ----------------------------
FRESH_ENV=0
if [ ! -f "$PROJECT_DIR/.env" ]; then
  cp "$PROJECT_DIR/.env.example" "$PROJECT_DIR/.env"
  chmod 600 "$PROJECT_DIR/.env"
  FRESH_ENV=1
fi

# Fresh installs use the invoking host identity. Existing installations keep
# their explicit IDs to avoid changing ownership contracts during upgrades.
if [ "$FRESH_ENV" = "1" ]; then
  sed -i -E "s/^PUID=.*/PUID=${HOST_UID}/; s/^PGID=.*/PGID=${HOST_GID}/" "$PROJECT_DIR/.env"
  python3 - "$PROJECT_DIR/.env" <<'PY_INIT_UI'
from pathlib import Path
import sys
import secrets
path=Path(sys.argv[1])
lines=path.read_text().splitlines()
generated = {"MEOWHOME_UI_PASS": secrets.token_urlsafe(24),
             "DB_ROOT_PASSWORD": secrets.token_urlsafe(32),
             "DB_PASSWORD": secrets.token_urlsafe(32)}
out=[]; found=set()
for line in lines:
    key = line.split("=", 1)[0]
    if key in generated:
        if key not in found:
            out.append(key + "=" + generated[key]); found.add(key)
    else:
        out.append(line)
for key in generated.keys() - found:
    out.append(key + "=" + generated[key])
path.write_text("\n".join(out)+"\n")
PY_INIT_UI
fi

# Existing .env files from older/manual setups may contain duplicate canonical
# IDs. Keep the last assignment (the effective dotenv value) and collapse each
# key to one line so host tools and Compose cannot disagree about ownership.
python3 -IB - "$PROJECT_DIR" "$HOST_UID" "$HOST_GID" <<'PY_INSTALL_IDS'
import codecs
from pathlib import Path
import re
import sys

project = Path(sys.argv[1])
sys.path.insert(0, str(project / "tools"))
from runtime_engine import dotenv_literal, env_assignments, locked_env_file, replace_locked_env

with locked_env_file(project / ".env", write=True) as source:
    original = source.read()
    content = original.removeprefix(codecs.BOM_UTF8)
    locator = "MEOWHOME_HOST_PROJECT_DIR"
    canonical = env_assignments(content, ("PUID", "PGID", locator))
    omitted = set()
    additions = []
    collapsed = []
    for key, legacy, fallback in (("PUID", "FTP_HOST_UID", sys.argv[2]),
                                  ("PGID", "FTP_HOST_GID", sys.argv[3])):
        entries = canonical.get(key, [])
        selected = entries or env_assignments(content, (legacy,)).get(legacy, [])
        if any(entry.exported or entry.separator != "=" for entry in selected):
            raise SystemExit(f"{key} requires a direct assignment")
        value = selected[-1].value if selected else fallback
        if not re.fullmatch(r"[0-9]{1,10}", value) or int(value) >= 2**32-1:
            raise SystemExit(f"Invalid project identity for {key}")
        if not entries:
            additions.append(f"{key}={value}".encode("ascii"))
        if len(entries) > 1:
            omitted.update(entry.line for entry in entries[:-1])
            collapsed.append(key)
    # The installation path is the one setting owned by the installer.
    locations = canonical.get(locator, [])
    literal = dotenv_literal(str(project)).encode("utf-8")
    if (len(locations) != 1 or content[slice(*locations[0].span)] != literal
            or locations[0].exported or locations[0].separator != "="):
        omitted.update(entry.line for entry in locations)
        additions.append(locator.encode("ascii") + b"=" + literal)
    newline = b"\r\n" if b"\r\n" in content else b"\n"
    updated = b"\n".join(line for index, line in enumerate(content.split(b"\n")) if index not in omitted)
    if additions:
        if updated and not updated.endswith(b"\n"):
            updated += newline
        updated += newline.join(additions) + newline
    if original.startswith(codecs.BOM_UTF8):
        updated = codecs.BOM_UTF8 + updated
    replace_locked_env(source, original, updated)
    for key in collapsed:
        print(f"[upgrade] Duplicate {key} entries collapsed; retained the last assignment.")
PY_INSTALL_IDS

# Preserve published port settings from older managed Compose files before the
# installer replaces the managed core file. This is best-effort and only fills
# new .env keys when they do not already exist.
legacy_port_mapping() {
  local service="$1" target="$2" default_bind="$3" default_port="$4"
  local compose_file="$PROJECT_DIR/docker-compose.yml"
  local mapping=""
  if [ -f "$compose_file" ]; then
    mapping="$(awk -v svc="$service" -v target="$target" '
      $0 ~ ("^  " svc ":$") { in_service=1; next }
      in_service && $0 ~ /^  [A-Za-z0-9_-]+:$/ { exit }
      in_service && $0 ~ /^[[:space:]]*-[[:space:]]*/ && $0 ~ (":" target "\"?[[:space:]]*$") {
        line=$0
        sub(/^[[:space:]]*-[[:space:]]*/, "", line)
        gsub(/[\" ]/, "", line)
        print line
        exit
      }
    ' "$compose_file" 2>/dev/null || true)"
  fi

  local bind="$default_bind" port="$default_port"
  if [ -n "$mapping" ] && [[ "$mapping" != *'${'* ]]; then
    local a b c
    IFS=':' read -r a b c <<< "$mapping"
    if [ -n "${c:-}" ]; then
      bind="$a"; port="$b"
    elif [ -n "${b:-}" ]; then
      port="$a"
    fi
  fi
  printf '%s|%s\n' "$bind" "$port"
}

IFS='|' read -r LEGACY_HTTP_BIND LEGACY_HTTP_PORT <<< "$(legacy_port_mapping web 80 0.0.0.0 80)"
IFS='|' read -r LEGACY_HTTPS_BIND LEGACY_HTTPS_PORT <<< "$(legacy_port_mapping web 443 0.0.0.0 443)"
IFS='|' read -r LEGACY_PMA_BIND LEGACY_PMA_PORT <<< "$(legacy_port_mapping phpmyadmin 80 127.0.0.1 8080)"
IFS='|' read -r LEGACY_FTP_BIND LEGACY_FTP_PORT <<< "$(legacy_port_mapping ftp 21 0.0.0.0 21)"

# .env: neue Keys ergaenzen (falls fehlt) – ueberschreibt NICHT bestehende Werte
python3 -IB - "$PROJECT_DIR" \
  "HTTP_BIND=$LEGACY_HTTP_BIND" "HTTP_PORT=$LEGACY_HTTP_PORT" \
  "HTTPS_BIND=$LEGACY_HTTPS_BIND" "HTTPS_PORT=$LEGACY_HTTPS_PORT" \
  "PHPMYADMIN_BIND=$LEGACY_PMA_BIND" "PHPMYADMIN_PORT=$LEGACY_PMA_PORT" \
  "FTP_BIND=$LEGACY_FTP_BIND" "FTP_PORT=$LEGACY_FTP_PORT" \
  CERTBOT_ENABLED=true DNS_UPDATER_ENABLED=true ACME_CHALLENGE=dns DNS_PROVIDER=cloudflare \
  LE_ACCOUNT= CERTBOT_RETRY_SECONDS=300 MEOWHOME_UI_BIND=127.0.0.1 MEOWHOME_UI_PORT=9090 \
  MEOWHOME_UI_USER=admin MEOWHOME_UI_PASS=admin MEOWHOME_WEB_EXTERNAL_NETWORKS= <<'PY_DEFAULTS'
from pathlib import Path
import sys
project = Path(sys.argv[1])
sys.path.insert(0, str(project / "tools"))
from runtime_engine import env_key_counts, locked_env_file, replace_locked_env

with locked_env_file(project / ".env", write=True) as source:
    original = source.read()
    declared = env_key_counts(original)
    missing = [pair.encode("utf-8") for pair in sys.argv[2:] if pair.partition("=")[0] not in declared]
    if missing:
        newline = b"\r\n" if b"\r\n" in original else b"\n"
        suffix = b"" if not original or original.endswith(b"\n") else newline
        replace_locked_env(source, original, original + suffix + newline.join(missing) + newline)
PY_DEFAULTS

# Private capability tokens for the internal control adapter. The browser UI
# receives the admin token; Certbot receives a separate reload-only token.
CONTROL_TOKEN_FILE="$PROJECT_DIR/control/control.token"
CERTBOT_CONTROL_TOKEN_FILE="$PROJECT_DIR/control/certbot.token"
for token_file in "$CONTROL_TOKEN_FILE" "$CERTBOT_CONTROL_TOKEN_FILE"; do
  if [ ! -s "$token_file" ]; then
    (umask 077; python3 -c 'import secrets; print(secrets.token_urlsafe(48))' > "$token_file")
  fi
  chmod 600 "$token_file"
done
chmod 700 "$PROJECT_DIR/control"
CONTROL_OWNER=""
if [ "$(id -u)" = "0" ]; then
  CONTROL_OWNER="$(python3 -IB - "$PROJECT_DIR" <<'PY_CONTROL_OWNER'
from pathlib import Path
import sys
project = Path(sys.argv[1])
sys.path.insert(0, str(project / "tools"))
from vhost_transactions import operator_ids
uid, gid = operator_ids(project)
print(f"{uid}:{gid}")
PY_CONTROL_OWNER
)"
  chown "$CONTROL_OWNER" "$PROJECT_DIR/control" "$CONTROL_TOKEN_FILE" "$CERTBOT_CONTROL_TOKEN_FILE"
  if [[ "$FRESH_ENV" == 1 ]]; then
    chown --no-dereference "$CONTROL_OWNER" "$PROJECT_DIR/.env"
  fi
fi

# A preconfigured target can already contain an override or user data. Hand off
# each newly created runtime directory without traversing or chmod'ing existing trees.
create_runtime_dir() {
  local path="$PROJECT_DIR/$1" mode="$2"
  if [[ ! -e "$path" && ! -L "$path" ]]; then
    mkdir -m "$mode" -- "$path"
    if [[ -n "${CONTROL_OWNER:-}" ]]; then
      chown --no-dereference "$CONTROL_OWNER" "$path"
      chmod "$mode" "$path"
    fi
  fi
}
create_runtime_dir apache 0755
create_runtime_dir apache/vhosts 2775
create_runtime_dir apache/snippets 0755
create_runtime_dir htdocs 2775
create_runtime_dir ftp 0755
create_runtime_dir ftp/data 0755
create_runtime_dir ftp/data/users.d 0755
create_runtime_dir ftp/ssl 0755
create_runtime_dir letsencrypt 0755
create_runtime_dir state 0700
create_runtime_dir backups 0700

render_web_external_networks() {
  python3 -IB - "$PROJECT_DIR" <<'PY_RENDER'
from pathlib import Path
import re
import sys
project = Path(sys.argv[1])
sys.path.insert(0, str(project / "tools"))
from runtime_engine import read_env

key = "MEOWHOME_WEB_EXTERNAL_NETWORKS"
raw = read_env(project / ".env", strict_keys=(key,), allow_repeated=True).get(key, "")
names = list(dict.fromkeys(name.strip() for name in raw.split(",") if name.strip()))
if any(not re.fullmatch(r"[A-Za-z0-9_.-]+", name) for name in names):
    raise SystemExit("ERROR: invalid external Docker network name")
web = "    networks:\n      - default" + "".join("\n      - " + name for name in names) if names else ""
top = "\n".join(f"  {name}:\n    external: true\n    name: {name}" for name in names)
path = project / "docker-compose.yml"
s=path.read_text()
s=s.replace('#__MEOWHOME_WEB_EXTERNAL_NETWORKS__', web)
s=s.replace('#__MEOWHOME_TOP_LEVEL_EXTERNAL_NETWORKS__', top.rstrip())
path.write_text(s)
PY_RENDER
}

# ----------------------------
# Beispiel Webroot
# ----------------------------
if [ "$CLEAN_INSTALL" = "1" ] && [ ! -e "$PROJECT_DIR/htdocs/example.com/index.php" ]; then
  mkdir -p "$PROJECT_DIR/htdocs/example.com"
  cp "$SCRIPT_DIR/assets/htdocs/example.com/index.php" "$PROJECT_DIR/htdocs/example.com/index.php"
  chmod 2775 "$PROJECT_DIR/htdocs" "$PROJECT_DIR/htdocs/example.com"
  chmod 0664 "$PROJECT_DIR/htdocs/example.com/index.php"
fi

# ----------------------------
# Apache Snippets
# ----------------------------
cp "$SCRIPT_DIR/assets/apache/snippets/php-fpm.conf" "$PROJECT_DIR/apache/snippets/php-fpm.conf"

cp "$SCRIPT_DIR/assets/apache/snippets/ssl-common.conf" "$PROJECT_DIR/apache/snippets/ssl-common.conf"

cp "$SCRIPT_DIR/assets/apache/snippets/cf-safe-redirect.conf" "$PROJECT_DIR/apache/snippets/cf-safe-redirect.conf"

# Public CA used by optional Cloudflare Authenticated Origin Pulls. Shipping it
# as a managed snippet makes SSLCACertificateFile references deterministic; AOP
# enforcement itself remains per-vhost and opt-in.
cp "$SCRIPT_DIR/assets/apache/snippets/cloudflare-origin-pull-ca.pem" "$PROJECT_DIR/apache/snippets/cloudflare-origin-pull-ca.pem"
chmod 0644 "$PROJECT_DIR/apache/snippets/cloudflare-origin-pull-ca.pem"

# ----------------------------
# Apache VHosts (Example)
# ----------------------------
if [ "$CLEAN_INSTALL" = "1" ] && [ ! -e "$PROJECT_DIR/apache/vhosts/10-example.conf" ]; then
  cp "$SCRIPT_DIR/assets/apache/vhosts/10-example.conf" "$PROJECT_DIR/apache/vhosts/10-example.conf"
fi

if [ "$CLEAN_INSTALL" = "1" ] && [ ! -e "$PROJECT_DIR/apache/vhosts/20-templates.conf" ]; then
  cp "$SCRIPT_DIR/assets/apache/vhosts/20-templates.conf" "$PROJECT_DIR/apache/vhosts/20-templates.conf"
fi

# New VHosts are MeowHome-owned control-plane files. Use the core owner to
# establish its canonical owner/modes on a clean install; upgrades leave all
# existing VHost metadata untouched here.
if [ "$CLEAN_INSTALL" = "1" ]; then
  python3 "$PROJECT_DIR/tools/meowhome.py" --project "$PROJECT_DIR" repair-control-plane >/dev/null
fi

# ----------------------------
# FTP Container: vsftpd Virtual Users (FIXED)
# ----------------------------
cp "$SCRIPT_DIR/assets/ftp/Dockerfile" "$PROJECT_DIR/ftp/Dockerfile"

cp "$SCRIPT_DIR/assets/ftp/entrypoint.sh" "$PROJECT_DIR/ftp/entrypoint.sh"
chmod +x "$PROJECT_DIR/ftp/entrypoint.sh"

# ----------------------------
# FTPS PEM Builder (aus Let's Encrypt)
# ----------------------------
cp "$SCRIPT_DIR/assets/ftp/build-ftps-pem.sh" "$PROJECT_DIR/ftp/build-ftps-pem.sh"
chmod +x "$PROJECT_DIR/ftp/build-ftps-pem.sh"

# ----------------------------
# Tools: FTP Tool (SQLite + apply) - FIXED VERSION
# ----------------------------
install -m 0755 "$SCRIPT_DIR/assets/tools/ftp/meowftp.py" "$PROJECT_DIR/tools/ftp/meowftp.py"
install -m 0644 "$SCRIPT_DIR/assets/tools/ftp/runtime_state.py" "$PROJECT_DIR/tools/ftp/runtime_state.py"
cp "$SCRIPT_DIR/assets/tools/ftp/tls.py" "$PROJECT_DIR/tools/ftp/tls.py"

# ----------------------------
# Debug Scripts fuer FTP
# ----------------------------
cp "$SCRIPT_DIR/assets/tools/ftp/debug-ftp.sh" "$PROJECT_DIR/tools/ftp/debug-ftp.sh"
chmod +x "$PROJECT_DIR/tools/ftp/debug-ftp.sh"

cp "$SCRIPT_DIR/assets/tools/ftp/fix-permissions.sh" "$PROJECT_DIR/tools/ftp/fix-permissions.sh"
chmod +x "$PROJECT_DIR/tools/ftp/fix-permissions.sh"

# ----------------------------
# docker-compose.yml
# - php laeuft als Host-UID/GID (verhindert mixed ownership bei Bind-Mounts)
# - certbot bekommt optional webroot mount fuer HTTP-01
# ----------------------------
cp "$SCRIPT_DIR/assets/root/docker-compose.yml" "$PROJECT_DIR/docker-compose.yml"
render_web_external_networks
# ----------------------------
# Optional: MeowHome Web UI (wenn ./meowhome-ui neben dem Installer liegt)
# ----------------------------
if [ -d "$SCRIPT_DIR/meowhome-ui" ]; then
  echo "[ui] meowhome-ui/ gefunden -> kopiere UI und aktiviere Compose-Service"

  mkdir -p "$PROJECT_DIR/meowhome-ui"
  # copy (inkl. Unterordner)
  cp -a "$SCRIPT_DIR/meowhome-ui/." "$PROJECT_DIR/meowhome-ui/"
  mkdir -p "$PROJECT_DIR/meowhome-ui/assets/tools"
  cp "$SCRIPT_DIR/assets/tools/vhost_names.py" "$SCRIPT_DIR/assets/tools/vhost_transactions.py" "$SCRIPT_DIR/assets/tools/hosting.py" "$SCRIPT_DIR/assets/tools/hosting_storage.py" "$SCRIPT_DIR/assets/tools/runtime_engine.py" "$PROJECT_DIR/meowhome-ui/assets/tools/"

  # Stelle sicher, dass der Platzhalter existiert
  if ! grep -q "#__MEOWHOME_UI_SERVICE__" "$PROJECT_DIR/docker-compose.yml"; then
    echo "[ui] WARN: UI Platzhalter nicht gefunden, breche UI-Aktivierung ab"
  else
    # Ersetze Marker durch echten Service-Block
    # Hinweis: sed -i funktioniert je nach Umgebung; in Debian/Ubuntu ok.
    sed -i 's|^[[:space:]]*#__MEOWHOME_UI_SERVICE__.*$|  ui:\n    build:\n      context: ./meowhome-ui\n      dockerfile: Dockerfile\n    container_name: meowhome_ui\n    env_file: ./.env\n    environment:\n      MEOWHOME_PROJECT_DIR: /meowhome\n      MEOWHOME_CONTROL_URL: http://control:8765\n      MEOWHOME_CONTROL_TOKEN_FILE: /run/secrets/meowhome-control-token\n      MEOWHOME_UI_BIND: ${MEOWHOME_UI_BIND:-127.0.0.1}\n      MEOWHOME_UI_PORT: ${MEOWHOME_UI_PORT:-9090}\n      MEOWHOME_UI_USER: ${MEOWHOME_UI_USER:-admin}\n      MEOWHOME_UI_PASS: ${MEOWHOME_UI_PASS:-admin}\n    ports:\n      - "${MEOWHOME_UI_BIND:-127.0.0.1}:${MEOWHOME_UI_PORT:-9090}:8000"\n    volumes:\n      - "${MEOWHOME_HOST_PROJECT_DIR:-.}/.env:/meowhome/.env:rw"\n      - "${MEOWHOME_HOST_PROJECT_DIR:-.}/apache/vhosts:/meowhome/apache/vhosts:rw"\n      - "${MEOWHOME_HOST_PROJECT_DIR:-.}/apache/snippets:/meowhome/apache/snippets:ro"\n      - "${MEOWHOME_HOST_PROJECT_DIR:-.}/backups:/meowhome/backups:ro"\n      - "${MEOWHOME_HOST_PROJECT_DIR:-.}/letsencrypt:/meowhome/letsencrypt:ro"\n      - "${MEOWHOME_HOST_PROJECT_DIR:-.}/state:/meowhome/state:rw"\n      - "${MEOWHOME_HOST_PROJECT_DIR:-.}/control/control.token:/run/secrets/meowhome-control-token:ro"\n    networks:\n      - default\n      - control_net\n    depends_on:\n      - control\n    restart: unless-stopped|g' "$PROJECT_DIR/docker-compose.yml"

    # Installer materializes files only. Lifecycle remains with Compose and is
    # never mutated implicitly during an upgrade.
  fi
else
  # wenn kein UI vorhanden: Marker entfernen (sauberer Compose)
  sed -i '/#__MEOWHOME_UI_SERVICE__/d' "$PROJECT_DIR/docker-compose.yml" 2>/dev/null || true
fi


# ----------------------------
# Internal control adapter (sole Docker-socket consumer for browser UI/Certbot)
# ----------------------------
if [ -d "$SCRIPT_DIR/meowhome-control" ]; then
  mkdir -p "$PROJECT_DIR/meowhome-control"
  cp -a "$SCRIPT_DIR/meowhome-control/." "$PROJECT_DIR/meowhome-control/"
  mkdir -p "$PROJECT_DIR/meowhome-control/assets/tools"
  cp "$SCRIPT_DIR/assets/tools/vhost_names.py" "$SCRIPT_DIR/assets/tools/vhost_transactions.py" "$SCRIPT_DIR/assets/tools/hosting.py" "$SCRIPT_DIR/assets/tools/hosting_storage.py" "$SCRIPT_DIR/assets/tools/runtime_engine.py" "$PROJECT_DIR/meowhome-control/assets/tools/"
fi

# ----------------------------
# web/Dockerfile (Apache)
# ----------------------------
mkdir -p "$PROJECT_DIR/meowhome-storage/assets/tools"
cp "$SCRIPT_DIR/meowhome-storage/Dockerfile" "$SCRIPT_DIR/meowhome-storage/helper.py" "$PROJECT_DIR/meowhome-storage/"
cp "$SCRIPT_DIR/assets/tools/hosting_storage.py" "$PROJECT_DIR/meowhome-storage/assets/tools/"
cp "$SCRIPT_DIR/assets/web/Dockerfile" "$PROJECT_DIR/web/Dockerfile"

# ----------------------------
# php/Dockerfile + ini
# ----------------------------
cp "$SCRIPT_DIR/assets/php/Dockerfile" "$PROJECT_DIR/php/Dockerfile"

cp "$SCRIPT_DIR/assets/php/custom.ini" "$PROJECT_DIR/php/custom.ini"

# ----------------------------
# certbot (Dockerfile + run.sh)
# ----------------------------
cp "$SCRIPT_DIR/assets/certbot/Dockerfile" "$PROJECT_DIR/certbot/Dockerfile"

cp "$SCRIPT_DIR/assets/certbot/run.sh" "$PROJECT_DIR/certbot/run.sh"
chmod +x "$PROJECT_DIR/certbot/run.sh"

# ----------------------------
# dns-updater (Dockerfile + run.sh)
# ----------------------------
cp "$SCRIPT_DIR/assets/dns-updater/Dockerfile" "$PROJECT_DIR/dns-updater/Dockerfile"

cp "$SCRIPT_DIR/assets/dns-updater/run.sh" "$PROJECT_DIR/dns-updater/run.sh"
chmod +x "$PROJECT_DIR/dns-updater/run.sh"

# ----------------------------
# Kopiere User-Scripte (wenn neben init Script vorhanden)
# ----------------------------
DNS_SRC="$SCRIPT_DIR/DNSUpdatecloudflare.py"
CERT_SRC="$SCRIPT_DIR/certbot.py"

if [ -f "$DNS_SRC" ]; then
  cp -f "$DNS_SRC" "$PROJECT_DIR/dns-updater/DNSUpdatecloudflare.py"
else
  cat > "$PROJECT_DIR/dns-updater/DNSUpdatecloudflare.py" <<'PY'
print("DNSUpdatecloudflare.py fehlt. Bitte neben init-meowhome.sh legen und Script erneut ausfuehren.")
PY
fi

if [ -f "$CERT_SRC" ]; then
  cp -f "$CERT_SRC" "$PROJECT_DIR/legacy/certbot.py"
else
  cat > "$PROJECT_DIR/legacy/certbot.py" <<'PY'
print("certbot.py fehlt. Optional: lege es neben init-meowhome.sh, dann wird es nach legacy/ kopiert.")
PY
fi

# A sudo clean install created the whole project as root. Hand off only this
# verified empty-target install; never recurse through an existing project.
if [ "$CLEAN_INSTALL" = "1" ] && [ "$(id -u)" = "0" ]; then
  chown -R "${HOST_UID}:${HOST_GID}" "$PROJECT_DIR"
fi

if (( START )); then
  if python3 -B "$PROJECT_DIR/tools/meowhome.py" --project "$PROJECT_DIR" up --build; then
    echo "MeowHome stack started."
  else
    status=$?
    printf 'MeowHome was installed in %s, but startup failed. After fixing the error, run:\n' "$PROJECT_DIR" >&2
    printf '  cd %q && ./tools/meowhome.py up --build\n' "$PROJECT_DIR" >&2
    exit "$status"
  fi
fi

if [ -f "$SCRIPT_DIR/meowhome-ui/Dockerfile" ]; then
  python3 -IB - "$PROJECT_DIR" <<'PY_DASHBOARD'
from ipaddress import ip_address
import os
from pathlib import Path
import re
import sys

project = Path(sys.argv[1])
sys.path.insert(0, str(project / "tools"))
from runtime_engine import read_env

keys = ("MEOWHOME_UI_BIND", "MEOWHOME_UI_PORT")
try:
    env = read_env(project / ".env", strict_keys=keys, allow_repeated=True)
    bind = ip_address(os.environ.get(keys[0], env.get(keys[0])) or "127.0.0.1")
    port = os.environ.get(keys[1], env.get(keys[1])) or "9090"
    if not re.fullmatch(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
        raise ValueError("invalid dashboard port")
except (OSError, ValueError):
    print("Web UI address: see MEOWHOME_UI_BIND and MEOWHOME_UI_PORT in the project .env.")
else:
    host = bind.compressed
    if bind.is_unspecified:
        host = "127.0.0.1" if bind.version == 4 else "::1"
    if bind.version == 6:
        host = f"[{host}]"
    print(f"Web UI: http://{host}:{port}")
print("Login: see MEOWHOME_UI_USER and MEOWHOME_UI_PASS in the private project .env file.")
PY_DASHBOARD
fi

printf 'Installation: %s\n' "$PROJECT_DIR"
if (( ! START )); then
  printf 'Start: cd %q && ./tools/meowhome.py up --build\n' "$PROJECT_DIR"
fi
if [ -f "$SCRIPT_DIR/meowhome-ui/Dockerfile" ]; then
  echo 'Im Dashboard kannst du Websites, FTP-Zugänge und Cloudflare-Zertifikate einrichten.'
fi

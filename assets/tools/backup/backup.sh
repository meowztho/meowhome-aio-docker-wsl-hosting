#!/usr/bin/env bash
set -euo pipefail

# Backups contain database contents, .env secrets and private keys.
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALLED_PROJECT_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd -P)"
if [[ -n "${MEOWHOME_PROJECT_DIR:-}" ]]; then
  PROJECT_DIR="${MEOWHOME_PROJECT_DIR}"
elif [[ -f "${INSTALLED_PROJECT_DIR}/docker-compose.yml" ]]; then
  PROJECT_DIR="${INSTALLED_PROJECT_DIR}"
else
  PROJECT_DIR="$HOME/meowhome"
fi
BACKUP_DIR="${PROJECT_DIR}/backups"
TS="$(date +%Y%m%d-%H%M%S)"
WITH_HTDOCS="${1:-}"

if [[ -n "${WITH_HTDOCS}" && "${WITH_HTDOCS}" != "--with-htdocs" ]]; then
  echo "Usage: $0 [--with-htdocs]" >&2
  exit 2
fi

ENGINE_POLICY_TOOL="${INSTALLED_PROJECT_DIR}/tools/runtime_engine.py"
check_engine_policy() {
  if [[ ! -f "${ENGINE_POLICY_TOOL}" ]]; then
    echo "ERROR: Runtime-Engine-Policy-Check fehlt; Backup abgebrochen." >&2
    return 1
  fi
  python3 "${ENGINE_POLICY_TOOL}" --project "$1" >/dev/null
}

check_private_backup_scope() {
  python3 - "${PROJECT_DIR}" <<'PY'
import pathlib, sys

root = pathlib.Path(sys.argv[1])
markers = (".hosting-storage", ".hosting-runtime", "state/hosting.sqlite",
           "state/hosting.sqlite-journal", "state/hosting.sqlite-wal", "state/hosting.sqlite-shm")
for name in markers:
    try:
        (root / name).lstat()
    except FileNotFoundError:
        continue
    raise SystemExit("ERROR: Customer hosting state requires dedicated backup/recovery, which is not yet available; ordinary backup refused.")
PY
}

# Customer volumes and authorization state require coordinated recovery.
# Refuse even empty or dangling markers, including ledger-only installations.
check_private_backup_scope

# Refuse to inspect or mutate Docker state when this project is pinned elsewhere.
check_engine_policy "${PROJECT_DIR}"

BACKUP_OWNER=""
if [[ "${EUID}" == "0" ]]; then
  BACKUP_OWNER="$(python3 -IB - "${ENGINE_POLICY_TOOL}" "${PROJECT_DIR}" <<'PY'
import pathlib, re, sys
sys.path.insert(0, str(pathlib.Path(sys.argv[1]).parent))
from runtime_engine import read_env

keys = ("PUID", "PGID")
values = read_env(pathlib.Path(sys.argv[2]) / ".env", strict_keys=keys, allow_repeated=True)
if any(key in values for key in keys):
    if not all(re.fullmatch(r"[0-9]{1,10}", values.get(key, "")) and
               int(values[key]) < 2**32 - 1 for key in keys):
        raise SystemExit("ERROR: PUID and PGID must identify the backup owner.")
    print(f'{int(values["PUID"])}:{int(values["PGID"])}')
PY
)"
fi

if mkdir -m 700 -- "${BACKUP_DIR}" 2>/dev/null; then
  [[ -z "${BACKUP_OWNER}" ]] || chown --no-dereference "${BACKUP_OWNER}" "${BACKUP_DIR}"
elif [[ ! -d "${BACKUP_DIR}" ]]; then
  echo "ERROR: Backup-Verzeichnis konnte nicht angelegt werden." >&2
  exit 1
fi
WORK="$(mktemp -d "${BACKUP_DIR}/.work-${TS}-XXXXXX")"
OUT="${BACKUP_DIR}/meowhome-backup-${TS}.tar.gz"
PUBLISH="${WORK}/meowhome-backup-${TS}.tar.gz"

cleanup() { rm -rf "${WORK}"; }
trap cleanup EXIT

compose() {
  if docker compose version >/dev/null 2>&1; then
    docker compose "$@"
  elif command -v docker-compose >/dev/null 2>&1; then
    docker-compose "$@"
  else
    echo "ERROR: Docker Compose nicht gefunden." >&2
    return 127
  fi
}

DB_CONTAINER="$(cd -- "${PROJECT_DIR}" && compose ps -q mariadb)"
if [[ ! "${DB_CONTAINER}" =~ ^[0-9a-f]{12,64}$ ]]; then
  echo "ERROR: Kein eindeutiger laufender MariaDB-Container für dieses Projekt." >&2
  exit 1
fi

mkdir -p "${WORK}/db"
echo "[backup] Ziel: ${OUT}"
echo "[backup] DB dump (all databases incl users/grants)..."

DUMP_CMD="mariadb-dump"
if ! docker exec "${DB_CONTAINER}" sh -lc "command -v mariadb-dump >/dev/null 2>&1"; then
  DUMP_CMD="mysqldump"
fi
# Use the project's current credential, including rotations since container creation.
# Docker inherits MYSQL_PWD by name without placing its value in the argument list.
DB_ROOT_PASSWORD="$(cd -- "${PROJECT_DIR}" && compose config --format json mariadb | python3 -IB -c '
import json, pathlib, sys
sys.path.insert(0, str(pathlib.Path(sys.argv[1]).parent))
from runtime_engine import mariadb_settings
print(mariadb_settings(json.load(sys.stdin)["services"]["mariadb"])["DB_ROOT_PASSWORD"])
' "${ENGINE_POLICY_TOOL}")"
MYSQL_PWD="${DB_ROOT_PASSWORD}" docker exec -e MYSQL_PWD "${DB_CONTAINER}" \
  "$DUMP_CMD" --all-databases --single-transaction --routines --events --triggers -uroot \
  | gzip -c > "${WORK}/db/all-databases.sql.gz"
gzip -t "${WORK}/db/all-databases.sql.gz"

# Build one portable project archive. Runtime/generated trees are excluded.
echo "[backup] Projektfiles sammeln..."
mkdir -m 700 "${WORK}/ftp"
python3 -IB "${SCRIPT_DIR}/ftp_snapshot.py" backup "${PROJECT_DIR}/ftp/users.sqlite" "${WORK}/ftp/users.sqlite"
ftp_snapshot=()
if [[ -f "${WORK}/ftp/users.sqlite" ]]; then
  [[ -z "${BACKUP_OWNER}" ]] || chown "${BACKUP_OWNER}" "${WORK}/ftp/users.sqlite"
  ftp_snapshot=(-C "${WORK}" ftp/users.sqlite)
fi
tar -C "${PROJECT_DIR}" -czf "${WORK}/project.tar.gz" \
  --transform='flags=r;s,^ftp/users\.sqlite$,./ftp/users.sqlite,' \
  --exclude='./.git' \
  --exclude='./backups' \
  --exclude='./db' \
  --exclude='./htdocs' \
  --exclude='./ftp/data' \
  --exclude='./ftp/users.sqlite' \
  --exclude='./ftp/users.sqlite-wal' \
  --exclude='./ftp/users.sqlite-shm' \
  --exclude='./ftp/users.sqlite-journal' \
  --exclude='./ftp/ssl/vsftpd.pem' \
  --exclude='./.hosting-storage' \
  --exclude='./.hosting-runtime' \
  --exclude='./state/hosting.sqlite' \
  --exclude='./state/hosting.sqlite-journal' \
  --exclude='./state/hosting.sqlite-wal' \
  --exclude='./state/hosting.sqlite-shm' \
  . "${ftp_snapshot[@]}"

if [[ "${WITH_HTDOCS}" == "--with-htdocs" ]]; then
  echo "[backup] htdocs inkludieren..."
  if [[ -d "${PROJECT_DIR}/htdocs" ]]; then
    tar -C "${PROJECT_DIR}" -czf "${WORK}/htdocs.tar.gz" "htdocs"
  fi
else
  echo "[backup] htdocs optional: nutze '--with-htdocs' wenn gewuenscht."
fi

cat > "${WORK}/manifest.json" <<EOF_MANIFEST
{
  "format_version": 2,
  "created_at": "$(date -Iseconds)",
  "project_dir": "${PROJECT_DIR}",
  "includes": {
    "db_all_databases": true,
    "project_tar": true,
    "ftp_users_sqlite": $( [[ -f "${WORK}/ftp/users.sqlite" ]] && echo true || echo false ),
    "htdocs_tar": $( [[ -f "${WORK}/htdocs.tar.gz" ]] && echo true || echo false )
  }
}
EOF_MANIFEST

items=("db" "project.tar.gz" "manifest.json")
[[ -f "${WORK}/htdocs.tar.gz" ]] && items+=("htdocs.tar.gz")
tar -C "${WORK}" -czf "${PUBLISH}" "${items[@]}"
gzip -t "${PUBLISH}"
tar -tzf "${PUBLISH}" >/dev/null
chmod 600 "${PUBLISH}"

# The UI and sudo-driven backups may run as root, but artifacts live in the
# user-owned WSL project. Hand the final archive back to the canonical host ID.
if [[ -n "${BACKUP_OWNER}" ]]; then
  chown "${BACKUP_OWNER}" "${PUBLISH}"
fi

# Recheck immediately before publication in case the selected Docker engine changed.
check_private_backup_scope
check_engine_policy "${PROJECT_DIR}"

# WORK is inside BACKUP_DIR, so this same-filesystem hard link publishes the
# completed inode atomically and fails without replacing any existing path.
ln -T -- "${PUBLISH}" "${OUT}"

echo "[backup] Fertig: ${OUT}"

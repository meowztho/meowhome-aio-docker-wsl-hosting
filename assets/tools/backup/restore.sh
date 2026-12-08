#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALLED_PROJECT_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd -P)"
if [[ -n "${MEOWHOME_PROJECT_DIR:-}" ]]; then
  PROJECT_DIR="${MEOWHOME_PROJECT_DIR}"
elif [[ -f "${INSTALLED_PROJECT_DIR}/docker-compose.yml" ]]; then
  PROJECT_DIR="${INSTALLED_PROJECT_DIR}"
else
  PROJECT_DIR="$HOME/meowhome"
fi
BACKUP_TAR="${1:-}"

if [[ -z "${BACKUP_TAR}" || ! -f "${BACKUP_TAR}" ]]; then
  echo "Usage: $0 /pfad/zu/meowhome-backup-YYYYmmdd-HHMMSS.tar.gz" >&2
  exit 1
fi

ENGINE_POLICY_TOOL="${INSTALLED_PROJECT_DIR}/tools/runtime_engine.py"
check_engine_policy() {
  local policy_project="$1" label="$2"
  if [[ ! -f "${ENGINE_POLICY_TOOL}" ]]; then
    echo "ERROR: Runtime-Engine-Policy-Check fehlt (${label}); Wiederherstellung abgebrochen." >&2
    return 1
  fi
  python3 "${ENGINE_POLICY_TOOL}" --project "${policy_project}" >/dev/null
}

check_private_restore_scope() {
  python3 - "$@" <<'PY'
import pathlib, sys

markers = (".hosting-storage", ".hosting-runtime", "state/hosting.sqlite",
           "state/hosting.sqlite-journal", "state/hosting.sqlite-wal", "state/hosting.sqlite-shm")
for root in map(pathlib.Path, sys.argv[1:]):
    for name in markers:
        try:
            (root / name).lstat()
        except FileNotFoundError:
            continue
        raise SystemExit("ERROR: Customer hosting state requires dedicated recovery, which is not yet available; ordinary restore refused.")
PY
}

# Capture and check destination policy before creating or changing its tree.
check_private_restore_scope "${PROJECT_DIR}"
TARGET_ENV_PRESENT="false"
if [[ -e "${PROJECT_DIR}/.env" || -L "${PROJECT_DIR}/.env" ]]; then
  TARGET_ENV_PRESENT="true"
  check_engine_policy "${PROJECT_DIR}" "Ziel"
fi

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

read_env_value() {
  python3 -IB - "${ENGINE_POLICY_TOOL}" "$1" "$2" <<'PY'
import pathlib, sys
sys.path.insert(0, str(pathlib.Path(sys.argv[1]).parent))
from runtime_engine import read_env
key, path = sys.argv[2], pathlib.Path(sys.argv[3])
print(read_env(path, strict_keys=(key,), allow_repeated=True).get(key, ""))
PY
}

assert_safe_tar() {
  python3 - "$1" <<'PY'
import pathlib, sys, tarfile

archive = pathlib.Path(sys.argv[1])

def normalize_relative(path: pathlib.PurePosixPath, *, label: str) -> pathlib.PurePosixPath:
    if path.is_absolute():
        raise SystemExit(f"unsafe absolute {label}: {path}")
    parts: list[str] = []
    for part in path.parts:
        if part in ("", "."):
            continue
        if part == "..":
            if not parts:
                raise SystemExit(f"unsafe escaping {label}: {path}")
            parts.pop()
        else:
            parts.append(part)
    return pathlib.PurePosixPath(*parts)

with tarfile.open(archive, "r:gz") as tf:
    for member in tf.getmembers():
        member_path = normalize_relative(pathlib.PurePosixPath(member.name), label="tar path")
        if member.issym():
            # Symlink targets are relative to the link's parent. This permits
            # Let's Encrypt's live/<domain> -> ../../archive/<domain> layout
            # while rejecting links that escape the extraction root.
            link = pathlib.PurePosixPath(member.linkname)
            if link.is_absolute():
                raise SystemExit(f"unsafe absolute tar link: {member.name} -> {member.linkname}")
            normalize_relative(member_path.parent / link, label="tar symlink")
        elif member.islnk():
            # Tar hard-link targets are archive-root relative.
            normalize_relative(pathlib.PurePosixPath(member.linkname), label="tar hardlink")
PY
}

validate_restore_paths() {
  local root="$1" label="$2" require_runtime="$3"
  python3 - "$root" "$label" "$require_runtime" <<'PY'
import pathlib, stat, sys

root = pathlib.Path(sys.argv[1])
label = sys.argv[2]
require_runtime = sys.argv[3] == "yes"
required_files = {".env", "docker-compose.yml"}
sensitive_files = required_files | {
    "control/control.token", "control/certbot.token",
    "ftp/users.sqlite", "ftp/ssl/vsftpd.pem",
}
ftp_journals = {"ftp/users.sqlite" + suffix for suffix in ("-wal", "-shm", "-journal")}
sensitive_files.update(ftp_journals)
if not (root / "ftp/users.sqlite").exists() and any((root / name).exists() for name in ftp_journals):
    raise SystemExit(f"ERROR: {label} contains an FTP database journal without its database")
protected_dirs = {"control", "ftp", "ftp/ssl"}

def reject(path, reason):
    raise SystemExit(f"ERROR: unsafe {label} path {path}: {reason}")

for rel in sorted(sensitive_files):
    path = root / rel
    # Check each protected ancestor without following links.
    for parent_rel in pathlib.PurePosixPath(rel).parents:
        if str(parent_rel) == ".":
            continue
        parent = root / str(parent_rel)
        try:
            st = parent.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            reject(parent_rel, "ancestor must be a real directory")

    try:
        st = path.lstat()
    except FileNotFoundError:
        if require_runtime and rel in required_files:
            reject(rel, "required runtime file is missing")
        continue
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        reject(rel, "must be a regular file, not a symlink or special file")
    if rel in sensitive_files and st.st_nlink != 1:
        reject(rel, "must not have multiple hard links")

for rel in protected_dirs:
    path = root / rel
    try:
        st = path.lstat()
    except FileNotFoundError:
        continue
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        reject(rel, "must be a real directory")
PY
}

TMP="$(mktemp -d)"
cleanup() { rm -rf "${TMP}"; }
trap cleanup EXIT

echo "[restore] Backup: ${BACKUP_TAR}"
assert_safe_tar "${BACKUP_TAR}"
tar -C "${TMP}" -xzf "${BACKUP_TAR}"

[[ -f "${TMP}/db/all-databases.sql.gz" ]] || { echo "ERROR: db/all-databases.sql.gz fehlt im Backup." >&2; exit 1; }
[[ -f "${TMP}/project.tar.gz" ]] || { echo "ERROR: project.tar.gz fehlt im Backup." >&2; exit 1; }
gzip -t "${TMP}/db/all-databases.sql.gz"
assert_safe_tar "${TMP}/project.tar.gz"
[[ -f "${TMP}/htdocs.tar.gz" ]] && assert_safe_tar "${TMP}/htdocs.tar.gz"

echo "[restore] Projektbackup vorbereiten und validieren..."
mkdir -p "${TMP}/project-unpack"
tar -C "${TMP}/project-unpack" -xzf "${TMP}/project.tar.gz"

# v2 stores files at archive root; v1 stored them under project/.
PROJECT_SOURCE="${TMP}/project-unpack"
if [[ -d "${TMP}/project-unpack/project" && ! -f "${TMP}/project-unpack/docker-compose.yml" ]]; then
  PROJECT_SOURCE="${TMP}/project-unpack/project"
fi
if [[ ! -f "${PROJECT_SOURCE}/docker-compose.yml" || ! -f "${PROJECT_SOURCE}/.env" ]]; then
  echo "ERROR: Projektbackup enthaelt keine vollstaendige Runtime (.env/docker-compose.yml)." >&2
  exit 1
fi
check_private_restore_scope "${PROJECT_SOURCE}"
validate_restore_paths "${PROJECT_SOURCE}" "backup" yes

# Copy only after archive extraction, into a new private directory. No archive
# member can replace the current validator during this restore operation.
POLICY_DIR="$(mktemp -d "${TMP}/policy-XXXXXX")"
cp "${ENGINE_POLICY_TOOL}" "${POLICY_DIR}/runtime_engine.py"
ENGINE_POLICY_TOOL="${POLICY_DIR}/runtime_engine.py"

# Normalize older archives with SQLite journals while still in private staging.
# Keep database files out of the overlay so it cannot overwrite an open WAL database.
if [[ -f "${PROJECT_SOURCE}/ftp/users.sqlite" ]]; then
  cp "${SCRIPT_DIR}/ftp_snapshot.py" "${POLICY_DIR}/ftp_snapshot.py"
  mkdir -m 700 "${TMP}/ftp-source"
  for suffix in '' -wal -shm -journal; do
    entry="${PROJECT_SOURCE}/ftp/users.sqlite${suffix}"
    [[ ! -e "$entry" ]] || mv -- "$entry" "${TMP}/ftp-source/"
  done
  python3 -IB "${POLICY_DIR}/ftp_snapshot.py" normalize "${TMP}/ftp-source/users.sqlite" "${POLICY_DIR}/users.sqlite"
fi

# Validate both engine policies before resolving Compose or changing the target.
# An explicitly pinned destination takes precedence over the archived engine.
if [[ -z "$(read_env_value MEOWHOME_ENGINE_ID "${PROJECT_DIR}/.env")" ]]; then
  check_engine_policy "${PROJECT_SOURCE}" "Backup"
fi

# The combined vsftpd PEM is generated state and intentionally excluded from
# backups. Rebuild it in the extracted staging tree before touching the target
# project or stopping its running services.
FTP_TLS="$(read_env_value FTP_TLS "${PROJECT_SOURCE}/.env" | tr '[:lower:]' '[:upper:]')"
if [[ "${FTP_TLS}" == "YES" || "${FTP_TLS}" == "TRUE" || "${FTP_TLS}" == "1" || "${FTP_TLS}" == "ON" ]]; then
  # Use the current validator even when restoring an older archive whose
  # bundled builder merely concatenated files without validating the key pair.
  PEM_BUILDER="${SCRIPT_DIR}/../../ftp/build-ftps-pem.sh"
  if [[ ! -f "${PEM_BUILDER}" ]]; then
    echo "ERROR: FTPS ist aktiviert, aber der aktuelle PEM-Builder fehlt." >&2
    exit 1
  fi
  echo "[restore] FTPS-Zertifikat und Schluessel vorab pruefen..."
  FTP_CERT_DOMAIN="$(read_env_value FTP_CERT_DOMAIN "${PROJECT_SOURCE}/.env")"
  if [[ -z "$FTP_CERT_DOMAIN" ]] || ! MEOWHOME_PROJECT_DIR="${PROJECT_SOURCE}" bash "${PEM_BUILDER}" "$FTP_CERT_DOMAIN"; then
    echo "ERROR: FTPS-PEM konnte aus dem Backup nicht erzeugt werden; Zielprojekt blieb unveraendert." >&2
    exit 1
  fi
  if [[ ! -s "${PROJECT_SOURCE}/ftp/ssl/vsftpd.pem" ]]; then
    echo "ERROR: FTPS-PEM wurde nicht erzeugt; Zielprojekt blieb unveraendert." >&2
    exit 1
  fi
fi

# Existing destinations can contain links left by prior projects. Check them
# before stopping services or overlay-copying the archive.
validate_restore_paths "${PROJECT_DIR}" "target" no

# GNU tar follows existing destination directory links. Inspect every webroot
# destination before stopping services, including nested paths and hard links.
if [[ -f "${TMP}/htdocs.tar.gz" ]]; then
  python3 - "${TMP}/htdocs.tar.gz" "${PROJECT_DIR}" "${PROJECT_SOURCE}" <<'PY'
import os, pathlib, stat, sys, tarfile

for root_arg in sys.argv[2:]:
    root = pathlib.Path(root_arg)
    with tarfile.open(sys.argv[1], "r:gz") as archive:
        for member in archive:
            parts = pathlib.PurePosixPath(member.name).parts
            if not parts or parts[0] != "htdocs":
                raise SystemExit("ERROR: webroot archive contains a path outside htdocs")
            path = root
            for index, part in enumerate(parts):
                path = path / part
                try:
                    metadata = path.lstat()
                except FileNotFoundError:
                    continue
                leaf = index == len(parts) - 1
                # An unchanged leaf symlink is safe to restore as a link. Never
                # traverse it to restore a descendant or replace it with a file.
                same_link = (leaf and member.issym() and stat.S_ISLNK(metadata.st_mode)
                             and os.readlink(path) == member.linkname)
                if stat.S_ISLNK(metadata.st_mode) and not same_link:
                    raise SystemExit(f"ERROR: unsafe webroot restore target: {path.relative_to(root)} is a symlink")
                if not leaf and not stat.S_ISDIR(metadata.st_mode):
                    raise SystemExit(f"ERROR: unsafe webroot restore ancestor: {path.relative_to(root)}")
                if leaf and stat.S_ISREG(metadata.st_mode) and metadata.st_nlink != 1:
                    raise SystemExit(f"ERROR: unsafe webroot restore target: {path.relative_to(root)} has hard links")
PY
fi

# Recheck the target before resolving its Compose project.
if [[ -f "${POLICY_DIR}/users.sqlite" ]]; then
  python3 -IB "${POLICY_DIR}/ftp_snapshot.py" preflight "${POLICY_DIR}/users.sqlite" "${PROJECT_DIR}/ftp/users.sqlite"
fi
check_private_restore_scope "${PROJECT_DIR}"
if [[ "${TARGET_ENV_PRESENT}" == "true" ]]; then
  check_engine_policy "${PROJECT_DIR}" "Ziel"
fi
# Resolve the destination's project before the archive can replace its Compose
# files or .env. An empty destination gets Compose's normal directory-based name.
if [[ -f "${PROJECT_DIR}/docker-compose.yml" ]]; then
  target_model() { (cd -- "${PROJECT_DIR}" && compose config --format json); }
else
  target_env=/dev/null
  [[ ! -f "${PROJECT_DIR}/.env" ]] || target_env="${PROJECT_DIR}/.env"
  target_model() {
    compose --project-directory "${PROJECT_DIR}" --env-file "${target_env}" -f - config --format json <<< 'services: {}'
  }
fi
COMPOSE_PROJECT_NAME="$(target_model | python3 -c 'import json, sys; print(json.load(sys.stdin)["name"])')"
if [[ ! "${COMPOSE_PROJECT_NAME}" =~ ^[a-z0-9][a-z0-9_-]*$ ]]; then
  echo "ERROR: Ungültiger Compose-Projektname für das Wiederherstellungsziel." >&2
  exit 1
fi
export COMPOSE_PROJECT_NAME

# An explicit destination pin is location metadata. Preserve it while preparing
# the staged .env; otherwise the archive's pin must match this engine. Never
# discover and silently substitute an engine ID. Validate with the shared owner.
python3 -IB - "${ENGINE_POLICY_TOOL}" "${PROJECT_SOURCE}" "${PROJECT_DIR}" "${TARGET_ENV_PRESENT}" "${COMPOSE_PROJECT_NAME}" <<'PY'
import codecs, pathlib, sys
sys.path.insert(0, str(pathlib.Path(sys.argv[1]).parent))
from runtime_engine import dotenv_literal, engine_policy, assert_engine, env_assignments, locked_env_file, replace_locked_env
source, target = map(pathlib.Path, sys.argv[2:4])
try:
    engine_policy(source)
    target_id = engine_policy(target)["engine_id"] if sys.argv[4] == "true" else ""
    location = str(target.resolve())
    if any(char in location for char in "\r\n"):
        raise ValueError("Restore target path must fit on a single dotenv line.")
    settings = {"MEOWHOME_HOST_PROJECT_DIR": dotenv_literal(location), "COMPOSE_PROJECT_NAME": sys.argv[5]}
    if target_id:
        settings["MEOWHOME_ENGINE_ID"] = target_id
    with locked_env_file(source / ".env", write=True) as handle:
        original = handle.read()
        content = original.removeprefix(codecs.BOM_UTF8)
        entries = env_assignments(content, tuple(settings))
        omit = {entry.line for values in entries.values() for entry in values}
        newline = b"\r\n" if b"\r\n" in content else b"\n"
        kept = b"\n".join(line for i, line in enumerate(content.split(b"\n")) if i not in omit)
        if kept and not kept.endswith(b"\n"):
            kept += newline
        if original.startswith(codecs.BOM_UTF8):
            kept = codecs.BOM_UTF8 + kept
        updated = kept + b"".join(f"{key}={value}".encode() + newline for key, value in settings.items())
        replace_locked_env(handle, original, updated)
    assert_engine(source)
except ValueError as exc:
    raise SystemExit(f"ERROR: Restore configuration refused: {exc}") from None
PY

# Refuse to stop a different installation that happens to have the same name.
# The admin control container can recreate services with its own /meowhome cwd.
running_projects="$(docker ps -a --filter "label=com.docker.compose.project=${COMPOSE_PROJECT_NAME}" --format '{{.ID}} {{.Label "com.docker.compose.project.working_dir"}}')"
if [[ -n "${running_projects}" ]]; then
  destination="$(realpath -m -- "${PROJECT_DIR}")"
  local_container=false
  while read -r container directory; do
    if [[ "${directory}" == "${destination}" ]]; then
      local_container=true
    elif [[ "${directory}" != /meowhome ]]; then
      echo "ERROR: Der Compose-Projektname ist bereits durch eine andere Installation belegt." >&2
      exit 1
    fi
  done <<< "${running_projects}"
  if [[ "${local_container}" != true || ! -f "${PROJECT_DIR}/docker-compose.yml" ]]; then
    echo "ERROR: Laufende Container können dem Wiederherstellungsziel nicht zugeordnet werden." >&2
    exit 1
  fi
fi

# Compose also permits explicit container names, which are engine-wide. Render
# the effective overlay before downtime, including a destination-only override.
mkdir "${TMP}/compose-preview"
(
  shopt -s dotglob nullglob
  for entry in "${PROJECT_SOURCE}"/* "${PROJECT_DIR}"/*; do
    preview="${TMP}/compose-preview/${entry##*/}"
    [[ -e "$preview" || -L "$preview" ]] || ln -s -- "$(realpath -ms -- "$entry")" "$preview"
  done
  cd -- "${TMP}/compose-preview"
  compose config --format json
) | python3 -c 'import json, sys
for service in json.load(sys.stdin)["services"].values():
    if service.get("container_name"):
        print(service["container_name"])' > "${TMP}/container-names"
occupied="$(docker ps -a --format '{{.Names}} {{.Label "com.docker.compose.project"}}')"
while read -r name project; do
  if [[ -n "$name" && "$project" != "$COMPOSE_PROJECT_NAME" ]] && grep -Fxq -- "$name" "${TMP}/container-names"; then
    echo "ERROR: Der Containername $name ist außerhalb des Wiederherstellungsziels belegt." >&2
    exit 1
  fi
done <<< "$occupied"

if [[ -f "${PROJECT_DIR}/docker-compose.yml" ]]; then
  echo "[restore] Bestehenden Stack stoppen..."
  (cd "${PROJECT_DIR}" && compose down)
else
  echo "[restore] Kein bestehender Stack im Ziel; compose down wird uebersprungen."
fi

echo "[restore] Projektfiles zurueckspielen (overlay; keine impliziten Loeschungen)..."
mkdir -p "${PROJECT_DIR}"
PROJECT_DIR="$(cd "${PROJECT_DIR}" && pwd -P)"
cp -a "${PROJECT_SOURCE}/." "${PROJECT_DIR}/"
cd "${PROJECT_DIR}"

# Restored archives can carry permissive historical modes. Normalize only
# credential/configuration files; never recurse into or chown user web content.
chmod 600 "${PROJECT_DIR}/.env"
if [[ -d "${PROJECT_DIR}/control" ]]; then
  chmod 700 "${PROJECT_DIR}/control"
  for token_file in "${PROJECT_DIR}/control/control.token" "${PROJECT_DIR}/control/certbot.token"; do
    [[ ! -f "${token_file}" ]] || chmod 600 "${token_file}"
  done
fi
if [[ -f "${POLICY_DIR}/users.sqlite" ]]; then
  python3 -IB "${POLICY_DIR}/ftp_snapshot.py" restore "${POLICY_DIR}/users.sqlite" "${PROJECT_DIR}/ftp/users.sqlite"
elif [[ -f "${PROJECT_DIR}/ftp/users.sqlite" ]]; then
  chmod 600 "${PROJECT_DIR}/ftp/users.sqlite"
fi

check_engine_policy "${PROJECT_DIR}" "Wiederhergestelltes Ziel"

if [[ -f "${TMP}/htdocs.tar.gz" ]]; then
  echo "[restore] htdocs zurueckspielen..."
  tar -C "${PROJECT_DIR}" -xzf "${TMP}/htdocs.tar.gz"
else
  echo "[restore] htdocs nicht im Backup; bestehendes htdocs bleibt unveraendert."
fi

echo "[restore] DB starten..."
compose up -d mariadb
DB_CONTAINER="$(compose ps -q mariadb)"
if [[ ! "${DB_CONTAINER}" =~ ^[0-9a-f]{12,64}$ ]]; then
  echo "ERROR: Kein eindeutiger laufender MariaDB-Container im Wiederherstellungsziel." >&2
  exit 1
fi

echo "[restore] Warte auf MariaDB..."
# Compose has just created the destination container with its resolved credential.
db_client=(docker exec -i "${DB_CONTAINER}" sh -c 'MYSQL_PWD="${MARIADB_ROOT_PASSWORD:-$MYSQL_ROOT_PASSWORD}" exec mariadb -uroot "$@"' meowhome-db)
ready=0
for i in {1..60}; do
  # ping can succeed even on access denied. TCP also excludes the temporary
  # socket-only server used while a fresh MariaDB data directory initializes.
  if "${db_client[@]}" --protocol=tcp -h127.0.0.1 -Nse 'SELECT 1' </dev/null >/dev/null 2>&1; then
    ready=1
    echo "[restore] MariaDB ready."
    break
  fi
  sleep 2
done
if [[ "$ready" != "1" ]]; then
  echo "ERROR: MariaDB wurde nicht ready." >&2
  docker logs --tail 80 "${DB_CONTAINER}" || true
  exit 1
fi

echo "[restore] Import all-databases.sql.gz (inkl. mysql user/grants)..."
gunzip -c "${TMP}/db/all-databases.sql.gz" | "${db_client[@]}"

echo "[restore] Restliche Services starten..."
compose up -d

# ftp/data is generated state and intentionally not part of v2 backups.
if [[ -f "${PROJECT_DIR}/ftp/users.sqlite" && -x "${PROJECT_DIR}/tools/ftp/meowftp.py" ]]; then
  echo "[restore] FTP Auth-State aus ftp/users.sqlite neu aufbauen..."
  if [[ "${MEOWHOME_SKIP_FTP_REBUILD:-false}" == "true" ]]; then
    echo "[restore] FTP rebuild durch MEOWHOME_SKIP_FTP_REBUILD=true uebersprungen."
  else
    "${PROJECT_DIR}/tools/ftp/meowftp.py" apply
  fi
fi

echo "[restore] Fertig."

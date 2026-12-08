#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
project="$script_dir/.."
apply=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --project)
      [[ $# -ge 2 && -n "$2" && "$2" != -* ]] || { echo "--project requires a directory" >&2; exit 2; }
      project="$2"
      shift 2;;
    --apply) apply=1; shift;;
    -h|--help)
      echo "Usage: permissions_hardening.sh [--project DIR] --apply (private htdocs)"
      exit 0;;
    *) echo "Unknown argument: $1" >&2; exit 2;;
  esac
done
[[ "$apply" == 1 ]] || { echo "Nothing done. Run with --apply." >&2; exit 1; }

repair() {
  "$@" python3 -IB - "$script_dir" "$project" <<'PY'
import errno
import os
from pathlib import Path
import re
import stat
import struct
import sys
from contextlib import contextmanager

sys.path.insert(0, sys.argv[1])
from runtime_engine import env_assignments, locked_env_file


def configured_ids(project):
    env = project / ".env"
    if not stat.S_ISREG(env.lstat().st_mode):
        raise ValueError("The installed .env must be a regular file.")
    with locked_env_file(env) as source:
        current = env.lstat()
        if not stat.S_ISREG(current.st_mode) or not os.path.samestat(current, os.fstat(source.fileno())):
            raise ValueError("The installed .env must be a regular file.")
        settings = env_assignments(source.read(), ("PUID", "PGID"))
    ids = []
    for key in ("PUID", "PGID"):
        entries = settings.get(key, ())
        if not entries or any(entry.exported or entry.separator != "=" for entry in entries):
            raise ValueError(f"{key} must be configured using a direct assignment.")
        # Match the installed runtime and legacy repair tool on repeated direct assignments.
        setting = entries[-1].value
        if re.fullmatch(r"[0-9]{1,10}", setting) is None or not 0 < int(setting) <= 2**31 - 1:
            raise ValueError(f"{key} must be a positive Linux ID in the signed 32-bit range.")
        ids.append(int(setting))
    return tuple(ids)


@contextmanager
def open_inode(name, parent=None):
    fd = os.open(name, os.O_PATH | os.O_NOFOLLOW, dir_fd=parent)
    try:
        yield fd
    finally:
        os.close(fd)


def mount_id(fd):
    with open(f"/proc/self/fdinfo/{fd}") as info:
        return next(line.split()[1] for line in info if line.startswith("mnt_id:"))


def repair_group_acl(path, group_perms):
    """Add owning-group permissions without unmasking named users or groups."""
    attribute = "system.posix_acl_access"
    try:
        acl = os.getxattr(path, attribute)
    except OSError as error:
        if error.errno in (errno.ENODATA, errno.EOPNOTSUPP):
            return
        raise

    # Linux POSIX ACL xattr v2: a version word followed by tag, permissions and ID.
    owning_group, mask = 4, 16
    named_principals = (2, 8)
    entries = list(struct.iter_unpack("<HHI", acl[4:]))
    old_mask = next(perms for tag, perms, _ in entries if tag == mask)
    newly_unmasked = group_perms & ~old_mask
    updated = []
    for tag, perms, identifier in entries:
        if tag in (owning_group, mask):
            perms |= group_perms
        elif tag in named_principals:
            perms &= ~newly_unmasked
        updated.append((tag, perms, identifier))
    if updated != entries:
        os.setxattr(path, attribute, acl[:4] + b"".join(struct.pack("<HHI", *entry) for entry in updated))


def repair_tree(fd, expected_mount, ids):
    info = os.fstat(fd)
    directory = stat.S_ISDIR(info.st_mode)
    # Hard-linked files may also have names outside the private webroot.
    if not directory and not (stat.S_ISREG(info.st_mode) and info.st_nlink == 1):
        return
    if mount_id(fd) != expected_mount:
        return

    path = f"/proc/self/fd/{fd}"
    if (info.st_uid, info.st_gid) != ids:
        os.chown(path, *ids)
        info = os.fstat(fd)
    mode = stat.S_IMODE(info.st_mode)
    required = 0o2775 if directory else 0o664
    repair_group_acl(path, (required >> 3) & 7)
    wanted = mode | required
    if wanted != stat.S_IMODE(os.fstat(fd).st_mode):
        os.chmod(path, wanted)

    if directory:
        with os.scandir(path) as children:
            for child in children:
                try:
                    with open_inode(child.name, fd) as entry:
                        repair_tree(entry, expected_mount, ids)
                except FileNotFoundError:
                    # FTP may remove an entry while the directory is being visited.
                    continue


def main():
    project = Path(sys.argv[2]).resolve(strict=True)
    if not stat.S_ISREG((project / "docker-compose.yml").lstat().st_mode):
        raise ValueError("Select an installed MeowHome project with a regular docker-compose.yml.")
    ids = configured_ids(project)
    with open_inode(project) as root, open_inode("htdocs", root) as webroot:
        mount = mount_id(root)
        if not stat.S_ISDIR(os.fstat(webroot).st_mode) or mount_id(webroot) != mount:
            raise ValueError("htdocs must be a real directory on the project mount.")
        repair_tree(webroot, mount, ids)
    print(f"Repaired private htdocs ownership and permissions for {ids[0]}:{ids[1]}.")


try:
    main()
except PermissionError as error:
    print(f"Permission repair failed: {error}", file=sys.stderr)
    sys.exit(3)
except (OSError, ValueError) as error:
    print(f"Permission repair failed: {error}", file=sys.stderr)
    sys.exit(2)
PY
}

status=0
repair || status=$?
if [[ "$status" == 3 && "$(id -u)" != 0 ]] && command -v sudo >/dev/null 2>&1; then
  repair sudo
else
  exit "$status"
fi

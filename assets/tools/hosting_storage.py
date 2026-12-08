"""Fixed, internal ext4 loop-file adapter for the hosting core.

This module is deliberately not an authorization, provisioning, or HTTP API.
It prepares bounded ext4 images and associates validated images with kernel
loop devices. Retained preparation is checked read-only before publication;
existing final images are never repaired, formatted or resized.
"""
from __future__ import annotations

try:
    import fcntl
except ImportError:  # Inspection tests can run on Windows; loop operations remain POSIX-only.
    fcntl = None
import os
import json
import pathlib
import re
import errno
import stat
import struct
import subprocess
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass

MIB = 1024 * 1024
MIN_SIZE = 64 * MIB
MAX_SIZE = 1 * 1024**4
MIN_INODES = 1024
MAX_INODES = 16777216
_BLOCK_SIZE = 4096
_INODE_SIZE = 256
LOOP_CTL_GET_FREE = 0x4C82
LOOP_GET_STATUS64 = 0x4C05
_ID = re.compile(r"[0-9a-f]{32}\Z")


class StorageError(Exception):
    """A storage operation was refused or could not be completed."""


class RecoveryRequiredError(StorageError):
    """A retained preparation needs explicit operator recovery."""


class StorageBusyError(StorageError):
    """A requested detach still has live references; retain the backing file."""


class InodeGeometryError(ValueError):
    """The requested file count and byte limit cannot form a new filesystem."""


@dataclass(frozen=True)
class StorageSpec:
    resource_id: str
    filesystem_uuid: str
    size_bytes: int
    inode_limit: int

    def __post_init__(self):
        if not isinstance(self.resource_id, str) or not _ID.fullmatch(self.resource_id):
            raise ValueError("Invalid resource id")
        try:
            parsed = uuid.UUID(self.filesystem_uuid)
        except (ValueError, TypeError, AttributeError):
            raise ValueError("Invalid filesystem UUID") from None
        if str(parsed) != self.filesystem_uuid:
            raise ValueError("Filesystem UUID must be canonical")
        if (isinstance(self.size_bytes, bool) or not isinstance(self.size_bytes, int)
                or self.size_bytes < MIN_SIZE or self.size_bytes > MAX_SIZE
                or self.size_bytes % MIN_SIZE):
            raise ValueError("Invalid filesystem size")
        if (isinstance(self.inode_limit, bool) or not isinstance(self.inode_limit, int)
                or not MIN_INODES <= self.inode_limit <= MAX_INODES):
            raise ValueError("Invalid inode limit")

    def format_options(self):
        """Check a new ext4 layout without writing an image. Existing images keep their geometry."""
        blocks = self.size_bytes // _BLOCK_SIZE
        bitmap_bits = _BLOCK_SIZE * 8
        group_blocks = bitmap_bits
        # A bitmap block describes at most this many inodes per group. Use
        # power-of-two groups so small, densely populated images also fit.
        while group_blocks > 256 and ((blocks + group_blocks - 1) // group_blocks) * bitmap_bits < self.inode_limit:
            group_blocks //= 2
        groups = (blocks + group_blocks - 1) // group_blocks
        # Each group has the same number of whole inode-table blocks.
        quantum = groups * (_BLOCK_SIZE // _INODE_SIZE)
        count = self.inode_limit // quantum * quantum
        if not count or count * _INODE_SIZE >= self.size_bytes:
            raise InodeGeometryError("Inode limit cannot be provisioned for this filesystem size")
        options = ["-b", str(_BLOCK_SIZE), "-I", str(_INODE_SIZE), "-g", str(group_blocks), "-N", str(count)]
        # mke2fs can reduce a filesystem's block count when its last group's
        # metadata would not fit. Confirm both dimensions before accepting an
        # immutable reservation, including on the installed helper's version.
        try:
            preview = subprocess.run(["mkfs.ext4", "-n", "-v", "-F", "-m", "0", *options,
                                      os.devnull, str(blocks)], env={**os.environ, "LC_ALL": "C"},
                                     stdin=subprocess.DEVNULL, capture_output=True, timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            raise ValueError("ext4 layout check unavailable; install e2fsprogs") from None
        if preview.returncode or f"{count} inodes, {blocks} blocks".encode() not in preview.stdout.splitlines():
            raise InodeGeometryError("Inode limit cannot be provisioned for this filesystem size")
        return options


class StorageAdapter:
    def __init__(self, root: pathlib.Path, *, runner=None, ioctl=None, device_root="/dev",
                 sysfs_root="/sys/block", node_factory=None, node_stat=None, timeout=10):
        self.root = pathlib.Path(root)
        self._runner = runner or self._run
        self._ioctl = ioctl or (fcntl.ioctl if fcntl else None)
        self.device_root = pathlib.Path(device_root)
        self.sysfs_root = pathlib.Path(sysfs_root)
        self._node_factory = node_factory or getattr(os, "mknod", None)
        self._node_stat = node_stat or pathlib.Path.lstat
        self.timeout = timeout
        self._root_fd = None

    @staticmethod
    def _run(args, **kwargs):
        return subprocess.run(args, check=True, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=kwargs.get("timeout", 10),
                              pass_fds=kwargs.get("pass_fds", ()))

    def _root_check(self):
        try:
            st = self.root.lstat()
        except OSError:
            raise StorageError("Storage root unavailable") from None
        if (not stat.S_ISDIR(st.st_mode) or stat.S_ISLNK(st.st_mode)
                or (os.name != "nt" and (st.st_mode & 0o077 or st.st_uid != os.geteuid()))):
            raise StorageError("Storage root must be a private directory")

    @contextmanager
    def _locked(self, *, create=True):
        self._root_check()
        root_fd = None
        if os.name != "nt":
            flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
            root_fd = os.open(self.root, flags)
            root_st = os.fstat(root_fd)
            if (not stat.S_ISDIR(root_st.st_mode) or root_st.st_uid != os.geteuid()
                    or root_st.st_mode & 0o077):
                os.close(root_fd)
                raise StorageError("Storage root changed or is not private")
        path = ".hosting-storage.lock"
        flags = os.O_CREAT | os.O_RDWR if create else os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0)
        try:
            if root_fd is None:
                fd = os.open(self.root / path, flags, 0o600)
            else:
                fd = os.open(path, flags, 0o600, dir_fd=root_fd)
        except OSError:
            if root_fd is not None:
                os.close(root_fd)
            raise StorageError("Storage lock unavailable") from None
        try:
            st = os.fstat(fd)
            if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1
                    or (os.name != "nt" and
                        (st.st_mode & 0o077 or st.st_uid != os.geteuid()))):
                raise StorageError("Unsafe storage lock")
            if fcntl:
                fcntl.flock(fd, fcntl.LOCK_EX)
            self._root_fd = root_fd
            yield
        finally:
            self._root_fd = None
            os.close(fd)
            if root_fd is not None:
                os.close(root_fd)

    def _image(self, spec):
        path = self.root / (spec.resource_id + ".ext4")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            if self._root_fd is None:
                fd = os.open(path, flags)
            else:
                fd = os.open(spec.resource_id + ".ext4", flags, dir_fd=self._root_fd)
            st = os.fstat(fd)
        except OSError:
            if 'fd' in locals():
                os.close(fd)
            raise StorageError("Backing image unavailable") from None
        if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size != spec.size_bytes
                or (os.name != "nt" and (st.st_uid != os.geteuid() or st.st_mode & 0o077))):
            os.close(fd)
            raise StorageError("Backing image has unsafe type, size, owner or permissions")
        return path, fd, st

    def _geometry(self, fd, spec, file_size):
        if hasattr(os, "pread"):
            sb = os.pread(fd, 1024, 1024)
        else:
            os.lseek(fd, 1024, os.SEEK_SET)
            sb = os.read(fd, 1024)
        if len(sb) != 1024 or struct.unpack_from("<H", sb, 56)[0] != 0xEF53:
            raise StorageError("Backing image is not a valid ext4 filesystem")
        inodes = struct.unpack_from("<I", sb, 0)[0]
        blocks = struct.unpack_from("<I", sb, 4)[0]
        log_block = struct.unpack_from("<I", sb, 24)[0]
        incompat = struct.unpack_from("<I", sb, 96)[0]
        if incompat & 0x80:
            blocks |= struct.unpack_from("<I", sb, 0x150)[0] << 32
        blocksize = 1024 << log_block if log_block <= 6 else 0
        fs_uuid = str(uuid.UUID(bytes=sb[104:120]))
        if (fs_uuid != spec.filesystem_uuid or not 1 <= inodes <= spec.inode_limit or not blocksize
                or blocks * blocksize != file_size):
            raise StorageError("Filesystem identity or geometry mismatch")
        return inodes

    def prepare(self, spec: StorageSpec):
        """Reserve and atomically publish one private ext4 image, or reuse it.

        Retained staging files are evidence of interrupted work. Only complete,
        matching files can be resumed; this operation never repairs or reformats
        an existing file.
        """
        if os.name == "nt" or not hasattr(os, "posix_fallocate"):
            raise StorageError("Image preparation requires POSIX allocation")
        final = spec.resource_id + ".ext4"
        stage = "." + spec.resource_id + ".preparing"
        with self._locked():
            root_fd = self._root_fd
            fd = None
            created = False
            published = False

            def entry(name):
                try:
                    return os.stat(name, dir_fd=root_fd, follow_symlinks=False)
                except FileNotFoundError:
                    return None

            def same(left, right):
                return (left.st_dev, left.st_ino) == (right.st_dev, right.st_ino)

            def validate(st, links):
                if (not stat.S_ISREG(st.st_mode) or st.st_nlink != links
                        or st.st_size != spec.size_bytes or st.st_uid != os.geteuid()
                        or st.st_mode & 0o077):
                    raise StorageError("Unsafe prepared image")
                self._geometry(fd, spec, st.st_size)

            def unlink_held_stage():
                current = entry(stage)
                if current is None or not same(current, os.fstat(fd)):
                    raise RecoveryRequiredError("Preparation path changed; recovery required")
                os.unlink(stage, dir_fd=root_fd)
                os.fsync(root_fd)

            try:
                final_st, stage_st = entry(final), entry(stage)
                if final_st is not None:
                    if stage_st is not None and not same(final_st, stage_st):
                        raise RecoveryRequiredError("Ambiguous preparation; recovery required")
                    fd = os.open(final, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=root_fd)
                    held = os.fstat(fd)
                    if not same(final_st, held):
                        raise StorageError("Backing image changed")
                    validate(held, 2 if stage_st is not None else 1)
                    if stage_st is not None:
                        unlink_held_stage()
                    return self.root / final
                if stage_st is None:
                    options = spec.format_options()
                    fd = os.open(stage, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW,
                                 0o600, dir_fd=root_fd)
                    created = True
                    os.posix_fallocate(fd, 0, spec.size_bytes)
                    # Fixed upper bound, including fully allocated 1 TiB images.
                    self._runner(["mkfs.ext4", "-q", "-F", "-m", "0", *options, "-U", spec.filesystem_uuid,
                                  "-E", "nodiscard", f"/proc/self/fd/{fd}"],
                                 timeout=1800, pass_fds=(fd,))
                    # mkfs must not leave sparse extents behind.
                    os.posix_fallocate(fd, 0, spec.size_bytes)
                else:
                    fd = os.open(stage, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=root_fd)
                    if not same(stage_st, os.fstat(fd)):
                        raise RecoveryRequiredError("Preparation changed; recovery required")
                try:
                    validate(os.fstat(fd), 1)
                except StorageError:
                    if not created:
                        raise RecoveryRequiredError("Incomplete preparation; recovery required") from None
                    raise
                if not created:
                    # A valid superblock alone does not prove mkfs completed.
                    # Read-only fsck must finish cleanly before crash recovery.
                    try:
                        result = self._runner(["e2fsck", "-f", "-n", f"/proc/self/fd/{fd}"],
                                              timeout=1800, pass_fds=(fd,))
                        if result.returncode != 0:
                            raise StorageError("Incomplete preparation")
                    except Exception:
                        raise RecoveryRequiredError("Preparation check failed; recovery required") from None
                if os.fstat(fd).st_blocks * 512 < spec.size_bytes:
                    raise RecoveryRequiredError("Preparation reservation incomplete; recovery required")
                os.fsync(fd)
                current = entry(stage)
                if current is None or not same(current, os.fstat(fd)):
                    raise RecoveryRequiredError("Preparation path changed; recovery required")
                # link is atomic and refuses any existing destination.
                os.link(stage, final, src_dir_fd=root_fd, dst_dir_fd=root_fd,
                        follow_symlinks=False)
                published = True
                os.fsync(root_fd)
                unlink_held_stage()
                return self.root / final
            except Exception as exc:
                if created and not published and fd is not None:
                    # A failing link implementation may already have published.
                    current_final = entry(final)
                    if current_final is None or not same(current_final, os.fstat(fd)):
                        unlink_held_stage()
                if isinstance(exc, StorageError):
                    raise
                raise StorageError("Image preparation failed") from None
            finally:
                if fd is not None:
                    os.close(fd)

    @contextmanager
    def _layout_root(self, spec, mount_root):
        """Hold the image lock and prove this is its restricted ext4 root."""
        with self._locked():
            _, image_fd, image_st = self._image(spec)
            root_fd = None
            try:
                self._geometry(image_fd, spec, image_st.st_size)
                matches = self._matches(image_st)
                if len(matches) != 1 or self._status(matches[0]) != (
                        image_st.st_dev, image_st.st_ino, 0, 0, 0):
                    raise StorageError("Layout requires one verified loop association")
                device_st = os.stat(matches[0], follow_symlinks=False)
                if not stat.S_ISBLK(device_st.st_mode):
                    raise StorageError("Layout device is not a block device")
                # Open every component without following symlinks, including parents.
                absolute = pathlib.Path(os.path.abspath(mount_root))
                root_fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
                for part in absolute.parts[1:]:
                    next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                                      dir_fd=root_fd)
                    os.close(root_fd)
                    root_fd = next_fd
                held = os.fstat(root_fd)
                if held.st_dev != device_st.st_rdev or held.st_ino != 2 or held.st_uid != 0:
                    raise StorageError("Layout target is not the verified filesystem root")
                def unescape(value):
                    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), value)
                mounts = []
                for line in pathlib.Path("/proc/self/mountinfo").read_text().splitlines():
                    fields, fs = line.split(" - ", 1)
                    fields, fs = fields.split(), fs.split()
                    if unescape(fields[4]) == str(absolute):
                        mounts.append((fields, fs))
                if len(mounts) != 1:
                    raise StorageError("Layout requires an exact mountpoint")
                fields, fs = mounts[0]
                if (fields[2] != f"{os.major(held.st_dev)}:{os.minor(held.st_dev)}"
                        or unescape(fields[3]) != "/" or fs[0] != "ext4"
                        or not {"rw", "nosuid", "nodev", "noexec"} <= set(fields[5].split(","))
                        or "ro" in fields[5].split(",") or "ro" in fs[2].split(",")):
                    raise StorageError("Layout mount restrictions are not satisfied")
                yield root_fd
            finally:
                if root_fd is not None:
                    os.close(root_fd)
                os.close(image_fd)

    def validate_layout(self, spec: StorageSpec, uid: int, gid: int,
                        mount_root: pathlib.Path, *, profile_id='isolated-v1'):
        """Validate an already-ready layout without publishing or repairing it."""
        return self.initialize_layout(spec, uid, gid, mount_root, require_ready=True,
                                      profile_id=profile_id)

    def initialize_sites(self, spec: StorageSpec, uid: int, gid: int,
                         mount_root: pathlib.Path, site_ids, *, _verify_only=False):
        """Prepare fixed site entries beneath the protected isolated-v2 web root."""
        if site_ids is None:
            raise StorageError("Invalid site identities")
        return self.initialize_layout(spec, uid, gid, mount_root, require_ready=True,
                                      profile_id='isolated-v2', _site_ids=site_ids,
                                      _verify_sites=_verify_only)

    def validate_sites(self, spec: StorageSpec, uid: int, gid: int,
                       mount_root: pathlib.Path, site_ids):
        """Validate existing site entries without creating or repairing them."""
        return self.initialize_sites(spec, uid, gid, mount_root, site_ids, _verify_only=True)

    def initialize_layout(self, spec: StorageSpec, uid: int, gid: int,
                          mount_root: pathlib.Path, *, require_ready=False,
                          profile_id='isolated-v1', _site_ids=None, _verify_sites=False):
        """Initialize a fixed profile after caller identity reservation/preflight.

        Creates no OS accounts. A durable identity marker precedes directories;
        the ready marker makes subsequent calls validation-only.
        """
        if (os.name == "nt" or os.geteuid() != 0):
            raise StorageError("Layout initialization requires root on POSIX")
        if profile_id not in ('isolated-v1', 'isolated-v2'):
            raise StorageError("Invalid layout profile")
        if _site_ids is not None and (profile_id != 'isolated-v2' or not require_ready
                or type(_site_ids) is not list or not 1 <= len(_site_ids) <= 1000
                or any(not isinstance(site, str) or not _ID.fullmatch(site) for site in _site_ids)
                or len(set(_site_ids)) != len(_site_ids)):
            raise StorageError("Invalid site identities or profile")
        if (type(uid) is not int or type(gid) is not int or uid <= 0 or uid != gid
                or uid >= 2**32 - 1):
            raise StorageError("Layout requires a positive paired runtime identity")
        metadata = {"resource_id": spec.resource_id, "filesystem_uuid": spec.filesystem_uuid,
                    "uid": uid, "gid": gid, "profile": profile_id}
        payload = (json.dumps(metadata, sort_keys=True, separators=(",", ":")) + "\n").encode()
        marker, ready = ".meowhome-layout.json", ".meowhome-ready"
        staging = ".meowhome-layout.staging"
        layout = (("web", uid, gid, 0o2770), ("db", uid, gid, 0o2770),
                  ("run", 0, 0, 0o755), ("run/fpm", uid, gid, 0o2770),
                  ("run/sql", uid, gid, 0o2770), ("logs", 0, 0, 0o755),
                  ("logs/web", uid, gid, 0o2770), ("logs/php", uid, gid, 0o2770),
                  ("logs/db", uid, gid, 0o2770), ("logs/ftp", 0, 0, 0o750),
                  ("ftp-etc", 0, 0, 0o700))
        if profile_id == 'isolated-v2':
            layout = (("web", 0, 0, 0o755),) + layout[1:]
        try:
            with self._layout_root(spec, mount_root) as root_fd:
                root_st = os.fstat(root_fd)
                if (root_st.st_uid != 0 or root_st.st_gid != 0 or root_st.st_mode & 0o022):
                    raise StorageError("Layout root must be protected and belong to root")
                entries = set(os.listdir(root_fd))
                if require_ready and (not {marker, ready} <= entries or staging in entries):
                    raise RecoveryRequiredError("Existing ready layout required; recovery required")
                allowed = {"lost+found", marker, ready, staging, "web", "db", "run", "logs", "ftp-etc"}
                if entries - allowed or (marker not in entries and entries - {"lost+found", staging}):
                    raise RecoveryRequiredError("Unrecognized layout contents; recovery required")
                if "lost+found" in entries:
                    lost = os.stat("lost+found", dir_fd=root_fd, follow_symlinks=False)
                    if (not stat.S_ISDIR(lost.st_mode) or lost.st_uid != 0
                            or lost.st_dev != os.fstat(root_fd).st_dev):
                        raise RecoveryRequiredError("Unsafe lost+found entry")
                def read_marker(name, mode, expected, links=1):
                    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                                 dir_fd=root_fd)
                    try:
                        st = os.fstat(fd)
                        if (not stat.S_ISREG(st.st_mode) or st.st_nlink != links
                                or (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) != (0, 0, mode)
                                or st.st_size != len(expected) or os.read(fd, len(expected) + 1) != expected):
                            raise RecoveryRequiredError("Layout marker mismatch; recovery required")
                    finally:
                        os.close(fd)
                def create_marker(name, mode, contents):
                    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                 mode, dir_fd=root_fd)
                    try:
                        os.fchown(fd, 0, 0)
                        os.fchmod(fd, mode)
                        offset = 0
                        while offset < len(contents):
                            written = os.write(fd, contents[offset:])
                            if not written:
                                raise StorageError("Layout marker write failed")
                            offset += written
                        os.fsync(fd)
                    finally:
                        os.close(fd)
                    os.fsync(root_fd)
                if ready in entries and staging in entries:
                    raise RecoveryRequiredError("Ready layout has retained publication; recovery required")
                if staging in entries:
                    if marker in entries:
                        staged = os.stat(staging, dir_fd=root_fd, follow_symlinks=False)
                        published = os.stat(marker, dir_fd=root_fd, follow_symlinks=False)
                        if (staged.st_dev, staged.st_ino) != (published.st_dev, published.st_ino):
                            raise RecoveryRequiredError("Ambiguous layout publication")
                        read_marker(staging, 0o600, payload, links=2)
                    else:
                        read_marker(staging, 0o600, payload)
                if marker not in entries:
                    if staging not in entries:
                        create_marker(staging, 0o600, payload)
                    os.link(staging, marker, src_dir_fd=root_fd, dst_dir_fd=root_fd,
                            follow_symlinks=False)
                    os.fsync(root_fd)
                if staging in set(os.listdir(root_fd)):
                    os.unlink(staging, dir_fd=root_fd)
                    os.fsync(root_fd)
                read_marker(marker, 0o600, payload)
                finished = ready in entries
                if finished:
                    read_marker(ready, 0o400, b"")
                held = {"": root_fd}
                try:
                    for path, owner, group, mode in layout:
                        parent, _, name = path.rpartition("/")
                        parent_fd = held[parent]
                        try:
                            fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                                         dir_fd=parent_fd)
                        except FileNotFoundError:
                            if finished:
                                raise RecoveryRequiredError("Ready layout directory missing") from None
                            os.mkdir(name, 0o700, dir_fd=parent_fd)
                            os.fsync(parent_fd)
                            fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                                         dir_fd=parent_fd)
                        held[path] = fd
                        st = os.fstat(fd)
                        if st.st_dev != os.fstat(root_fd).st_dev:
                            raise RecoveryRequiredError("Layout directory crosses filesystem")
                        if (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) != (owner, group, mode):
                            if (finished or (st.st_uid, st.st_gid) not in ((0, 0), (uid, gid))
                                    or os.listdir(fd)):
                                raise RecoveryRequiredError("Layout directory drift; recovery required")
                            os.fchown(fd, owner, group)
                            os.fchmod(fd, mode)
                            os.fsync(fd)
                        final = os.fstat(fd)
                        if (final.st_uid, final.st_gid, stat.S_IMODE(final.st_mode)) != (owner, group, mode):
                            raise RecoveryRequiredError("Layout directory validation failed")
                    if not finished:
                        create_marker(ready, 0o400, b"")
                    if _site_ids is not None:
                        web_fd = held['web']
                        for site in _site_ids:
                            try:
                                fd = os.open(site, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                                             dir_fd=web_fd)
                            except FileNotFoundError:
                                if _verify_sites:
                                    raise RecoveryRequiredError("Ready site directory missing") from None
                                os.mkdir(site, 0o700, dir_fd=web_fd)
                                os.fsync(web_fd)
                                fd = os.open(site, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                                             dir_fd=web_fd)
                            try:
                                st = os.fstat(fd)
                                if st.st_dev != root_st.st_dev:
                                    raise RecoveryRequiredError("Site crosses filesystem")
                                expected = (0, gid, 0o2770)
                                if (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) != expected:
                                    if (_verify_sites or st.st_uid != 0 or st.st_gid not in (0, gid)
                                            or stat.S_IMODE(st.st_mode) != 0o700 or os.listdir(fd)):
                                        raise RecoveryRequiredError("Site directory drift; recovery required")
                                    os.fchown(fd, 0, gid)
                                    os.fchmod(fd, 0o2770)
                                    os.fsync(fd)
                                final = os.fstat(fd)
                                if (final.st_uid, final.st_gid, stat.S_IMODE(final.st_mode)) != expected:
                                    raise RecoveryRequiredError("Site directory validation failed")
                            finally:
                                os.close(fd)
                    result = {"ready": True, "resource_id": spec.resource_id,
                            "uid": uid, "gid": gid, "profile_id": profile_id}
                    if _site_ids is not None:
                        result['site_ids'] = sorted(_site_ids)
                    return result
                finally:
                    for path, fd in held.items():
                        if path:
                            os.close(fd)
        except StorageError:
            raise
        except (OSError, ValueError, IndexError):
            raise StorageError("Layout initialization refused or interrupted") from None

    def inspect(self, spec: StorageSpec, *, create_lock=True, include_file_identity=False):
        """Read and validate the image geometry; optionally require an existing lock."""
        with self._locked(create=create_lock):
            _, fd, st = self._image(spec)
            try:
                result = {"resource_id": spec.resource_id, "filesystem_uuid": spec.filesystem_uuid,
                          "size_bytes": st.st_size, "inode_count": self._geometry(fd, spec, st.st_size)}
                if include_file_identity:
                    result["file_identity"] = {"device": st.st_dev, "inode": st.st_ino}
                return result
            finally:
                os.close(fd)

    def _loop_node(self, name):
        entry = self.sysfs_root / name
        try:
            major, minor = (int(part) for part in (entry / "dev").read_text().strip().split(":"))
        except (OSError, ValueError):
            raise StorageError("Loop device metadata unavailable") from None
        if major != 7 or minor < 0:
            raise StorageError("Unexpected loop device number")
        device = self.device_root / name
        try:
            st = self._node_stat(device)
        except FileNotFoundError:
            try:
                if self._node_factory is None:
                    raise OSError("mknod unavailable")
                self._node_factory(device, stat.S_IFBLK | 0o600, os.makedev(major, minor))
                st = self._node_stat(device)
            except OSError:
                raise StorageError("Loop device node unavailable") from None
        except OSError:
            raise StorageError("Loop device node unavailable") from None
        if (not stat.S_ISBLK(st.st_mode) or st.st_rdev != os.makedev(major, minor)
                or (os.name != "nt" and
                    (st.st_uid != os.geteuid() or st.st_mode & 0o077))):
            raise StorageError("Unexpected loop device node")
        return str(device)

    def _loops(self):
        found = []
        for entry in self.sysfs_root.glob("loop[0-9]*"):
            name = entry.name
            if name[4:].isdigit():
                found.append(self._loop_node(name))
        return found

    def _status(self, device):
        if self._ioctl is None:
            raise StorageError("Loop devices require POSIX")
        try:
            fd = os.open(device, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        except OSError as exc:
            if exc.errno == errno.ENXIO:
                return None
            raise StorageError("Loop device status unavailable") from None
        try:
            data = self._ioctl(fd, LOOP_GET_STATUS64, bytes(232))
            if not data:
                raise StorageError("Loop device status unavailable")
            try:
                backing_dev, backing_ino, _backing_rdev, offset, size_limit = struct.unpack_from("=QQQQQ", data, 0)
                if len(data) < 56:
                    raise struct.error("short loop info")
                flags = struct.unpack_from("=I", data, 52)[0]
            except struct.error:
                raise StorageError("Loop device status unavailable") from None
            return backing_dev, backing_ino, offset, size_limit, flags
        except OSError as exc:
            if exc.errno == errno.ENXIO:
                return None
            raise StorageError("Loop device status unavailable") from None
        finally:
            os.close(fd)

    def _matches(self, st):
        return [d for d in self._loops()
                if (status := self._status(d)) is not None and status[:2] == (st.st_dev, st.st_ino)]

    def verify_attachment(self, spec: StorageSpec, *, file_identity: dict) -> str:
        """Verify the existing image and its unique, whole-disk loop association."""
        with self._locked(create=False):
            _, fd, st = self._image(spec)
            try:
                if file_identity != {"device": st.st_dev, "inode": st.st_ino}:
                    raise StorageError("Backing image file identity differs")
                self._geometry(fd, spec, st.st_size)
                matches = self._matches(st)
                if not matches:
                    raise StorageError("Existing loop association required")
                if len(matches) != 1:
                    raise StorageError("Ambiguous loop association")
                device = matches[0]
                if self._status(device) != (st.st_dev, st.st_ino, 0, 0, 0):
                    raise StorageError("Loop association changed or has unsafe geometry")
                return device
            finally:
                os.close(fd)

    def _device_for_free(self):
        if self._ioctl is None:
            raise StorageError("Loop devices require POSIX")
        try:
            ctl = os.open(self.device_root / "loop-control", os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        except OSError:
            raise StorageError("Loop control unavailable") from None
        try:
            number = self._ioctl(ctl, LOOP_CTL_GET_FREE)
        finally:
            os.close(ctl)
        if isinstance(number, bytes):
            number = struct.unpack("i", number[:4])[0]
        if isinstance(number, bytes) or isinstance(number, bool) or not isinstance(number, int) or number < 0:
            raise StorageError("Loop device allocation failed")
        return self._loop_node("loop" + str(number))

    def attach(self, spec: StorageSpec):
        with self._locked():
            path, fd, st = self._image(spec)
            try:
                self._geometry(fd, spec, st.st_size)
                matches = self._matches(st)
                if len(matches) > 1:
                    raise StorageError("Ambiguous loop association")
                if matches:
                    status = self._status(matches[0])
                    if status != (st.st_dev, st.st_ino, 0, 0, 0):
                        raise StorageError("Loop association changed")
                    return matches[0]
                device = self._device_for_free()
                if self._status(device) is not None:
                    raise StorageError("Allocated loop device is unexpectedly occupied")
                try:
                    self._runner(["losetup", device, f"/proc/self/fd/{fd}"], timeout=self.timeout,
                                 pass_fds=(fd,))
                except Exception:
                    raise StorageError("Loop association failed") from None
                if self._status(device) != (st.st_dev, st.st_ino, 0, 0, 0):
                    raise StorageError("Loop association could not be verified")
                return device
            finally:
                os.close(fd)

    def detach(self, spec: StorageSpec):
        with self._locked():
            _, fd, st = self._image(spec)
            try:
                self._geometry(fd, spec, st.st_size)
                matches = self._matches(st)
                if not matches:
                    return
                if len(matches) > 1:
                    raise StorageError("Ambiguous loop association")
                device = matches[0]
                try:
                    current = self._status(device)
                    if current == (st.st_dev, st.st_ino, 0, 0, 4):  # LO_FLAGS_AUTOCLEAR
                        raise StorageBusyError("Loop detach remains pending; association is still present")
                    if current != (st.st_dev, st.st_ino, 0, 0, 0):
                        raise StorageError("Loop association changed or has unsafe geometry")
                    self._runner(["losetup", "-d", device], timeout=self.timeout)
                except StorageError:
                    raise
                except Exception:
                    # The command may have changed the kernel before failing or
                    # timing out. Classify the observed state, not its stderr.
                    current = self._status(device)
                    if current is None:
                        return
                    if current == (st.st_dev, st.st_ino, 0, 0, 4):
                        raise StorageBusyError("Loop detach remains pending; association is still present") from None
                    raise StorageError("Loop detach failed") from None
                deadline = time.monotonic() + self.timeout
                while self._status(device) is not None and time.monotonic() < deadline:
                    time.sleep(0.05)
                if self._status(device) is not None:
                    raise StorageBusyError("Loop detach remains pending; association is still present")
            finally:
                os.close(fd)

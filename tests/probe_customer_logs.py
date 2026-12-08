"""Bounded Docker and application-file log checks for the B0 platform probe.

The local driver log files belong to the Docker daemon. On Docker Desktop that
daemon runs inside its VM, separately from any native Docker engine in WSL, so
this probe checks the configured driver and retained ``docker logs`` behavior
without mounting or inspecting a Docker host data directory.
"""

import errno
import json

try:
    from tests.probe_customer_platform import LABEL, PYTHON_IMAGE
except ModuleNotFoundError:
    # `python tests/probe_customer_platform.py` puts `tests/`, not necessarily
    # the repository root, first on sys.path.
    from probe_customer_platform import LABEL, PYTHON_IMAGE


LOG_SIZE = "1m"
LOG_FILES = "2"
STDOUT_WORKLOAD_BYTES = (9 * 1024 * 1024
                        + len(b"EARLIEST_SENTINEL\n")
                        + len(b"NEWEST_SENTINEL\n"))


def _register(probe, suffix):
    name = probe.name + "-" + suffix
    # Keep the common probe label so normal cleanup can identify the resource,
    # including when a docker run fails before it returns a container ID.
    probe.containers.append(name)
    return name


def _run_args(probe, name, *, mount=None, auto_remove=False):
    args = ["run"]
    if auto_remove:
        args.append("--rm")
    args += ["--pull", "never", "--name", name,
             "--label", LABEL + "=" + probe.name,
             "--network", "none", "--user", "23001:23001", "--read-only",
             "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
             "--memory", "96m", "--memory-swap", "96m", "--pids-limit", "16",
             "--cpus", ".25", "--log-driver", "local",
             "--log-opt", "max-size=" + LOG_SIZE,
             "--log-opt", "max-file=" + LOG_FILES,
             "--log-opt", "compress=false"]
    if mount is not None:
        args += ["--mount", f"type=bind,source={mount},target=/logs"]
    return args


def run_log_checks(probe):
    """Run bounded stdout-rotation and finite app-file-log recovery checks.

    This function intentionally leaves all lifecycle management to ``probe``:
    storage mounts are registered by ``probe.storage`` and every container is
    added to ``probe.containers`` before Docker is called.
    """
    # Docker documents local-driver files as daemon-owned. Docker Desktop's
    # daemon data resides in its VM; /var/lib/docker in this WSL distribution
    # could be a different native engine and is not a safe measurement path.
    probe.results.setdefault("missing_capabilities", []).append({
        "name": "docker_local_log_on_disk_bytes",
        "reason": "Docker Desktop local-driver files are daemon-owned inside the Desktop VM; "
                  "the probe has no narrow read-only byte-usage API and will not access "
                  "native WSL /var/lib/docker or mount Docker host storage.",
    })

    # Exercise substantially more than the configured 2 MiB retention limit,
    # with a fixed 9 MiB workload and synthetic, credential-free lines.
    rotation_name = _register(probe, "logs-rotation")
    rotation_code = r"""
import os
block_size = 16 * 1024
for line in (b'EARLIEST_SENTINEL\n',):
    os.write(1, line)
for i in range(576):
    prefix = ('synthetic-%04d:' % i).encode()
    line = prefix + b'x' * (block_size - len(prefix) - 1) + b'\n'
    view = memoryview(line)
    while view:
        view = view[os.write(1, view):]
os.write(1, b'NEWEST_SENTINEL\n')
"""
    # 576 * 16 KiB is 9 MiB; the extra sentinel lines remain far below 12 MiB.
    probe.docker(*_run_args(probe, rotation_name), "--entrypoint", "python", PYTHON_IMAGE,
                 "-c", rotation_code)
    inspected = json.loads(probe.docker("inspect", rotation_name))[0]
    log_config = inspected.get("HostConfig", {}).get("LogConfig", {})
    options = log_config.get("Config", {})
    logs = probe.docker("logs", rotation_name)
    retained = logs.encode("utf-8", errors="replace")
    probe.record(
        "local_stdout_log_rotation",
        log_config.get("Type") == "local"
        and options.get("max-size") == LOG_SIZE
        and options.get("max-file") == LOG_FILES
        and options.get("compress", "false").lower() == "false"
        and "EARLIEST_SENTINEL" not in logs
        and "NEWEST_SENTINEL" in logs
        and len(retained) < 3 * 1024 * 1024,
        driver=log_config.get("Type"), options=options,
        workload_bytes=STDOUT_WORKLOAD_BYTES,
        retained_bytes=len(retained),
        earliest_sentinel_retained="EARLIEST_SENTINEL" in logs,
        newest_sentinel_retained="NEWEST_SENTINEL" in logs,
        retained_stream_limit_bytes=3 * 1024 * 1024,
        note="Behavioral retention check through Docker API; not an on-disk byte measurement.",
    )

    # The app's own file log is written only into a finite 16 MiB test mount.
    # Rootfs stays read-only, container is non-root/networkless, and the mount
    # is the one explicitly registered by Probe.storage.
    log_mount = probe.storage("logs", 23001, size_mib=16)
    app_name = _register(probe, "app-log-fill")
    app_code = r"""
import errno, json, os
path = '/logs/application.log'
fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o664)
written = 0
failure = None
block = b'a' * (1024 * 1024)
try:
    while written < 32 * 1024 * 1024:
        view = memoryview(block)
        while view:
            count = os.write(fd, view)
            written += count
            view = view[count:]
except OSError as exc:
    failure = exc.errno
finally:
    os.close(fd)
stats = os.statvfs('/logs')
free_after_fill = stats.f_bavail * stats.f_frsize
os.truncate(path, 0)
fd = os.open(path, os.O_WRONLY | os.O_APPEND)
marker = b'APP_LOG_RECOVERED\n'
os.write(fd, marker)
os.fsync(fd)
os.close(fd)
with open(path, 'rb') as stream:
    recovered = stream.read() == marker
free_after_recovery = os.statvfs('/logs').f_bavail * os.statvfs('/logs').f_frsize
print(json.dumps({'written_bytes': written, 'write_errno': failure,
                  'free_bytes_after_fill': free_after_fill,
                  'free_bytes_after_recovery': free_after_recovery,
                  'recovery_marker': recovered}))
"""
    output = probe.docker(
        *_run_args(probe, app_name, mount=log_mount, auto_remove=True),
        "--entrypoint", "python", PYTHON_IMAGE, "-c", app_code)
    evidence = json.loads(output)
    probe.record(
        "application_file_log_full_and_recovery",
        evidence["write_errno"] == errno.ENOSPC
        and evidence["written_bytes"] < 32 * 1024 * 1024
        and evidence["free_bytes_after_fill"] < 1024 * 1024
        and evidence["recovery_marker"]
        and evidence["free_bytes_after_recovery"] > evidence["free_bytes_after_fill"],
        mount_size_mib=16, uid=23001, **evidence,
    )

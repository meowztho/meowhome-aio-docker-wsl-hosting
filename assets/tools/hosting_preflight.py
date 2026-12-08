"""Internal collision observations, not allocation or runtime activation."""
from __future__ import annotations

import json
import csv
import io
import os
from pathlib import Path, PurePosixPath
import re
import subprocess

if __package__:
    from .runtime_engine import assert_engine, engine_policy
else:
    from runtime_engine import assert_engine, engine_policy

_MAX_ID = 2**31 - 1
_MAX_OUTPUT = 1024 * 1024


def verify_runtime_bind_files(project, container_id, image, host_configuration, bindings, runner=None):
    """Prove file identity through actual mounts, including Docker Desktop aliases.

    The helper inherits mounts read-only and compares metadata only. Neither a
    Desktop path prefix nor matching file contents is proof of ownership.
    """
    allowed = {"httpd.conf", "fpm.conf", "secrets/db-root", "secrets/db-app",
               "ftp-hosts", "ftp-hostname", "ftp-resolv.conf", "ftp-vsftpd.pem"}
    if (not isinstance(container_id, str) or not re.fullmatch(r"[0-9a-f]{64}", container_id)
            or not isinstance(image, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", image)
            or not isinstance(host_configuration, str) or not host_configuration.startswith("/")
            or str(PurePosixPath(host_configuration)) != host_configuration
            or PurePosixPath(host_configuration).parent.name != ".hosting-runtime"
            or not re.fullmatch(r"[0-9a-f]{32}", PurePosixPath(host_configuration).name)
            or ".." in PurePosixPath(host_configuration).parts
            or any(ch in host_configuration for ch in "\x00\r\n")
            or not isinstance(bindings, dict) or not bindings or len(bindings) > len(allowed)
            or any(not isinstance(target, str) or not target.startswith("/")
                   or str(PurePosixPath(target)) != target or ".." in PurePosixPath(target).parts
                   or any(ch in target for ch in "\x00\r\n") or not isinstance(relative, str)
                   or relative not in allowed for target, relative in bindings.items())):
        raise ValueError("Invalid runtime bind identity request")
    mount = io.StringIO()
    csv.writer(mount, lineterminator="").writerow([
        "type=bind", "source=" + host_configuration, "target=/meowhome-expected", "readonly"])
    script = '''import json,os,stat,sys
matched=True
for target,relative in json.load(sys.stdin).items():
 try:
  actual=os.stat(target,follow_symlinks=False)
  expected=os.stat('/meowhome-expected/'+relative,follow_symlinks=False)
  matched &= (stat.S_ISREG(actual.st_mode) and stat.S_ISREG(expected.st_mode)
              and actual.st_nlink==expected.st_nlink==1
              and (actual.st_dev,actual.st_ino)==(expected.st_dev,expected.st_ino))
 except OSError:matched=False
print(json.dumps({'matched':bool(matched)}))
'''
    command = ["docker", "run", "--rm", "-i", "--pull", "never",
        "--name", "meowhome-bind-check-" + container_id, "--network", "none", "--read-only",
        "--cap-drop", "ALL", "--user", "0:0", "--security-opt", "no-new-privileges",
        "--memory", "64m", "--memory-swap", "64m", "--cpus", "0.25", "--pids-limit", "16",
        "--volumes-from", container_id + ":ro", "--mount", mount.getvalue(),
        "--entrypoint", "python3", image, "-I", "-S", "-B", "-c", script]
    run = runner or subprocess.run
    assert_engine(project, required=True, runner=run)
    try:
        result = run(command, cwd=project, text=True, input=json.dumps(bindings),
                     capture_output=True, timeout=60, check=False)
        response = json.loads(result.stdout)
        if (result.returncode or not isinstance(response, dict) or set(response) != {"matched"}
                or response["matched"] is not True):
            raise ValueError("Runtime bind file identities differ")
    except (OSError, subprocess.SubprocessError, TypeError, json.JSONDecodeError):
        raise ValueError("Runtime bind file identities could not be verified") from None


def runtime_alias_references(project, sources, image, host_configuration, host_image, runner=None) -> bool:
    """Classify opaque Desktop bind sources by metadata at fixed helper targets."""
    def canonical(path):
        return (isinstance(path, str) and 1 <= len(path) <= 4096 and path.startswith("/")
                and not path.startswith("//") and str(PurePosixPath(path)) == path
                and ".." not in PurePosixPath(path).parts
                and not any(ord(char) < 32 or 127 <= ord(char) <= 159 for char in path))

    if (not isinstance(sources, (list, tuple, set, frozenset)) or not 1 <= len(sources) <= 128
            or any(not canonical(source) for source in sources)
            or not isinstance(image, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", image)
            or not canonical(host_configuration)
            or not canonical(host_image)
            or PurePosixPath(host_configuration).parent.name != ".hosting-runtime"
            or PurePosixPath(host_configuration).parent.parent == PurePosixPath("/")
            or not re.fullmatch(r"[0-9a-f]{32}", PurePosixPath(host_configuration).name)
            or PurePosixPath(host_image).parent.name != ".hosting-storage"
            or PurePosixPath(host_image).parent.parent != PurePosixPath(host_configuration).parent.parent
            or not re.fullmatch(r"[0-9a-f]{32}\.ext4", PurePosixPath(host_image).name)):
        raise ValueError("Invalid runtime alias identity request")
    host_project = str(PurePosixPath(host_configuration).parent.parent)
    sources = sorted(set(sources))
    script = '''import json,os,stat,sys

configuration,image,count=json.load(sys.stdin)
directory_flags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW
expected=set()
entries=0

def identity(info):
    kind=stat.S_IFMT(info.st_mode)
    if kind not in (stat.S_IFDIR,stat.S_IFREG):
        raise ValueError()
    return info.st_dev,info.st_ino,kind

def collect(directory,depth):
    global entries
    with os.scandir(directory) as children:
        for child in children:
            entries+=1
            if entries>64 or depth>=2:
                raise ValueError()
            observed=identity(child.stat(follow_symlinks=False))
            expected.add(observed)
            if observed[2]==stat.S_IFDIR:
                nested=os.open(child.name,directory_flags,dir_fd=directory)
                try:
                    if identity(os.fstat(nested))!=observed:
                        raise ValueError()
                    collect(nested,depth+1)
                finally:
                    os.close(nested)

def collect_expected(path,file_leaf=False):
    project_identity=identity(os.stat('/meowhome-project',follow_symlinks=False))
    parts=path.split('/')[1:]
    project_index=len(parts)-3
    directory=os.open('/meowhome-host',directory_flags)
    try:
        expected.add(identity(os.fstat(directory)))
        for index,part in enumerate(parts):
            try:
                if file_leaf and index==len(parts)-1:
                    observed=identity(os.stat(part,dir_fd=directory,follow_symlinks=False))
                    if observed[2]!=stat.S_IFREG:
                        raise ValueError()
                    expected.add(observed)
                    return
                nested=os.open(part,directory_flags,dir_fd=directory)
            except FileNotFoundError:
                if index>project_index:
                    return
                raise
            os.close(directory)
            directory=nested
            observed=identity(os.fstat(directory))
            if index==project_index and observed!=project_identity:
                raise ValueError()
            expected.add(observed)
        collect(directory,0)
    finally:
        os.close(directory)

try:
    collect_expected(configuration)
    collect_expected(image,file_leaf=True)
    observed={identity(os.stat('/meowhome-alias/'+str(index),follow_symlinks=False))
              for index in range(count)}
except (OSError,ValueError):
    sys.exit(1)
print(json.dumps({'referenced':bool(expected & observed)}))
'''
    command = ["docker", "run", "--rm", "-i", "--pull", "never", "--network", "none",
               "--read-only", "--cap-drop", "ALL", "--cap-add", "DAC_READ_SEARCH", "--user", "0:0",
               "--security-opt", "no-new-privileges", "--memory", "64m", "--memory-swap", "64m",
               "--cpus", "0.25", "--pids-limit", "16"]
    for source, target in [("/", "/meowhome-host"), (host_project, "/meowhome-project"), *(
            (source, "/meowhome-alias/" + str(index)) for index, source in enumerate(sources))]:
        mount = io.StringIO()
        csv.writer(mount, lineterminator="").writerow(
            ["type=bind", "source=" + source, "target=" + target, "readonly", "bind-propagation=rprivate", "bind-recursive=readonly"])
        command.extend(["--mount", mount.getvalue()])
    command.extend(["--entrypoint", "python3", image, "-I", "-S", "-B", "-c", script])
    run = runner or subprocess.run
    assert_engine(project, required=True, runner=run)
    try:
        result = run(command, cwd=project, text=True,
                     input=json.dumps([host_configuration, host_image, len(sources)]), capture_output=True,
                     timeout=60, check=False)
        if result.returncode or not isinstance(result.stdout, str) or len(result.stdout) > 128:
            raise ValueError("Runtime alias identities could not be verified")
        response = json.loads(result.stdout, object_pairs_hook=list)
        if (not isinstance(response, list) or len(response) != 1
                or not isinstance(response[0], tuple) or response[0][0] != "referenced"
                or type(response[0][1]) is not bool):
            raise ValueError("Runtime alias identities could not be verified")
    except (OSError, subprocess.SubprocessError, TypeError, json.JSONDecodeError):
        raise ValueError("Runtime alias identities could not be verified") from None
    assert_engine(project, required=True, runner=run)
    return response[0][1]


def configured_host_project(project: Path, values: dict, runner=None) -> str:
    """Validate the native root or the existing control adapter's bind mapping.

    Host paths are Docker inputs, never resolved in the container namespace.
    Only the fixed /meowhome adapter may have a different local path.
    """
    project = Path(project)
    host = values.get("MEOWHOME_HOST_PROJECT_DIR", "")
    if (not isinstance(host, str) or not host.startswith("/") or host == "/"
            or str(PurePosixPath(host)) != host or ".." in PurePosixPath(host).parts
            or any(c in host for c in ("\x00", "\r", "\n", ":", "\\"))
            or not project.is_absolute() or project.resolve() != project):
        raise ValueError("Runtime preparation requires a canonical configured WSL project path")
    if str(project) == host:
        return host
    _control_project(project, host, runner)
    return host


def _control_project(project, host, runner=None):
    own_id = os.environ.get("HOSTNAME", "")
    if (str(project) != "/meowhome" or not re.fullmatch(r"[0-9a-f]{12,64}", own_id)):
        raise ValueError("Runtime preparation must run at the configured WSL path or verified control adapter")
    run = runner or subprocess.run
    assert_engine(project, required=True, runner=run)
    try:
        result = run(["docker", "inspect", "--format", MANAGER_INVENTORY_TEMPLATE, own_id],
                     cwd=project, text=True, capture_output=True, timeout=15, check=False)
        row = json.loads(result.stdout)
        if (result.returncode or not is_project_manager(row, host)
                or not row["id"].startswith(own_id) or row["state"] != "running"):
            raise ValueError("Control project mapping could not be verified")
    except (OSError, subprocess.SubprocessError, KeyError, TypeError, AttributeError, json.JSONDecodeError):
        raise ValueError("Control project mapping could not be verified") from None
    return row


def runtime_compose_environment(project, host):
    """Keep helper builds/lifecycle in the verified manager's Compose project."""
    env = dict(os.environ, MEOWHOME_HOST_PROJECT_DIR=host)
    if str(project) != host:
        row = _control_project(project, host)
        env["COMPOSE_PROJECT_NAME"] = row["labels"]["com.docker.compose.project"]
    return env


def canonical_host_paths(project, paths, image, runner=None):
    """Resolve inspected bind paths in the WSL host namespace, not control's.

    The fixed metadata probe has no writable host mount, network or Docker
    socket. Chroot makes absolute symlinks resolve against the mounted host.
    Missing suffixes retain native Path.resolve(strict=False) semantics.
    """
    paths = sorted(set(paths))
    if (len(paths) > 4096 or len(json.dumps(paths)) > _MAX_OUTPUT
            or any(not isinstance(p, str) or not p.startswith("/") or "\x00" in p for p in paths)
            or not isinstance(image, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", image)):
        raise ValueError("Invalid host mount inventory")
    if not paths:
        return {}
    run = runner or subprocess.run
    assert_engine(project, required=True, runner=run)
    script = ("import json,os,sys;paths=json.load(sys.stdin);os.chroot('/host');os.chdir('/');"
              "print(json.dumps({p:os.path.realpath(p) for p in paths}))")
    command = ["docker", "run", "--rm", "-i", "--pull", "never", "--network", "none",
               "--read-only", "--cap-drop", "ALL", "--cap-add", "SYS_CHROOT",
               "--security-opt", "no-new-privileges", "--memory", "64m", "--cpus", "0.25",
               "--pids-limit", "16", "--user", "0:0", "--mount",
               "type=bind,source=/,target=/host,readonly", "--entrypoint", "python3", image, "-c", script]
    try:
        result = run(command, cwd=project, input=json.dumps(paths), text=True,
                     capture_output=True, timeout=60, check=False)
        if not isinstance(result.stdout, str) or len(result.stdout.encode("utf-8")) > _MAX_OUTPUT:
            raise ValueError("Host mount inventory exceeds the metadata limit")
        actual = json.loads(result.stdout)
        if (result.returncode or not isinstance(actual, dict) or set(actual) != set(paths)
                or any(not isinstance(v, str) or not v.startswith("/") or "\x00" in v
                       or str(PurePosixPath(v)) != v or ".." in PurePosixPath(v).parts for v in actual.values())):
            raise ValueError("Host mount identity could not be verified")
    except (OSError, subprocess.SubprocessError, TypeError, AttributeError, json.JSONDecodeError):
        raise ValueError("Host mount identity could not be verified") from None
    assert_engine(project, required=True, runner=run)
    return actual


# Deliberately select only public location metadata from Config.Env.
MANAGER_INVENTORY_TEMPLATE = ('{"id":{{json .Id}},"state":{{json .State.Status}},'
    '"labels":{{json .Config.Labels}},"cmd":{{json .Config.Cmd}},'
    '"environment":[{{range .Config.Env}}{{if or (eq (index (split . "=") 0) "MEOWHOME_PROJECT_DIR") '
    '(eq (index (split . "=") 0) "MEOWHOME_HOST_PROJECT_DIR")}}{{json .}},{{end}}{{end}}null],'
    '"mounts":{{json .Mounts}},"declared":{{json (index .HostConfig "Mounts")}},'
    '"binds":{{json (index .HostConfig "Binds")}}}')


def is_project_manager(row, host_project):
    """Prove the installed Compose control adapter, without trusting its name."""
    if (not isinstance(row, dict) or not isinstance(row.get("id"), str)
            or re.fullmatch(r"[0-9a-f]{64}", row["id"]) is None):
        return False
    host = str(host_project)
    environment = row.get("environment")
    if not isinstance(environment, list) or any(v is not None and not isinstance(v, str) for v in environment):
        return False
    labels = row.get("labels")
    if not isinstance(labels, dict):
        return False
    expected = {"com.docker.compose.service": "control",
                "com.docker.compose.oneoff": "False",
                "com.docker.compose.project.working_dir": host,
                "com.docker.compose.project.config_files": str(Path(host_project) / "docker-compose.yml")}
    if (any(labels.get(k) != v for k, v in expected.items())
            or not labels.get("com.docker.compose.project")
            or row.get("cmd") not in (["python3", "/app/server.py"], ["python", "/app/server.py"])
            or row.get("state") not in ("running", "exited", "created")
            or sorted(v for v in environment if v is not None) != sorted([
                "MEOWHOME_PROJECT_DIR=/meowhome", "MEOWHOME_HOST_PROJECT_DIR=" + host])):
        return False
    mounts, declared, binds = ([] if row.get(k) is None else row[k] for k in ("mounts", "declared", "binds"))
    if not all(isinstance(v, list) for v in (mounts, declared, binds)):
        return False
    def actual(source, target):
        return [m for m in mounts if isinstance(m, dict) and m.get("Type") == "bind"
                and m.get("Source") == source and m.get("Destination") == target
                and m.get("RW") is True and m.get("Propagation") == "rprivate"]
    def declaration(source, target):
        target_count = sum(isinstance(b, str) and len(b.rsplit(":", 2)) >= 2
                           and b.rsplit(":", 2)[1] == target for b in binds)
        target_count += sum(isinstance(m, dict) and m.get("Target") == target for m in declared)
        if target_count != 1:
            return False
        count = sum(b in (source + ":" + target, source + ":" + target + ":rw",
                          source + ":" + target + ":rw,rprivate") for b in binds)
        count += sum(isinstance(m, dict) and m.get("Type") == "bind" and m.get("Source") == source
                     and m.get("Target") == target and not m.get("ReadOnly", False)
                     and isinstance(m.get("BindOptions", {}), dict)
                     and m.get("BindOptions", {}).get("Propagation", "rprivate") == "rprivate"
                     for m in declared)
        return count == 1
    management = actual(host, "/meowhome")
    sockets = [m for m in mounts if isinstance(m, dict) and m.get("Type") == "bind"
               and m.get("Destination") == "/var/run/docker.sock" and m.get("RW") is True]
    return (len(management) == 1
            and sum(isinstance(m, dict) and m.get("Destination") == "/meowhome" for m in mounts) == 1
            and declaration(host, "/meowhome") and len(sockets) == 1
            and declaration(sockets[0].get("Source", ""), "/var/run/docker.sock"))


def _identity(value: int) -> int:
    if type(value) is not int or not 0 <= value <= _MAX_ID:
        raise ValueError("Invalid identity number.")
    return value


def _parse_accounts(output: bytes, *, passwd: bool) -> set[int]:
    if not isinstance(output, bytes) or not output or len(output) > _MAX_OUTPUT:
        raise ValueError("Invalid image account inventory.")
    try:
        rows = output.decode("utf-8").splitlines()
    except UnicodeError:
        raise ValueError("Invalid image account inventory.") from None
    result = set()
    for row in rows:
        fields = row.split(":")
        if len(fields) != (7 if passwd else 4) or not fields[0] or "\x00" in row:
            raise ValueError("Invalid image account inventory.")
        for field in (fields[2:4] if passwd else fields[2:3]):
            if re.fullmatch(r"[0-9]{1,10}", field, re.ASCII) is None:
                raise ValueError("Invalid image account inventory.")
            result.add(_identity(int(field)))
    return result


def collect_unavailable_ids(project: Path, images: dict, operator_uid: int,
                            operator_gid: int, runner=None, *, host_project=None) -> set[int]:
    """Observe host/operator/image UID and GID collisions on a pinned engine.

    The snapshot cannot reserve IDs or prevent subsequent host/image changes.
    Each account file is probed separately so a missing/empty file fails closed.
    """
    unavailable = {_identity(operator_uid), _identity(operator_gid)}
    if (not isinstance(images, dict) or set(images) != {"web", "php", "db", "ftp"}
            or any(not isinstance(v, str) or re.fullmatch(r"sha256:[0-9a-f]{64}", v) is None
                   for v in images.values())):
        raise ValueError("Four immutable runtime image IDs are required.")
    if os.name != "posix" or getattr(os, "geteuid", lambda: -1)() != 0:
        raise ValueError("Collision preflight requires POSIX root.")
    project = Path(project)
    if engine_policy(project)["mode"] != "multi":
        raise ValueError("Collision preflight requires multi hosting mode.")
    import pwd
    import grp

    try:
        for account in pwd.getpwall():
            unavailable.update((_identity(account.pw_uid), _identity(account.pw_gid)))
        for group in grp.getgrall():
            unavailable.add(_identity(group.gr_gid))
    except (OSError, KeyError):
        raise ValueError("Cannot inspect host account inventory.") from None
    run = runner or subprocess.run
    assert_engine(project, required=True, runner=run)
    if host_project is not None and host_project != str(project):
        # Read fresh host files through this project's pinned WSL Docker endpoint.
        # Directory binding avoids retaining stale file inodes after useradd.
        image = images["web"]
        for filename in ("passwd", "group"):
            command = ["docker", "run", "--rm", "--pull", "never", "--network", "none",
                       "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                       "--memory", "32m", "--pids-limit", "16", "--user", "65534:65534",
                       "--mount", "type=bind,source=/etc,target=/host-accounts,readonly",
                       "--entrypoint", "/bin/cat", image, "/host-accounts/" + filename]
            assert_engine(project, required=True, runner=run)
            try:
                result = run(command, cwd=project, capture_output=True, timeout=15, check=False)
                if result.returncode:
                    raise ValueError("Cannot inspect WSL host accounts.")
                unavailable.update(_parse_accounts(result.stdout, passwd=filename == "passwd"))
            except (OSError, subprocess.SubprocessError):
                raise ValueError("Cannot inspect WSL host accounts.") from None
    for image in dict.fromkeys(images.values()):
        for filename in ("/etc/passwd", "/etc/group"):
            command = ["docker", "run", "--rm", "--pull", "never", "--network", "none",
                       "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                       "--memory", "32m", "--pids-limit", "16", "--user", "65534:65534",
                       "--entrypoint", "/bin/cat", image, filename]
            try:
                result = run(command, cwd=project, capture_output=True, timeout=15, check=False)
            except (OSError, subprocess.SubprocessError):
                raise ValueError("Cannot inspect runtime image accounts.") from None
            if getattr(result, "returncode", 1) != 0:
                raise ValueError("Cannot inspect runtime image accounts.")
            unavailable.update(_parse_accounts(getattr(result, "stdout", None), passwd=filename == "/etc/passwd"))
    assert_engine(project, required=True, runner=run)
    return unavailable

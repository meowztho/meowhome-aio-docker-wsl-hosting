"""Trusted operator preparation; customers remain suspended and services stopped."""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import asdict
import csv
import hashlib
import ipaddress
import io
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import tempfile

if __package__:
    from . import meowhome as core
    from .hosting import NotFoundError
    from .hosting_preflight import collect_unavailable_ids, configured_host_project, runtime_compose_environment, canonical_host_paths, runtime_alias_references, MANAGER_INVENTORY_TEMPLATE, is_project_manager
    from .hosting_runtime import render_runtime, render_ftp_runtime, with_ftp_runtime
    from .hosting_runtime_files import publish_runtime, replace_runtime, validate_replacement, read_runtime_snapshot, replacement_pending
    from .ftp.meowftp import customer_account_records
    from .ftp.tls import read_pem
    from .hosting_storage import StorageAdapter, StorageSpec, StorageError
    from .runtime_engine import assert_engine, engine_policy
else:
    import meowhome as core
    from hosting import NotFoundError
    from hosting_preflight import collect_unavailable_ids, configured_host_project, runtime_compose_environment, canonical_host_paths, runtime_alias_references, MANAGER_INVENTORY_TEMPLATE, is_project_manager
    from hosting_runtime import render_runtime, render_ftp_runtime, with_ftp_runtime
    from hosting_runtime_files import publish_runtime, replace_runtime, validate_replacement, read_runtime_snapshot, replacement_pending
    from ftp.meowftp import customer_account_records
    from ftp.tls import read_pem
    from hosting_storage import StorageAdapter, StorageSpec, StorageError
    from runtime_engine import assert_engine, engine_policy


def configured_ftp_image(project):
    key = "MEOWHOME_CUSTOMER_FTP_IMAGE"
    return core.read_env(project / ".env", strict_keys=(key,)).get(key, "")


def _number(values, key, default=None):
    value = values.get(key, default)
    if not isinstance(value, str) or re.fullmatch(r"[0-9]{1,10}", value) is None:
        raise ValueError("Invalid runtime identity setting: " + key)
    return int(value)


FTP_SETTINGS = {"MEOWHOME_CUSTOMER_FTP_ENABLED", "MEOWHOME_CUSTOMER_FTP_HOSTNAME",
                "MEOWHOME_CUSTOMER_FTP_CERT_NAME", "MEOWHOME_CUSTOMER_FTP_PASSIVE_ADDRESS"}


def _ftp_settings(values):
    enabled = values.get("MEOWHOME_CUSTOMER_FTP_ENABLED", "0")
    if enabled not in {"0", "1"}:
        raise ValueError("Customer FTP enabled must be 0 or 1")
    if enabled == "0":
        return None
    settings = {name: values.get("MEOWHOME_CUSTOMER_FTP_" + name.upper(), "")
                for name in ("hostname", "cert_name", "passive_address")}
    if not all(settings.values()):
        raise ValueError("Customer FTP requires hostname, certificate name and passive IPv4 address")
    try:
        if str(ipaddress.IPv4Address(settings["passive_address"])) != settings["passive_address"]:
            raise ValueError
    except ValueError:
        raise ValueError("Customer FTP requires a canonical passive IPv4 address") from None
    return settings


def _ftp_state(project, spec, identity, image, auth, *, host_project, operation,
               expected_generation=None):
    """Run only the packaged FTP state contract against the verified owned subpath."""
    if operation not in {"initialize", "verify", "inspect", "refresh"}:
        raise ValueError("Invalid customer FTP state operation")
    request = {"image_id": image, "uid": identity["uid"], "gid": identity["gid"]}
    if operation in {"initialize", "verify"}:
        request.update(auth=auth, verify_only=operation == "verify")
    else:
        request["operation"] = operation
        if operation == "refresh":
            request.update(auth=auth, expected_generation_sha256=expected_generation)
    mount = ("type=volume,src=meowhome-" + spec.resource_id + ",dst=/state,volume-subpath=ftp-etc" +
             (",readonly" if operation in {"verify", "inspect"} else ""))
    script_args = []
    for script in ("ftp/runtime_state.py", "ftp/meowftp.py", "runtime_engine.py"):
        mount_spec = io.StringIO()
        csv.writer(mount_spec, lineterminator="").writerow(
            ["type=bind", "src=" + host_project + "/tools/" + script, "dst=/meowhome-tools/" + script, "readonly"])
        script_args.extend(("--mount", mount_spec.getvalue()))
    command = ["docker", "run", "--rm", "-i", "--pull", "never", "--name",
        "meowhome-ftp-state-" + spec.resource_id,
        "--label", "io.meowhome.storage=" + spec.resource_id,
        "--label", "io.meowhome.project=" + hashlib.sha256(host_project.encode()).hexdigest(),
        "--network", "none", "--read-only", "--cap-drop", "ALL", "--user", "0:0",
        "--security-opt", "no-new-privileges", "--memory", "96m", "--memory-swap", "96m",
        "--cpus", "0.25", "--pids-limit", "32", "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=8m",
        *script_args, "--mount", mount, "--entrypoint", "python3", image, "-B", "/meowhome-tools/ftp/runtime_state.py"]
    try:
        result = json.loads(_run(project, command, input=json.dumps(request), timeout=90))
        basic = {"ready": True, "image_id": image, "uid": identity["uid"], "gid": identity["gid"]}
        if (not isinstance(result, dict) or result.get("ready") is not True
                or type(result.get("uid")) is not int or type(result.get("gid")) is not int):
            raise ValueError("Customer FTP state response differs")
        if operation in {"initialize", "verify"}:
            if result != basic:
                raise ValueError("Customer FTP state response differs")
        elif (not isinstance(result, dict) or result.keys() != basic.keys() | {"auth_sha256", "generation_sha256"}
                or any(result.get(k) != v for k, v in basic.items())
                or any(not isinstance(result[k], str) or not re.fullmatch(r"[0-9a-f]{64}", result[k])
                       for k in ("auth_sha256", "generation_sha256"))):
            raise ValueError("Customer FTP state response differs")
        return result
    except (TypeError, KeyError, json.JSONDecodeError):
        raise ValueError("Customer FTP state response could not be verified") from None


@contextmanager
def _preparation_lock(storage, *, create=True):
    """Serialize physical preparations without holding a SQLite transaction."""
    import fcntl
    if create:
        storage.mkdir(mode=0o700, exist_ok=True)
    directory = os.open(storage, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    lock = None
    try:
        info = os.fstat(directory)
        if info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError("Storage directory must be root-owned and private")
        lock = os.open(".runtime-prepare.lock", os.O_RDWR | (os.O_CREAT if create else 0) | os.O_NOFOLLOW,
                       0o600, dir_fd=directory)
        info = os.fstat(lock)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o600):
            raise ValueError("Unsafe runtime preparation lock")
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield
    finally:
        if lock is not None:
            os.close(lock)
        os.close(directory)


class ScopedMutationTimeout(ValueError):
    """A timed-out Compose request may still be in flight at the daemon."""


def _run(project, command, *, input=None, timeout=90, env=None, scoped_mutation=False):
    assert_engine(project, required=True)
    try:
        if scoped_mutation:
            with subprocess.Popen(command, cwd=project, env=env, text=True, start_new_session=True,
                                  stdin=subprocess.PIPE if input is not None else None,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
                try:
                    stdout, _ = process.communicate(input, timeout=timeout)
                except (subprocess.TimeoutExpired, KeyboardInterrupt) as failure:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass  # The process group has already exited.
                    if isinstance(failure, KeyboardInterrupt):
                        raise
                    raise ScopedMutationTimeout("Customer Compose mutation timed out") from None
                returncode = process.returncode
        else:
            result = subprocess.run(command, cwd=project, input=input, text=True,
                                    capture_output=True, timeout=timeout, check=False, env=env)
            stdout, returncode = result.stdout, result.returncode
    except (OSError, subprocess.SubprocessError):
        raise ValueError("Runtime preparation command did not complete; retry the same intent") from None
    if returncode:
        raise ValueError("Runtime preparation command was refused; existing data retained")
    return stdout


def _helper(project, compose, spec, operation, *, identity=None, volume=None, site_ids=None, host_project=None,
            build=True, timeout=1900):
    """Extend only the installed storage service for a fixed layout operation."""
    request = asdict(spec)
    command = compose + ["--file", str(project / "docker-compose.yml")]
    override_path = None
    try:
        if operation in {"layout", "verify-layout", "sites", "verify-sites"}:
            request.update(uid=identity["uid"], gid=identity["gid"], profile_id=identity["profile_id"])
            if operation in {"sites", "verify-sites"}:
                request["site_ids"] = site_ids
            override = {"services": {"storage": {
                "cap_add": ["CHOWN", "FOWNER", "FSETID", "DAC_READ_SEARCH"],
                "volumes": [{"type": "volume", "source": "customer_layout", "target": "/customer",
                             "volume": {"nocopy": True}}]}},
                "volumes": {"customer_layout": {"external": True, "name": volume}}}
            fd, name = tempfile.mkstemp(prefix=".layout-", suffix=".json", dir=project / ".hosting-storage")
            override_path = Path(name)
            with os.fdopen(fd, "w") as handle:
                json.dump(override, handle)
            command += ["--file", name]
        elif operation != "attach":
            raise ValueError("Invalid preparation helper operation")
        command += ["--project-directory", str(project), "run", "--rm", "--no-deps",
                    *(["--build"] if build else ["--pull", "never"]),
                    "--name", "meowhome-storage-" + spec.resource_id + "-" + operation,
                    "-T", "storage", operation]
        raw = _run(project, command, input=json.dumps(request), timeout=timeout,
                   env=runtime_compose_environment(project, host_project or str(project)))
        response = json.loads(raw.rstrip().splitlines()[-1])
        if not isinstance(response, dict) or response.get("ok") is not True:
            raise ValueError("Storage helper refused preparation")
        return response["result"]
    except (IndexError, KeyError, json.JSONDecodeError):
        raise ValueError("Storage helper response could not be verified") from None
    finally:
        if override_path is not None:
            override_path.unlink()


def observe_storage_binding(project, spec, file_identity, host_project):
    """Verify an existing attachment and volume without mounting customer data."""
    compose = core.compose_command(project)
    if not compose:
        raise ValueError("Compose is unavailable; cannot verify customer storage")
    env = runtime_compose_environment(project, host_project)
    tag = _run(project, compose + ["--file", str(project / "docker-compose.yml"), "--project-directory",
               str(project), "config", "--images", "storage"], env=env).strip()
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]*-storage", tag):
        raise ValueError("Expected the installed Compose storage service image")
    fields = ('{"id":{{json .Id}},"entrypoint":{{json .Config.Entrypoint}},'
              '"project":{{json (index .Config.Labels "com.docker.compose.project")}},'
              '"service":{{json (index .Config.Labels "com.docker.compose.service")}}}')
    meta = json.loads(_run(project, ["docker", "image", "inspect", "--format", fields, tag]))
    if (not isinstance(meta, dict) or meta.get("entrypoint") != ["python", "/app/helper.py"]
            or meta.get("service") != "storage" or meta.get("project") != tag[:-len("-storage")]
            or not isinstance(meta.get("id"), str) or not re.fullmatch("sha256:[0-9a-f]{64}", meta["id"])):
        raise ValueError("Installed storage helper image identity differs")
    mount = io.StringIO()
    csv.writer(mount, lineterminator="").writerow(["type=bind", "source=" + host_project + "/.hosting-storage",
        "target=/storage", "readonly", "bind-propagation=rprivate", "bind-recursive=disabled"])
    program = "import sys;sys.path.insert(0,'/app');from helper import main;sys.exit(main(['verify-attachment']))"
    command = ["docker", "run", "--rm", "-i", "--pull", "never", "--network", "none", "--read-only",
               "--cap-drop", "ALL", "--cap-add", "MKNOD", "--device-cgroup-rule", "b 7:* rm",
               "--security-opt", "no-new-privileges", "--memory", "64m", "--memory-swap", "64m",
               "--cpus", "0.25", "--pids-limit", "16", "--user", "0:0", "--mount", mount.getvalue(),
               "--entrypoint", "python", meta["id"], "-I", "-S", "-B", "-c", program]
    try:
        response = json.loads(_run(project, command, input=json.dumps({**asdict(spec), "file_identity": file_identity})))
    except ValueError:
        raise ValueError("Storage attachment could not be verified; check the existing attachment and installed storage helper version") from None
    if (not isinstance(response, dict) or set(response) != {"ok", "result"} or response["ok"] is not True
            or not isinstance(response["result"], str) or not re.fullmatch(r"/dev/loop(?:0|[1-9][0-9]*)", response["result"])):
        raise ValueError("Invalid storage attachment observation")
    device = response["result"]
    volume = verify_existing_customer_volume(project, spec, device, host_project=host_project)
    return {"device": device, "volume": volume, "helper_image": meta["id"]}


def _volume_identity(project, spec, device, host_project):
    if not isinstance(device, str) or re.fullmatch(r"/dev/loop[0-9]+", device) is None:
        raise ValueError("Invalid verified loop device")
    name = "meowhome-" + spec.resource_id
    labels = {"io.meowhome.storage": spec.resource_id,
              "io.meowhome.project": hashlib.sha256((host_project or str(project)).encode()).hexdigest()}
    options = {"type": "ext4", "device": device, "o": "nosuid,nodev,noexec"}
    return name, labels, options


def _inspect_volume(project, name, labels):
    try:
        rows = json.loads(_run(project, ["docker", "volume", "inspect", name]))
    except json.JSONDecodeError:
        raise ValueError("Cannot verify customer volume identity") from None
    if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict):
        raise ValueError("Cannot verify customer volume identity")
    row = rows[0]
    owned = (row.get("Name") == name and row.get("Driver") == "local"
             and row.get("Scope") == "local" and row.get("Labels") == labels)
    return row, owned


def verify_existing_customer_volume(project, spec, device, *, host_project=None):
    """Verify existing volume metadata against a separately verified loop device."""
    name, labels, options = _volume_identity(project, spec, device, host_project)
    row, owned = _inspect_volume(project, name, labels)
    if not owned or row.get("Options") != options:
        raise ValueError("Existing customer volume identity differs; verification refused")
    return name


def _volume(project, spec, device, *, recover=False, host_project=None, require_existing=False):
    name, labels, options = _volume_identity(project, spec, device, host_project)
    if recover and _run(project, ["docker", "ps", "-aq", "--filter", "volume=" + name]).strip():
        raise ValueError("Customer volume still has container references; recovery refused")
    names = _run(project, ["docker", "volume", "ls", "--format", "{{.Name}}"]).splitlines()
    if name not in names:
        if require_existing:
            raise ValueError("Existing customer volume required for pending FTP upgrade")
        command = ["docker", "volume", "create", "--driver", "local"]
        for key, value in labels.items():
            command += ["--label", key + "=" + value]
        for key, value in options.items():
            command += ["--opt", key + "=" + value]
        _run(project, command + [name])
    row, owned = _inspect_volume(project, name, labels)
    actual = row.get("Options")
    if owned and actual == options:
        return name
    recoverable = (owned and recover and isinstance(actual, dict) and set(actual) == set(options)
                   and actual.get("type") == options["type"] and actual.get("o") == options["o"]
                   and isinstance(actual.get("device"), str)
                   and re.fullmatch(r"/dev/loop[0-9]+", actual["device"]) is not None)
    if not recoverable:
        raise ValueError("Existing customer volume identity differs; automatic replacement refused")
    # Recheck both identity and every stopped/running reference immediately
    # before removing derived metadata. Never remove a container or its data.
    observed, _ = _inspect_volume(project, name, labels)
    if observed != row or _run(project, ["docker", "ps", "-aq", "--filter", "volume=" + name]).strip():
        raise ValueError("Customer volume changed or gained references; recovery refused")
    _run(project, ["docker", "volume", "rm", name])
    return _volume(project, spec, device, host_project=host_project)


def inspect_container_batches(project, template, *, full_ids=False):
    """Never publish a partial inventory when a transient container disappears."""
    def list_ids():
        ids = _run(project, ["docker", "ps", "-aq"] + (["--no-trunc"] if full_ids else [])).split()
        pattern = r"[0-9a-f]{64}" if full_ids else r"[0-9a-f]{12,64}"
        if len(set(ids)) != len(ids) or any(not re.fullmatch(pattern, value) for value in ids):
            raise ValueError("Container inventory could not be verified")
        return ids

    # Short-lived unrelated containers may disappear between listing and inspect.
    # Retry the entire inventory once, only after a fresh successful listing
    # proves an ID from the failed batch disappeared. Never admit partial rows.
    ids = list_ids()
    for attempt in range(2):
        batches = []
        for start in range(0, len(ids), 50):
            batch = ids[start:start + 50]
            try:
                raw = _run(project, ["docker", "inspect", "--format", template, *batch])
            except ValueError:
                if attempt:
                    raise
                fresh = list_ids()
                if all(any(current.startswith(old) or old.startswith(current) for current in fresh)
                       for old in batch):
                    raise
                ids = fresh
                break
            lines = raw.splitlines()
            if len(lines) != len(batch):
                raise ValueError("Incomplete container mount inventory")
            batches.append((batch, lines))
        else:
            return batches


def _docker_tcp_conflicts(bindings, requested):
    """Include explicit host port ranges and Docker-assigned ephemeral ports."""
    if bindings is None:
        return set()
    if not isinstance(bindings, dict):
        raise ValueError("Invalid Docker port inventory")
    conflicts = set()
    for key, entries in bindings.items():
        if not re.fullmatch(r"[0-9]{1,5}/(tcp|udp|sctp)", key) or not 1 <= int(key.split("/")[0]) <= 65535:
            raise ValueError("Invalid Docker port inventory")
        if not key.endswith("/tcp") or entries is None:
            continue
        if not isinstance(entries, list):
            raise ValueError("Invalid Docker port inventory")
        for entry in entries:
            port = entry.get("HostPort") if isinstance(entry, dict) else None
            if port in ("", "0"):  # Docker chooses the port at start.
                continue
            match = re.fullmatch(r"([0-9]{1,5})(?:-([0-9]{1,5}))?", port or "") if isinstance(port, str) else None
            if not match:
                raise ValueError("Invalid Docker port inventory")
            low, high = int(match[1]), int(match[2] or match[1])
            if not 1 <= low <= high <= 65535:
                raise ValueError("Invalid Docker port inventory")
            conflicts.update(p for p in requested if low <= p <= high)
    return conflicts


def check_ftp_endpoint(project, store, customer_id):
    """Observe configured and running Docker TCP bindings for this assignment."""
    policy = engine_policy(project)
    if policy["mode"] != "multi":
        raise ValueError("FTPS port checks require multi hosting mode")
    endpoint = store.get_ftp_endpoint(customer_id, require_available=True)
    if endpoint["control_port"] is None:
        raise ValueError("Assign customer FTPS ports before checking Docker bindings")
    requested = {endpoint["control_port"], *range(endpoint["passive_min"], endpoint["passive_max"] + 1)}
    template = ('{"id":{{json .Id}},"configured":{{json .HostConfig.PortBindings}},'
                '"effective":{{json .NetworkSettings.Ports}}}')
    conflicts = set()
    assert_engine(project, required=True)
    for batch, lines in inspect_container_batches(project, template, full_ids=True):
        for cid, line in zip(batch, lines):
            row = json.loads(line)
            if not isinstance(row, dict) or row.keys() != {"id", "configured", "effective"} or row["id"] != cid:
                raise ValueError("Invalid Docker port inventory")
            for key in ("configured", "effective"):
                conflicts.update(_docker_tcp_conflicts(row[key], requested))
    assert_engine(project, required=True)
    if engine_policy(project) != policy or store.get_ftp_endpoint(customer_id, require_available=True) != endpoint:
        raise ValueError("FTPS port assignment or engine policy changed during inspection")
    return {**endpoint, "docker_tcp_conflicts": sorted(conflicts)}


def _require_idle_runtime(project, spec, configuration, *, host_project=None, verified_ids=()):
    """Refuse references outside any explicitly verified service IDs."""
    remaining = set(verified_ids)
    if any(not isinstance(cid, str) or re.fullmatch(r"[0-9a-f]{64}", cid) is None for cid in remaining):
        raise ValueError("Invalid verified customer service IDs")
    batches = inspect_container_batches(project, MANAGER_INVENTORY_TEMPLATE)
    if not batches:
        if remaining:
            raise ValueError("Verified customer containers disappeared")
        return
    project = Path(project)
    host = Path(host_project) if host_project is not None else project
    configuration_path = host / Path(configuration).relative_to(project)
    image_path = host / ".hosting-storage" / (spec.resource_id + ".ext4")
    targets = (configuration_path, image_path)
    volume = "meowhome-" + spec.resource_id

    def referenced(source):
        if not isinstance(source, str):
            raise ValueError("Invalid container mount source")
        if source == volume:
            return True
        if not source.startswith("/"):
            return False
        source_path = Path(canonical[source]) if host != project else Path(source).resolve()
        return any(source_path == target or source_path in target.parents
                   or target in source_path.parents for target in targets)

    managers = 0
    aliases = set()
    def collect_alias(source):
        # This namespace requests an identity check; it never establishes that
        # a mount is related or unrelated by its spelling alone.
        if isinstance(source, str) and source.startswith("/run/desktop/mnt/host/wsl/docker-desktop-bind-mounts/"):
            aliases.add(source)
    for ids, lines in batches:
        rows = [json.loads(line) for line in lines]
        for index, row in enumerate(rows):
            if not isinstance(row, dict) or set(row) != {"id", "state", "labels", "cmd", "environment", "mounts", "declared", "binds"}:
                raise ValueError("Invalid container mount inventory")
            if (not isinstance(row["id"], str) or re.fullmatch(r"[0-9a-f]{64}", row["id"]) is None
                    or not row["id"].startswith(ids[index])):
                raise ValueError("Container inventory identity differs")
        if remaining:
            present = remaining.intersection(row["id"] for row in rows)
            rows = [row for row in rows if row["id"] not in present]
            remaining.difference_update(present)
        if host != project:
            sources = {str(configuration_path), str(image_path)}
            for row in rows:
                for key in ("mounts", "declared", "binds"):
                    entries = [] if row[key] is None else row[key]
                    if not isinstance(entries, list):
                        raise ValueError("Invalid container mounts")
                    for entry in entries:
                        source = (entry.rsplit(":", 2)[0] if isinstance(entry, str) else
                                  entry.get("Source") if isinstance(entry, dict) and entry.get("Type") == "bind" else None)
                        if isinstance(source, str) and source.startswith("/"):
                            sources.add(source)
            canonical = canonical_host_paths(project, sources,
                configured_ftp_image(project))
            targets = tuple(Path(canonical[str(path)]) for path in (configuration_path, image_path))
        for row in rows:
            manager = is_project_manager(row, host)
            if manager:
                managers += 1
                if managers > 1:
                    raise ValueError("Multiple project management containers")
            for key in ("mounts", "declared"):
                mounts = [] if row[key] is None else row[key]
                if not isinstance(mounts, list):
                    raise ValueError("Invalid container mounts")
                for mount in mounts:
                    if not isinstance(mount, dict) or mount.get("Type") not in {"bind", "volume", "tmpfs", "npipe", "cluster", "image"}:
                        raise ValueError("Unknown container mount type")
                    management = (manager and mount.get("Type") == "bind"
                                  and mount.get("Source") == str(host)
                                  and mount.get("Destination" if key == "mounts" else "Target") == "/meowhome")
                    if (mount.get("Type") == "volume" and (mount.get("Name") == volume or mount.get("Source") == volume)
                            or mount.get("Type") == "bind" and not management and referenced(mount.get("Source"))):
                        raise ValueError("Customer runtime is referenced by a container")
                    if mount.get("Type") == "bind" and not management:
                        collect_alias(mount.get("Source"))
            binds = [] if row["binds"] is None else row["binds"]
            if not isinstance(binds, list):
                raise ValueError("Invalid container binds")
            for bind in binds:
                if not isinstance(bind, str) or ":" not in bind:
                    raise ValueError("Invalid container bind")
                parts = bind.rsplit(":", 2)
                management = (manager and parts[0] == str(host) and parts[1] == "/meowhome")
                if not management and referenced(parts[0]):
                    raise ValueError("Customer runtime is referenced by a container")
                if not management:
                    collect_alias(parts[0])
    if remaining:
        raise ValueError("Verified customer containers disappeared")
    if aliases:
        image = configured_ftp_image(project)
        sources = sorted(aliases)
        for start in range(0, len(sources), 128):
            if runtime_alias_references(project, sources[start:start + 128], image,
                                        str(configuration_path), str(image_path)):
                raise ValueError("Customer runtime is referenced by a container")


def prepare_runtime(project: Path, store, customer_id: str, intent_id: str,
                    expected_revision: int, *, web_only=False,
                    _recover=False, _update_manifest=None) -> dict:
    """Reserve identity, prepare storage/layout and publish an inactive bundle.

    No customer or service activation, secret rotation or persistent-data cleanup.
    New v2 runtimes receive managed site directories; v1 layouts remain unchanged.
    An explicit web-only request leaves the project FTP default untouched.
    """
    project = Path(project)
    if os.name != "posix" or os.geteuid() != 0:
        raise ValueError("Runtime preparation requires WSL root")
    if engine_policy(project)["mode"] != "multi":
        raise ValueError("Runtime preparation requires multi hosting mode")
    assert_engine(project, required=True)
    keys = {"MEOWHOME_HOST_PROJECT_DIR", "PUID", "PGID", "MEOWHOME_CUSTOMER_UID_MIN",
            "MEOWHOME_CUSTOMER_UID_MAX"} | {"MEOWHOME_CUSTOMER_" + r.upper() + "_IMAGE"
                                            for r in ("web", "php", "db", "ftp")}
    use_ftp_default = not (_recover or web_only)
    if use_ftp_default:
        keys |= FTP_SETTINGS
    values = core.read_env(project / ".env", strict_keys=tuple(keys))
    host_project = configured_host_project(project, values)
    ftp_options = _ftp_settings(values) if use_ftp_default else None
    certificate = (read_pem(project, ftp_options["cert_name"], hostname=ftp_options["hostname"]).decode("ascii")
                   if ftp_options else None)
    adapter_args = {"host_project": host_project} if host_project != str(project) else {}
    images = {r: values.get("MEOWHOME_CUSTOMER_" + r.upper() + "_IMAGE", "")
              for r in ("web", "php", "db", "ftp")}
    uid_min = _number(values, "MEOWHOME_CUSTOMER_UID_MIN", "23000")
    uid_max = _number(values, "MEOWHOME_CUSTOMER_UID_MAX", "59999")
    if not 10000 <= uid_min <= uid_max <= 60000:
        raise ValueError("Invalid customer runtime UID range")
    unavailable = collect_unavailable_ids(project, images, _number(values, "PUID"), _number(values, "PGID"), **adapter_args)
    updating = _update_manifest is not None
    if updating and (_recover or not isinstance(_update_manifest, str)
                     or not re.fullmatch(r"[0-9a-f]{64}", _update_manifest)
                     or type(expected_revision) is not int or expected_revision < 1):
        raise ValueError("Invalid runtime update expectation")
    with _preparation_lock(project / ".hosting-storage", create=not (_recover or updating)):
        customer = next((c for c in store.list_customers() if c["id"] == customer_id), None)
        if customer is None or customer["status"] != "suspended":
            raise ValueError("Runtime preparation requires a suspended customer")
        try:
            lifecycle = store.get_managed_lifecycle_intent(customer_id)
        except NotFoundError:
            pass
        else:
            if lifecycle["state"] == "pending":
                raise ValueError("Customer has pending lifecycle work; finish suspension before preparing storage or configuration")
        storage = store.get_customer_storage(customer_id)
        endpoint = store.get_ftp_endpoint(customer_id, require_available=True) if ftp_options else None
        if _recover or updating:
            identity = store.get_customer_runtime(customer_id)
        else:
            try:
                profile_id = store.get_customer_runtime(customer_id)["profile_id"]
            except NotFoundError:
                profile_id = "isolated-v2"
            identity = store.reserve_customer_runtime(customer_id, intent_id, expected_revision,
                uid_min=uid_min, uid_max=uid_max, unavailable_ids=unavailable, profile_id=profile_id)
        if identity["uid"] in unavailable or identity["gid"] in unavailable:
            raise ValueError("Reserved customer identity now conflicts; automatic reassignment refused")
        if updating and (identity["profile_id"] != "isolated-v2" or customer.get("revision") != expected_revision):
            raise ValueError("Runtime update requires the current suspended v2 customer revision")
        sites = [s for s in store.list_site_domains() if s["customer_id"] == customer_id]
        bundle = render_runtime(customer, identity, storage, sites,
                                {r: images[r] for r in ("web", "php", "db")}, host_project)
        web_bundle = bundle
        saved = None
        pending_upgrade = False
        published = project / ".hosting-runtime" / customer_id
        passive_ports = {}
        if endpoint is not None and endpoint["control_port"] is not None:
            passive_ports = {"passive_min": endpoint["passive_min"], "passive_max": endpoint["passive_max"]}
        if (_recover or web_only) and (published.exists() or published.is_symlink()):
            saved = read_runtime_snapshot(project, customer_id, identity["uid"], identity["gid"])
            if saved["manifest"]["version"] == 2:
                if web_only:
                    raise ValueError("Web-only preparation cannot remove managed FTP")
                environment = saved["compose"]["services"]["c" + customer_id + "_ftp"]["environment"]
                ftp_options = {"passive_address": environment["FTP_PUBLIC_HOST"]}
                passive_ports = {"passive_min": int(environment["FTP_PASV_MIN"]),
                                 "passive_max": int(environment["FTP_PASV_MAX"])}
                # Recovery retains the published projection after endpoint changes or certificate renewal.
                certificate = saved["files"]["ftp-vsftpd.pem"].decode("ascii")
            if web_only and not updating and replacement_pending(
                    project, customer_id, identity["uid"], identity["gid"]):
                raise ValueError("Pending runtime replacement requires an exact runtime update retry")
        if ftp_options:
            if identity["profile_id"] != "isolated-v2":
                raise ValueError("Customer FTP requires an isolated-v2 runtime")
            accounts = customer_account_records(customer_id, store, database_path=project / "ftp/users.sqlite")
            projection = render_ftp_runtime(customer, identity, storage, sites, accounts,
                                           images["ftp"], host_project, ftp_options["passive_address"],
                                           **passive_ports)
            if saved is None and (published.exists() or published.is_symlink()):
                saved = read_runtime_snapshot(project, customer_id, identity["uid"], identity["gid"])
            if (_recover or updating) and saved is None:
                raise ValueError("Existing customer runtime bundle required")
            if saved is not None:
                if saved["manifest"]["version"] == 1:
                    if not updating:
                        raise ValueError("Adding FTP requires an explicit runtime update")
                    if saved["manifest_sha256"] != _update_manifest:
                        raise ValueError("Runtime manifest revision conflict")
                    pending_upgrade = replacement_pending(project, customer_id, identity["uid"], identity["gid"])
                else:
                    # Suspended auth is deny-all, so the recorded generation is
                    # also the candidate generation. Validate every update,
                    # including a current-token retry with a pending journal,
                    # before creating site roots or touching derived FTP state.
                    recorded_state = dict(saved["manifest"]["ftp_state"], ready=True,
                                          uid=identity["uid"], gid=identity["gid"])
                    candidate = with_ftp_runtime(web_bundle, projection, recorded_state, certificate)
                    if updating:
                        # Only a fully matching completed old-token retry is
                        # admitted before touching the separate auth filesystem.
                        validate_replacement(project, customer_id, identity["uid"], identity["gid"],
                                             candidate, expected_manifest_sha256=_update_manifest)
                    else:
                        publish_runtime(project, customer_id, identity["uid"], identity["gid"],
                                        candidate, require_existing=True)
        elif updating:
            validate_replacement(project, customer_id, identity["uid"], identity["gid"], bundle,
                                 expected_manifest_sha256=_update_manifest)
            published = project / ".hosting-runtime" / customer_id
        else:
            published = publish_runtime(project, customer_id, identity["uid"], identity["gid"], bundle,
                                        require_existing=_recover)
        spec = StorageSpec(storage["storage_id"], storage["filesystem_uuid"],
                           storage["size_bytes"], storage["inode_limit"])
        def check_idle():
            configured_host_project(project, values)
            current = next((c for c in store.list_customers() if c["id"] == customer_id), None)
            current_sites = [s for s in store.list_site_domains() if s["customer_id"] == customer_id]
            current_settings = core.read_env(project / ".env", strict_keys=tuple(keys))
            if current != customer or current_sites != sites or current_settings != values:
                raise ValueError("Runtime update source changed; retry with current definitions")
            if ftp_options:
                if endpoint is not None and store.get_ftp_endpoint(customer_id, require_available=True) != endpoint:
                    raise ValueError("Customer FTP endpoint changed; retry with current definitions")
                if customer_account_records(customer_id, store, database_path=project / "ftp/users.sqlite") != accounts:
                    raise ValueError("Customer FTP source changed; retry with current definitions")
                if not _recover and read_pem(project, ftp_options["cert_name"],
                        hostname=ftp_options["hostname"]).decode("ascii") != certificate:
                    raise ValueError("Customer FTP certificate changed; retry with current definitions")
            _require_idle_runtime(project, spec, published, **adapter_args)

        verify_idle = _recover or updating or bool(ftp_options)
        if verify_idle:
            check_idle()
        if _recover or updating:
            try:
                StorageAdapter(project / ".hosting-storage").inspect(spec)
            except StorageError:
                raise ValueError("Existing customer image cannot be verified; recovery refused") from None
        else:
            core.prepare_storage_image(project, store, customer_id)
        # Allocation/build can take time. Recheck before physical ownership is
        # initialized, including exact retries and callers waiting for the lock.
        configured_host_project(project, values)
        unavailable = collect_unavailable_ids(project, images, _number(values, "PUID"), _number(values, "PGID"), **adapter_args)
        if identity["uid"] in unavailable or identity["gid"] in unavailable:
            raise ValueError("Reserved customer identity now conflicts; layout initialization refused")
        compose = core.require_compose(project)
        if verify_idle:
            check_idle()
        device = _helper(project, compose, spec, "attach", **adapter_args)
        if verify_idle:
            check_idle()
        volume_args = {"require_existing": True} if pending_upgrade else {}
        volume = _volume(project, spec, device, recover=_recover, **adapter_args, **volume_args)
        if verify_idle:
            check_idle()
        layout = _helper(project, compose, spec, "verify-layout" if (_recover or updating) else "layout", identity=identity, volume=volume, **adapter_args)
        expected_layout = {"ready": True, "resource_id": spec.resource_id,
                           "uid": identity["uid"], "gid": identity["gid"], "profile_id": identity["profile_id"]}
        if layout != expected_layout:
            raise ValueError("Customer layout response could not be verified")
        if pending_upgrade:
            # A pending FTP publication implies initialization already finished.
            # Read that generation without repair and validate the exact retry
            # before creating sites or invoking a writable auth operation.
            check_idle()
            state = _ftp_state(project, spec, identity, images["ftp"], projection["auth"],
                               host_project=host_project, operation="inspect")
            candidate = with_ftp_runtime(web_bundle, projection, state, certificate)
            validate_replacement(project, customer_id, identity["uid"], identity["gid"],
                                 candidate, expected_manifest_sha256=_update_manifest)
        if identity["profile_id"] == "isolated-v2" and sites:
            site_ids = sorted(site["id"] for site in sites)
            if verify_idle:
                check_idle()
            result = _helper(project, compose, spec, "verify-sites" if _recover else "sites",
                             identity=identity, volume=volume, site_ids=site_ids, **adapter_args)
            if result != {**expected_layout, "site_ids": site_ids}:
                raise ValueError("Customer site layout response could not be verified")
        if ftp_options:
            check_idle()
            def ftp_state(operation, **kwargs):
                return _ftp_state(project, spec, identity, images["ftp"], projection["auth"],
                                  host_project=host_project, operation=operation, **kwargs)
            if _recover:
                ftp_state("verify")
            elif updating and saved["manifest"]["version"] == 2:
                ftp_state("refresh", expected_generation=saved["manifest"]["ftp_state"]["generation_sha256"])
            else:
                ftp_state("initialize")
            state = ftp_state("inspect")
            bundle = with_ftp_runtime(web_bundle, projection, state, certificate)
            check_idle()
            if not updating:
                published = publish_runtime(project, customer_id, identity["uid"], identity["gid"], bundle,
                                            require_existing=_recover)
        if updating:
            published = replace_runtime(project, customer_id, identity["uid"], identity["gid"], bundle,
                                        expected_manifest_sha256=_update_manifest, check_idle=check_idle)
        if ftp_options:
            check_idle()
        # Re-read cooperative owners before reporting success. A later startup
        # must repeat the live identity/volume/layout checks and snapshot comparison.
        current = next(c for c in store.list_customers() if c["id"] == customer_id)
        if (current != customer or sites != [s for s in store.list_site_domains() if s["customer_id"] == customer_id]):
            raise ValueError("Customer definition changed during preparation; activation remains disabled")
        result = {"customer_id": customer_id, "customer_status": "suspended", "prepared": True,
                  "services_started": False, "uid": identity["uid"], "gid": identity["gid"],
                  "storage_id": spec.resource_id, "volume": volume, "configuration": str(published)}
        if _recover:
            result["recovered"] = True
        if updating:
            result["updated"] = True
        if ftp_options:
            result["ftp_prepared"] = True
        return result


def recover_runtime(project: Path, store, customer_id: str) -> dict:
    """Rebind only an unreferenced owned volume; retain existing data and secrets."""
    return prepare_runtime(project, store, customer_id, "", 0, _recover=True)


def update_runtime(project: Path, store, customer_id: str, expected_revision: int,
                   expected_manifest_sha256: str, *, web_only=False) -> dict:
    """Explicit inactive configuration replacement; preserve storage and secrets."""
    return prepare_runtime(project, store, customer_id, "", expected_revision,
                           web_only=web_only, _update_manifest=expected_manifest_sha256)

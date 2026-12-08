"""Managed customer suspension through HostingStore policy and scoped Compose.

This adapter never activates a customer, deletes storage, repairs a bundle or
refreshes credentials. A failed physical operation leaves a durable pending stop.
"""
from __future__ import annotations

import json
import os
from pathlib import Path, PurePosixPath
import re
import sqlite3

if __package__:
    from . import hosting_provision as provision
    from .hosting import HostingError, NotFoundError
    from .hosting_runtime import runtime_project_name
    from .hosting_runtime_files import read_runtime_snapshot
    from .hosting_preflight import verify_runtime_bind_files
    from .hosting_storage import StorageSpec
else:
    import hosting_provision as provision
    from hosting import HostingError, NotFoundError
    from hosting_runtime import runtime_project_name
    from hosting_runtime_files import read_runtime_snapshot
    from hosting_preflight import verify_runtime_bind_files
    from hosting_storage import StorageSpec


def _compose_scope(project, customer_id, host_project):
    directory = project / ".hosting-runtime" / customer_id
    compose = provision.core.compose_command(project)
    if not compose:
        raise ValueError("Compose is unavailable; physical shutdown remains pending")
    command = compose + [
        "--project-name", runtime_project_name(customer_id, host_project),
        "--project-directory", str(directory), "--env-file", "/dev/null",
        "--file", str(directory / "compose.json")]
    # Preserve the selected Docker connection; inherited Compose project/files,
    # profiles and environment-file settings cannot widen the customer scope.
    env = {key: value for key, value in os.environ.items() if not key.startswith("COMPOSE_")}
    env["COMPOSE_DISABLE_ENV_FILE"] = "1"
    return command, env


def _container_ids(project, customer_id, host_project):
    name = runtime_project_name(customer_id, host_project)
    ids = provision._run(project, ["docker", "ps", "-aq", "--no-trunc", "--filter",
                                   "label=com.docker.compose.project=" + name]).split()
    if len(set(ids)) != len(ids) or any(not re.fullmatch(r"[0-9a-f]{64}", cid) for cid in ids):
        raise ValueError("Invalid customer container inventory")
    return ids


def _owned_containers(project, customer_id, host_project, storage_id, snapshot, *, container_ids=None):
    """Identify removable customer containers; labels alone are insufficient."""
    name = runtime_project_name(customer_id, host_project)
    compose = snapshot["compose"]
    if compose["volumes"] != {"c" + customer_id + "_data": {"external": True, "name": "meowhome-" + storage_id}}:
        raise ValueError("Customer configuration storage identity differs")
    ids = _container_ids(project, customer_id, host_project) if container_ids is None else container_ids
    if not ids:
        return {}
    rows = json.loads(provision._run(project, ["docker", "inspect", *ids]))
    if not isinstance(rows, list) or len(rows) != len(ids):
        raise ValueError("Incomplete customer container inventory")
    result = {}
    seen = set()
    for row in rows:
        try:
            cid = row["Id"]
            actual_labels = row["Config"]["Labels"]
            service_name = actual_labels["com.docker.compose.service"]
            service = compose["services"][service_name]
            if (cid not in ids or cid in seen or service_name in result
                    or actual_labels.get("com.docker.compose.project") != name
                    or actual_labels.get("com.docker.compose.oneoff") != "False"
                    or actual_labels.get("com.docker.compose.container-number") != "1"
                    or row["Image"] != service["image"]
                    or row["Config"]["Image"] != service["image"]
                    or row["Config"]["User"] != service["user"]):
                raise ValueError("Customer container identity differs")
            expected = {}
            for mount in service["volumes"]:
                target = mount["target"]
                source = (compose["volumes"][mount["source"]]["name"]
                          if mount["type"] == "volume" else mount["source"])
                expected[target] = (mount["type"], source, bool(mount.get("read_only", False)),
                                    mount.get("volume", {}).get("subpath"))
            declared = row["HostConfig"].get("Mounts") or []
            if len(declared) != len(expected) or row["HostConfig"].get("Binds"):
                raise ValueError("Customer container declared mounts differ")
            observed = {}
            aliases = set()
            def source_identity(target, kind, source):
                if kind == "bind" and target in expected and expected[target][0] == "bind" and source != expected[target][1]:
                    if not isinstance(source, str) or not source.startswith("/") or "\x00" in source:
                        raise ValueError("Invalid customer bind source")
                    aliases.add(target)
                    return expected[target][1]
                return source
            for mount in declared:
                target = mount["Target"]
                if target in observed:
                    raise ValueError("Duplicate customer mount")
                observed[target] = (mount["Type"], source_identity(target, mount["Type"], mount["Source"]), bool(mount.get("ReadOnly", False)),
                                    mount.get("VolumeOptions", {}).get("Subpath"))
            if observed != expected:
                raise ValueError("Customer container declared mounts differ")
            actual = {}
            tmpfs = {value.split(":", 1)[0] for value in service.get("tmpfs", [])}
            for mount in row["Mounts"]:
                target = mount["Destination"]
                if mount["Type"] == "tmpfs" and target in tmpfs:
                    continue
                if target in actual:
                    raise ValueError("Duplicate customer mount")
                actual[target] = (mount["Type"], mount.get("Name") if mount["Type"] == "volume"
                                  else source_identity(target, mount["Type"], mount["Source"]), not mount["RW"])
            if actual != {target: values[:3] for target, values in expected.items()}:
                raise ValueError("Customer container effective mounts differ")
            if aliases:
                directory = PurePosixPath(host_project) / ".hosting-runtime" / customer_id
                bindings = {target: str(PurePosixPath(expected[target][1]).relative_to(directory)) for target in aliases}
                helper_image = compose["services"].get("c" + customer_id + "_ftp", {}).get("image")
                if helper_image is None:
                    helper_image = provision.configured_ftp_image(project)
                verify_runtime_bind_files(project, cid, helper_image, str(directory), bindings)
            if row["State"]["Status"] not in {"created", "running", "paused", "restarting", "exited", "dead"}:
                raise ValueError("Customer container state cannot be verified")
            result[service_name] = {"id": cid, "state": row["State"]["Status"]}
            if row["State"]["Status"] == "running":
                result[service_name]["started_at"] = row["State"].get("StartedAt")
            seen.add(cid)
        except (KeyError, TypeError, AttributeError):
            raise ValueError("Customer container ownership cannot be verified") from None
    return result


def stop_runtime(project: Path, store, customer_id: str, request_id: str | None,
                 expected_revision: int) -> dict:
    """Commit suspension first; acknowledge physical stop only after observation."""
    intent = store.begin_managed_suspension(customer_id, request_id, expected_revision)
    request_id = intent["request_id"]
    result = {"customer_id": customer_id, "request_id": request_id,
              "customer_status": intent["customer"]["status"],
              "revision": intent["customer"]["revision"],
              "services_stopped": False, "stop_pending": intent["state"] == "pending"}
    project = Path(project)
    try:
        if os.name != "posix" or os.geteuid() != 0:
            raise ValueError("Physical customer shutdown requires WSL root")
        provision.assert_engine(project, required=True)
        values = provision.core.read_env(project / ".env", strict_keys=("MEOWHOME_HOST_PROJECT_DIR",))
        host = provision.configured_host_project(project, values)
        adapter_args = {"host_project": host} if host != str(project) else {}
        with provision._preparation_lock(project / ".hosting-storage"):
            current = store.get_managed_lifecycle_intent(customer_id, request_id)
            result.update(customer_status=current["customer"]["status"], revision=current["customer"]["revision"],
                          stop_pending=current["state"] == "pending")
            if (current["state"] not in {"pending", "completed"} or current["action"] != "suspend"
                    or current["customer"]["status"] != "suspended"
                    or current["customer"]["revision"] != current["reserved_revision"]):
                raise ValueError("Customer suspension was superseded")
            storage = store.get_customer_storage(customer_id)
            spec = StorageSpec(storage["storage_id"], storage["filesystem_uuid"],
                               storage["size_bytes"], storage["inode_limit"])
            configuration = project / ".hosting-runtime" / customer_id
            try:
                identity = store.get_customer_runtime(customer_id)
            except NotFoundError:
                identity = None
            ids = _container_ids(project, customer_id, host)
            if not ids:
                # Identity reservation can precede the first bundle publication.
                # No configuration is needed to prove an empty, unreferenced scope.
                snapshot, owned = None, {}
            else:
                if identity is None:
                    raise ValueError("Containers exist without a customer runtime identity")
                snapshot = read_runtime_snapshot(project, customer_id, identity["uid"], identity["gid"])
                owned = _owned_containers(project, customer_id, host, spec.resource_id, snapshot, container_ids=ids)
            if owned:
                if current["state"] != "pending":
                    raise ValueError("Completed shutdown has unexpected containers; submit a new suspension")
                command, env = _compose_scope(project, customer_id, host)
                services = sorted(owned)
                provision._run(project, command + ["stop", "--timeout", "20", *services],
                               timeout=120, env=env)
                stopped = _owned_containers(project, customer_id, host, spec.resource_id, snapshot)
                if (set(stopped) != set(owned)
                        or any(stopped[s]["id"] != owned[s]["id"] or stopped[s]["state"] not in {"exited", "created", "dead"}
                               for s in stopped)):
                    raise ValueError("Customer shutdown could not be verified")
                provision._run(project, command + ["rm", "--force", *services], timeout=120, env=env)
            provision._require_idle_runtime(project, spec, configuration, **adapter_args)
            if _container_ids(project, customer_id, host):
                raise ValueError("Customer containers remain")
            completed = store.complete_managed_suspension(customer_id, request_id)
            result.update(revision=completed["customer"]["revision"], services_stopped=True, stop_pending=False)
    except (ValueError, OSError, HostingError, sqlite3.Error):
        # Another trusted operation can supersede a completed receipt while an
        # engine or mapping check is failing. Return the newest readable policy,
        # not an assertion that the initial suspension is still current.
        try:
            current = store.get_managed_lifecycle_intent(customer_id, request_id)
            result.update(customer_status=current["customer"]["status"], revision=current["customer"]["revision"],
                          stop_pending=current["state"] == "pending")
        except (HostingError, OSError, sqlite3.Error):
            pass  # The initial committed receipt is the last observed policy.
        # The policy commit is durable. Never echo Docker output or imply that
        # a daemon outage undid the suspension or terminated existing processes.
        result["error"] = ("Physical shutdown is unverified. " +
                           ("Retry the same request." if result["stop_pending"] else
                            "Submit a new suspension using the current customer revision."))
    return result


def suspend_customer(project: Path, store, customer_id: str, expected_revision: int) -> dict:
    """Preserve unmanaged policy behavior; managed suspensions share the stop path."""
    try:
        store.get_customer_storage(customer_id)
    except NotFoundError:
        return store.set_customer_status(customer_id, "suspended", expected_revision)
    return stop_runtime(project, store, customer_id, None, expected_revision)

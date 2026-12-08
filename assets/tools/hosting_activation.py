"""Operator-only activation of an isolated, web-only customer runtime."""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from pathlib import Path

if __package__:
    from . import hosting_lifecycle as lifecycle
    from . import hosting_provision as provision
    from .hosting import HostingError, ConflictError, NotFoundError
    from .hosting_runtime import render_runtime, runtime_project_name
    from .hosting_runtime_files import read_runtime_snapshot, replacement_pending
    from .hosting_storage import StorageAdapter, StorageError, StorageSpec
    from .hosting_web_network import require_idle_web_network
    from .hosting_web_boundary import WebBoundaryMismatch, verify_web_boundary
    from .hosting_web_mounts import verify_web_mounts
    from .hosting_web_readiness import verify_web_readiness
else:
    import hosting_lifecycle as lifecycle
    import hosting_provision as provision
    from hosting import HostingError, ConflictError, NotFoundError
    from hosting_runtime import render_runtime, runtime_project_name
    from hosting_runtime_files import read_runtime_snapshot, replacement_pending
    from hosting_storage import StorageAdapter, StorageError, StorageSpec
    from hosting_web_network import require_idle_web_network
    from hosting_web_boundary import WebBoundaryMismatch, verify_web_boundary
    from hosting_web_mounts import verify_web_mounts
    from hosting_web_readiness import verify_web_readiness


_IMAGE_KEYS = {role: "MEOWHOME_CUSTOMER_" + role.upper() + "_IMAGE"
               for role in ("web", "php", "db", "ftp")}
_ENV_KEYS = {"MEOWHOME_HOST_PROJECT_DIR", "MEOWHOME_CUSTOMER_FTP_ENABLED",
             "MEOWHOME_CUSTOMER_UID_MIN", "MEOWHOME_CUSTOMER_UID_MAX", "PUID", "PGID",
             *_IMAGE_KEYS.values()}


def _config(project):
    policy = provision.engine_policy(project)
    if policy["mode"] != "multi":
        raise ValueError("Web activation requires multi hosting mode")
    env_file = project / ".env"
    values = provision.core.read_env(env_file, strict_keys=tuple(_ENV_KEYS))
    if values.get("MEOWHOME_CUSTOMER_FTP_ENABLED", "0") not in {"0", "1"}:
        raise ValueError("MEOWHOME_CUSTOMER_FTP_ENABLED must be 0 or 1")
    return policy, {key: values[key] for key in _ENV_KEYS if key in values}


def _records(store, customer_id, expected_revision, request_id):
    if request_id is not None:
        candidate = store.get_managed_activation_candidate(customer_id, request_id)
        intent = candidate["intent"]
        if intent["expected_revision"] != expected_revision or intent["ftp_generation_sha256"] is not None:
            raise ConflictError("Pending request differs from the web activation request")
        return candidate

    customer = next((row for row in store.list_customers() if row["id"] == customer_id), None)
    if customer is None:
        raise NotFoundError("Customer not found")
    if customer["status"] != "suspended" or customer["revision"] != expected_revision:
        raise ConflictError("Web activation requires the current suspended customer revision")
    try:
        intent = store.get_managed_lifecycle_intent(customer_id)
    except NotFoundError:
        pass
    else:
        if intent["state"] == "pending":
            raise ConflictError("Customer has pending lifecycle work")
    return {"customer": customer, "identity": store.get_customer_runtime(customer_id),
            "storage": store.get_customer_storage(customer_id),
            "sites": [site for site in store.list_site_domains() if site["customer_id"] == customer_id],
            "intent": None, "target_status": "active"}


def _canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _inspect_storage(adapter, spec):
    try:
        return adapter.inspect(spec, create_lock=False, include_file_identity=True)
    except (StorageError, OSError):
        raise ValueError("Prepared customer storage image geometry could not be verified") from None


def _verify_identity(project, identity, settings, host):
    unavailable = provision.collect_unavailable_ids(
        project, {role: settings.get(key, "") for role, key in _IMAGE_KEYS.items()},
        provision._number(settings, "PUID"), provision._number(settings, "PGID"), host_project=host)
    if identity["uid"] in unavailable or identity["gid"] in unavailable:
        raise ValueError("Reserved customer identity now conflicts; web verification refused")


def _operator_project(project, expected_revision):
    if type(expected_revision) is not int or expected_revision < 1:
        raise ValueError("Invalid customer revision")
    if os.name != "posix" or getattr(os, "geteuid", lambda: -1)() != 0:
        raise ValueError("Web activation verification requires WSL root")
    return Path(project)


def _web_bundle(project, customer_id, host, records, images):
    identity, storage = records["identity"], records["storage"]
    if identity["profile_id"] != "isolated-v2":
        raise ConflictError("Web activation requires isolated-v2 runtime identity")
    target_customer = dict(records["customer"], status=records["target_status"])
    desired = render_runtime(target_customer, identity, storage, records["sites"],
                             {role: images[role] for role in ("web", "php", "db")}, host)
    uid, gid = identity["uid"], identity["gid"]
    if replacement_pending(project, customer_id, uid, gid):
        raise ConflictError("Customer runtime has a pending bundle replacement")
    snapshot = read_runtime_snapshot(project, customer_id, uid, gid)
    if snapshot["manifest"]["version"] != 1:
        raise ValueError("Web activation requires a web-only runtime bundle")
    if (_canonical_json(snapshot["compose"]) != _canonical_json(desired["compose"])
            or any(snapshot["files"].get(name) != data.encode() for name, data in desired["files"].items())):
        raise ConflictError("Prepared customer runtime differs from current web definitions")
    return snapshot


def _idle_plan_locked(project, store, customer_id, expected_revision, request_id):
    policy, settings = _config(project)
    if provision.assert_engine(project, required=True)["id"] != policy["engine_id"]:
        raise ConflictError("Docker engine policy changed during web activation verification")
    host = provision.configured_host_project(project, settings)
    storage_root = project / ".hosting-storage"
    records = _records(store, customer_id, expected_revision, request_id)
    identity, storage = records["identity"], records["storage"]
    images = {role: settings.get(key, "") for role, key in _IMAGE_KEYS.items()}
    snapshot = _web_bundle(project, customer_id, host, records, images)
    uid, gid = identity["uid"], identity["gid"]
    manifest_sha256 = snapshot["manifest_sha256"]
    spec = StorageSpec(storage["storage_id"], storage["filesystem_uuid"],
                       storage["size_bytes"], storage["inode_limit"])
    adapter = StorageAdapter(storage_root)
    geometry = _inspect_storage(adapter, spec)
    if lifecycle._container_ids(project, customer_id, host):
        raise ValueError("Customer Compose scope already contains containers")
    network_id = require_idle_web_network(project, customer_id, host)
    binding = provision.observe_storage_binding(project, spec, geometry["file_identity"], host)
    source = {"version": 2, "policy": policy, "settings": settings,
              "manifest_sha256": manifest_sha256, "network_id": network_id,
              "storage": geometry, "storage_inode_limit": spec.inode_limit, "binding": binding}
    source_sha256 = hashlib.sha256(_canonical_json(source).encode()).hexdigest()
    intent = records["intent"]
    if intent and (intent["source_sha256"], intent["manifest_sha256"]) != (source_sha256, manifest_sha256):
        raise ConflictError("Pending web activation sources changed")

    directory = project / ".hosting-runtime" / customer_id
    provision._require_idle_runtime(project, spec, directory, host_project=host)
    _verify_identity(project, identity, settings, host)
    if (_config(project) != (policy, settings)
            or provision.assert_engine(project, required=True)["id"] != policy["engine_id"]
            or lifecycle._container_ids(project, customer_id, host)
            or require_idle_web_network(project, customer_id, host) != network_id
            or _inspect_storage(adapter, spec) != geometry
            or provision.observe_storage_binding(project, spec, geometry["file_identity"], host) != binding
            or _records(store, customer_id, expected_revision, request_id) != records
            or replacement_pending(project, customer_id, uid, gid)
            or read_runtime_snapshot(project, customer_id, uid, gid)["manifest_sha256"] != manifest_sha256):
        raise ConflictError("Web activation inputs changed during verification")

    plan = {"customer_id": customer_id, "expected_revision": expected_revision,
            "compose_project": runtime_project_name(customer_id, host),
            "source_sha256": source_sha256, "manifest_sha256": manifest_sha256}
    context = {"host": host, "settings": settings, "policy": policy, "spec": spec, "geometry": geometry,
               "binding": binding, "network": network_id, "snapshot": snapshot, "records": records, "plan": plan}
    return plan, context


def plan_web_activation(project: Path, store, customer_id: str, expected_revision: int,
                        *, request_id: str | None = None) -> dict:
    """Validate the web bundle against current sources before any customer start.

    Pass the original revision and request ID to verify a pending receipt while
    its scope is still idle. Returned digests may bind a subsequent policy intent.
    The plan checks the image, its loop attachment and the volume declaration.
    Effective service mounts, live isolation and readiness remain start checks.
    """
    project = _operator_project(project, expected_revision)
    with provision._preparation_lock(project / ".hosting-storage", create=False):
        plan, _ = _idle_plan_locked(project, store, customer_id, expected_revision, request_id)
        return plan


def _source_fence(project, store, cid, request_id, ctx, *, physical=False):
    records = ctx["records"]
    current = store.get_managed_activation_candidate(cid, request_id)
    intent = current["intent"]
    if (intent["source_sha256"] != ctx["plan"]["source_sha256"]
            or intent["manifest_sha256"] != ctx["plan"]["manifest_sha256"]
            or intent["ftp_generation_sha256"] is not None
            or current["customer"] != dict(records["customer"], revision=intent["reserved_revision"])
            or any(current[key] != records[key] for key in ("identity", "storage", "sites"))
            or _config(project) != (ctx["policy"], ctx["settings"])
            or provision.assert_engine(project, required=True)["id"] != ctx["policy"]["engine_id"]):
        raise ConflictError("Web activation inputs no longer match the reserved request")
    identity = records["identity"]
    if (replacement_pending(project, cid, identity["uid"], identity["gid"])
            or read_runtime_snapshot(project, cid, identity["uid"], identity["gid"])["manifest_sha256"]
            != intent["manifest_sha256"]):
        raise ConflictError("Web activation bundle changed")
    if physical:
        spec, geometry = ctx["spec"], ctx["geometry"]
        if (_inspect_storage(StorageAdapter(project / ".hosting-storage"), spec) != geometry
                or provision.observe_storage_binding(project, spec, geometry["file_identity"], ctx["host"]) != ctx["binding"]):
            raise ConflictError("Web activation storage changed")


def _verify_layout(project, ctx):
    spec, identity = ctx["spec"], ctx["records"]["identity"]
    sites = sorted(s["id"] for s in ctx["records"]["sites"])
    if not sites:
        raise ValueError("Web start requires a prepared site")
    compose = provision.core.compose_command(project)
    if not compose:
        raise ValueError("Compose is unavailable")
    observed = provision._helper(project, compose, spec, "verify-sites", identity=identity,
                                 volume=ctx["binding"]["volume"], site_ids=sites, host_project=ctx["host"],
                                 build=False, timeout=120)
    if observed != {"ready": True, "resource_id": spec.resource_id, "uid": identity["uid"],
                    "gid": identity["gid"], "profile_id": "isolated-v2", "site_ids": sites}:
        raise ValueError("Existing customer site layout cannot be verified")


def _service_snapshot(project, cid, ctx, *, running, previous=None, network_id=None):
    owned = lifecycle._owned_containers(project, cid, ctx["host"], ctx["spec"].resource_id, ctx["snapshot"])
    ids = {name: row["id"] for name, row in owned.items()}
    if previous is not None:
        if ids != {name: row["id"] for name, row in previous.items()} or any(
                row["state"] == "running" and owned[name] != row for name, row in previous.items()):
            raise ConflictError("Customer services changed during verification")
    observed_net = verify_web_boundary(project, cid, ctx["host"], ctx["snapshot"], owned, running=running)
    if network_id is not None and observed_net != network_id:
        raise ConflictError("Customer network changed during start")
    provision._require_idle_runtime(project, ctx["spec"], project / ".hosting-runtime" / cid,
                                    host_project=ctx["host"], verified_ids=ids.values())
    return owned, observed_net


def _start_result(receipt, *, replay):
    return {"customer_id": receipt["customer_id"], "request_id": receipt["request_id"],
            "revision": receipt["customer"]["revision"], "customer_status": receipt["customer"]["status"],
            "already_completed": replay, "readiness_verified": None if replay else True}


def start_web_runtime(project, store, customer_id, request_id, expected_revision):
    """Create and start a closed web-only scope; authorize only after physical verification."""
    project = _operator_project(project, expected_revision)
    store._lifecycle_request_id(request_id)
    failure_types = (ValueError, OSError, HostingError, sqlite3.Error)
    abort_revision = None
    mutation_timed_out = False
    with provision._preparation_lock(project / ".hosting-storage", create=False):
        try:
            intent = store.get_managed_lifecycle_intent(customer_id, request_id)
        except NotFoundError:
            intent = None
        if intent is not None:
            if (intent["action"] != "activate" or intent["expected_revision"] != expected_revision
                    or intent["ftp_generation_sha256"] is not None or intent["state"] == "superseded"):
                raise ConflictError("Managed web start request is stale or conflicts")
            if intent["state"] == "completed":
                store._require_current_lifecycle(intent, intent["customer"])
                return _start_result(intent, replay=True)
        phase = "preflight"
        try:
            plan, ctx = _idle_plan_locked(project, store, customer_id, expected_revision, request_id if intent else None)
            if intent is None:
                intent = store.begin_managed_activation(customer_id, request_id, expected_revision,
                                                        plan["source_sha256"], plan["manifest_sha256"])
            phase = "site-layout"
            _source_fence(project, store, customer_id, request_id, ctx)
            _verify_layout(project, ctx)
            command, env = lifecycle._compose_scope(project, customer_id, ctx["host"])
            services = sorted(ctx["snapshot"]["compose"]["services"])
            phase = "create"
            if (lifecycle._container_ids(project, customer_id, ctx["host"])
                    or require_idle_web_network(project, customer_id, ctx["host"]) != ctx["network"]):
                raise ConflictError("Customer scope changed before creation")
            provision._require_idle_runtime(project, ctx["spec"], project / ".hosting-runtime" / customer_id,
                                            host_project=ctx["host"])
            _source_fence(project, store, customer_id, request_id, ctx, physical=True)
            provision._run(project, command + ["create", "--no-build", "--pull", "never", "--no-recreate", *services],
                           env=env, timeout=120, scoped_mutation=True)
            phase = "created-boundaries"
            created, net = _service_snapshot(project, customer_id, ctx, running=False, network_id=ctx["network"])
            phase = "start"
            _source_fence(project, store, customer_id, request_id, ctx)
            provision._run(project, command + ["start", *services], env=env, timeout=120,
                           scoped_mutation=True)
            phase = "running-boundaries"
            owned, _ = _service_snapshot(project, customer_id, ctx, running=True, previous=created, network_id=net)
            phase = "effective-mounts"
            verify_web_mounts(project, ctx["snapshot"], owned, ctx["binding"], ctx["binding"]["helper_image"])
            phase = "service-readiness"
            verify_web_readiness(project, customer_id, owned)
            phase = "final-verification"
            _verify_identity(project, ctx["records"]["identity"], ctx["settings"], ctx["host"])
            _source_fence(project, store, customer_id, request_id, ctx, physical=True)
            _service_snapshot(project, customer_id, ctx, running=True, previous=owned, network_id=net)
            return _start_result(store.complete_managed_activation(customer_id, request_id), replay=False)
        except failure_types as failure:
            mutation_timed_out = isinstance(failure, provision.ScopedMutationTimeout)
            failure_check = failure.check if isinstance(failure, WebBoundaryMismatch) else None
            if intent is None:
                raise
            current = store.get_managed_lifecycle_intent(customer_id, request_id)
            if current["state"] == "completed":
                store._require_current_lifecycle(current, current["customer"])
                return _start_result(current, replay=True)
            if current["state"] == "pending":
                try:
                    store.begin_managed_suspension(customer_id, None, current["reserved_revision"])
                    abort_revision = current["reserved_revision"]
                except ConflictError:
                    pass  # A concurrent suspension owns the physical stop.
    result = {"customer_id": customer_id, "request_id": request_id, "failed_phase": phase,
              "readiness_verified": False,
              "error": "Managed web start did not complete. Inspect runtime-state before issuing a new start."}
    if failure_check is not None:
        result["failure_check"] = failure_check
    # A daemon request can still be in flight after the Compose client timed out.
    # An empty inventory in this attempt cannot acknowledge physical shutdown.
    stopped = None
    if abort_revision is not None and not mutation_timed_out:
        try:
            stopped = lifecycle.stop_runtime(project, store, customer_id, None, abort_revision)
        except ConflictError:
            pass
    latest = store.get_managed_lifecycle_intent(customer_id)
    result.update(customer_status=latest["customer"]["status"], revision=latest["customer"]["revision"],
                  stop_pending=latest["action"] == "suspend" and latest["state"] == "pending")
    if stopped and latest["request_id"] == stopped["request_id"]:
        result["services_stopped"] = stopped["services_stopped"]
    if result["stop_pending"]:
        result["retry_suspend_revision"] = latest["expected_revision"]
        if latest["request_id"].startswith("legacy-suspend:"):
            result["retry_suspend_command"] = "suspend"
        else:
            result.update(retry_suspend_command="runtime-stop", retry_suspend_request_id=latest["request_id"])
    return result

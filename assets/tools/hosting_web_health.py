"""Observe a currently authorized, running web-only customer runtime."""
from __future__ import annotations

import os
from pathlib import Path

if __package__:
    from . import hosting_activation as activation, hosting_provision as provision
    from .hosting import ConflictError
    from .hosting_storage import StorageAdapter, StorageSpec
else:
    import hosting_activation as activation
    import hosting_provision as provision
    from hosting import ConflictError
    from hosting_storage import StorageAdapter, StorageSpec


WEB_HEALTH_REFUSED = {
    "readiness_verified": False,
    "error": "Managed web runtime health could not be verified.",
}


def verify_web_health(project: Path, store, customer_id: str) -> dict:
    """Verify observed services against the current completed activation."""
    if os.name != "posix" or os.geteuid() != 0:
        raise ValueError("Managed web runtime health requires WSL root")
    project = Path(project)
    storage_root = project / ".hosting-storage"
    with provision._preparation_lock(storage_root, create=False):
        records = store.get_managed_web_health_candidate(customer_id)
        policy, settings = activation._config(project)
        if provision.assert_engine(project, required=True)["id"] != policy["engine_id"]:
            raise ConflictError("Docker engine changed")
        host = provision.configured_host_project(project, settings)
        activation._verify_identity(project, records["identity"], settings, host)
        images = {role: settings.get(key, "") for role, key in activation._IMAGE_KEYS.items()}
        snapshot = activation._web_bundle(project, customer_id, host, records, images)
        manifest = records["intent"]["manifest_sha256"]
        if snapshot["manifest_sha256"] != manifest:
            raise ConflictError("Customer runtime manifest changed")

        storage = records["storage"]
        spec = StorageSpec(storage["storage_id"], storage["filesystem_uuid"],
                           storage["size_bytes"], storage["inode_limit"])
        ctx = {"host": host, "spec": spec, "snapshot": snapshot}
        owned, network = activation._service_snapshot(project, customer_id, ctx, running=True)
        adapter = StorageAdapter(storage_root)
        geometry = activation._inspect_storage(adapter, spec)
        binding = provision.observe_storage_binding(project, spec, geometry["file_identity"], host)
        activation.verify_web_mounts(project, snapshot, owned, binding, binding["helper_image"])
        activation.verify_web_readiness(project, customer_id, owned)

        if (activation._config(project) != (policy, settings)
                or provision.assert_engine(project, required=True)["id"] != policy["engine_id"]
                or activation._web_bundle(project, customer_id, host, records, images) != snapshot
                or activation._inspect_storage(adapter, spec) != geometry
                or provision.observe_storage_binding(project, spec, geometry["file_identity"], host) != binding):
            raise ConflictError("Customer runtime changed during health verification")
        activation._service_snapshot(project, customer_id, ctx, running=True, previous=owned, network_id=network)
        if store.get_managed_web_health_candidate(customer_id) != records:
            raise ConflictError("Customer runtime changed during health verification")
        return {"customer_id": customer_id, "revision": records["customer"]["revision"],
                "customer_status": records["customer"]["status"], "readiness_verified": True}

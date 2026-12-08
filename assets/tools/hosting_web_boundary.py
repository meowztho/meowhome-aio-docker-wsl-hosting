"""Verify effective Docker boundaries for created or running web-only services."""
from __future__ import annotations

import json
import re

if __package__:
    from .hosting_provision import _run
    from .hosting_web_network import observe_web_network
else:
    from hosting_provision import _run
    from hosting_web_network import observe_web_network


class WebBoundaryMismatch(ValueError):
    def __init__(self, role, check):
        self.check = f"{role}.{check}"
        super().__init__(f"Customer web container boundary could not be verified ({role}: {check})")


def verify_web_boundary(project, customer_id, host, snapshot, owned, *, running: bool) -> str:
    """Verify the exact mount-checked services and their isolated network without starting them."""
    refused = "Customer web container boundary could not be verified"
    prefix = "c" + customer_id + "_"
    roles = {prefix + role: role for role in ("web", "php", "db")}
    services = snapshot["compose"]["services"]
    if type(running) is not bool or set(owned) != set(roles) or set(services) != set(roles):
        raise ValueError(refused)
    expected_state = "running" if running else "created"

    try:
        ids = {record["id"]: name for name, record in owned.items()}
        if (len(ids) != len(roles) or any(not re.fullmatch(r"[0-9a-f]{64}", cid) for cid in ids)
                or any(record["state"] != expected_state for record in owned.values())):
            raise ValueError(refused)
        image_ids = {service["image"] for service in services.values()}
        if any(not re.fullmatch(r"sha256:[0-9a-f]{64}", iid) for iid in image_ids):
            raise ValueError(refused)
        image_rows = json.loads(_run(project, ["docker", "image", "inspect", *sorted(image_ids)]))
        images = {row["Id"]: row["Config"] for row in image_rows}
        rows = json.loads(_run(project, ["docker", "container", "inspect", *ids]))
        if (not isinstance(image_rows, list) or len(image_rows) != len(image_ids) or set(images) != image_ids
                or not isinstance(rows, list) or len(rows) != len(ids) or {row["Id"] for row in rows} != set(ids)):
            raise ValueError(refused)
        for row in rows:
            name = ids[row["Id"]]
            if running:
                started = row["State"].get("StartedAt")
                if (not isinstance(started, str) or not re.fullmatch(
                        r"[1-9][0-9]{3}-[0-9]{2}-[0-9]{2}T[0-9:]{8}(?:\.[0-9]{1,9})?Z", started)
                        or started != owned[name].get("started_at")):
                    raise WebBoundaryMismatch(roles[name], "state")
            _verify_web_container(row, services[name], images[services[name]["image"]],
                                  roles[name], expected_state, running)
    except (KeyError, IndexError, TypeError, AttributeError, json.JSONDecodeError):
        raise ValueError(refused) from None

    network = observe_web_network(project, customer_id, host, web_id=owned[prefix + "web"]["id"], running=running)
    if not network:
        raise ValueError(refused)
    return network


def _verify_web_container(row, service, image, role, expected_state, running):
    host, config, state = row["HostConfig"], row["Config"], row["State"]
    net = row["NetworkSettings"]
    entrypoint = image.get("Entrypoint") or []
    command = service["command"]
    env = dict(entry.split("=", 1) for entry in image.get("Env") or [])
    env.update(service.get("environment", {}))
    actual_env = config.get("Env") or []
    if (row["Image"] != service["image"] or config["Image"] != service["image"]
            or config["User"] != service["user"] or config["Cmd"] != command
            or (config.get("Entrypoint") or []) != entrypoint
            or len(actual_env) != len(env) or dict(entry.split("=", 1) for entry in actual_env) != env
            or config.get("WorkingDir", "") != image.get("WorkingDir", "")
            or [row["Path"], *(row["Args"] or [])] != [*entrypoint, *command]):
        raise WebBoundaryMismatch(role, "process")
    if (state["Status"] != expected_state or state["Running"] is not running
            or any(state[key] is not False for key in ("Paused", "Restarting", "Dead"))):
        raise WebBoundaryMismatch(role, "state")

    expected_tmpfs = dict(item.split(":", 1) for item in service["tmpfs"])
    log = service["logging"]
    if (host["ReadonlyRootfs"] is not True or host["Privileged"] is not False
            or [cap.removeprefix("CAP_") for cap in host["CapDrop"]] != service["cap_drop"]
            or host["SecurityOpt"] not in (["no-new-privileges"], ["no-new-privileges:true"])
            or host.get("IpcMode") not in ("private", "shareable")
            or host.get("CgroupnsMode") not in (None, "", "private")
            or any(host.get(key) for key in ("CapAdd", "Devices", "DeviceRequests", "DeviceCgroupRules",
                       "Links", "VolumesFrom", "Sysctls", "AutoRemove", "PidMode", "UTSMode", "UsernsMode",
                       "Cgroup", "CgroupParent", "Init", "GroupAdd"))):
        raise WebBoundaryMismatch(role, "privilege")
    if (host["Memory"] != int(service["mem_limit"].removesuffix("m")) * 1024**2
            or host["MemorySwap"] != int(service["memswap_limit"].removesuffix("m")) * 1024**2
            or host["NanoCpus"] != int(service["cpus"] * 10**9)
            or host["PidsLimit"] != service["pids_limit"]
            or host["ShmSize"] != int(service["shm_size"].removesuffix("m")) * 1024**2
            or host["LogConfig"] != {"Type": log["driver"], "Config": log["options"]}):
        raise WebBoundaryMismatch(role, "resource_limits")
    if host["Tmpfs"] != expected_tmpfs:
        raise WebBoundaryMismatch(role, "tmpfs")
    # Lifecycle has already checked the declared and effective mount identities.
    # An altered bind propagation or recursive read-only override can still
    # weaken those identities without changing the paths or the top-level mode.
    for mount in host.get("Mounts") or []:
        if mount["Type"] == "bind":
            options = mount.get("BindOptions") or {}
            if (options.get("Propagation") not in (None, "", "rprivate")
                    or options.get("ReadOnlyNonRecursive") or options.get("NonRecursive")):
                raise WebBoundaryMismatch(role, "binds")
    for mount in row.get("Mounts") or []:
        if mount["Type"] == "bind" and mount.get("Propagation") not in (None, "", "rprivate"):
            raise WebBoundaryMismatch(role, "binds")
    if host["RestartPolicy"] != {"Name": "no", "MaximumRetryCount": 0}:
        raise WebBoundaryMismatch(role, "restart_policy")
    if ((host.get("Dns") or []) != service.get("dns", [])
            or any(host.get(key) for key in ("ExtraHosts", "DnsOptions", "DnsSearch"))):
        raise WebBoundaryMismatch(role, "dns")

    ports = net.get("Ports") or {}
    if (host["PublishAllPorts"] is not False or host.get("PortBindings")
            or not isinstance(ports, dict) or any(binding is not None for binding in ports.values())):
        raise WebBoundaryMismatch(role, "published_ports")
    if role != "web":
        networks = net.get("Networks") or {}
        if host["NetworkMode"] != "none" or not isinstance(networks, dict) or set(networks) - {"none"}:
            raise WebBoundaryMismatch(role, "networks")

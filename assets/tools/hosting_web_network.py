"""Observe the Docker network before starting a prepared web-only customer."""
from __future__ import annotations

import ipaddress
import json
import re

if __package__:
    from .hosting_provision import _run, inspect_container_batches
    from .hosting_runtime import runtime_project_name
else:
    from hosting_provision import _run, inspect_container_batches
    from hosting_runtime import runtime_project_name


def observe_web_network(project, customer_id, host_project, *, web_id=None, running=False):
    """Validate the isolated network and refuse every reference except the owned web service."""
    scope = runtime_project_name(customer_id, host_project)
    key = "c" + customer_id + "_webnet"
    name = scope + "_" + key
    refused = "Customer web network isolation or ownership could not be verified"

    def networks(selector):
        rows = _run(project, ["docker", "network", "ls", "--no-trunc", "--filter", selector,
                              "--format", "{{.ID}} {{.Name}}"]).splitlines()
        result = {}
        for row in rows:
            fields = row.split()
            if len(fields) != 2 or not re.fullmatch(r"[0-9a-f]{64}", fields[0]) or fields[0] in result:
                raise ValueError(refused)
            result[fields[0]] = fields[1]
        return result

    named = {i: n for i, n in networks("name=" + name).items() if n == name}
    if len(named) > 1 or named != networks("label=com.docker.compose.project=" + scope):
        raise ValueError(refused)
    network_id = next(iter(named), None)
    if web_id is not None and network_id is None:
        raise ValueError(refused)
    if network_id:
        rows = json.loads(_run(project, ["docker", "network", "inspect", network_id]))
        if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict):
            raise ValueError(refused)
        row = rows[0]
        opts = {"com.docker.network.bridge.gateway_mode_" + family: "isolated" for family in ("ipv4", "ipv6")}
        labels = row.get("Labels")
        ipam = row.get("IPAM")
        if (not isinstance(ipam, dict) or ipam.get("Driver") != "default" or ipam.get("Options") not in ({}, None)
                or not isinstance(ipam.get("Config"), list) or len(ipam["Config"]) != 2):
            raise ValueError(refused)
        families = set()
        for subnet in ipam["Config"]:
            if not isinstance(subnet, dict) or set(subnet) != {"Subnet"} or not isinstance(subnet["Subnet"], str):
                raise ValueError(refused)
            try:
                families.add(ipaddress.ip_network(subnet["Subnet"]).version)
            except ValueError:
                raise ValueError(refused) from None
        endpoints = row.get("Containers")
        allowed = {web_id} if web_id else set()
        if (row.get("Id") != network_id or row.get("Name") != name
                or row.get("Scope") != "local" or row.get("Driver") != "bridge"
                or any(row.get(k) is not True for k in ("Internal", "EnableIPv4", "EnableIPv6"))
                or any(row.get(k) is not False for k in ("Attachable", "Ingress", "ConfigOnly"))
                or row.get("ConfigFrom") != {"Network": ""} or families != {4, 6}
                or not isinstance(endpoints, dict) or not set(endpoints) <= allowed
                or running and set(endpoints) != allowed
                or not isinstance(labels, dict) or labels.get("com.docker.compose.project") != scope
                or labels.get("com.docker.compose.network") != key
                or row.get("Options") not in (opts, {**opts, "com.docker.network.enable_ipv4": "true"})):
            raise ValueError(refused)

    # Stopped and created containers need not appear in network inspect's endpoint list.
    fields = '{"id":{{json .Id}},"mode":{{json .HostConfig.NetworkMode}},"networks":{{json .NetworkSettings.Networks}}}'
    seen_web = False
    for batch, lines in inspect_container_batches(project, fields, full_ids=True):
        for cid, line in zip(batch, lines):
            item = json.loads(line)
            if not isinstance(item, dict) or set(item) != {"id", "mode", "networks"} or item["id"] != cid:
                raise ValueError(refused)
            mode, attachments = item["mode"], item["networks"]
            if not isinstance(mode, str) or attachments is not None and not isinstance(attachments, dict):
                raise ValueError(refused)
            references = mode == name or bool(network_id and re.fullmatch("[0-9a-f]+", mode)
                                               and network_id.startswith(mode))
            if cid == web_id:
                seen_web = True
                if (not references or set(attachments or {}) - {name}
                        or running and set(attachments or {}) != {name}):
                    raise ValueError(refused)
            elif references:
                raise ValueError(refused)
            for attached_name, endpoint in (attachments or {}).items():
                if not isinstance(endpoint, dict) or not isinstance(endpoint.get("NetworkID"), str):
                    raise ValueError(refused)
                if cid == web_id:
                    if endpoint["NetworkID"] not in ({network_id} if running else {"", network_id}):
                        raise ValueError(refused)
                elif attached_name == name or network_id and endpoint["NetworkID"] == network_id:
                    raise ValueError(refused)
    if web_id is not None and not seen_web:
        raise ValueError(refused)
    return network_id


def require_idle_web_network(project, customer_id, host_project):
    """Return an existing empty isolated bridge ID, or None if not created yet."""
    return observe_web_network(project, customer_id, host_project)

import copy
import json
from pathlib import Path
import unittest
from unittest.mock import call, patch

from assets.tools import hosting_web_boundary as boundary
from assets.tools import hosting_web_network as network


class WebBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.host = "/srv/meowhome"
        self.project = Path(self.host)
        self.customer = "a" * 32
        self.network = "e" * 64
        self.owned = {}
        self.services = {}
        self.rows = []
        self.images = []
        for n, role in enumerate(("web", "php", "db"), 1):
            name = f"c{self.customer}_{role}"
            cid = str(n) * 64
            tag = "sha256:" + cid
            service = dict(image=tag, user="23000:23000", command=[role, "--test"], cap_drop=["ALL"],
                           mem_limit="96m", memswap_limit="96m", cpus=0.5, pids_limit=64, shm_size="16m",
                           tmpfs=["/tmp:rw,nosuid,nodev,noexec,size=8m,mode=1770,uid=23000,gid=23000"],
                           logging={"driver": "local", "options": {"max-size": "1m", "max-file": "2"}})
            if role == "web":
                service["dns"] = ["127.0.0.1"]
            if role == "db":
                service["environment"] = {"MYSQL_DATABASE": "app"}
            command, entrypoint = service["command"], ["entrypoint"] if role == "db" else None
            image = dict(Entrypoint=entrypoint, Env=["PATH=/bin"], WorkingDir="/")
            self.images.append(dict(Id=tag, Config=image))
            self.rows.append(dict(Id=cid, Image=tag, Path=(entrypoint or command)[0],
                Args=[*command] if entrypoint else command[1:],
                Config=dict(Image=tag, User=service["user"], Cmd=command, Entrypoint=entrypoint,
                            Env=image["Env"] + ["MYSQL_DATABASE=app"] if role == "db" else image["Env"],
                            WorkingDir="/"),
                State=dict(Status="created", Running=False, Paused=False, Restarting=False, Dead=False),
                HostConfig=dict(Privileged=False, ReadonlyRootfs=True, PublishAllPorts=False, PortBindings={},
                    RestartPolicy={"Name": "no", "MaximumRetryCount": 0}, CapDrop=["CAP_ALL"], CapAdd=[],
                    SecurityOpt=["no-new-privileges"], Dns=service.get("dns", []), Memory=96*1024**2,
                    MemorySwap=96*1024**2, NanoCpus=500000000, PidsLimit=64, ShmSize=16*1024**2,
                    LogConfig={"Type": "local", "Config": service["logging"]["options"]},
                    Tmpfs=dict(item.split(":", 1) for item in service["tmpfs"]), IpcMode="private",
                    NetworkMode="expected_webnet" if role == "web" else "none"),
                NetworkSettings=dict(Ports={"8080/tcp": None}, Networks={})))
            self.owned[name] = {"id": cid, "state": "created"}
            self.services[name] = service

    def verify(self, rows=None, *, running=False):
        with patch.object(boundary, "_run", side_effect=[json.dumps(self.images), json.dumps(rows or self.rows)]) as run, \
                patch.object(boundary, "observe_web_network", return_value=self.network) as network:
            result = boundary.verify_web_boundary(self.project, self.customer, self.host,
                {"compose": {"services": self.services}}, self.owned, running=running)
        self.assertEqual(run.call_args_list, [
            call(self.project, ["docker", "image", "inspect", *[image["Id"] for image in self.images]]),
            call(self.project, ["docker", "container", "inspect", *[row["Id"] for row in self.rows]]),
        ])
        network.assert_called_once_with(self.project, self.customer, self.host, web_id=self.rows[0]["Id"], running=running)
        return result

    def test_created_then_running_use_observed_states(self):
        self.assertEqual(self.verify(), self.network)
        with self.assertRaises(ValueError):
            self.verify(running=True)
        for record, row in zip(self.owned.values(), self.rows):
            record["state"] = "running"
            record["started_at"] = "2026-11-19T12:23:45.200456789Z"
            row["State"].update(Status="running", Running=True, StartedAt=record["started_at"])
        self.assertEqual(self.verify(running=True), self.network)
        self.rows[0]["State"]["StartedAt"] = "2026-11-19T12:24:01Z"
        with self.assertRaisesRegex(ValueError, "state"):
            self.verify(running=True)

    def test_refuses_container_drift(self):
        for part, field, value in (
                ("Config", "Cmd", ["changed"]), ("Config", "Entrypoint", ["foreign"]),
                ("Config", "Env", ["LD_PRELOAD=/tmp/library"]), ("State", "Running", True),
                ("HostConfig", "Memory", 0), ("HostConfig", "NanoCpus", 0),
                ("HostConfig", "CapAdd", ["SYS_ADMIN"]), ("HostConfig", "Privileged", True),
                ("HostConfig", "SecurityOpt", []), ("HostConfig", "NetworkMode", "host"),
                ("HostConfig", "PortBindings", {"3306/tcp": [{"HostPort": "3306"}]}),
                ("HostConfig", "RestartPolicy", {"Name": "always", "MaximumRetryCount": 0}),
                ("HostConfig", "Tmpfs", {}), ("NetworkSettings", "Networks", {"foreign": {}}),
                ("NetworkSettings", "Ports", {"3306/tcp": [{"HostPort": "3306"}]})):
            with self.subTest(part=part, field=field):
                rows = copy.deepcopy(self.rows)
                rows[2][part][field] = value
                with self.assertRaisesRegex(ValueError, "boundary could not be verified"):
                    self.verify(rows)

    def test_diagnostics_use_fixed_labels_for_high_risk_overrides(self):
        for key, value, group in (
                ("CgroupnsMode", "host", "privilege"), ("CgroupParent", "fixture-private", "privilege"),
                ("UsernsMode", "host", "privilege"), ("GroupAdd", [24000], "privilege"),
                ("DnsOptions", ["fixture-private"], "dns"), ("ExtraHosts", ["fixture-private"], "dns"),
                ("Tmpfs", {"/tmp": "fixture-private"}, "tmpfs"),
                ("Mounts", [{"Type": "bind", "BindOptions": {"Propagation": "rshared"}}], "binds"),
                ("Mounts", [{"Type": "bind", "BindOptions": {"ReadOnlyNonRecursive": True}}], "binds")):
            with self.subTest(key=key, group=group):
                rows = copy.deepcopy(self.rows)
                rows[0]["HostConfig"][key] = value
                with self.assertRaises(ValueError) as error:
                    self.verify(rows)
                self.assertEqual(str(error.exception), f"Customer web container boundary could not be verified (web: {group})")

    def test_bridge_created_and_running_membership_rejects_foreign_saved_references(self):
        scope = network.runtime_project_name(self.customer, self.host)
        key = f"c{self.customer}_webnet"
        name = scope + "_" + key
        row = dict(Id=self.network, Name=name, Scope="local", Driver="bridge", Internal=True,
                   EnableIPv4=True, EnableIPv6=True, Attachable=False, Ingress=False, ConfigOnly=False,
                   ConfigFrom={"Network": ""}, IPAM={"Driver": "default", "Options": {},
                   "Config": [{"Subnet": "172.27.0.0/16"}, {"Subnet": "fd00::/64"}]},
                   Labels={"com.docker.compose.project": scope, "com.docker.compose.network": key},
                   Options={"com.docker.network.bridge.gateway_mode_" + family: "isolated"
                            for family in ("ipv4", "ipv6")})
        web_id = self.rows[0]["Id"]
        foreign_id = "f" * 64
        listed = self.network + " " + name
        for running, endpoints, attachments, foreign in (
                (False, {}, {}, None),
                (True, {web_id: {}}, {name: {"NetworkID": self.network}}, None),
                (True, {}, {name: {"NetworkID": self.network}}, None),
                (True, {web_id: {}, foreign_id: {}}, {name: {"NetworkID": self.network}}, None),
                (False, {}, {}, name), (False, {}, {}, self.network[:12])):
            with self.subTest(running=running, endpoints=endpoints, foreign=foreign):
                observations = [dict(id=web_id, mode=name, networks=attachments)]
                if foreign:
                    observations.append(dict(id=foreign_id, mode=foreign, networks={}))
                batch = ([item["id"] for item in observations], [json.dumps(item) for item in observations])
                with patch.object(network, "_run", side_effect=[listed, listed, json.dumps([
                    {**row, "Containers": endpoints}])]), patch.object(network, "inspect_container_batches", return_value=[batch]):
                    if not foreign and (not running or set(endpoints) == {web_id}):
                        self.assertEqual(network.observe_web_network(self.project, self.customer, self.host,
                            web_id=web_id, running=running), self.network)
                    else:
                        with self.assertRaisesRegex(ValueError, "network isolation or ownership"):
                            network.observe_web_network(self.project, self.customer, self.host,
                                web_id=web_id, running=running)

import json
from pathlib import Path
import unittest
from unittest.mock import patch

from assets.tools import hosting_web_network as network


class IdleWebNetworkTests(unittest.TestCase):
    def setUp(self):
        self.cid, self.nid, self.container = "3" * 32, "4" * 64, "5" * 64
        self.host = "/srv/meowhome"
        self.scope = network.runtime_project_name(self.cid, self.host)
        self.key = "c" + self.cid + "_webnet"
        self.name = self.scope + "_" + self.key
        self.listed = self.nid + " " + self.name
        self.row = dict(Name=self.name, Id=self.nid, Scope="local", Driver="bridge", Internal=True,
                        EnableIPv4=True, EnableIPv6=True, Attachable=False, Ingress=False, ConfigOnly=False,
                        ConfigFrom={"Network": ""}, Containers={}, IPAM={"Driver": "default", "Options": {},
                        "Config": [{"Subnet": "172.27.0.0/16"}, {"Subnet": "fd00::/64"}]},
                        Labels={"com.docker.compose.project": self.scope,
                        "com.docker.compose.network": self.key}, Options={
                        "com.docker.network.bridge.gateway_mode_ipv4": "isolated",
                        "com.docker.network.bridge.gateway_mode_ipv6": "isolated"})

    def check(self, outputs):
        with patch.object(network, "_run", side_effect=outputs) as run, patch(
                "assets.tools.hosting_provision._run", run):
            return network.require_idle_web_network(Path(self.host), self.cid, self.host)

    def test_absent_owned_empty_and_unrelated_container(self):
        self.assertIsNone(self.check(["", "", ""]))
        item = dict(id=self.container, mode="default", networks={"bridge": {"NetworkID": "6" * 64}})
        self.assertEqual(self.check([self.listed, self.listed, json.dumps([self.row]),
                                     self.container, json.dumps(item)]), self.nid)

    def test_neither_foreign_same_name_nor_extra_owned_network_allowed(self):
        for named, scoped in ((self.listed, ""), ("", self.listed),
                              (self.listed, self.listed + "\n" + "6" * 64 + " other")):
            with self.subTest(scoped=scoped), self.assertRaises(ValueError):
                self.check([named, scoped])

    def test_unverified_and_connected_networks_refused(self):
        for change in (dict(Containers={self.container: {}}), dict(Internal=False), dict(EnableIPv6=False),
                       dict(Options={}), dict(Attachable=True), dict(ConfigFrom={"Network": "elsewhere"}),
                       dict(Labels={"com.docker.compose.project": self.scope}), dict(IPAM={}),
                       dict(IPAM={**self.row["IPAM"], "Driver": "custom"}),
                       dict(IPAM={**self.row["IPAM"], "Config": [{"Subnet": "172.27.0.0/16"}] * 2}),
                       dict(IPAM={**self.row["IPAM"], "Config": [{"Subnet": "172.27.0.0/16", "Gateway": "172.27.0.1"},
                                                               {"Subnet": "fd00::/64"}]}),
                       dict(Options={**self.row["Options"], "extra": "unknown"})):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.check([self.listed, self.listed, json.dumps([{**self.row, **change}])])

    def test_declared_or_saved_container_reference_refuses_even_without_live_endpoint(self):
        for mode, saved in ((self.name, {}), (self.nid[:12], None), ("other", {self.name: {"NetworkID": ""}}),
                            ("other", {"other": {"NetworkID": self.nid}}), ("other", {"other": {}})):
            item = dict(id=self.container, mode=mode, networks=saved)
            with self.subTest(mode=mode, saved=saved), self.assertRaises(ValueError):
                self.check([self.listed, self.listed, json.dumps([self.row]), self.container, json.dumps(item)])

    def test_missing_inventory_is_never_treated_as_idle(self):
        with self.assertRaises(ValueError):
            self.check(["", "", self.container, ""])

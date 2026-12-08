import copy
import hashlib
import json
import unittest

from assets.tools.hosting_runtime import render_ftp_runtime, render_runtime, with_ftp_runtime
from tests import test_hosting_runtime_render as runtime_fixture


class FtpRuntimeTests(unittest.TestCase):
    def setUp(self):
        fixture = runtime_fixture.RuntimeRenderTests()
        fixture.setUp()
        self.args = fixture.args
        self.images = self.args.pop("images")
        self.args.update(image="sha256:" + "9" * 64, passive_address="192.0.2.1")
        self.args["customer"]["status"] = "active"
        self.args["identity"]["profile_id"] = "isolated-v2"
        self.args["sites"].append({"id": "d" * 32, "customer_id": "a" * 32,
                                   "kind": "site", "hostnames": ["other.test"]})
        self.args["accounts"] = [self.account("one", "e", ["c"]),
                                  self.account("two", "f", ["d", "c"])]

    def account(self, name, rid, sites):
        return {"username": name, "customer_id": "a" * 32, "resource_id": rid * 32,
                "pass_hash": "$6$private-credential-" + name, "enabled": True,
                "site_ids": [sid * 32 for sid in sites]}

    def test_selected_views_and_auth_are_isolated(self):
        result = render_ftp_runtime(**self.args)
        service = next(iter(result["compose"]["services"].values()))
        views = {m["target"]: m["volume"]["subpath"] for m in service["volumes"]
                 if m["type"] == "volume" and m["target"].startswith("/srv/")}
        root = "/srv/meowftp/views/"
        self.assertEqual(views, {root + "e" * 32: "web/" + "c" * 32,
                                root + "f" * 32 + "/" + "c" * 32: "web/" + "c" * 32,
                                root + "f" * 32 + "/" + "d" * 32: "web/" + "d" * 32})
        self.assertEqual(result["auth"]["users.d"], {
            "one": "local_root=" + root + "e" * 32 + "\n",
            "two": "local_root=" + root + "f" * 32 + "\n"})
        public = json.dumps({"compose": result["compose"], "files": result["files"]})
        self.assertNotIn("private-credential", public)
        self.assertNotIn("users.txt", public)
        self.assertEqual(set(result["files"]), {"hosts", "hostname", "resolv.conf"})
        self.assertNotIn("vsftpd.pem", result["files"])

    def test_service_boundary(self):
        result = render_ftp_runtime(**self.args)
        service = next(iter(result["compose"]["services"].values()))
        for forbidden in ("ports", "entrypoint", "env_file", "privileged", "devices", "command"):
            self.assertNotIn(forbidden, service)
        self.assertEqual(service["user"], "0:0")
        self.assertEqual(service["restart"], "no")
        self.assertEqual(service["pull_policy"], "never")
        self.assertTrue(service["init"])
        self.assertTrue(service["read_only"])
        self.assertEqual(service["cap_drop"], ["ALL"])
        self.assertEqual(set(service["cap_add"]), {"CHOWN", "DAC_OVERRIDE", "FOWNER", "SETUID",
            "SETGID", "SYS_CHROOT", "NET_BIND_SERVICE", "AUDIT_WRITE"})
        self.assertEqual(service["security_opt"], ["no-new-privileges"])
        self.assertEqual((service["mem_limit"], service["memswap_limit"], service["cpus"],
                          service["pids_limit"], service["shm_size"]), ("96m", "96m", .25, 32, "1m"))
        self.assertEqual(set(service["environment"]), {"PUID", "PGID", "FTP_TLS", "FTP_PUBLIC_HOST",
                                                     "FTP_PASV_MIN", "FTP_PASV_MAX"})
        self.assertEqual((service["environment"]["FTP_PASV_MIN"], service["environment"]["FTP_PASV_MAX"]),
                         ("21000", "21010"))
        self.assertEqual(service["dns"], ["127.0.0.1"])
        network = next(iter(result["compose"]["networks"].values()))
        self.assertTrue(network["internal"])
        self.assertFalse(network["enable_ipv6"])
        mounts = service["volumes"]
        self.assertEqual(next(m for m in mounts if m["target"] == "/etc")["volume"]["subpath"], "ftp-etc/root")
        for mount in mounts:
            if mount["type"] == "bind":
                self.assertTrue(mount["read_only"])
                self.assertFalse(mount["bind"]["create_host_path"])
                filename = mount["target"].rsplit("/", 1)[1]
                self.assertEqual(mount["source"],
                                 "/srv/meowhome/.hosting-runtime/" + "a" * 32 + "/ftp-" + filename)
            else:
                self.assertTrue(mount["volume"]["nocopy"])
                self.assertNotIn(mount["volume"]["subpath"], ("web", "db", "secrets"))

    def test_passive_range_changes_only_ftp_environment(self):
        legacy = render_ftp_runtime(**self.args)
        assigned = render_ftp_runtime(**self.args, passive_min=24100, passive_max=24109)
        service = next(iter(legacy["compose"]["services"].values()))
        service["environment"].update(FTP_PASV_MIN="24100", FTP_PASV_MAX="24109")
        self.assertEqual(assigned, legacy)

    def test_deterministic_and_pure(self):
        before = copy.deepcopy(self.args)
        first = render_ftp_runtime(**self.args)
        self.assertEqual(before, self.args)
        self.args["accounts"].reverse()
        self.args["sites"].reverse()
        self.args["accounts"][0]["site_ids"].reverse()
        self.assertEqual(first, render_ftp_runtime(**self.args))

    def test_disabled_and_suspended_deny_all(self):
        for suspended in (False, True):
            args = copy.deepcopy(self.args)
            if suspended:
                args["customer"]["status"] = "suspended"
            else:
                for account in args["accounts"]:
                    account["enabled"] = False
            result = render_ftp_runtime(**args)
            self.assertEqual(result["auth"], {"users.txt": "", "users.d": {}})
            service = next(iter(result["compose"]["services"].values()))
            self.assertFalse(any(m["target"].startswith("/srv/") for m in service["volumes"]))

    def composition(self):
        bundle = render_runtime(**{key: self.args[key] for key in
                                ("customer", "identity", "storage", "sites", "host_project_dir")},
                                images=self.images)
        projection = render_ftp_runtime(**self.args)
        auth = json.dumps(projection["auth"], sort_keys=True, separators=(",", ":")).encode()
        state = {"ready": True, "image_id": self.args["image"], "uid": self.args["identity"]["uid"],
                 "gid": self.args["identity"]["gid"], "auth_sha256": hashlib.sha256(auth).hexdigest(),
                 "generation_sha256": "a" * 64}
        return bundle, projection, state

    def test_composes_completed_state_without_exposing_authentication(self):
        for status in ("active", "suspended"):
            with self.subTest(status=status):
                self.args["customer"]["status"] = status
                bundle, projection, state = self.composition()
                original = copy.deepcopy((bundle, projection, state))
                combined = with_ftp_runtime(bundle, projection, state, "fixture private PEM")
                self.assertEqual((bundle, projection, state), original)
                self.assertEqual(set(combined), {"files", "compose", "ftp_state"})
                self.assertEqual(set(combined["files"]), {"httpd.conf", "fpm.conf", "ftp-hosts",
                                 "ftp-hostname", "ftp-resolv.conf", "ftp-vsftpd.pem"})
                self.assertEqual(combined["files"]["ftp-vsftpd.pem"], "fixture private PEM")
                self.assertEqual(combined["compose"]["volumes"], bundle["compose"]["volumes"])
                self.assertEqual(combined["ftp_state"], {key: state[key] for key in
                                 ("image_id", "auth_sha256", "generation_sha256")})
                public = json.dumps({key: combined[key] for key in ("compose", "ftp_state")})
                for secret in ("users.txt", "users.d", "private-credential", "fixture private PEM"):
                    self.assertNotIn(secret, public)
                self.assertNotIn("private-credential", json.dumps(combined["files"]))
                service = combined["compose"]["services"]["c" + "a" * 32 + "_ftp"]
                self.assertEqual(any(m["target"].startswith("/srv/") for m in service["volumes"]),
                                 status == "active")
                service["image"] = "test modification"
                self.assertEqual((bundle, projection, state), original)

    def test_composition_rejects_mismatch_or_collision(self):
        for key in ("volumes", "services", "networks", "files"):
            with self.subTest(key=key):
                bundle, projection, state = self.composition()
                if key == "volumes":
                    next(iter(projection["compose"][key].values()))["name"] = "foreign"
                elif key == "files":
                    bundle["files"]["ftp-hosts"] = "foreign"
                else:
                    bundle["compose"][key].update(projection["compose"][key])
                with self.assertRaises(ValueError):
                    with_ftp_runtime(bundle, projection, state, "certificate")

    def test_composition_rejects_stale_and_malformed_completed_state(self):
        bundle, projection, state = self.composition()
        for change in ({"ready": False}, {"ready": 1}, {"uid": True}, {"gid": False},
                       {"uid": 23002}, {"gid": 23002}, {"image_id": "sha256:" + "8" * 64},
                       {"auth_sha256": "0" * 64}, {"generation_sha256": "A" * 64},
                       {"generation_sha256": None}, {"secret": "unexpected"}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                with_ftp_runtime(bundle, projection, {**state, **change}, "certificate")
        service = next(iter(projection["compose"]["services"].values()))
        service["image"] = "ftp:latest"
        with self.assertRaises(ValueError):
            with_ftp_runtime(bundle, projection, {**state, "image_id": "ftp:latest"}, "certificate")
        service["image"] = state["image_id"]
        for uid, gid in ((9999, 9999), (60001, 60001), (23001, 23002)):
            service["environment"].update(PUID=str(uid), PGID=str(gid))
            with self.subTest(uid=uid, gid=gid), self.assertRaises(ValueError):
                with_ftp_runtime(bundle, projection, {**state, "uid": uid, "gid": gid}, "certificate")
        for pem in ("", None, "é" * (512 * 1024 + 1)):
            with self.assertRaises(ValueError):
                with_ftp_runtime(bundle, projection, state, pem)

    def test_invalid_account_even_disabled_refused(self):
        cases = [("customer_id", "b" * 32), ("resource_id", "../escape"),
                 ("username", "one\nroot"), ("pass_hash", "$6$hash\nroot"),
                 ("enabled", 1), ("site_ids", []), ("site_ids", ["c" * 32] * 2),
                 ("site_ids", ["b" * 32]), ("site_ids", ["../site"])]
        for key, value in cases:
            for inactive in (False, True):
                args = copy.deepcopy(self.args)
                args["accounts"][0]["enabled"] = not inactive
                args["accounts"][0][key] = value
                with self.subTest(key=key, inactive=inactive), self.assertRaises(ValueError):
                    render_ftp_runtime(**args)
        for key in ("username", "resource_id"):
            args = copy.deepcopy(self.args)
            args["accounts"][1][key] = args["accounts"][0][key]
            with self.subTest(duplicate=key), self.assertRaises(ValueError):
                render_ftp_runtime(**args)

    def test_foreign_or_duplicate_sites_and_excess_assignments_refused(self):
        with self.assertRaises(ValueError):
            render_ftp_runtime(**{**self.args, "accounts": self.args["accounts"] * 501})
        for key, value in (("customer_id", "b" * 32), ("id", "../escape")):
            args = copy.deepcopy(self.args)
            args["sites"][0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                render_ftp_runtime(**args)
        args = copy.deepcopy(self.args)
        args["sites"].append(copy.deepcopy(args["sites"][0]))
        with self.assertRaises(ValueError):
            render_ftp_runtime(**args)
        args = copy.deepcopy(self.args)
        args["accounts"][0]["site_ids"] = [format(i, "032x") for i in range(101)]
        with self.assertRaises(ValueError):
            render_ftp_runtime(**args)
        args = copy.deepcopy(self.args)
        del args["accounts"][0]["pass_hash"]
        with self.assertRaises(ValueError):
            render_ftp_runtime(**args)

    def test_paths_image_passive_and_profile_fail_closed(self):
        cases = [("image", "ftp:latest"), ("image", "sha256:" + "F" * 64),
                 ("host_project_dir", "/srv/../etc"), ("host_project_dir", "/srv/$HOME"),
                 ("passive_address", "example.test"), ("passive_address", "::1"),
                 ("passive_address", "192.0.2.01"), ("passive_address", 3221225985),
                 ("passive_min", True), ("passive_min", 1023),
                 ("passive_max", 65536), ("passive_max", 20999), ("passive_max", 21100)]
        for key, value in cases:
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                render_ftp_runtime(**{**self.args, key: value})
        self.args["identity"]["profile_id"] = "isolated-v1"
        with self.assertRaises(ValueError):
            render_ftp_runtime(**self.args)


if __name__ == "__main__":
    unittest.main()

import copy
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
import subprocess
import sys
import threading
import unittest

from assets.tools.hosting_runtime import render_runtime
from tests.probe_hosting_runtime_render import HTTP, UPDATED_SITE, verified_web_write


class RuntimeWriteProbeTests(unittest.TestCase):
    @unittest.skipUnless(os.environ.get("MEOWHOME_DOCKER_TESTS") == "1", "full profile: requires the release PHP image")
    def test_updated_site_requires_an_actual_write_from_the_runtime_uid(self):
        image = os.environ.get("MEOWHOME_PHP_TEST_IMAGE", "meowhome-php:latest")
        client = """
function request($nonce) {
    $context=stream_context_create(['http'=>['header'=>'X-MeowHome-Probe-Nonce: '.$nonce,
                                             'ignore_errors'=>true, 'timeout'=>2]]);
    $body=file_get_contents('http://127.0.0.1:8080/index.php',false,$context);
    return [(int)explode(' ',$http_response_header[0])[1],$body];
}
for ($n=0; $n<100; $n++) {
    $socket=@fsockopen('127.0.0.1',8080,$errno,$error,0.1);
    if ($socket) {fclose($socket);break;}
    usleep(20000);
}
$first=request(str_repeat('a',32));
chmod('/fixture/new-write',0444);
$second=request(str_repeat('b',32));
echo json_encode([$first,$second,file_get_contents('/fixture/new-write')]);
"""
        result = subprocess.run(
            ["docker", "run", "--rm", "-i", "--network", "none", "--pull", "never", "--read-only",
             "--user", "23001:23001", "--tmpfs", "/fixture:rw,noexec,mode=1777", "--entrypoint", "sh",
             image, "-ec", 'cat > /fixture/index.php\nphp -d display_errors=0 -S 127.0.0.1:8080 -t /fixture >&2 &\nexec php -r "$1"',
             "probe-test", client],
            input=UPDATED_SITE, capture_output=True, text=True, timeout=30, check=True)
        first, second, stored = json.loads(result.stdout)
        self.assertEqual(first[0], 200)
        self.assertEqual(json.loads(first[1]), {"site_update": "a" * 32, "uid": 23001,
                                               "effective_uid": 23001, "effective_gid": 23001})
        self.assertEqual(second, [503, ""])
        self.assertEqual(stored, "a" * 32)

    def test_real_probe_client_transmits_the_host_path_and_challenge(self):
        class Fixture(BaseHTTPRequestHandler):
            def do_GET(self):
                reply = json.dumps([self.headers.get("Host"), self.path,
                                    self.headers.get("X-MeowHome-Probe-Nonce")]).encode()
                self.send_response(200)
                self.end_headers()
                self.wfile.write(reply)

            def log_message(self, format, *args):
                pass

        with HTTPServer(("127.0.0.1", 0), Fixture) as server:
            server.timeout = 3
            thread = threading.Thread(target=server.handle_request)
            thread.start()
            try:
                address = "127.0.0.1:" + str(server.server_port)
                challenge = "4" * 32
                result = subprocess.run([sys.executable, "-B", "-c", HTTP, address, "site.test",
                                         "/rewritten", challenge], capture_output=True, text=True, timeout=5,
                                        check=True)
                self.assertEqual(json.loads(result.stdout),
                                 {"status": 200, "body": ["site.test", "/rewritten", challenge]})
            finally:
                thread.join()

    def test_requires_fresh_sql_and_file_readbacks(self):
        marker = "a:" + "1" * 32
        previous = "a:" + "0" * 32
        body = {"marker": marker, "write": marker, "uid": 23001, "ddl": True,
                "effective_uid": 23001, "effective_gid": 23002,
                "denied": {"mysql_user": True, "global_grant": True, "file_write": True},
                "absent": [True] * 5}
        self.assertTrue(verified_web_write({"status": 200, "body": body}, marker, 23001, 23002))
        for field in ("marker", "write"):
            with self.subTest(field=field):
                reply = {"status": 200, "body": {**body, field: previous}}
                self.assertFalse(verified_web_write(reply, marker, 23001, 23002))
        for field in ("effective_uid", "effective_gid"):
            self.assertFalse(verified_web_write({"status": 200, "body": {**body, field: 0}}, marker, 23001, 23002))
        self.assertFalse(verified_web_write({"status": 503}, marker, 23001, 23002))
        self.assertFalse(verified_web_write({"status": 200, "body": {}}, marker, 23001, 23002))


class RuntimeRenderTests(unittest.TestCase):
    def setUp(self):
        cid = "a" * 32
        self.args = dict(customer={"id": cid}, identity={"customer_id": cid,
            "uid": 23001, "gid": 23001, "profile_id": "isolated-v1"},
            storage={"customer_id": cid, "storage_id": "b" * 32,
                     "filesystem_uuid": "12345678-1234-5678-1234-567812345678",
                     "size_bytes": 64 * 1024**2, "inode_limit": 4096},
            sites=[{"id": "c" * 32, "customer_id": cid, "kind": "site",
                    "hostnames": ["b.example.test", "a.example.test"]}],
            images={role: "sha256:" + str(i) * 64 for i, role in enumerate(("web", "php", "db"))},
            host_project_dir="/srv/meowhome")

    def test_deterministic_and_pure(self):
        original = copy.deepcopy(self.args)
        first = render_runtime(**self.args)
        self.args["sites"][0]["hostnames"].reverse()
        self.assertEqual(first, render_runtime(**self.args))
        self.args["sites"][0]["hostnames"].reverse()
        self.assertEqual(original, self.args)
        self.assertEqual(set(first["files"]), {"httpd.conf", "fpm.conf"})
        apache = first["files"]["httpd.conf"]
        self.assertLess(apache.index("ServerName default.invalid"), apache.index("ServerName a.example.test"))
        self.assertIn("AllowOverride None", apache)
        self.assertNotIn("ProxyPass", apache)

    def test_v2_profile_renders_same_configuration_without_mutating_records(self):
        original = copy.deepcopy(self.args)
        legacy = render_runtime(**self.args)
        current_args = copy.deepcopy(self.args)
        current_args["identity"]["profile_id"] = "isolated-v2"
        current_snapshot = copy.deepcopy(current_args)
        current = render_runtime(**current_args)
        self.assertEqual(current, legacy)
        self.assertEqual(current_args, current_snapshot)
        self.assertEqual(self.args, original)
        self.assertEqual(render_runtime(**self.args), legacy)

    def test_service_boundaries(self):
        result = render_runtime(**self.args)
        services = result["compose"]["services"]
        for role in ("web", "php", "db"):
            service = services["c" + "a" * 32 + "_" + role]
            self.assertNotIn("ports", service)
            self.assertNotIn("container_name", service)
            self.assertEqual(service["restart"], "no")
            self.assertEqual(service["user"], "23001:23001")
            self.assertEqual(service["cap_drop"], ["ALL"])
            self.assertEqual(service["pids_limit"], 64)
            self.assertTrue(service["read_only"])
            if role != "web":
                self.assertEqual(service["network_mode"], "none")
            mounts = service["volumes"]
            for mount in mounts:
                if mount["type"] == "volume":
                    self.assertTrue(mount["volume"]["nocopy"])
                    self.assertNotEqual(mount["volume"]["subpath"], "")
                else:
                    self.assertTrue(mount["read_only"])
                    self.assertFalse(mount["bind"]["create_host_path"])
            destinations = {m["target"] for m in mounts}
            if role == "web":
                self.assertNotIn("/run/sql", destinations)
                self.assertFalse(any("secrets" in d for d in destinations))
            if role == "php":
                self.assertNotIn("/run/secrets/db-root", destinations)
                self.assertIn("/run/secrets/db-app", destinations)
            if role == "db":
                self.assertNotIn("/var/www", destinations)
        self.assertEqual(result["compose"]["volumes"]["c" + "a" * 32 + "_data"],
                         {"external": True, "name": "meowhome-" + "b" * 32})
        self.assertNotIn("root.env", json.dumps(result))

    def test_two_customers_merge_without_network_crosslinks(self):
        second = copy.deepcopy(self.args)
        cid = "d" * 32
        second["customer"]["id"] = cid
        for record in (second["identity"], second["storage"], second["sites"][0]):
            record["customer_id"] = cid
        second["identity"].update(uid=23002, gid=23002)
        second["storage"]["storage_id"] = "e" * 32
        second["sites"][0].update(id="f" * 32, hostnames=["second.example.test"])
        bundles = [render_runtime(**args)["compose"] for args in (self.args, second)]
        for section in ("services", "networks", "volumes"):
            self.assertTrue(set(bundles[0][section]).isdisjoint(bundles[1][section]))
        merged = {section: {**bundles[0][section], **bundles[1][section]}
                  for section in ("services", "networks", "volumes")}
        self.assertEqual(len(merged["services"]), 6)
        self.assertEqual(len(merged["networks"]), 2)
        for owner in ("a" * 32, cid):
            prefix = "c" + owner
            web = merged["services"][prefix + "_web"]
            self.assertEqual(web["networks"], [prefix + "_webnet"])
            self.assertIn(prefix + "_webnet", merged["networks"])
            for role in ("php", "db"):
                service = merged["services"][prefix + "_" + role]
                self.assertEqual(service["network_mode"], "none")
                self.assertNotIn("networks", service)
            self.assertNotIn("aliases", json.dumps(web))

    def test_site_htaccess_compatibility_is_scoped(self):
        apache = render_runtime(**self.args)["files"]["httpd.conf"]
        self.assertIn("Include /etc/apache2/mods-enabled/*.load", apache)
        self.assertNotIn("LoadModule ", apache)
        self.assertNotIn("Include /etc/apache2/mods-enabled/*.conf", apache)
        default = apache.split("<Directory />", 1)[1].split("</Directory>", 1)[0]
        self.assertIn("Require all denied", default)
        self.assertIn("AllowOverride None", default)
        site = apache.split("<Directory /var/www/" + "c" * 32 + ">", 1)[1].split("</Directory>", 1)[0]
        self.assertIn("AllowOverride All", site)
        self.assertIn("Options -Indexes +FollowSymLinks", site)
        self.assertEqual(apache.count("AllowOverride All"), 1)

    def test_released_site_omitted(self):
        self.args["sites"][0]["hostnames"] = []
        self.assertNotIn("/var/www/" + "c" * 32, render_runtime(**self.args)["files"]["httpd.conf"])
        self.args["sites"] = []
        render_runtime(**self.args)

    def test_invalid_records_refused(self):
        cases = [("customer", "id", "../bad"), ("identity", "customer_id", "d" * 32),
                 ("storage", "customer_id", "d" * 32), ("identity", "uid", True),
                 ("identity", "uid", 9999), ("identity", "uid", 60001),
                 ("identity", "gid", 23002), ("identity", "profile_id", "shared"),
                 ("storage", "storage_id", "B" * 32), ("storage", "filesystem_uuid", "bad"),
                 ("storage", "size_bytes", 1), ("storage", "inode_limit", 1)]
        for record, key, value in cases:
            args = copy.deepcopy(self.args)
            args[record][key] = value
            with self.subTest(record=record, key=key, value=value), self.assertRaises(ValueError):
                render_runtime(**args)

    def test_paths_images_and_sites_refused(self):
        for path in ("/", "relative", "/srv/../x", "/srv//x", "/srv/x/", "/srv/$X", "/srv/\\x", "/srv/\x00x"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                render_runtime(**{**self.args, "host_project_dir": path})
        for value in ("image:latest", "sha256:" + "F" * 64, "sha256:abc"):
            with self.subTest(image=value), self.assertRaises(ValueError):
                render_runtime(**{**self.args, "images": {**self.args["images"], "web": value}})
        for names in (["*.example.test"], ["EXAMPLE.test"], ["a.test\nProxyPass / http://evil"],
                      ["http://example.test"], ["a.test", "a.test"], ["/var/www/site"]):
            args = copy.deepcopy(self.args)
            args["sites"][0]["hostnames"] = names
            with self.subTest(names=names), self.assertRaises(ValueError):
                render_runtime(**args)
        for key, value in (("customer_id", "d" * 32), ("kind", "database"), ("id", "../site")):
            args = copy.deepcopy(self.args)
            args["sites"][0][key] = value
            with self.subTest(site_key=key), self.assertRaises(ValueError):
                render_runtime(**args)
        self.args["sites"].append(copy.deepcopy(self.args["sites"][0]))
        with self.assertRaises(ValueError):
            render_runtime(**self.args)


if __name__ == "__main__":
    unittest.main()

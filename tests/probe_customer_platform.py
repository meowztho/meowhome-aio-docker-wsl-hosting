"""Bounded, disposable B0 platform experiment, NOT customer provisioning.

Run as WSL root with an explicitly selected Docker Desktop socket:
  python3 tests/probe_customer_platform.py --engine-id <docker-info-ID> --output /tmp/b0.json

Creates only uniquely named test containers/networks and two 64 MiB loop files.
No image pulls, production mounts, host firewall edits or global Docker settings.
The result covers this experiment only, not full B0/production acceptance.
"""

import argparse
import ctypes
import ctypes.util
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import tempfile
import threading
import time
import uuid


PYTHON_IMAGE = "meowhome-ui:2.9.6-private-stable"
PHP_IMAGE = "meowhome-php:2.9.6-private-stable"
FTP_IMAGE = "meowhome-ftp:2.9.6-private-stable"
LABEL = "io.meowhome.b0-probe"
SERVER = """
import http.server,socket
class Dual(http.server.HTTPServer):
    address_family=socket.AF_INET6
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.end_headers()
        self.wfile.write(open('/data/marker','rb').read())
    def log_message(self,*args): pass
Dual(('::',8080),Handler).serve_forever()
"""
CONNECT = """
import json,socket,sys
host,port=sys.argv[1],int(sys.argv[2]); result={'host':host,'port':port}
try:
    addresses=socket.getaddrinfo(host,port,type=socket.SOCK_STREAM)
    result['addresses']=sorted(set(x[4][0] for x in addresses))
    result['reachable']=False
    for family,kind,proto,_,addr in addresses:
        s=socket.socket(family,kind,proto); s.settimeout(.6)
        try:
            s.connect(addr); result['reachable']=True; break
        except OSError as e: result['error']=e.errno
        finally: s.close()
except OSError as e:
    result.update(reachable=False,error=str(e))
print(json.dumps(result))
"""


def command(*args, check=True, timeout=45, **kwargs):
    p = subprocess.run(args, text=True, capture_output=True, timeout=timeout, **kwargs)
    if check and p.returncode:
        raise RuntimeError(f"{args[:3]} failed ({p.returncode}): {p.stderr[-1200:]}")
    return p


def complete_network_observations(destinations, observations):
    if not destinations or not isinstance(observations, list) or len(observations) != len(destinations):
        return False
    for (host, port, expected), row in zip(destinations, observations):
        if (not isinstance(row, dict) or row.get("host") != host or row.get("port") != port
                or row.get("reachable") is not expected or row.get("expected") is not expected):
            return False
    return True


class Probe:
    def __init__(self, engine_id, keep_restart_data=False):
        self.engine_id = engine_id
        self.name = "meowhome-b0-" + uuid.uuid4().hex[:10]
        self.base = None
        self.containers = []
        self.networks = []
        self.mounts = []
        self.images = []
        self.file_exports = []
        self.keep_restart_data = keep_restart_data
        self.results = {"scope": "disposable B0 experiment; not production acceptance",
                        "run": self.name, "checks": [], "observations": {}}

    def record(self, name, passed, **evidence):
        item = {"name": name, "passed": bool(passed), **evidence}
        self.results["checks"].append(item)
        print(json.dumps(item), flush=True)
        if not passed:
            raise AssertionError(name)

    def docker(self, *args, **kwargs):
        return command("docker", *args, **kwargs).stdout.strip()

    def preflight(self):
        if os.name != "posix" or os.geteuid() != 0:
            raise RuntimeError("Run as WSL root; no implicit elevation or engine fallback")
        endpoint = os.environ.get("DOCKER_HOST", "")
        if not endpoint.startswith("unix:///mnt/wsl/docker-desktop/"):
            raise RuntimeError("Select the Docker Desktop WSL socket explicitly in DOCKER_HOST")
        info = json.loads(self.docker("info", "--format", "{{json .}}"))
        if info["Name"] != "docker-desktop" or info["ID"] != self.engine_id:
            raise RuntimeError("Unexpected Docker engine; no mutation performed")
        for binary in ("fallocate", "mkfs.ext4", "mount", "umount", "findmnt", "setpriv"):
            if not shutil.which(binary):
                raise RuntimeError("Missing prerequisite: " + binary)
        if shutil.disk_usage("/tmp").free < 512 * 1024**2:
            raise RuntimeError("Insufficient WSL free space for bounded experiment")
        self.results["observations"]["engine"] = {
            k: info[k] for k in ("ID", "Name", "ServerVersion", "CgroupVersion", "KernelVersion")}
        self.results["observations"]["images"] = {
            image: self.docker("image", "inspect", image, "--format", "{{.Id}}")
            for image in (PYTHON_IMAGE, PHP_IMAGE, FTP_IMAGE)}
        self.results["observations"]["probe_sha256"] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
        self.results["observations"]["kernel_boot_id"] = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        self.before = self.snapshot()
        self.base = Path(tempfile.mkdtemp(prefix=self.name + "-",
                                         dir="/var/tmp" if self.keep_restart_data else "/tmp"))
        self.base.chmod(0o711)  # Only synthetic test data; operator ACL traversal.
        self.results["observations"]["scratch_directory"] = str(self.base)

    def snapshot(self):
        rows = self.docker("ps", "-a", "--filter", "label=com.docker.compose.project=meowhome",
                           "--format", "{{.ID}} {{.Names}} {{.State}}")
        # List order is not service state, especially for equal creation times.
        return "\n".join(sorted(rows.splitlines()))

    def acl(self, path, uid):
        # Use the installed libacl; do not install packages or change host groups.
        lib = ctypes.CDLL(ctypes.util.find_library("acl") or "libacl.so.1", use_errno=True)
        lib.acl_from_text.argtypes = [ctypes.c_char_p]
        lib.acl_from_text.restype = ctypes.c_void_p
        lib.acl_set_file.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_void_p]
        lib.acl_free.argtypes = [ctypes.c_void_p]
        text = f"u::rwx,u:{uid}:rwx,g::rwx,m::rwx,o::---".encode()
        for kind in (0x8000, 0x4000):  # ACL_TYPE_ACCESS, ACL_TYPE_DEFAULT
            acl = lib.acl_from_text(text)
            if not acl:
                raise OSError(ctypes.get_errno(), "acl_from_text")
            try:
                if lib.acl_set_file(os.fsencode(path), kind, acl):
                    raise OSError(ctypes.get_errno(), "acl_set_file")
            finally:
                lib.acl_free(acl)

    def storage(self, tenant, uid, *, size_mib=64, inodes=1024):
        if not 16 <= size_mib <= 512 or not 128 <= inodes <= 8192:
            raise ValueError("Probe filesystem must stay within its small bounded test budget")
        image = self.base / (tenant + ".ext4")
        mount = self.base / tenant
        mount.mkdir(mode=0o700)
        command("fallocate", "-l", f"{size_mib}M", str(image))
        command("mkfs.ext4", "-q", "-F", "-m", "0", "-N", str(inodes), "-E", "nodiscard", str(image))
        self.mounts.append(mount)
        self.images.append(image)
        command("mount", "-o", "loop,nosuid,nodev,noexec", str(image), str(mount))
        os.chown(mount, uid, uid)
        mount.chmod(0o2770)
        self.acl(mount, 1001)  # Existing operator's numeric UID; no host account mutation.
        (mount / "marker").write_text(self.name + ":" + tenant)
        os.chown(mount / "marker", uid, uid)
        self.results["observations"][tenant + "_mount"] = command(
            "findmnt", "-T", str(mount), "-n", "-o", "SOURCE,FSTYPE,OPTIONS").stdout.strip()
        st = image.stat()
        self.record(tenant + "_preallocated", st.st_blocks * 512 >= st.st_size,
                    allocated=st.st_blocks * 512, size=st.st_size)
        return mount

    def network(self, suffix, isolated=True):
        name = self.name + "-" + suffix
        args = ["network", "create", "--label", LABEL + "=" + self.name, "--ipv6"]
        if isolated:
            args += ["--internal", "-o", "com.docker.network.bridge.gateway_mode_ipv4=isolated",
                     "-o", "com.docker.network.bridge.gateway_mode_ipv6=isolated"]
        self.docker(*args, name)
        self.networks.append(name)
        return name

    def require_data_mount(self, data):
        if data not in self.mounts or not data.is_mount():
            raise RuntimeError("Test data mount missing; refusing unbounded underlying directory")

    def container(self, suffix, network, data=None, uid=23001, publish=False):
        if data:
            self.require_data_mount(data)
        name = self.name + "-" + suffix
        args = ["run", "-d", "--pull", "never", "--name", name, "--label", LABEL + "=" + self.name,
                "--network", network, "--user", f"{uid}:{uid}", "--read-only", "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges", "--memory", "96m", "--memory-swap", "96m",
                "--cpus", "0.25", "--pids-limit", "32", "--log-driver", "local",
                "--log-opt", "max-size=1m", "--log-opt", "max-file=2",
                "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=8m,mode=1777"]
        if data:
            args += ["--mount", f"type=bind,source={data},target=/data"]
        if publish:
            args += ["-p", "127.0.0.1::8080"]
        self.containers.append(name)  # Track failed starts too; cleanup checks labels.
        self.docker(*args, "--entrypoint", "python", PYTHON_IMAGE, "-c",
                    SERVER if data else "import time; time.sleep(900)")
        return name

    def py(self, container, code, *args, check=True, timeout=40):
        return command("docker", "exec", container, "python", "-c", code, *map(str, args),
                       check=check, timeout=timeout)

    def connect(self, source, host, port=8080):
        return json.loads(self.py(source, CONNECT, host, port).stdout)

    def http(self, source, host):
        host = f"[{host}]" if ":" in host else host
        return self.py(source, "import urllib.request,sys; print(urllib.request.urlopen(sys.argv[1],timeout=2).read().decode())",
                       f"http://{host}:8080/", check=False)

    def health(self, observer, tenant, marker):
        last = None
        for _ in range(20):
            last = self.http(observer, tenant)
            if last.returncode == 0 and last.stdout.strip() == marker:
                return True
            time.sleep(.1)
        return False

    def filesystem_checks(self, a, b, edge, path_a, path_b):
        stat_code = "import json,os; s=os.statvfs('/data'); print(json.dumps({'bytes':s.f_blocks*s.f_frsize,'inodes':s.f_files}))"
        for tenant in (a, b):
            v = json.loads(self.py(tenant, stat_code).stdout)
            self.record(tenant.rsplit("-", 1)[1] + "_bounded_mount", 32*1024**2 < v["bytes"] < 64*1024**2 and v["inodes"] == 1024, **v)
        # Actual PHP creates the file with the same identity used by the synthetic server.
        php_name = self.name + "-php"
        self.containers.append(php_name)
        self.docker("run", "--rm", "--pull", "never", "--name", php_name,
                    "--label", LABEL + "=" + self.name, "--network", "none", "--user", "23001:23001",
                    "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                    "--memory", "96m", "--memory-swap", "96m", "--pids-limit", "16", "--cpus", ".25",
                    "--mount", f"type=bind,source={path_a},target=/data",
                    "--entrypoint", "php", PHP_IMAGE, "-r",
                    'umask(0027); mkdir("/data/php-dir"); file_put_contents("/data/php-dir/php.txt", "php-write");')
        php_file = path_a / "php-dir/php.txt"
        st = php_file.stat()
        operator = command("setpriv", "--reuid=1001", "--regid=1001", "--clear-groups", "python3", "-c",
                           "import pathlib,sys; p=pathlib.Path(sys.argv[1]); p.write_text(p.read_text()+'+operator')",
                           str(php_file), check=False)
        self.record("php_uid_and_operator_acl", (st.st_uid, st.st_gid) == (23001, 23001)
                    and operator.returncode == 0 and php_file.read_text() == "php-write+operator",
                    uid=st.st_uid, gid=st.st_gid, operator_exit=operator.returncode)
        foreign = command("setpriv", "--reuid=23002", "--regid=23002", "--clear-groups", "cat", str(php_file), check=False)
        self.record("foreign_host_uid_denied", foreign.returncode != 0)
        (path_a / "foreign-link").symlink_to(str(path_b / "marker"))
        isolated = json.loads(self.py(a,
            "import os,json; print(json.dumps({'foreign':os.access('/data/foreign-link',os.R_OK), 'socket':os.path.exists('/var/run/docker.sock'), 'root_write':os.access('/',os.W_OK)}))").stdout)
        self.record("foreign_mount_and_host_link_denied", not any(isolated.values()), **isolated)
        ftp = self.ftp_setup(path_a)
        self.ftp_action(ftp, "upload")
        uploaded = path_a / "ftp-upload.txt"
        st = uploaded.stat()
        self.py(a, "p='/data/ftp-upload.txt'; open(p,'a').write('+application')")
        self.ftp_action(ftp, "readback")
        self.record("FTPS_application_shared_identity", (st.st_uid, st.st_gid) == (23001, 23001)
                    and uploaded.read_text() == "ftps-write+application", uid=st.st_uid, gid=st.st_gid,
                    sessions=3)
        fill = """
import os,json
written=0; error=None
try:
    with open('/data/fill','wb',buffering=0) as f:
        for _ in range(72): written+=f.write(b'x'*1048576)
except OSError as e: error=e.errno
print(json.dumps({'written':written,'errno':error}))
"""
        full = json.loads(self.py(a, fill).stdout)
        self.record("disk_exhaustion_A", full["errno"] == errno.ENOSPC and full["written"] < 64*1024**2, **full)
        ftp_full = self.ftp_action(ftp, "full")
        self.record("FTPS_obeys_full_filesystem", ftp_full["blocked"], **ftp_full)
        self.py(b, "open('/data/after-a-full','w').write('B-still-writes')")
        self.record("B_works_while_A_disk_full", (path_b / "after-a-full").read_text() == "B-still-writes"
                    and self.health(edge, b, self.name + ":b"))
        (path_a / "fill").unlink()
        self.ftp_action(ftp, "recover")
        self.record("FTPS_recovers_after_freeing_space", (path_a / "ftp-full").stat().st_size == 1048576)
        inodes = json.loads(self.py(a, """
import os,json
os.mkdir('/data/inodes'); count=0; error=None
try:
    for i in range(1100):
        open('/data/inodes/'+str(i),'x').close(); count+=1
except OSError as e: error=e.errno
s=os.statvfs('/data')
print(json.dumps({'files':count,'errno':error,'free_inodes':s.f_favail,'free_bytes':s.f_bavail*s.f_frsize}))
""").stdout)
        self.record("inode_exhaustion_A", inodes["errno"] == errno.ENOSPC and inodes["free_inodes"] == 0
                    and inodes["free_bytes"] > 1024**2, **inodes)
        self.record("B_works_while_A_inodes_full", self.health(edge, b, self.name + ":b"))
        # Bounded deletion only of synthetic files inside the known mounted test root.
        shutil.rmtree(path_a / "inodes")

    def ftp_setup(self, data):
        config = self.base / "ftp-auth"
        (config / "users.d").mkdir(parents=True)
        # Fixture credentials only. No installed FTP SQLite/auth or certificates are used.
        password = "disposable-b0-ftps"
        hashed = command("openssl", "passwd", "-6", "-stdin", input=password).stdout.strip()
        (config / "users.txt").write_text("customer-a\n" + hashed + "\n")
        (config / "users.d/customer-a").write_text("local_root=/var/www\n")
        command("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                "-subj", "/CN=localhost", "-keyout", str(config / "key"), "-out", str(config / "cert"))
        pem = config / "vsftpd.pem"
        pem.write_bytes((config / "cert").read_bytes() + (config / "key").read_bytes())
        pem.chmod(0o600)
        self.file_exports += [config, pem]
        prep = self.name + "-ftp-auth"
        self.containers.append(prep)
        self.docker("run", "--rm", "--pull", "never", "--name", prep, "--label", LABEL + "=" + self.name,
                    "--network", "none", "--cap-drop", "ALL", "--memory", "96m", "--pids-limit", "16",
                    "--cpus", ".25", "--mount", f"type=bind,source={config},target=/etc/vsftpd",
                    "--entrypoint", "db5.3_load", FTP_IMAGE,
                    "-T", "-t", "hash", "-f", "/etc/vsftpd/users.txt", "/etc/vsftpd/users.db")
        name = self.name + "-ftp"
        self.containers.append(name)
        self.docker("run", "-d", "--init", "--pull", "never", "--name", name,
                    "--label", LABEL + "=" + self.name, "--network", "none",
                    "--memory", "96m", "--memory-swap", "96m", "--pids-limit", "32", "--cpus", ".25",
                    "--log-driver", "local", "--log-opt", "max-size=1m", "--log-opt", "max-file=2",
                    "--tmpfs", "/var/log:size=8m,nosuid,nodev,noexec",
                    "-e", "PUID=23001", "-e", "PGID=23001", "-e", "FTP_TLS=YES",
                    "-e", "FTP_PUBLIC_HOST=127.0.0.1",
                    "--mount", f"type=bind,source={data},target=/var/www",
                    "--mount", f"type=bind,source={config},target=/etc/vsftpd",
                    "--mount", f"type=bind,source={pem},target=/etc/ssl/private/vsftpd.pem,readonly", FTP_IMAGE)
        for _ in range(40):
            p = command("docker", "exec", name, "python3", "-c",
                        "import socket; socket.create_connection(('127.0.0.1',21),.5).close()", check=False)
            if p.returncode == 0:
                return name
            time.sleep(.1)
        raise RuntimeError("Disposable FTPS server did not become ready")

    def ftp_action(self, name, action):
        code = """
import ftplib,io,json,ssl,sys
action=sys.argv[1]
def login():
    ftp=ftplib.FTP_TLS(context=ssl._create_unverified_context(),timeout=5)
    ftp.connect('127.0.0.1',21); ftp.login('customer-a','disposable-b0-ftps'); ftp.prot_p()
    return ftp
if action=='upload':
    for _ in range(2):
        f=login(); f.storbinary('STOR ftp-upload.txt',io.BytesIO(b'ftps-write')); f.quit()
elif action=='readback':
    f=login(); out=io.BytesIO(); f.retrbinary('RETR ftp-upload.txt',out.write)
    assert out.getvalue()==b'ftps-write+application'; f.quit()
elif action=='full':
    f=login(); blocked=False; status=None
    try: f.storbinary('STOR ftp-full',io.BytesIO(b'x'*1048576))
    except (ftplib.error_temp,ftplib.error_perm) as e:
        status=str(e)[:3]; blocked=status in ('451','452','552')
    f.close(); print(json.dumps({'blocked':blocked,'ftp_status':status}))
elif action=='recover':
    f=login(); f.storbinary('STOR ftp-full',io.BytesIO(b'x'*1048576))
    out=io.BytesIO(); f.retrbinary('RETR ftp-full',out.write)
    assert len(out.getvalue())==1048576; f.quit()
"""
        p = command("docker", "exec", "-i", name, "python3", "-", action, input=code)
        return json.loads(p.stdout) if action == "full" else None

    def reopen_storage(self, path, container):
        # Stop only this probe's A/FTP containers; never restart WSL or installed services.
        for name in (self.name + "-ftp", container):
            self.docker("rm", "-f", name)
            self.containers.remove(name)
        expected = (path / "php-dir/php.txt").read_text()
        command("umount", str(path))
        self.mounts.remove(path)
        self.release_exported_mounts(self.base / "a.ext4")
        # Test admission while the empty underlying directory exists (Docker alone accepts it).
        rejected = False
        try:
            self.require_data_mount(path)
        except RuntimeError:
            rejected = True
        self.record("missing_mount_rejected", rejected and not (path / "marker").exists())
        self.mounts.append(path)
        command("mount", "-o", "loop,nosuid,nodev,noexec", str(self.base / "a.ext4"), str(path))
        self.record("remount_data_and_acl_persist", (path / "php-dir/php.txt").read_text() == expected
                    and command("setpriv", "--reuid=1001", "--regid=1001", "--clear-groups", "test", "-w",
                                str(path / "php-dir/php.txt"), check=False).returncode == 0,
                    note="Unmount/remount only; not a WSL/Windows restart")
        reopened = self.container("a-reopened", self.name + "-a", path)
        restored = json.loads(self.py(reopened,
            "import os,json; s=os.statvfs('/data'); print(json.dumps({'value':open('/data/php-dir/php.txt').read(),'bytes':s.f_blocks*s.f_frsize,'inodes':s.f_files}))").stdout)
        self.record("Docker_reopen_same_bounded_data", restored["value"] == expected
                    and 32*1024**2 < restored["bytes"] < 64*1024**2 and restored["inodes"] == 1024,
                    **restored)

    def network_checks(self, a, b, edge, canary):
        def ips(name):
            obj = json.loads(self.docker("inspect", name))[0]
            return [(n["IPAddress"], n["GlobalIPv6Address"]) for n in obj["NetworkSettings"]["Networks"].values()]
        for name, suffix in ((a, "a"), (b, "b")):
            self.record("edge_to_" + suffix, self.health(edge, name, self.name + ":" + suffix))
            for ipv4, ipv6 in ips(name):
                self.record("edge_to_" + suffix + "_IPv6", bool(ipv6) and self.http(edge, ipv6).returncode == 0, address=ipv6)
        for source, target in ((a, b), (b, a)):
            for host in [target, *ips(target)[0]]:
                v = self.connect(source, host)
                self.record("cross_customer_denied", not v["reachable"], source=source, **v)
        # A real host-published synthetic service: normal network must reach it first.
        port = json.loads(self.docker("inspect", canary))[0]["NetworkSettings"]["Ports"]["8080/tcp"][0]["HostPort"]
        baseline = self.connect(edge, "host.docker.internal", port)
        self.record("host_endpoint_positive_control", baseline["reachable"], **baseline)
        for name in (a, b):
            for host in ["host.docker.internal", *baseline["addresses"], "gateway.docker.internal"]:
                v = self.connect(name, host, port)
                self.record("host_endpoint_denied", not v["reachable"], source=name, **v)
        # Public socket handshake only, no credentials or application request.
        external = self.connect(edge, "docs.docker.com", 443)
        self.record("egress_positive_control", external["reachable"], **external)
        for name in (a, b):
            for host in ["docs.docker.com", *external["addresses"]]:
                v = self.connect(name, host, 443)
                self.record("egress_denied", not v["reachable"], source=name, **v)
        # Existing operator UI: TCP only, no auth or mutation. Require a positive oracle.
        admin = self.connect(edge, "host.docker.internal", 9090)
        self.record("operator_port_positive_control", admin["reachable"], **admin)
        for name in (a, b):
            for host in admin["addresses"]:
                v = self.connect(name, host, 9090)
                self.record("operator_port_denied", not v["reachable"], source=name, **v)
        # Exercise PHP itself in a separate service on each tenant network.
        # It gets no file mounts or inherited operator environment/secrets.
        for source, target in ((a, b), (b, a)):
            network = next(iter(json.loads(self.docker("inspect", source))[0]["NetworkSettings"]["Networks"]))
            destinations = [(source, 8080, True), *[(h, 8080, False) for h in ips(target)[0]],
                            *[(h, int(port), False) for h in baseline["addresses"]],
                            *[(h, 9090, False) for h in admin["addresses"]],
                            *[(h, 443, False) for h in external["addresses"]]]
            name = self.name + "-php-network"
            self.containers.append(name)
            code = """$targets=json_decode(stream_get_contents(STDIN),true); $out=[];
foreach($targets as [$host,$port,$expected]) {
 $address=str_contains($host,':')?'['.$host.']':$host;
 $s=@fsockopen($address,$port,$errno,$error,0.5);
 $out[]=['host'=>$host,'port'=>$port,'reachable'=>$s!==false,'expected'=>$expected];
 if($s!==false) fclose($s);
} echo json_encode($out);
"""
            p = command("docker", "run", "--rm", "-i", "--pull", "never", "--name", name,
                        "--label", LABEL + "=" + self.name, "--network", network,
                        "--user", "23001:23001" if source == a else "23002:23002",
                        "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                        "--memory", "96m", "--memory-swap", "96m", "--pids-limit", "16", "--cpus", ".25",
                        "--entrypoint", "php", PHP_IMAGE, "-r", code, input=json.dumps(destinations))
            probes = json.loads(p.stdout)
            self.record("PHP_network_boundary", complete_network_observations(destinations, probes),
                        source=source, probes=probes)

    def resource_checks(self, a, b, edge):
        limits = json.loads(self.py(a, """
import json,pathlib
p=pathlib.Path('/sys/fs/cgroup')
print(json.dumps({f:(p/f).read_text().strip() for f in ['memory.max','memory.swap.max','pids.max','cpu.max']}))
""").stdout)
        self.record("effective_cgroup_limits", limits == {"memory.max": "100663296", "memory.swap.max": "0",
                    "pids.max": "32", "cpu.max": "25000 100000"}, **limits)
        pids = json.loads(self.py(a, """
import subprocess,json
children=[]; error=None
try:
    for _ in range(40): children.append(subprocess.Popen(['sleep','3']))
except OSError as e: error=e.errno
finally:
    for c in children: c.terminate()
    for c in children: c.wait()
print(json.dumps({'spawned':len(children),'errno':error}))
""").stdout)
        self.record("pids_limit_enforced", pids["errno"] == errno.EAGAIN and pids["spawned"] < 32, **pids)
        before = self.py(a, "print(open('/sys/fs/cgroup/memory.events').read())").stdout
        oom = self.py(a, "x=bytearray(160*1024**2); print(len(x))", check=False)
        after = self.py(a, "print(open('/sys/fs/cgroup/memory.events').read())").stdout
        parse = lambda text: dict(line.split() for line in text.splitlines() if line.strip())
        self.record("memory_limit_enforced", oom.returncode == 137 and int(parse(after)["oom_kill"]) > int(parse(before)["oom_kill"]),
                    exit=oom.returncode, memory_events_after=parse(after))
        observations = []
        stop = threading.Event()
        def monitor():
            while not stop.is_set():
                started = time.monotonic()
                response = self.http(edge, b)
                observations.append({"seconds": time.monotonic()-started,
                                     "ok": response.returncode == 0 and response.stdout.strip() == self.name + ":b"})
                stop.wait(.1)
        observer = threading.Thread(target=monitor, daemon=True)
        observer.start()
        try:
            cpu = json.loads(self.py(a, """
import time,json
def stat(): return dict(x.split() for x in open('/sys/fs/cgroup/cpu.stat'))
before=stat(); end=time.monotonic()+5
while time.monotonic()<end: pass
after=stat()
print(json.dumps({'throttled_delta':int(after['nr_throttled'])-int(before['nr_throttled'])}))
""").stdout)
        finally:
            stop.set()
            observer.join(timeout=45)
        self.record("cpu_limit_enforced", cpu["throttled_delta"] > 0, **cpu)
        self.record("B_HTTP_during_A_CPU_pressure", len(observations) >= 3 and all(
            v["ok"] and v["seconds"] < 2 for v in observations), samples=len(observations),
            max_seconds=max((v["seconds"] for v in observations), default=0), budget_seconds=2,
            note="5-second prototype check including Docker exec overhead; not a production SLA")
        tmp = json.loads(self.py(a, """
import json
error=None
try:
    with open('/tmp/full','wb',buffering=0) as f:
        for _ in range(10): f.write(b'x'*1048576)
except OSError as e: error=e.errno
print(json.dumps({'errno':error}))
""").stdout)
        self.record("tmpfs_limit_enforced", tmp["errno"] == errno.ENOSPC, **tmp)
        self.record("B_healthy_after_resource_probes", self.health(edge, b, self.name + ":b"))

    def execute(self):
        self.preflight()
        path_a, path_b = self.storage("a", 23001), self.storage("b", 23002)
        net_a, net_b, public = self.network("a"), self.network("b"), self.network("canary", False)
        a = self.container("a", net_a, path_a)
        b = self.container("b", net_b, path_b, 23002)
        canary = self.container("canary", public, path_b, 23002, publish=True)
        edge = self.container("edge", public)
        self.docker("network", "connect", net_a, edge)
        self.docker("network", "connect", net_b, edge)
        self.results["observations"]["networks"] = [json.loads(self.docker("network", "inspect", n))[0]
                                                     for n in self.networks]
        self.network_checks(a, b, edge, canary)
        self.filesystem_checks(a, b, edge, path_a, path_b)
        self.resource_checks(a, b, edge)
        self.reopen_storage(path_a, a)
        self.record("private_stack_unchanged", self.snapshot() == self.before)

    def resume_restart(self, evidence):
        saved = json.loads(evidence.read_text())
        boot_id = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        if boot_id == saved["observations"]["kernel_boot_id"]:
            raise RuntimeError("Kernel has not restarted; refusing to count a remount as a reboot test")
        data = saved["restart_data"]
        directory = Path(data["directory"])
        if (directory.resolve() != directory or directory.parent != Path('/var/tmp')
                or not directory.name.startswith(saved['run'] + '-') or directory.stat().st_uid != 0):
            raise RuntimeError("Unexpected restart fixture directory")
        for name in ('a','b'):
            image = directory / (name + '.ext4')
            st = image.lstat()
            if (not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_nlink != 1
                    or st.st_size != 64*1024**2 or hashlib.sha256(image.read_bytes()).hexdigest() != data['images'][name]['sha256']):
                raise RuntimeError("Restart image identity mismatch")
        self.preflight()
        if self.results['observations']['images'] != saved['observations']['images']:
            raise RuntimeError("Container images changed since the pre-reboot experiment")
        self.results['observations']['restart_source'] = str(evidence)
        self.record('real_kernel_restart', boot_id != saved['observations']['kernel_boot_id'])
        for name, uid in (('a',23001),('b',23002)):
            path = self.base / name
            path.mkdir()
            rejected = False
            try:
                self.require_data_mount(path)
            except RuntimeError:
                rejected = True
            self.record(name + '_pre_mount_rejected', rejected)
            self.mounts.append(path)
            self.images.append(directory / (name + '.ext4'))
            command('mount','-o','loop,nosuid,nodev,noexec',str(directory / (name + '.ext4')),str(path))
            container = self.container(name, 'none', path, uid)
            actual = json.loads(self.py(container,
                "import json,os; s=os.statvfs('/data'); print(json.dumps({'marker':open('/data/marker').read(),'bytes':s.f_blocks*s.f_frsize,'inodes':s.f_files}))").stdout)
            self.record(name + '_restart_data_and_boundary', actual['marker'] == saved['run'] + ':' + name
                        and 32*1024**2 < actual['bytes'] < 64*1024**2 and actual['inodes'] == 1024, **actual)
            if name == 'a':
                operator = command('setpriv','--reuid=1001','--regid=1001','--clear-groups','test','-w',
                                   str(path/'php-dir/php.txt'),check=False)
                self.record('restart_operator_acl', operator.returncode == 0)
            # Actual bounded write exhaustion after restart, not only statvfs metadata.
            full = json.loads(self.py(container, """
import json
written=0; error=None
try:
    with open('/data/reboot-fill','wb',buffering=0) as f:
        for _ in range(72): written+=f.write(b'x'*1048576)
except OSError as e: error=e.errno
print(json.dumps({'written':written,'errno':error}))
""").stdout)
            self.record(name + '_restart_disk_limit', full['errno']==errno.ENOSPC and full['written']<64*1024**2, **full)
            (path/'reboot-fill').unlink()
        self.record('private_stack_unchanged', self.snapshot() == self.before)

    def release_exported_mounts(self, image):
        # Desktop keeps a second bind mount after container deletion. The block
        # filesystem is still live until that export is released: even its clean
        # flag/journal may change, invalidating an image hash taken too early.
        # Only this run's exact loop backing files are eligible. Never force/lazy
        # unmount, touch ISO devices, or walk unrelated Desktop exports.
        if image not in self.images:
            raise RuntimeError("Refusing an unregistered loop image")
        loops = json.loads(command('losetup','--json','--list','--output','NAME,BACK-FILE').stdout)['loopdevices']
        for loop in loops:
            if loop['back-file'] != str(image):
                continue
            targets = command('findmnt','-rn','-S',loop['name'],'-o','TARGET',check=False).stdout.splitlines()
            for target in targets:
                if not re.fullmatch(r'/mnt/wsl/docker-desktop-bind-mounts/Ubuntu-24\.04/[0-9a-f]{64}',target):
                    raise RuntimeError('Unexpected remaining mount for test image: ' + target)
                # Verify the backing-file identity again immediately before unmount.
                current = json.loads(command('losetup','--json','--list','--output','NAME,BACK-FILE').stdout)['loopdevices']
                if not any(x['name']==loop['name'] and x['back-file']==str(image) for x in current):
                    raise RuntimeError('Loop device identity changed during cleanup')
                command('umount',target)
                self.results.setdefault('released_test_exports',[]).append(target)
            if command('losetup','-j',str(image)).stdout.strip():
                raise RuntimeError('Test image is still attached; retaining files: ' + str(image))

    def release_file_exports(self):
        if not self.file_exports:
            return
        mounts = json.loads(command('findmnt','--json','--list','-o','TARGET,FSROOT').stdout)['filesystems']
        for mount in mounts:
            if mount['fsroot'] not in {str(p) for p in self.file_exports}:
                continue
            target = mount['target']
            if not re.fullmatch(r'/mnt/wsl/docker-desktop-bind-mounts/Ubuntu-24\.04/[0-9a-f]{64}',target):
                raise RuntimeError('Unexpected test configuration export: ' + target)
            actual = command('findmnt','-rn','--mountpoint',target,'-o','FSROOT').stdout.strip()
            if actual != mount['fsroot']:
                raise RuntimeError('Test export identity changed')
            command('umount',target)
            self.results.setdefault('released_test_exports',[]).append(target)

    def cleanup(self):
        errors = []
        for name in reversed(self.containers):
            p = command("docker", "inspect", "--format", '{{index .Config.Labels "' + LABEL + '"}}', name, check=False)
            if p.returncode == 0 and p.stdout.strip() == self.name:
                p = command("docker", "rm", "-f", name, check=False)
                if p.returncode: errors.append("container " + name)
        for name in reversed(self.networks):
            p = command("docker", "network", "rm", name, check=False)
            if p.returncode: errors.append("network " + name)
        try:
            self.release_file_exports()
        except Exception as e:
            errors.append(str(e))
        for mount in reversed(self.mounts):
            if not mount.is_mount():
                continue
            p = command("umount", str(mount), check=False)
            if p.returncode: errors.append("mount " + str(mount))
        for image in set(self.images):
            try:
                self.release_exported_mounts(image)
            except Exception as e:
                errors.append(str(e))
        if self.base and not errors:
            if self.keep_restart_data and self.results.get("experiment_passed"):
                self.results["restart_data"] = {"directory": str(self.base), "images": {
                    name: {"size": (self.base / (name + '.ext4')).stat().st_size,
                           "sha256": hashlib.sha256((self.base / (name + '.ext4')).read_bytes()).hexdigest()}
                    for name in ('a','b')}}
            else:
                shutil.rmtree(self.base)
        self.results["cleanup_errors"] = errors
        if errors:
            print("Cleanup needs attention: " + ", ".join(errors), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-id", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--keep-restart-data", action="store_true",
                        help="On success keep the unmounted 128 MiB synthetic dataset in /var/tmp for a separate reboot check")
    parser.add_argument("--resume-after-restart", type=Path,
                        help="Use retained fixture from prior evidence; requires an actually changed kernel boot ID")
    args = parser.parse_args()
    if args.output.exists() or args.output.is_symlink():
        parser.error("Output must be a new file; refusing to overwrite existing evidence")
    def interrupted(signum, frame):
        raise InterruptedError("Probe interrupted by signal " + str(signum))
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    probe = Probe(args.engine_id, args.keep_restart_data)
    try:
        if args.resume_after_restart:
            if args.keep_restart_data:
                raise RuntimeError("Do not combine resume and keep-restart-data")
            probe.resume_restart(args.resume_after_restart)
        else:
            probe.execute()
        probe.results["experiment_passed"] = True
    except Exception as e:
        probe.results.update(experiment_passed=False, error=str(e))
        print(type(e).__name__ + ": " + str(e), flush=True)
    finally:
        probe.cleanup()
        args.output.write_text(json.dumps(probe.results, indent=2) + "\n")
        args.output.chmod(0o600)
    return 0 if probe.results["experiment_passed"] and not probe.results["cleanup_errors"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

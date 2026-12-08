"""Disposable Docker Desktop block-volume experiment, not a runtime adapter.

Uses documented Docker local volume options and WSL loop devices. Does not touch
Desktop's private bind-export directories, existing volumes, or existing services.
Run as WSL root with DOCKER_HOST explicitly pointing at Docker Desktop and pass
--engine-id and --output. Requires existing private-stable Python image; no pull.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import uuid

IMAGE = "meowhome-ui:2.9.6-private-stable"
LABEL = "io.meowhome.block-volume-probe"

# The probe image already contains Python and losetup. Production image creation
# and formatting are separate from this attach/detach capability experiment.
LOOP_HELPER = r"""
import fcntl,json,os,pathlib,stat,struct,subprocess,sys
action,path,requested=sys.argv[1:]
metadata=os.stat(path,follow_symlinks=False)
if not stat.S_ISREG(metadata.st_mode): raise RuntimeError('Nonregular backing file')
if action=='attach' and not requested:
    with open('/dev/loop-control','rb',buffering=0) as control:
        number=fcntl.ioctl(control.fileno(),0x4C82)
else:
    if not requested.startswith('/dev/loop') or not requested[9:].isdigit():
        raise RuntimeError('Invalid loop device')
    number=int(requested[9:])
device='/dev/loop'+str(number)
if not os.path.exists(device): os.mknod(device,stat.S_IFBLK|0o600,os.makedev(7,number))
node=os.stat(device)
if not stat.S_ISBLK(node.st_mode) or node.st_rdev!=os.makedev(7,number):
    raise RuntimeError('Wrong device node')
if action=='attach':
    subprocess.run(['losetup',device,path],check=True,capture_output=True,text=True)
elif action=='detach':
    with open(device,'rb',buffering=0) as loop:
        info=fcntl.ioctl(loop.fileno(),0x4C05,bytes(232))
    backing_device,backing_inode=struct.unpack_from('=QQ',info)
    if (backing_device,backing_inode)!=(metadata.st_dev,metadata.st_ino):
        raise RuntimeError('Foreign backing file')
    subprocess.run(['losetup','-d',device],check=True,capture_output=True,text=True)
else: raise RuntimeError('Unknown operation')
print(json.dumps({'device':device,'action':action}))
"""


def command(*args, check=True):
    result = subprocess.run(args, text=True, capture_output=True, timeout=45)
    if check and result.returncode:
        raise RuntimeError(f"{args[:3]}: {result.stderr[-1200:]}")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-id", required=True)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--container-loop-helper", action="store_true",
                        help="attach/detach through a bounded container instead of WSL losetup")
    parser.add_argument("--keep-restart-data", action="store_true", help="retain only the two detached test images")
    parser.add_argument("--resume", type=Path, help="verify and resume the detached data in a previous receipt")
    args = parser.parse_args()
    if os.geteuid() or not os.environ.get("DOCKER_HOST", "").startswith("unix:///mnt/wsl/docker-desktop/"):
        raise SystemExit("Explicit Docker Desktop socket and WSL root are required")
    if os.environ.get("DOCKER_CONTEXT"):
        raise SystemExit("Unset DOCKER_CONTEXT before selecting the socket")
    def docker(*parts, **kwargs):
        return command("docker", *parts, **kwargs)
    info = json.loads(docker("info", "--format", "{{json .}}").stdout)
    if info["ID"] != args.engine_id or info["Name"] != "docker-desktop":
        raise SystemExit("Wrong engine; no changes performed")
    image = docker("image", "inspect", IMAGE, "--format", "{{.Id}}").stdout.strip()
    if shutil.disk_usage("/var/tmp").free < 512 * 1024**2:
        raise SystemExit("Insufficient space for the bounded probe")
    name = "meowhome-block-" + uuid.uuid4().hex[:10]
    source_hash = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    saved = None
    if args.resume:
        saved = json.loads(args.resume.read_text())
        base = Path(saved["base"])
        metadata = base.lstat()
        if (base.parent != Path('/var/tmp') or not base.name.startswith('meowhome-block-')
                or not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.geteuid()
                or stat.S_IMODE(metadata.st_mode) != 0o700 or base.resolve() != base):
            raise SystemExit("Invalid restart fixture directory")
        if (saved.get("source_sha256") != source_hash or saved.get("image") != image
                or saved.get("engine", {}).get("ID") != args.engine_id or not saved.get("passed")
                or saved.get("loop_adapter") != ("container" if args.container_loop_helper else "WSL")):
            raise SystemExit("Restart fixture identity or adapter changed")
        if {p.name for p in base.iterdir()} != {"a.ext4", "b.ext4", "receipt.json"}:
            raise SystemExit("Unexpected restart fixture contents")
        for key in ('a', 'b'):
            path = base / (key + '.ext4')
            expected = saved['restart_data'][key]
            metadata = path.lstat()
            if (not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1
                    or metadata.st_uid != os.geteuid() or metadata.st_size != 64*1024**2
                    or hashlib.sha256(path.read_bytes()).hexdigest() != expected['sha256']
                    or command('losetup','-j',str(path)).stdout.strip()):
                raise SystemExit('Restart image mismatch or unexpected live mapping')
    else:
        base = Path(tempfile.mkdtemp(prefix=name + "-", dir="/var/tmp"))
    volumes, containers, loops = set(), set(), {}
    receipt = {"scope": "B0 storage experiment, not production acceptance", "name": name,
               "base": str(base), "engine": {key: info[key] for key in ("ID", "Name", "ServerVersion", "KernelVersion")},
               "image": image, "source_sha256": source_hash,
               "checks": [], "cleanup_errors": []}
    receipt["kernel_boot_id"] = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    if saved:
        receipt["previous_kernel_boot_id"] = saved["kernel_boot_id"]
        receipt["kernel_restarted"] = receipt["kernel_boot_id"] != saved["kernel_boot_id"]
    receipt["loop_adapter"] = "container" if args.container_loop_helper else "WSL"
    if args.container_loop_helper:
        receipt["helper_permissions"] = {"caps": ["SYS_ADMIN", "MKNOD"], "device": "/dev/loop-control:rw",
                                         "device_cgroup_rule": "b 7:* rwm", "network": "none",
                                         "mount": "single owned scratch directory; no Docker socket"}
    def record(check, passed, **evidence):
        item = {"name": check, "passed": bool(passed), **evidence}
        receipt["checks"].append(item)
        print(json.dumps(item), flush=True)
        if not passed:
            raise AssertionError(check)
    def snapshot():
        ids = docker("ps", "-aq", "--filter", "label=com.docker.compose.project=meowhome").stdout.split()
        if not ids:
            return []
        data = json.loads(docker("inspect", *ids).stdout)
        return sorted((x["Id"], x["State"]["Status"], x["State"]["StartedAt"]) for x in data)
    before = snapshot()
    def helper(action, path, device=None):
        container = name + "-helper-" + uuid.uuid4().hex[:6]
        containers.add(container)
        result = docker("run", "--name", container, "--label", LABEL + "=" + name,
                        "--network", "none", "--read-only", "--cap-drop", "ALL",
                        "--cap-add", "SYS_ADMIN", "--cap-add", "MKNOD",
                        "--device", "/dev/loop-control:/dev/loop-control:rw",
                        "--device-cgroup-rule", "b 7:* rwm", "--security-opt", "no-new-privileges",
                        "--memory", "64m", "--cpus", ".5", "--pids-limit", "32",
                        "--mount", "type=bind,src=" + str(base) + ",dst=/storage",
                        image, "python3", "-c", LOOP_HELPER, action, "/storage/" + path.name, device or "")
        remove("container", container)
        return json.loads(result.stdout)["device"]
    def make_file(key, size=64):
        path = base / (key + ".ext4")
        command("fallocate", "-l", f"{size}M", str(path))
        command("mkfs.ext4", "-q", "-F", "-m", "0", "-N", "1024", "-E", "nodiscard", str(path))
        return path
    def attach(path, device=None):
        if args.container_loop_helper:
            device = helper("attach", path, device)
        elif device is None:
            device = command("losetup", "--find", "--show", str(path)).stdout.strip()
        else:
            # losetup refuses an occupied device; never detach/reconfigure it.
            command("losetup", device, str(path))
        loops[device] = path
        return device
    def detach(device):
        path = loops[device]
        if args.container_loop_helper:
            helper("detach", path, device)
        else:
            data = json.loads(command("losetup", "--json", "--list", "--output", "NAME,BACK-FILE").stdout)["loopdevices"]
            if not any(x["name"] == device and x["back-file"] == str(path) for x in data):
                raise RuntimeError("Refusing to detach a foreign loop device")
            command("losetup", "-d", device)
        if command("losetup", "-j", str(path)).stdout.strip():
            raise RuntimeError("Owned loop still referenced; retaining data")
        del loops[device]
    def create_volume(key, device):
        volume = name + "-" + key
        volumes.add(volume)
        docker("volume", "create", "--label", LABEL + "=" + name, "--driver", "local",
               "--opt", "type=ext4", "--opt", "device=" + device, "--opt", "o=nosuid,nodev,noexec", volume)
        return volume
    def remove(kind, resource):
        data = json.loads(docker(kind, "inspect", resource).stdout)[0]
        labels = data.get("Labels", {}) if kind == "volume" else data["Config"].get("Labels", {})
        if labels.get(LABEL) != name:
            raise RuntimeError("Refusing removal of foreign " + kind)
        docker("volume", "rm", resource) if kind == "volume" else docker("rm", "-f", resource)
        (volumes if kind == "volume" else containers).remove(resource)
    def execute(key, volume, code, uid=0, init=False):
        container = name + "-" + key
        containers.add(container)
        caps = ["--cap-add", "CHOWN"] if init else []
        result = docker("run", "--name", container, "--label", LABEL + "=" + name,
                        "--network", "none", "--read-only", "--cap-drop", "ALL", *caps,
                        "--security-opt", "no-new-privileges", "--memory", "96m", "--cpus", ".5",
                        "--pids-limit", "32", "--user", str(uid), "--mount", "type=volume,src=" + volume + ",dst=/data",
                        image, "python3", "-c", code)
        remove("container", container)
        return json.loads(result.stdout)
    try:
        a_file, b_file = (base / 'a.ext4', base / 'b.ext4') if saved else (make_file("a"), make_file("b"))
        a_loop, b_loop = attach(a_file), attach(b_file)
        a, b = create_volume("a", a_loop), create_volume("b", b_loop)
        if saved:
            for key, volume, uid, expected in (("a", a, 23001, "a"), ("b", b, 23002, "b-alive")):
                state = execute("resume-" + key, volume,
                                "import pathlib,json; print(json.dumps(pathlib.Path('/data/marker').read_text()))", uid)
                record("restored_" + key, state == expected, marker=state)
            execute("clear-a-inode-fixture", a,
                    "import pathlib,json; [p.unlink() for p in pathlib.Path('/data').glob('i[0-9]*')]; print(json.dumps(True))", 23001)
        for key, volume, uid in (("a", a, 23001), ("b", b, 23002)):
            setup = "" if saved else f"os.chmod('/data',0o2770); os.chown('/data',{uid},{uid}); "
            state = execute("init-" + key, volume, "import os,json; " + setup +
                            "s=os.statvfs('/data'); m=os.stat('/data'); print(json.dumps({'bytes':s.f_blocks*s.f_frsize,'inodes':s.f_files,'uid':m.st_uid,'mode':m.st_mode&0o7777}))",
                            uid if saved else 0, init=not saved)
            record(key + "_bounded", 0 < state["bytes"] <= 64*1024**2 and state["inodes"] <= 1024
                   and state["uid"] == uid and state["mode"] == 0o2770, **state)
            execute("seed-" + key, volume,
                    f"import pathlib,json; pathlib.Path('/data/marker').write_text('{key}'); print(json.dumps(True))", uid)
        filled = execute("fill-a", a, """import errno,json,os
f=open('/data/full','wb',buffering=0); written=0
try:
    for _ in range(80):
        written+=f.write(b'x'*1024**2)
    os.fsync(f.fileno())
    result={'errno':0,'written':written}
except OSError as e:
    result={'errno':e.errno,'written':written}
finally: f.close()
print(json.dumps(result))
""", 23001)
        record("A_block_limit", filled["errno"] == 28 and filled["written"] < 64*1024**2, **filled)
        state = execute("b-after-full-a", b,
                        "import pathlib,json; p=pathlib.Path('/data/marker'); old=p.read_text(); p.write_text(old+'-alive'); print(json.dumps(p.read_text()))", 23002)
        record("B_write_while_A_full", state == "b-alive", value=state)
        inodes = execute("inodes-a", a, """import errno,json,pathlib
pathlib.Path('/data/full').unlink(); count=0; error=0
try:
    for i in range(1200):
        pathlib.Path('/data/i'+str(i)).touch(); count+=1
except OSError as e: error=e.errno
print(json.dumps({'errno':error,'count':count,'marker':pathlib.Path('/data/marker').read_text()}))
""", 23001)
        record("A_inode_limit", inodes["errno"] == 28 and 0 < inodes["count"] < 1024 and inodes["marker"] == "a", **inodes)
        for cycle in range(3):
            remove("volume", a)
            old = a_loop
            detach(a_loop)
            # Occupy the old number with an owned decoy so the next mapping changes.
            decoy = attach(make_file("decoy-" + str(cycle), 8), old)
            a_loop = attach(a_file)
            a = create_volume("a", a_loop)
            state = execute("read-a-" + str(cycle), a,
                            "import pathlib,json; print(json.dumps(pathlib.Path('/data/marker').read_text()))", 23001)
            record("remap_" + str(cycle), a_loop != old and state == "a", old_device=old, new_device=a_loop, marker=state)
            detach(decoy)
        state = execute("read-b-final", b,
                        "import pathlib,json; print(json.dumps(pathlib.Path('/data/marker').read_text()))", 23002)
        record("B_retained", state == "b-alive", marker=state)
    except Exception as exc:
        receipt["error"] = str(exc)
    finally:
        # A helper may have attached successfully before its response was lost.
        # losetup -j matches backing inode/device, also across bind-mount aliases.
        for path in base.glob("*.ext4"):
            for row in command("losetup", "-j", str(path)).stdout.splitlines():
                loops.setdefault(row.split(":", 1)[0], path)
        for kind, resources in (("container", containers), ("volume", volumes)):
            for resource in list(resources):
                try: remove(kind, resource)
                except Exception as exc: receipt["cleanup_errors"].append(str(exc))
        if not volumes and not containers:
            for device in list(loops):
                try: detach(device)
                except Exception as exc: receipt["cleanup_errors"].append(str(exc))
        receipt["live_containers_unchanged"] = snapshot() == before
        if not loops and not volumes and not containers:
            keep = args.keep_restart_data or (saved and receipt.get("error"))
            for path in base.glob("*.ext4"):
                if not keep or path.name not in {"a.ext4", "b.ext4"}: path.unlink()
            if keep:
                receipt["restart_data"] = {key: {"sha256": hashlib.sha256((base / (key+'.ext4')).read_bytes()).hexdigest()}
                                           for key in ('a', 'b')}
        receipt["passed"] = not receipt.get("error") and not receipt["cleanup_errors"] and receipt["live_containers_unchanged"]
        args.output.write_text(json.dumps(receipt, indent=2) + "\n")
        (base / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
        print(json.dumps({"passed": receipt["passed"], "output": str(args.output), "cleanup_errors": receipt["cleanup_errors"]}))
    return 0 if receipt["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

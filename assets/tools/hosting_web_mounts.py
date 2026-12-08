"""Verify effective web service volume subpaths against the selected ext4 volume."""
from __future__ import annotations

import json
import re
import stat

if __package__:
    from .hosting_provision import _run
else:
    from hosting_provision import _run


# Only paths emitted by the web renderer are accepted for service-side stat.
_SERVICE_MOUNTS = {
    "web": {"/var/www": "web", "/run/fpm": "run/fpm", "/var/log/meowhome": "logs/web"},
    "php": {"/var/www": "web", "/run/fpm": "run/fpm", "/run/sql": "run/sql",
            "/var/log/meowhome": "logs/php"},
    "db": {"/var/lib/mysql": "db", "/run/mysqld": "run/sql", "/var/log/meowhome": "logs/db"},
}
_STORAGE_PROBE = '''import json,os,stat,sys
minor,paths=json.load(sys.stdin)
flags=os.O_PATH|os.O_DIRECTORY|os.O_NOFOLLOW
root=os.open('/meowhome-volume',flags)
try:
    info=os.fstat(root)
    if (info.st_dev!=os.makedev(7,minor) or info.st_ino!=2
            or info.st_uid!=0 or info.st_gid!=0 or info.st_mode&0o022):
        raise ValueError('unexpected volume root')
    result={}
    for path in paths:
        current=os.dup(root)
        try:
            for component in path.split('/'):
                child=os.open(component,flags,dir_fd=current)
                os.close(current)
                current=child
            entry=os.fstat(current)
            if entry.st_dev!=info.st_dev:
                raise ValueError('unexpected subpath device')
            result[path]=[entry.st_dev,entry.st_ino]
        finally:
            os.close(current)
    print(json.dumps(result))
finally:
    os.close(root)
'''


def verify_web_mounts(project, snapshot, owned, binding, image):
    """Compare actual mount-root identities inside previously verified running services."""
    refused = "Effective customer web volume mounts could not be verified"
    try:
        volume, device = binding["volume"], binding["device"]
        if (not re.fullmatch(r"meowhome-[0-9a-f]{32}", volume)
                or not re.fullmatch(r"/dev/loop(?:0|[1-9][0-9]{0,6})", device)
                or not re.fullmatch(r"sha256:[0-9a-f]{64}", image)):
            raise ValueError(refused)
        compose = snapshot["compose"]
        volume_key, declaration = next(iter(compose["volumes"].items()))
        match = re.fullmatch(r"c([0-9a-f]{32})_data", volume_key)
        if (not match or len(compose["volumes"]) != 1
                or declaration != {"external": True, "name": volume}):
            raise ValueError(refused)
        roles = {f"c{match[1]}_{role}": mounts for role, mounts in _SERVICE_MOUNTS.items()}
        if (set(compose["services"]) != set(roles) or set(owned) != set(roles)
                or len({identity["id"] for identity in owned.values()}) != len(roles)):
            raise ValueError(refused)
        for service_name, mounts in roles.items():
            identity = owned[service_name]
            service = compose["services"][service_name]
            entries = [mount for mount in service["volumes"] if mount["type"] == "volume"]
            if (identity["state"] != "running" or not re.fullmatch(r"[0-9a-f]{64}", identity["id"])
                    or not re.fullmatch(r"[1-9][0-9]*:[1-9][0-9]*", service["user"])
                    or len(entries) != len(mounts) or any(m["source"] != volume_key for m in entries)
                    or {m["target"]: m["volume"]["subpath"] for m in entries} != mounts):
                raise ValueError(refused)

        paths = sorted({path for mounts in roles.values() for path in mounts.values()})
        command = ["docker", "run", "--rm", "-i", "--pull", "never", "--network", "none",
                   "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                   "--memory", "64m", "--memory-swap", "64m", "--cpus", "0.25", "--pids-limit", "16",
                   "--user", "0:0", "--mount",
                   f"type=volume,src={volume},dst=/meowhome-volume,readonly,volume-nocopy",
                   "--entrypoint", "python3", image, "-I", "-S", "-B", "-c", _STORAGE_PROBE]
        expected = json.loads(_run(project, command, input=json.dumps([int(device[9:]), paths]), timeout=30))
        if (not isinstance(expected, dict) or set(expected) != set(paths)
                or any(not isinstance(pair, list) or len(pair) != 2
                       or any(type(number) is not int or number <= 0 for number in pair)
                       for pair in expected.values()) or len({tuple(pair) for pair in expected.values()}) != len(paths)):
            raise ValueError(refused)

        for service_name, mounts in roles.items():
            user = compose["services"][service_name]["user"]
            stat_command = ["/bin/busybox", "stat"] if service_name.endswith("_php") else ["/usr/bin/stat"]
            command = ["docker", "exec", "--user", user, "--env", "LC_ALL=C", "--env", "LD_PRELOAD=",
                       "--env", "LD_LIBRARY_PATH=", "--env", "LD_AUDIT=", owned[service_name]["id"],
                       *stat_command, "-c", "%d:%i:%f", "--", *mounts]
            observed = _run(project, command, timeout=15).splitlines()
            if len(observed) != len(mounts):
                raise ValueError(refused)
            for line, path in zip(observed, mounts.values()):
                entry = re.fullmatch(r"([0-9]{1,20}):([0-9]{1,20}):([0-9a-f]{1,8})", line)
                if (not entry or [int(entry[1]), int(entry[2])] != expected[path]
                        or not stat.S_ISDIR(int(entry[3], 16))):
                    raise ValueError(refused)
    except (AttributeError, KeyError, OSError, StopIteration, TypeError, ValueError):
        raise ValueError(refused) from None

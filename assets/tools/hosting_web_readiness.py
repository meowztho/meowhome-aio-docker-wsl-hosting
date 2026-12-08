"""Fixed readiness observations for verified, running isolated web services."""
from __future__ import annotations

import re
import subprocess
import time

if __package__:
    from .runtime_engine import assert_engine
else:
    from runtime_engine import assert_engine


_DEADLINE_SECONDS = 45

# IPv6 literals cannot be registered as customer hostnames. The request uses
# Apache's local listener and must be denied by its default virtual host.
_WEB = r'''exec 3<>/dev/tcp/127.0.0.1/8080 || exit 1
printf 'HEAD / HTTP/1.1\r\nHost: [::1]\r\nConnection: close\r\n\r\n' >&3 || exit 1
IFS= read -r line <&3 || exit 1
case "$line" in
    'HTTP/1.1 403 '*) printf 'ready\n';;
    *) exit 1;;
esac'''

# FastCGI v1 management record (request ID 0). PHP registers this variable
# with value 0. No application request or SCRIPT_FILENAME is sent.
_PHP = r'''$socket = @stream_socket_client("unix:///run/fpm/app.sock", $errno, $error, 2);
if (!$socket) exit(1);
stream_set_timeout($socket, 2);
$name = "FCGI_MPXS_CONNS";
$request = chr(strlen($name)) . "\0" . $name;
$message = pack("CCnnCC", 1, 9, 0, strlen($request), 0, 0) . $request;
if (fwrite($socket, $message) !== strlen($message)) exit(1);
$header = stream_get_contents($socket, 8);
if (!is_string($header) || strlen($header) !== 8) exit(1);
$record = unpack("Cversion/Ctype/nrequest/nlength/Cpadding/Creserved", $header);
$expected = chr(strlen($name)) . "\1" . $name . "0";
if ($record["version"] !== 1 || $record["type"] !== 10 || $record["request"] !== 0
    || $record["length"] !== strlen($expected) || $record["reserved"] !== 0
    || stream_get_contents($socket, strlen($expected)) !== $expected) exit(1);
echo "ready\n";'''

# PID 1 must be the final server, since the MariaDB entrypoint can accept
# socket connections during initialization before shutting its temp server down.
_DB = r'''IFS= read -r process </proc/1/comm || exit 1
[ "$process" = mariadbd ] || exit 1
password=$(cat /run/secrets/db-app) || exit 1
[ -n "$password" ] || exit 1
result=$(MYSQL_PWD="$password" mariadb --no-defaults --protocol=socket \
    --socket=/run/mysqld/mysqld.sock --connect-timeout=2 --user=app --database=app \
    --batch --skip-column-names --execute="SELECT 1, SUBSTRING_INDEX(CURRENT_USER(), '@', 1)") || exit 1
[ "$result" = "$(printf '1\tapp')" ] || exit 1
printf 'ready\n' '''

_PROBES = {
    "web": ("/bin/bash", "--noprofile", "--norc", "-c", _WEB),
    "php": ("php", "-n", "-r", _PHP),
    "db": ("/bin/sh", "-c", _DB),
}


def verify_web_readiness(project, customer_id, owned) -> None:
    """Probe the exact already-verified running web services, or raise ValueError.

    This observes the local Apache default response, PHP-FPM's management
    protocol, and the database app user. It does not exercise tenant routes.
    """
    if not isinstance(customer_id, str) or re.fullmatch(r"[0-9a-f]{32}", customer_id) is None:
        raise ValueError("Invalid customer identity for readiness verification")
    names = {role: "c" + customer_id + "_" + role for role in _PROBES}
    if not isinstance(owned, dict) or owned.keys() != set(names.values()):
        raise ValueError("Readiness verification requires the exact running web service set")
    ids = {}
    for role, name in names.items():
        container = owned[name]
        if (not isinstance(container, dict) or container.get("state") != "running"
                or not isinstance(container.get("id"), str)
                or re.fullmatch(r"[0-9a-f]{64}", container["id"]) is None
                or container["id"] in ids.values()):
            raise ValueError("Readiness verification requires the exact running web service set")
        ids[role] = container["id"]

    deadline = time.monotonic() + _DEADLINE_SECONDS
    assert_engine(project, required=True)
    for role, probe in _PROBES.items():
        command = ["docker", "exec", ids[role], "timeout", "4", *probe]
        while (remaining := deadline - time.monotonic()) > 0:
            try:
                result = subprocess.run(command, cwd=project, stdout=subprocess.PIPE,
                                        stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
                                        timeout=min(6, remaining), check=False)
                if result.returncode == 0 and result.stdout == b"ready\n":
                    break
            except (OSError, subprocess.SubprocessError):
                pass
            time.sleep(min(1, max(0, deadline - time.monotonic())))
        else:
            raise ValueError(f"Customer {role} readiness could not be verified")

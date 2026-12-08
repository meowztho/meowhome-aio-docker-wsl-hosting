"""Single-shot, trusted internal storage adapter; no network service."""
from __future__ import annotations

import json
import re
from pathlib import Path
import sys

from assets.tools.hosting_storage import (
    RecoveryRequiredError, StorageAdapter, StorageBusyError, StorageSpec,
)

MAX_REQUEST_BYTES = 4096
OPERATIONS = ("prepare", "inspect", "attach", "detach", "verify-attachment",
              "layout", "verify-layout", "sites", "verify-sites")
SPEC_FIELDS = frozenset(("resource_id", "filesystem_uuid", "size_bytes", "inode_limit"))


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate field")
        result[key] = value
    return result


def _reject_constant(value):
    raise ValueError("Invalid JSON constant")


def _request(stream, operation):
    limit = 65536 if operation in ("sites", "verify-sites") else MAX_REQUEST_BYTES
    raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("Request too large")
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=_object,
                       parse_constant=_reject_constant)
    if not isinstance(value, dict):
        raise ValueError("Invalid fields")
    fields = SPEC_FIELDS | {"uid", "gid"} if operation in ("layout", "verify-layout", "sites", "verify-sites") else SPEC_FIELDS
    if operation in ("sites", "verify-sites"):
        fields |= {"profile_id", "site_ids"}
    elif operation in ("layout", "verify-layout") and "profile_id" in value:
        fields |= {"profile_id"}
    elif operation == "verify-attachment":
        fields |= {"file_identity"}
    if set(value) != fields:
        raise ValueError("Invalid fields")
    options = {}
    if operation == "verify-attachment":
        file_identity = value.pop("file_identity")
        if (type(file_identity) is not dict or set(file_identity) != {"device", "inode"}
                or any(type(part) is not int or not 0 <= part < 2**64 for part in file_identity.values())
                or file_identity["inode"] == 0):
            raise ValueError("Invalid backing file identity")
        options["file_identity"] = file_identity
    if "profile_id" in value:
        profile = value.pop("profile_id")
        if profile not in ("isolated-v1", "isolated-v2") or (operation in ("sites", "verify-sites") and profile != "isolated-v2"):
            raise ValueError("Invalid layout profile")
        if operation not in ("sites", "verify-sites"):
            options["profile_id"] = profile
    if operation in ("sites", "verify-sites"):
        sites = value.pop("site_ids")
        if (type(sites) is not list or not 1 <= len(sites) <= 1000
                or any(not isinstance(site, str) or not re.fullmatch(r"[0-9a-f]{32}", site) for site in sites)
                or len(set(sites)) != len(sites)):
            raise ValueError("Invalid site identities")
        options["site_ids"] = sites
    identity = None
    if operation in ("layout", "verify-layout", "sites", "verify-sites"):
        uid, gid = value.pop("uid"), value.pop("gid")
        if type(uid) is not int or type(gid) is not int or uid != gid or not 10000 <= uid <= 60000:
            raise ValueError("Invalid runtime identity")
        identity = (uid, gid)
    return StorageSpec(**value), identity, options


def _json_path(value):
    if isinstance(value, Path):
        return str(value)
    raise TypeError("Unsupported result")


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    try:
        if len(argv) != 1 or argv[0] not in OPERATIONS:
            raise ValueError("Invalid operation")
        spec, identity, options = _request(sys.stdin.buffer, argv[0])
        adapter = StorageAdapter(Path("/storage"))
        if argv[0] in ("layout", "verify-layout", "sites", "verify-sites"):
            layout = {"layout": adapter.initialize_layout, "verify-layout": adapter.validate_layout,
                      "sites": adapter.initialize_sites, "verify-sites": adapter.validate_sites}[argv[0]]
            result = layout(spec, *identity, Path("/customer"), **options)
        else:
            operations = {"prepare": adapter.prepare, "inspect": adapter.inspect,
                          "attach": adapter.attach, "detach": adapter.detach,
                          "verify-attachment": adapter.verify_attachment}
            result = operations[argv[0]](spec, **options)
            if argv[0] == "verify-attachment" and not re.fullmatch(r"/dev/loop(?:0|[1-9][0-9]*)", result):
                raise ValueError("Invalid verified loop path")
        response = json.dumps({"ok": True, "result": result}, default=_json_path)
    except StorageBusyError:
        response = json.dumps({"ok": False, "code": "busy"})
    except RecoveryRequiredError:
        response = json.dumps({"ok": False, "code": "recovery_required"})
    except Exception:
        # Never expose subprocess stderr, paths, credentials or tracebacks.
        response = json.dumps({"ok": False, "code": "refused"})
    sys.stdout.write(response + "\n")
    return 0 if json.loads(response)["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

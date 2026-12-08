"""Portable, conservative Apache hostname inventory helpers."""
from __future__ import annotations

import os
import pathlib
import re
import shlex
from collections import deque

MAX_FILE = 128 * 1024
_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_NAME_DIRECTIVE = re.compile(r"^\s*(ServerName|ServerAlias)\b(.*)$", re.I)
_INCLUDE = re.compile(r"^\s*(IncludeOptional|Include)\b(.*)$", re.I)


class VhostPolicyError(ValueError):
    def __init__(self, message: str, status: int = 409):
        super().__init__(message)
        self.status = status


def normalize_hostname(value: str, *, allow_pattern: bool = False) -> str:
    if not isinstance(value, str) or not value or "\x00" in value:
        raise VhostPolicyError("invalid hostname", 400)
    raw = value.strip()
    if raw.endswith("."):
        raw = raw[:-1]
    if not raw or raw.endswith("."):
        raise VhostPolicyError("invalid hostname", 400)
    # Patterns use ASCII host syntax; brackets are always literals-invalid.
    if allow_pattern and any(c in raw for c in "*?"):
        host = raw.lower()
        if raw.isascii() and len(host) <= 253 and re.fullmatch(r"[a-z0-9.*?-]+", host) and all(
            part and len(part) <= 63 for part in host.split(".")
        ):
            return host
        raise VhostPolicyError("invalid hostname pattern", 400)
    try:
        host = raw.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise VhostPolicyError("invalid hostname", 400) from exc
    if len(host) > 253 or not all(_LABEL.fullmatch(part) for part in host.split(".")):
        raise VhostPolicyError("invalid hostname", 400)
    return host


def _comment_index(line: str) -> int | None:
    quote = None
    for i, char in enumerate(line):
        if char == "\\":
            continue
        if quote:
            if char == quote:
                quote = None
        elif char in "\"'":
            quote = char
        elif char == "#":
            return i
    if quote:
        raise VhostPolicyError("unterminated quote", 400)
    return None


def _tokens(text: str) -> list[str]:
    try:
        return shlex.split(text, comments=False, posix=True)
    except ValueError as exc:
        raise VhostPolicyError("invalid quoted directive", 400) from exc


def _parse_names(content: str, acc: list[str], includes: list[tuple[str, str]], primary: list[str] | None = None) -> None:
    if "\x00" in content or len(content.encode("utf-8")) > MAX_FILE:
        raise VhostPolicyError("VHost exceeds 128 KiB or contains NUL", 400)
    lines = content.splitlines()
    for i, line in enumerate(lines):
        if line.endswith("\\"):
            raise VhostPolicyError("continued Apache directives are unsupported", 400)
        stripped = line.lstrip()
        if not stripped or stripped.startswith("#"):
            continue
        is_name = bool(_NAME_DIRECTIVE.match(line))
        inc = _INCLUDE.match(line)
        is_use = re.match(r"(?i)^\s*Use\s+", line)
        if not (is_name or inc or is_use):
            continue
        if "\\" in line:
            raise VhostPolicyError("escaped naming directives are unsupported", 400)
        comment_at = _comment_index(line)
        if comment_at is not None and (is_name or inc):
            raise VhostPolicyError("inline comments on naming directives are unsupported", 400)
        if comment_at is not None: line = line[:comment_at]
        if re.search(r"(?i)^\s*Use\s+", line):
            raise VhostPolicyError("dynamic Apache naming is unsupported", 400)
        match = _NAME_DIRECTIVE.match(line)
        if match:
            directive, rest = match.groups()
            if "${" in rest:
                raise VhostPolicyError("dynamic Apache naming is unsupported", 400)
            vals = _tokens(rest)
            if not vals:
                raise VhostPolicyError("empty hostname directive", 400)
            if directive.lower() == "servername":
                if len(vals) != 1:
                    # Apache permits scheme/port but only accept unambiguous URL authority forms.
                    if len(vals) != 1 or "://" not in vals[0]:
                        raise VhostPolicyError("ambiguous ServerName", 400)
                token = vals[0]
                if "://" in token:
                    m = re.fullmatch(r"https?://([^/:?#]+)(?::[0-9]{1,5})?", token, re.I)
                    if not m:
                        raise VhostPolicyError("ambiguous ServerName", 400)
                    token = m.group(1)
                normalized = normalize_hostname(token, allow_pattern=True)
                acc.append(normalized)
                if primary is not None: primary.append(normalized)
            else:
                acc.extend(normalize_hostname(v, allow_pattern=True) for v in vals)
            continue
        inc = _INCLUDE.match(line)
        if inc:
            if "${" in inc.group(2):
                raise VhostPolicyError("dynamic Include is unsupported", 400)
            args = _tokens(inc.group(2))
            if len(args) != 1:
                raise VhostPolicyError("ambiguous Include", 400)
            includes.append((inc.group(1).lower(), args[0]))


def parse_names(content: str) -> tuple[str, ...]:
    names: list[str] = []
    includes: list[tuple[str, str]] = []
    _parse_names(content, names, includes)
    return tuple(dict.fromkeys(names))


def primary_names(content: str) -> tuple[str, ...]:
    names: list[str] = []
    primary: list[str] = []
    includes: list[tuple[str, str]] = []
    _parse_names(content, names, includes, primary)
    return tuple(dict.fromkeys(primary))


def validate_change(before: str | None, proposed: str) -> None:
    primaries = primary_names(proposed)
    if not primaries or len(set(primaries)) != 1:
        raise VhostPolicyError("ambiguous ServerName", 400)
    aliases = []
    includes: list[tuple[str, str]] = []
    _parse_names(proposed, aliases, includes)
    proposed_wildcards = {n for n in aliases if "*" in n or "?" in n}
    old_wildcards: set[str] = set()
    if before is not None:
        old: list[str] = []
        _parse_names(before, old, [])
        old_wildcards = {n for n in old if "*" in n or "?" in n}
    if proposed_wildcards != old_wildcards:
        raise VhostPolicyError("wildcard aliases may only be preserved", 400)


def patterns_overlap(a: str, b: str) -> bool:
    """Return whether two ASCII glob hostname patterns share a string."""
    a, b = normalize_hostname(a, allow_pattern=True), normalize_hostname(b, allow_pattern=True)
    start = (0, 0)
    queue, seen = deque([start]), {start}
    while queue:
        i, j = queue.popleft()
        if i == len(a) and j == len(b): return True
        edges = []
        if i < len(a) and a[i] == "*": edges.append((i + 1, j))
        if j < len(b) and b[j] == "*": edges.append((i, j + 1))
        if i < len(a) and j < len(b):
            ca, cb = a[i], b[j]
            if ca == "*" and cb == "*": edges.append((i, j))
            elif ca == "*": edges.append((i, j + 1))
            elif cb == "*": edges.append((i + 1, j))
            elif ca == "?" or cb == "?" or ca == cb: edges.append((i + 1, j + 1))
        for state in edges:
            if state not in seen:
                seen.add(state); queue.append(state)
    return False


def _safe_file(path: pathlib.Path) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise VhostPolicyError(f"unsafe VHost file: {path.name}")
    try:
        with path.open("rb") as source:
            data = source.read(MAX_FILE + 1)
        if len(data) > MAX_FILE:
            raise VhostPolicyError("VHost exceeds 128 KiB", 400)
        return data
    except OSError as exc:
        raise VhostPolicyError(f"cannot read VHost file: {path.name}") from exc


def inspect_inventory(project: pathlib.Path, *, vhost_dir: pathlib.Path | None = None, replacement: tuple[str, str | None] | None = None) -> dict[str, tuple[str, ...]]:
    project = pathlib.Path(project)
    root = project / "apache"
    vhosts = pathlib.Path(vhost_dir) if vhost_dir is not None else root / "vhosts"
    if any(p.is_symlink() for p in (vhosts, *vhosts.parents)) or not vhosts.is_dir():
        raise VhostPolicyError("unsafe VHost directory")
    result: dict[str, tuple[str, ...]] = {}
    try:
        # scandir reports inaccessible directories; Path.glob may hide errors.
        with os.scandir(vhosts) as entries:
            paths = sorted(vhosts / entry.name for entry in entries if entry.name.endswith(".conf"))
        for path in paths:
            if path.is_symlink(): raise VhostPolicyError(f"unsafe VHost file: {path.name}")
            # Validate the proposed inventory, so a broken Include in the file
            # being repaired cannot prevent that repair (or its deletion).
            if replacement is not None and path.name == replacement[0]:
                continue
            try: content = _safe_file(path).decode("utf-8")
            except UnicodeError as exc: raise VhostPolicyError(f"invalid UTF-8 in VHost: {path.name}", 400) from exc
            result[path.name] = _inventory_content(project, content)
    except OSError as exc:
        raise VhostPolicyError("cannot inspect VHost directory") from exc
    if replacement is not None:
        filename, content = replacement
        if pathlib.PurePath(filename).name != filename or not re.fullmatch(r"[A-Za-z0-9_.-]+\.conf", filename):
            raise VhostPolicyError("unsafe replacement filename", 400)
        if content is None: result.pop(filename, None)
        else: result[filename] = _inventory_content(project, content)
    return result


def _inventory_content(project: pathlib.Path, content: str, stack: frozenset[pathlib.Path] = frozenset()) -> tuple[str, ...]:
    names: list[str] = []
    includes: list[tuple[str, str]] = []
    _parse_names(content, names, includes)
    apache = project / "apache"
    if apache.is_symlink(): raise VhostPolicyError("unsafe Apache directory", 400)
    root = apache.resolve()
    for kind, target in includes:
        if len(stack) >= 16: raise VhostPolicyError("Include depth exceeded", 400)
        if not target.startswith("/etc/apache2/") or any(c in target for c in "*?[]$"):
            raise VhostPolicyError("Include target cannot be verified", 400)
        rel = target[len("/etc/apache2/"):]
        path = apache / rel
        cursor = apache
        for part in pathlib.PurePosixPath(rel).parts:
            if part in {".", ".."}: raise VhostPolicyError("unsafe Include target", 400)
            cursor = cursor / part
            if cursor.is_symlink(): raise VhostPolicyError("unsafe Include symlink", 400)
        try: resolved = path.resolve(strict=True)
        except FileNotFoundError:
            if kind == "includeoptional": continue
            raise VhostPolicyError(f"missing Include: {rel}", 400)
        if root not in resolved.parents or resolved.is_symlink() or not resolved.is_file():
            raise VhostPolicyError("unsafe Include target", 400)
        if resolved in stack: raise VhostPolicyError("Include cycle", 400)
        try: nested = _safe_file(resolved).decode("utf-8")
        except (OSError, UnicodeError) as exc: raise VhostPolicyError("unreadable Include target", 400) from exc
        names.extend(_inventory_content(project, nested, stack | {resolved}))
    return tuple(dict.fromkeys(names))


def assert_no_conflicts(inventory: dict[str, tuple[str, ...]]) -> None:
    files = list(inventory.items())
    for i, (file_a, names_a) in enumerate(files):
        for file_b, names_b in files[i + 1:]:
            for a in names_a:
                for b in names_b:
                    if patterns_overlap(a, b):
                        raise VhostPolicyError(f"hostname overlap between {file_a} and {file_b}")

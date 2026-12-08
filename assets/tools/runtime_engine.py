#!/usr/bin/env python3
"""Docker engine pin policy shared by MeowHome adapters."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from typing import Any, Callable

try:
    import fcntl
except ImportError:  # Windows runs parser and UI unit tests without flock.
    fcntl = None


class EnginePolicyError(ValueError):
    """The project configuration or selected Docker engine violates policy."""


ENGINE_ID_RE = re.compile(r"[A-Za-z0-9:-]{8,128}\Z", re.ASCII)
ENGINE_ID_KEY = "MEOWHOME_ENGINE_ID"
HOSTING_MODE_KEY = "MEOWHOME_HOSTING_MODE"
DOTENV_ASSIGNMENT = re.compile(r"\s*(?P<export>export\s+)?(?P<name>[\w.\[\]-]+)\s*(?P<separator>[=:])?")
DOTENV_VALUE_SPACE = " \t\v\f\r\u0085\u00a0"
QUOTE_END = {quote: re.compile(rf"(?:\\.|[^{quote}\\])*{quote}") for quote in ("'", '"')}
ENGINE_INFO_FORMAT = '{"id":{{json .ID}},"name":{{json .Name}},"os":{{json .OperatingSystem}}}'


@dataclass(frozen=True)
class EnvAssignment:
    line: int
    value: str
    exported: bool
    separator: str
    span: tuple[int, int]
    shares_line: bool


def dotenv_literal(value: str) -> str:
    """Encode a literal one-line value for Compose without interpolation."""
    if any(c in value for c in "\r\n\0"):
        raise ValueError("A configuration value must fit on one line.")
    if re.fullmatch(r"[a-zA-Z0-9_./:,+=@-]*", value):
        return value
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"').replace("$", "$$").replace("\t", r"\t") + '"'


def mariadb_settings(service: dict) -> dict[str, str]:
    """Read the effective bootstrap values from Compose's re-escaped JSON model."""
    env = service.get("environment", {})
    return {key: (env.get("MARIADB_" + suffix) or env.get("MYSQL_" + suffix) or "").replace("$$", "$")
            for key, suffix in (("DB_ROOT_PASSWORD", "ROOT_PASSWORD"), ("DB_NAME", "DATABASE"),
                                ("DB_USER", "USER"), ("DB_PASSWORD", "PASSWORD"))}


def _quoted_env_value(value: str, quote: str) -> str:
    if quote == "'":
        return value.replace(r"\'", "'")
    escapes = {r"\\": "\\", r'\"': '"', r"\n": "\n", r"\r": "\r", r"\t": "\t", "$$": "$"}
    return re.sub(r'\\[\\"nrt]|\$\$', lambda match: escapes[match[0]], value)


@contextmanager
def locked_env_file(path: Path, *, write: bool = False):
    """Lock the existing configuration inode without truncating it on open."""
    with path.open("r+b" if write else "rb") as source:
        if fcntl is not None:
            fcntl.flock(source.fileno(), fcntl.LOCK_EX if write else fcntl.LOCK_SH)
        yield source


def read_env_text(path: Path, *, errors: str = "replace") -> str:
    with locked_env_file(path) as source:
        return source.read().decode("utf-8", errors)


def read_env(path: Path, *, strict_keys: tuple[str, ...] = (), allow_repeated: bool = False) -> dict[str, str]:
    result: dict[str, str] = {}
    if not path.is_file():
        return result
    with locked_env_file(path) as source:
        content = source.read()
    for raw in content.decode("utf-8", "replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        key, separator, value = line.partition("=")
        key = key.strip()
        if key in strict_keys:
            continue
        if not separator:
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
            value = _quoted_env_value(value[1:-1], value[0])
        result[key] = value
    if strict_keys:
        for key, assignments in env_assignments(content, strict_keys).items():
            if len(assignments) != 1 and not allow_repeated:
                raise ValueError(f"{key} must be declared once using a direct assignment")
            if any(entry.exported or entry.separator != "=" for entry in assignments):
                raise ValueError(f"{key} must use a direct assignment")
            result[key] = assignments[-1].value
    return result


def duplicate_env_keys(path: Path) -> dict[str, int]:
    if not path.is_file():
        return {}
    with locked_env_file(path) as source:
        counts = env_key_counts(source.read())
    return {key: count for key, count in counts.items() if count > 1}


def env_key_counts(content: bytes) -> dict[str, int]:
    """Count top-level dotenv declarations, including multiline values."""
    counts: dict[str, int] = {}
    env_assignments(content, (), counts=counts)
    return counts


def env_assignments(
    content: bytes, keys: tuple[str, ...], *, allow_shared_lines: bool = False,
    ignore_unsupported: bool = False, counts: dict[str, int] | None = None,
) -> dict[str, list[EnvAssignment]]:
    """Locate selected top-level assignments without changing other dotenv statements."""
    try:
        content.decode("utf-8")
    except UnicodeError:
        raise EnginePolicyError("Cannot read engine policy configuration.") from None

    found: dict[str, list[EnvAssignment]] = {}
    offset = 0
    continued_quote = None
    for line_number, raw in enumerate(content.split(b"\n")):
        line = raw.removesuffix(b"\r").decode("utf-8")
        line_offset = offset
        offset += len(raw) + 1
        if line_offset == 0 and line.startswith("\ufeff"):
            line = line[1:]
            line_offset += len(b"\xef\xbb\xbf")
        cursor = 0
        while cursor < len(line):
            if continued_quote is not None:
                closing = QUOTE_END[continued_quote].match(line, cursor)
                if closing is None:
                    break
                cursor = closing.end()
                continued_quote = None
            else:
                assignment = DOTENV_ASSIGNMENT.match(line, cursor)
                if assignment is None:
                    break
                name, separator = assignment["name"], assignment["separator"]
                if separator and counts is not None:
                    counts[name] = counts.get(name, 0) + 1
                if separator is None:
                    if name in keys:
                        if not ignore_unsupported:
                            raise EnginePolicyError(f"{name} must use an assignment.")
                        found.pop(name, None)
                    break
                value_start = assignment.end()
                while value_start < len(line) and line[value_start] in DOTENV_VALUE_SPACE:
                    value_start += 1
                quote = line[value_start:value_start + 1]
                selected = name in keys
                starts_after_sibling = cursor > 0
                if quote in QUOTE_END:
                    closing = QUOTE_END[quote].match(line, value_start + 1)
                    if closing is None:
                        if selected:
                            if not ignore_unsupported:
                                raise EnginePolicyError(f"{name} must use a single-line value.")
                            found.pop(name, None)
                        continued_quote = quote
                        break
                    value_end = closing.end()
                    value = _quoted_env_value(line[value_start + 1:value_end - 1], quote)
                    cursor = value_end
                    trailing = line[cursor:].lstrip()
                    ends_before_sibling = bool(trailing and not trailing.startswith("#"))
                else:
                    comment = line.find(" #", value_start)
                    cutoff = comment if comment >= 0 else len(line)
                    value_end = max(len(line[:cutoff].rstrip()), assignment.end())
                    value_start = min(value_start, value_end)
                    value = line[value_start:value_end]
                    cursor = len(line)
                    ends_before_sibling = False
                if selected:
                    shares_line = starts_after_sibling or ends_before_sibling
                    if shares_line and not allow_shared_lines:
                        raise EnginePolicyError(f"{name} must be on a separate line.")
                    span = (
                        line_offset + len(line[:value_start].encode("utf-8")),
                        line_offset + len(line[:value_end].encode("utf-8")),
                    )
                    found.setdefault(name, []).append(EnvAssignment(
                        line_number, value, bool(assignment["export"]), separator, span, shares_line,
                    ))

    if continued_quote is not None:
        raise EnginePolicyError("Invalid engine policy configuration.")
    return found


def _parse_policy(content: bytes) -> tuple[dict[str, str], dict[str, tuple[int, int]]]:
    values: dict[str, str] = {}
    spans: dict[str, tuple[int, int]] = {}
    for key, assignments in env_assignments(content, (HOSTING_MODE_KEY, ENGINE_ID_KEY), allow_shared_lines=True).items():
        if len(assignments) > 1:
            raise EnginePolicyError("Duplicate engine policy setting.")
        assignment = assignments[0]
        if assignment.separator != "=":
            raise EnginePolicyError("Invalid engine policy configuration.")
        values[key] = assignment.value
        spans[key] = assignment.span
    engine_id = values.get(ENGINE_ID_KEY, "")
    hosting_mode = values.get(HOSTING_MODE_KEY, "single")
    if hosting_mode not in {"single", "multi"}:
        raise EnginePolicyError("Invalid hosting mode.")
    if engine_id and ENGINE_ID_RE.fullmatch(engine_id) is None:
        raise EnginePolicyError("Invalid configured engine identifier.")
    if hosting_mode == "multi" and not engine_id:
        raise EnginePolicyError("A pinned Docker engine is required.")
    return {"mode": hosting_mode, "engine_id": engine_id}, spans


def _verify_env_inode(path: Path, source) -> None:
    current = path.lstat()
    opened = os.fstat(source.fileno())
    if not stat.S_ISREG(current.st_mode) or not os.path.samestat(current, opened):
        raise EnginePolicyError("Engine policy configuration must be the existing regular file.")


@contextmanager
def _locked_policy_file(project: Path, *, write: bool = False):
    path = project / ".env"
    try:
        if not stat.S_ISREG(path.lstat().st_mode):
            raise EnginePolicyError("Engine policy configuration must be a regular file.")
        with locked_env_file(path, write=write) as source:
            _verify_env_inode(path, source)
            yield source
    except OSError:
        raise EnginePolicyError("Cannot access engine policy configuration.") from None


def engine_policy(project: Path) -> dict[str, str]:
    """Read and validate engine policy without contacting Docker."""
    with _locked_policy_file(project) as source:
        return _parse_policy(source.read())[0]


def _selected_engine(project: Path, runner: Callable[..., Any] | None) -> dict[str, Any]:
    result = _docker_info(project, ENGINE_INFO_FORMAT, runner)
    try:
        selected = json.loads(result)
        engine_id, name, operating_system = (selected[key] for key in ("id", "name", "os"))
        if not all(isinstance(value, str) for value in (engine_id, name, operating_system)):
            raise ValueError
        if ENGINE_ID_RE.fullmatch(engine_id) is None or not name or not operating_system:
            raise ValueError
    except (ValueError, TypeError, KeyError):
        raise EnginePolicyError("Cannot verify the selected Docker engine.") from None
    desktop = name == "docker-desktop" and operating_system in {"Docker Desktop", "Docker Desktop (containerized)"}
    return {"id": engine_id, "name": name, "desktop": desktop}


def _mode_result(policy: dict[str, str], selected: dict[str, Any]) -> dict[str, Any]:
    return {**policy, "selected_engine": selected, "engine_matches": policy["engine_id"] == selected["id"]}


def hosting_mode(project: Path, *, runner: Callable[..., Any] | None = None) -> dict[str, Any]:
    """Report the configured mode and the engine selected for this invocation."""
    with _locked_policy_file(project) as source:
        policy, _ = _parse_policy(source.read())
        selected = _selected_engine(project, runner)
        _verify_env_inode(project / ".env", source)
        return _mode_result(policy, selected)


def _updated_policy_bytes(content: bytes, spans: dict[str, tuple[int, int]], engine_id: str) -> bytes:
    settings = {HOSTING_MODE_KEY: b"multi", ENGINE_ID_KEY: engine_id.encode("ascii")}
    for key, (start, end) in sorted(spans.items(), key=lambda item: item[1], reverse=True):
        value = settings.pop(key)
        old = content[start:end]
        if old.startswith((b"'", b'"')):
            value = old[:1] + value + old[-1:]
        content = content[:start] + value + content[end:]
    newline = b"\r\n" if b"\r\n" in content else b"\n"
    if settings and content and not content.endswith(b"\n"):
        content += newline
    for key, value in settings.items():
        content += key.encode("ascii") + b"=" + value + newline
    return content


def _write_policy_bytes(source, content: bytes) -> None:
    source.seek(0)
    if source.write(content) != len(content):
        raise OSError("Incomplete engine policy write")
    source.truncate()
    source.flush()
    os.fsync(source.fileno())


def replace_locked_env(source, original: bytes, updated: bytes) -> None:
    """Update a locked .env inode, restoring its previous bytes on a write error."""
    if original == updated:
        return
    try:
        _write_policy_bytes(source, updated)
    except OSError:
        try:
            _write_policy_bytes(source, original)
        except OSError:
            raise EnginePolicyError("Project configuration write and rollback failed.") from None
        raise EnginePolicyError("Cannot save project configuration.") from None


def enable_multi(project: Path, engine_id: str, *, runner: Callable[..., Any] | None = None) -> dict[str, Any]:
    """Pin the explicitly confirmed Docker Desktop engine and enable multi mode."""
    if ENGINE_ID_RE.fullmatch(engine_id) is None:
        raise EnginePolicyError("Invalid submitted engine identifier.")
    with _locked_policy_file(project, write=True) as source:
        original = source.read()
        policy, spans = _parse_policy(original)
        if policy["engine_id"] not in ("", engine_id):
            raise EnginePolicyError("The configured Docker engine pin differs from the submitted identifier.")
        selected = _selected_engine(project, runner)
        if not selected["desktop"]:
            raise EnginePolicyError("Multi mode requires the selected Docker Desktop engine.")
        if selected["id"] != engine_id:
            raise EnginePolicyError("The selected Docker engine does not match the submitted identifier.")
        _verify_env_inode(project / ".env", source)
        changed = policy["mode"] != "multi"
        if changed:
            updated = _updated_policy_bytes(original, spans, engine_id)
            policy, _ = _parse_policy(updated)
            replace_locked_env(source, original, updated)
        return {**_mode_result(policy, selected), "changed": changed}


def assert_engine(
    project: Path,
    *,
    required: bool = False,
    runner: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Validate the configured engine pin without changing project state."""
    policy = engine_policy(Path(project))
    engine_id = policy["engine_id"]
    if not engine_id:
        if required:
            raise EnginePolicyError("A pinned Docker engine is required.")
        return {"pinned": False}

    actual = _docker_info(project, "{{.ID}}", runner).strip()
    if not actual or actual != engine_id:
        raise EnginePolicyError("The selected Docker engine does not match the configured pin.")
    return {"pinned": True, "id": engine_id}


def _docker_info(project: Path, output_format: str, runner: Callable[..., Any] | None) -> str:
    run = runner or subprocess.run
    try:
        result = run(
            ["docker", "info", "--format", output_format],
            cwd=Path(project),
            text=True,
            capture_output=True,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        raise EnginePolicyError("Cannot verify the configured Docker engine.") from None
    actual = getattr(result, "stdout", "")
    if getattr(result, "returncode", 1) != 0 or not isinstance(actual, str):
        raise EnginePolicyError("Cannot verify the configured Docker engine.")
    return actual


def main(argv: list[str] | None = None, *, runner: Callable[..., Any] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Read-only MeowHome Docker engine policy check")
    parser.add_argument("--project", required=True, type=Path, help="MeowHome project directory")
    parser.add_argument("--required", action="store_true", help="require a configured engine pin")
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    args = parser.parse_args(argv)
    try:
        result = assert_engine(args.project, required=args.required, runner=runner)
    except EnginePolicyError as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True))
        else:
            print(f"Engine policy check failed: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps({"ok": True, **result}, sort_keys=True))
    elif result["pinned"]:
        print("Docker engine pin matches.")
    else:
        print("No Docker engine pin configured; legacy single-host mode.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

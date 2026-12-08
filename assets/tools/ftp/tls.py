"""FTPS certificate projection from the existing Let's Encrypt store.

Issuance and renewal remain with Certbot. Return only the bytes that were
validated; callers must keep them private and must never serialize them to logs.
"""
from __future__ import annotations

import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

LIMIT = 1024 * 1024


def _openssl(*args, data=None):
    try:
        result = subprocess.run(["openssl", *args], input=data, capture_output=True,
                                timeout=15, check=False)
    except (OSError, subprocess.SubprocessError):
        raise ValueError("FTPS certificate validation unavailable") from None
    if result.returncode:
        raise ValueError("FTPS certificate validation failed")
    return result.stdout


def validated_pem(fullchain: bytes, private_key: bytes, *, hostname=None, ca_file=None) -> bytes:
    """Check one immutable snapshot; public endpoints also require trusted TLS identity."""
    if any(not isinstance(value, bytes) or not value or len(value) > LIMIT
           for value in (fullchain, private_key)):
        raise ValueError("Invalid FTPS certificate material")
    if hostname is not None:
        if __package__ and "." in __package__:
            from ..vhost_names import normalize_hostname
        else:
            from vhost_names import normalize_hostname
        if normalize_hostname(hostname) != hostname:
            raise ValueError("Canonical FTPS hostname required")
    elif ca_file is not None:
        raise ValueError("FTPS trust verification requires a hostname")
    with tempfile.TemporaryDirectory(prefix="meowhome-ftps-") as temporary:
        root = Path(temporary)
        cert, key = root / "fullchain.pem", root / "privkey.pem"
        for path, data in ((cert, fullchain), (key, private_key)):
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)
        certificate_public = _openssl("x509", "-in", str(cert), "-pubkey", "-noout")
        _openssl("pkey", "-in", str(key), "-passin", "pass:", "-check", "-noout")
        key_public = _openssl("pkey", "-in", str(key), "-passin", "pass:", "-pubout")
        if certificate_public != key_public:
            raise ValueError("certificate and private key do not match")
        if hostname is not None:
            if b"DNS:" not in _openssl("x509", "-in", str(cert), "-noout", "-ext", "subjectAltName"):
                raise ValueError("FTPS endpoint requires a DNS subject alternative name")
            command = ["verify", "-purpose", "sslserver", "-verify_hostname", hostname,
                       "-untrusted", str(cert)]
            if ca_file is not None:
                command += ["-CAfile", str(ca_file), "-no-CApath", "-no-CAstore"]
            _openssl(*command, str(cert))
        return fullchain.rstrip() + b"\n" + private_key.rstrip() + b"\n"


def _source(project, lineage, name):
    """Allow regular imports or Certbot's live -> archive links, within one lineage."""
    certroot = project / "letsencrypt"
    source = certroot / "live" / lineage / name
    resolved = source.resolve(strict=True)
    relative = resolved.relative_to(certroot)
    if (len(relative.parts) != 3 or relative.parts[0] not in {"live", "archive"}
            or relative.parts[1] != lineage):
        raise ValueError("FTPS certificate path leaves its lineage")
    fd = os.open(project, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        # Resolve once, then open each selected component without following links.
        for part in ("letsencrypt", *relative.parts[:-1]):
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
        leaf = os.open(relative.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        try:
            info = os.fstat(leaf)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise ValueError("Unsafe FTPS certificate file")
            with os.fdopen(leaf, "rb", closefd=False) as stream:
                data = stream.read(LIMIT + 1)
            if not data or len(data) > LIMIT:
                raise ValueError("Invalid FTPS certificate file size")
            return data
        finally:
            os.close(leaf)
    finally:
        os.close(fd)


def read_pem(project: Path, lineage: str, *, hostname=None, ca_file=None) -> bytes:
    """Read and validate existing material without creating or renewing certificates."""
    if (not isinstance(lineage, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}", lineage)
            or lineage.endswith(".") or ".." in lineage):
        raise ValueError("Invalid FTPS certificate lineage")
    project = Path(project).resolve(strict=True)
    try:
        fullchain = _source(project, lineage, "fullchain.pem")
        key = _source(project, lineage, "privkey.pem")
        return validated_pem(fullchain, key, hostname=hostname, ca_file=ca_file)
    except (OSError, RuntimeError, ValueError) as exc:
        if isinstance(exc, ValueError) and str(exc) == "certificate and private key do not match":
            raise
        raise ValueError("FTPS certificate snapshot could not be validated") from None

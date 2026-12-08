import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from assets.tools.ftp import tls


@unittest.skipUnless(os.name == "posix" and shutil.which("openssl"), "Linux OpenSSL required")
class CertificateTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.archive = self.root / "letsencrypt/archive/endpoint.test"
        self.live = self.root / "letsencrypt/live/endpoint.test"
        self.archive.mkdir(parents=True)
        self.live.mkdir(parents=True)
        self.ca = self.root / "ca.pem"
        self.openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                     "-nodes", "-days", "1", "-subj", "/CN=Fixture CA", "-keyout", "ca.key", "-out", "ca.pem")
        self.openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                     "-nodes", "-subj", "/CN=endpoint.test", "-keyout", "key.pem", "-out", "request.pem")
        (self.root / "extensions").write_text("subjectAltName=DNS:endpoint.test\nextendedKeyUsage=serverAuth\n")
        self.issue()
        self.key = (self.root / "key.pem").read_bytes()
        (self.archive / "privkey1.pem").write_bytes(self.key)
        for name in ("fullchain", "privkey"):
            (self.live / (name + ".pem")).symlink_to("../../archive/endpoint.test/" + name + "1.pem")

    def openssl(self, *args):
        return subprocess.run(["openssl", *args], cwd=self.root, capture_output=True,
                              check=True, timeout=15)

    def issue(self, *, days="1", extensions=True):
        self.openssl("x509", "-req", "-in", "request.pem", "-CA", "ca.pem", "-CAkey", "ca.key",
                     "-set_serial", "1", "-days", days,
                     *( ["-extfile", "extensions"] if extensions else []), "-out", "leaf.pem")
        self.cert = (self.root / "leaf.pem").read_bytes() + self.ca.read_bytes()
        (self.archive / "fullchain1.pem").write_bytes(self.cert)

    def read(self, **kwargs):
        return tls.read_pem(self.root, "endpoint.test", **kwargs)

    def test_private_and_trusted_endpoint_share_validated_snapshot(self):
        expected = self.cert.rstrip() + b"\n" + self.key.rstrip() + b"\n"
        self.assertEqual(self.read(), expected)
        self.assertEqual(self.read(hostname="endpoint.test", ca_file=self.ca), expected)
        # The shipped top-level import path also resolves the shared hostname owner.
        code = "from ftp.tls import read_pem; from pathlib import Path; import sys; read_pem(Path(sys.argv[1]), 'endpoint.test', hostname='endpoint.test', ca_file=Path(sys.argv[1])/'ca.pem')"
        env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1] / "assets/tools"))
        result = subprocess.run(["python3", "-c", code, str(self.root)], env=env, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr.decode())

    def test_untrusted_wrong_hostname_expired_and_wrong_purpose_are_refused(self):
        with self.assertRaises(ValueError):
            self.read(hostname="endpoint.test")
        with self.assertRaises(ValueError):
            self.read(hostname="other.test", ca_file=self.ca)
        self.issue(days="-1")
        with self.assertRaises(ValueError):
            self.read(hostname="endpoint.test", ca_file=self.ca)
        (self.root / "extensions").write_text("subjectAltName=DNS:endpoint.test\nextendedKeyUsage=clientAuth\n")
        self.issue()
        with self.assertRaises(ValueError):
            self.read(hostname="endpoint.test", ca_file=self.ca)
        self.issue(extensions=False)
        with self.assertRaises(ValueError):
            self.read(hostname="endpoint.test", ca_file=self.ca)

    def test_mismatched_key_and_invalid_lineage_are_refused(self):
        (self.archive / "privkey1.pem").write_bytes((self.root / "ca.key").read_bytes())
        with self.assertRaisesRegex(ValueError, "certificate and private key do not match"):
            self.read()
        for name in ("../endpoint.test", "endpoint.test/child", "-option", "example..test"):
            with self.assertRaises(ValueError):
                tls.read_pem(self.root, name)

    def test_source_escape_cross_lineage_and_hardlink_are_refused(self):
        source = self.live / "privkey.pem"
        source.unlink()
        external = self.root / "foreign.pem"
        external.write_bytes(self.key)
        for target in (external, self.root / "letsencrypt/archive/other.test/privkey1.pem"):
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(self.key)
            source.symlink_to(target)
            with self.assertRaises(ValueError):
                self.read()
            source.unlink()
        os.link(external, source)
        with self.assertRaises(ValueError):
            self.read()
        self.assertEqual(external.read_bytes(), self.key)

    def test_validation_never_rereads_changed_source_material(self):
        original = tls._openssl
        def change(*args, **kwargs):
            (self.archive / "privkey1.pem").write_bytes(b"changed after snapshot")
            return original(*args, **kwargs)
        with patch.object(tls, "_openssl", side_effect=change):
            self.assertEqual(self.read(), self.cert.rstrip() + b"\n" + self.key.rstrip() + b"\n")

    def test_regular_import_and_bounded_inputs(self):
        for name, data in (("fullchain", self.cert), ("privkey", self.key)):
            path = self.live / (name + ".pem")
            path.unlink()
            path.write_bytes(data)
        self.assertEqual(self.read(), self.cert.rstrip() + b"\n" + self.key.rstrip() + b"\n")
        for data in (b"", b"x" * (tls.LIMIT + 1)):
            with self.assertRaises(ValueError):
                tls.validated_pem(data, self.key)


if __name__ == "__main__":
    unittest.main()

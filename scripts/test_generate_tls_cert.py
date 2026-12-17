"""Tests for scripts/generate_tls_cert.py (standard library + OpenSSL only)."""

import os
import ssl
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "generate_tls_cert.py"


class GenerateTLSCertTests(unittest.TestCase):
    def run_script(self, *args, check=False):
        return subprocess.run(
            [sys.executable, str(SCRIPT), *args],
            text=True, capture_output=True, check=check,
        )

    def test_generates_single_self_signed_cert_with_sans(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "certs"
            res = self.run_script(
                "--host", "artex.test", "--host", "*.lab.test",
                "--ip", "127.0.0.1", "--ip", "192.0.2.50",
                "--days", "30", "--out-dir", str(out),
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            cert = out / "artex-selfsigned.crt"
            key = out / "artex-selfsigned.key"
            self.assertTrue(cert.is_file() and key.is_file())
            self.assertIn("BEGIN CERTIFICATE", cert.read_text())
            self.assertIn("PRIVATE KEY", key.read_text())
            self.assertIn("SANs: DNS:artex.test", res.stdout)
            if os.name != "nt":
                self.assertEqual(key.stat().st_mode & 0o777, 0o600)

            decoded = ssl._ssl._test_decode_cert(str(cert))
            self.assertEqual(decoded["subject"], decoded["issuer"])
            self.assertIn((("commonName", "artex.test"),), decoded["subject"])
            sans = set(decoded["subjectAltName"])
            self.assertIn(("DNS", "artex.test"), sans)
            self.assertIn(("DNS", "*.lab.test"), sans)
            self.assertIn(("IP Address", "127.0.0.1"), sans)
            self.assertIn(("IP Address", "192.0.2.50"), sans)

            # The cert and key form a usable TLS identity for a server.
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(str(cert), str(key))

    def test_defaults_cover_localhost_and_loopback(self):
        with tempfile.TemporaryDirectory() as td:
            res = self.run_script("--out-dir", td)
            self.assertEqual(res.returncode, 0, res.stderr)
            decoded = ssl._ssl._test_decode_cert(str(Path(td) / "artex-selfsigned.crt"))
            sans = set(decoded["subjectAltName"])
            self.assertIn(("DNS", "localhost"), sans)
            self.assertIn(("IP Address", "127.0.0.1"), sans)
            self.assertIn(("IP Address", "0:0:0:0:0:0:0:1"), sans)

    def test_refuses_existing_files_unless_force(self):
        with tempfile.TemporaryDirectory() as td:
            args = ("--host", "artex.test", "--out-dir", td)
            first = self.run_script(*args)
            self.assertEqual(first.returncode, 0, first.stderr)
            cert = Path(td) / "artex-selfsigned.crt"
            key = Path(td) / "artex-selfsigned.key"
            before_cert, before_key = cert.read_bytes(), key.read_bytes()

            second = self.run_script(*args)
            self.assertNotEqual(second.returncode, 0)
            self.assertIn("refusing to overwrite", second.stderr)
            self.assertEqual(cert.read_bytes(), before_cert)
            self.assertEqual(key.read_bytes(), before_key)

            forced = self.run_script(*args, "--force")
            self.assertEqual(forced.returncode, 0, forced.stderr)
            self.assertTrue(cert.is_file() and key.is_file())

    def test_rejects_invalid_host_and_ip(self):
        with tempfile.TemporaryDirectory() as td:
            for flag, value in (("--host", "bad host"), ("--host", "bad/name"),
                                ("--ip", "not-an-ip"), ("--ip", "999.1.1.1")):
                res = self.run_script(flag, value, "--out-dir", td)
                self.assertNotEqual(res.returncode, 0)
                self.assertIn("invalid", res.stderr)
            self.assertFalse(Path(td, "artex-selfsigned.crt").exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)

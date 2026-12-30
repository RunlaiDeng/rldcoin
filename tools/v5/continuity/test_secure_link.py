"""Linux-only TLS tests. All handshakes use private AF_UNIX socketpairs."""
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from secure_link import SecureLink, MAX_PAYLOAD, POLICY


class Link(unittest.TestCase):
    def test_fresh_sessions_binary_boundaries_and_cleanup(self):
        link = SecureLink()
        with self.assertRaises(RuntimeError):
            link.transfer(b"test")
        prior = os.environ.get("OPENSSL_CONF")
        with link:
            with self.assertRaises(RuntimeError):
                link.__enter__()
            path, fds = link._directory, link._fds
            self.assertEqual({item.name for item in path.iterdir()},
                             {"sender.pem", "receiver.pem", "tls.cnf"})
            self.assertEqual(link.report(), dict(transport="AF_UNIX socketpair", sessions=0, payload_bytes=0))
            for bad in (b"", b"x" * (MAX_PAYLOAD + 1), bytearray(b"a"), 1, "text", None):
                with self.assertRaises(ValueError):
                    link.transfer(bad)
            payloads = [b"\x00", bytes(range(256)) * 512, b"reconnected", b"reconnected"]
            for packet in payloads:
                self.assertEqual(link.transfer(packet), packet)
        self.assertEqual(prior, os.environ.get("OPENSSL_CONF"))
        self.assertFalse(path.exists())
        for fd in fds:
            with self.assertRaises(OSError):
                os.fstat(fd)
        with self.assertRaises(RuntimeError):
            link.transfer(b"test")
        self.assertEqual(json.loads(json.dumps(link.report())), dict(
            sessions=4, payload_bytes=sum(map(len, payloads)), transport="AF_UNIX socketpair",
            tls="1.3", key_exchange="X25519MLKEM768", certificate="ML-DSA-65",
            certificate_verify="ML-DSA-65", cipher="TLS_AES_256_GCM_SHA384",
            mutual_authentication=True, both_der_pins_verified=True, session_reuse=False))

    def test_mismatched_client_and_server_certificate_pins(self):
        with SecureLink() as link, SecureLink() as other:
            for i in (0, 32):
                wrong = link._pins[:i] + other._pins[i:i+32] + link._pins[i+32:]
                with self.subTest(endpoint=i), patch.object(link, "_pins", wrong):
                    with self.assertRaises(ValueError):
                        link.transfer(b"must not arrive")
            self.assertEqual(link.report()["sessions"], 0)
            self.assertEqual(link.transfer(b"verified"), b"verified")

    def test_no_algorithm_fallback(self):
        with SecureLink() as link:
            for old, new in (("X25519MLKEM768", "X25519"),
                             ("X25519MLKEM768", "X25519MLKEM768:X25519"),
                             ("mldsa65", "mldsa65:rsa_pss_rsae_sha256"),
                             ("TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256")):
                with self.subTest(offer=new):
                    (link._directory / "tls.cnf").write_text(POLICY.replace(old, new))
                    with self.assertRaises(ValueError):
                        link.transfer(b"no fallback")
            self.assertEqual(link.report()["sessions"], 0)

    def test_each_endpoint_requires_peer_identity(self):
        # Omit one identity in a separate test-only process. Leave both trust
        # stores, the DER pins, TLS policy and transport implementation intact.
        script = """
import ssl, sys
sys.path.insert(0, sys.argv[1])
import secure_link as link
skip = sys.argv[2]
orig = ssl.SSLContext.load_cert_chain
def load(self, certfile, keyfile):
    if certfile != skip:
        return orig(self, certfile, keyfile)
ssl.SSLContext.load_cert_chain = load
try:
    link._exchange(b'test', sys.stdin.buffer.read(64), tuple(map(int, sys.argv[3:])))
except (ssl.SSLError, ConnectionError, ValueError):
    sys.exit(19)
sys.exit(0)
"""
        with SecureLink() as link:
            for missing in ("sender.pem", "receiver.pem"):
                with self.subTest(missing=missing):
                    run = subprocess.run([sys.executable, "-I", "-B", "-c", script, str(HERE),
                                          missing, *map(str, link._fds)], cwd=link._directory,
                                         pass_fds=link._fds, input=link._pins, capture_output=True,
                                         timeout=15, env={"PATH": os.defpath,
                                                          "OPENSSL_CONF": str(link._directory / "tls.cnf")})
                    self.assertEqual(run.returncode, 19, run.stderr)
                    self.assertEqual(run.stdout, b"")


if __name__ == "__main__":
    unittest.main()

"""Generate fresh ML-DSA-65 identities for private V5 loopback testing."""
import hashlib
from pathlib import Path
import ssl
import subprocess

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey


def verify_leaf(cert: Path) -> bytes:
    leaf = x509.load_pem_x509_certificate(cert.read_bytes())
    key = leaf.public_key()
    if (not isinstance(key, MLDSA65PublicKey)
            or leaf.signature_algorithm_oid.dotted_string != "2.16.840.1.101.3.4.3.18"
            or leaf.subject != leaf.issuer):
        raise ValueError("requires self-signed ML-DSA-65 loopback certificate")
    key.verify(leaf.signature, leaf.tbs_certificate_bytes)
    return leaf.public_bytes(serialization.Encoding.DER)


def endpoint(folder, role, port, env):
    if ssl.OPENSSL_VERSION_INFO < (3, 5):
        raise ValueError("V5 lab requires a Python build with OpenSSL 3.5+")
    cert = folder / (role + ".pem")
    key = folder / (role + ".key")
    # Seed-only PKCS#8 is understood by both aws-lc-rs and OpenSSL.
    secret = MLDSA65PrivateKey.generate()
    key.touch(mode=0o600, exist_ok=False)
    key.write_bytes(secret.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                        serialization.NoEncryption()))
    host = "127.0.0.1"
    cmd = ["openssl", "req", "-x509", "-key", key, "-days", "30", "-subj", "/CN=" + host,
           "-addext", "subjectAltName=IP:" + host, "-addext", "basicConstraints=critical,CA:FALSE",
           "-addext", "extendedKeyUsage=serverAuth", "-addext", "keyUsage=critical,digitalSignature",
           "-out", cert]
    subprocess.run(cmd, env=env, stdin=subprocess.DEVNULL, capture_output=True,
                   check=True, timeout=30, umask=0o077)
    der = verify_leaf(cert)
    return dict(node=f"https://{host}:{port}", tls_certificate=str(cert),
                tls_pin=hashlib.sha256(der).hexdigest())

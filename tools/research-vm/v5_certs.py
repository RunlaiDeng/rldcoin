"""Generate fresh ML-DSA-65 identities for private V5 loopback testing."""
import hashlib
from pathlib import Path
import ssl
import subprocess

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey


def verify_leaf(cert: Path) -> bytes:
    leaf = x509.load_pem_x509_certificate(cert.read_bytes())
    key = leaf.public_key()
    if (not isinstance(key, MLDSA65PublicKey)
            or leaf.signature_algorithm_oid.dotted_string != "2.16.840.1.101.3.4.3.18"
            or leaf.subject != leaf.issuer):
        raise ValueError("requires self-signed ML-DSA-65 loopback certificate")
    try:
        key.verify(leaf.signature, leaf.tbs_certificate_bytes)
    except InvalidSignature as exc:
        raise ValueError("invalid ML-DSA-65 certificate signature") from exc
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


def _hybrid_share(hello):
    """Check the negotiated TLS 1.3 ServerHello key_share before any HTTP request."""
    if len(hello) < 44 or int.from_bytes(hello[1:4], 'big') != len(hello) - 4:
        return False
    offset = 39 + hello[38] + 3  # session ID, cipher suite and compression
    size = int.from_bytes(hello[offset:offset + 2], 'big')
    offset += 2
    if offset + size != len(hello):
        return False
    while offset + 4 <= len(hello):
        kind = int.from_bytes(hello[offset:offset + 2], 'big')
        size = int.from_bytes(hello[offset + 2:offset + 4], 'big')
        offset += 4
        if offset + size > len(hello):
            return False
        if kind == 51:
            # X25519MLKEM768 (0x11ec), with a 1,120-byte server share.
            return size == 1124 and hello[offset:offset + 4] == b'\x11\xec\x04\x60'
        offset += size
    return False


def client_context(der):
    if ssl.OPENSSL_VERSION_INFO < (3, 5) or not hasattr(ssl.SSLContext, '_msg_callback'):
        raise ValueError('V5 requires OpenSSL 3.5+ and TLS handshake observations')
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.options |= ssl.OP_NO_TICKET
    ctx.load_verify_locations(cadata=der)
    events = []

    def observe(conn, direction, version, content_type, message_type, data):
        if direction != 'read' or content_type != 22:
            return
        if message_type == 2:
            events.append('hybrid' if _hybrid_share(data) else 'unexpected group')
        elif message_type == 15:
            # TLS CertificateVerify uses ML-DSA-65 (0x0905).
            events.append('signature' if data[4:6] == b'\x09\x05' else 'unexpected signature')

    ctx._msg_callback = observe
    return ctx, events

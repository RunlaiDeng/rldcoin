"""Private Linux TLS socketpair for disconnected V5 transport tests.

Each link owns two temporary ML-DSA identities. Each transfer starts a fresh
interpreter with a process-local OpenSSL policy and fresh non-resumable TLS.
No TCP listener, system trust store, application signing key or network route.
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from hmac import compare_digest
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile

MAX_PAYLOAD = 128 * 1024
CIPHER = "TLS_AES_256_GCM_SHA384"
GROUP = b"\x11\xec"  # X25519MLKEM768
SIGNATURE = b"\x09\x05"  # mldsa65
POLICY = """config_diagnostics = 1
openssl_conf = local_init
[local_init]
ssl_conf = local_tls
[local_tls]
system_default = only_hybrid
[only_hybrid]
MinProtocol = TLSv1.3
MaxProtocol = TLSv1.3
Groups = X25519MLKEM768
SignatureAlgorithms = mldsa65
ClientSignatureAlgorithms = mldsa65
Ciphersuites = TLS_AES_256_GCM_SHA384
"""


def require(ok):
    if not ok:
        raise ValueError("private TLS policy mismatch")


def _identity(stack, directory, role):
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization as fmt
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    secret = MLDSA65PrivateKey.generate()
    public = secret.public_key()
    host = role + ".invalid"
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    usage = ExtendedKeyUsageOID.SERVER_AUTH if role == "receiver" else ExtendedKeyUsageOID.CLIENT_AUTH
    now = datetime.now(UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .serial_number(x509.random_serial_number()).public_key(public)
            .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, None, None),
                           critical=True)
            .add_extension(x509.ExtendedKeyUsage([usage]), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(public), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(public), critical=False)
            .sign(secret, None))
    require(isinstance(cert.public_key(), MLDSA65PublicKey)
            and cert.signature_algorithm_oid.dotted_string == "2.16.840.1.101.3.4.3.18")
    public.verify(cert.signature, cert.tbs_certificate_bytes)
    (directory / (role + ".pem")).write_bytes(cert.public_bytes(fmt.Encoding.PEM))
    # SSLContext requires a key path. Keep private material in anonymous
    # Linux memory files, inherited only by the isolated TLS worker.
    fd = os.memfd_create("tls-key", os.MFD_CLOEXEC)
    key = stack.enter_context(os.fdopen(fd, "wb"))
    key.write(secret.private_bytes(fmt.Encoding.PEM, fmt.PrivateFormat.PKCS8, fmt.NoEncryption()))
    key.flush()
    return fd, sha256(cert.public_bytes(fmt.Encoding.DER)).digest()


def _vector(data, offset, width):
    start = offset + width
    end = start + int.from_bytes(data[offset:start], "big")
    require(end <= len(data))
    return data[start:end], end


def _hello(data, client):
    """Inspect negotiated key_share and the full offer, never retain key bytes."""
    _, pos = _vector(data, 38, 1)  # handshake header, version, random, session ID
    if client:
        _, pos = _vector(data, pos, 2)
        _, pos = _vector(data, pos, 1)
    else:
        pos += 3  # cipher suite and compression
    extensions, end = _vector(data, pos, 2)
    require(end == len(data))
    entries = {}
    pos = 0
    while pos < len(extensions):
        kind = int.from_bytes(extensions[pos:pos+2], "big")
        require(kind not in entries)
        entries[kind], pos = _vector(extensions, pos + 2, 2)
    share = entries[51]
    if client:
        require(entries[10] == b"\x00\x02" + GROUP and entries[13] == b"\x00\x02" + SIGNATURE)
        share, end = _vector(share, 0, 2)
        require(end == len(entries[51]))
    require(share[:2] == GROUP)
    key, end = _vector(share, 2, 2)
    require(end == len(share) and len(key) == (1216 if client else 1120))


def _context(server, key_fd, events):
    require(ssl.OPENSSL_VERSION_INFO >= (3, 5) and hasattr(ssl.SSLContext, "_msg_callback"))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.options |= ssl.OP_NO_TICKET
    if server:
        ctx.num_tickets = 0
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.verify_flags |= ssl.VERIFY_X509_STRICT
    ctx.load_verify_locations(cafile="sender.pem" if server else "receiver.pem")
    ctx.load_cert_chain("receiver.pem" if server else "sender.pem", f"/proc/self/fd/{key_fd}")

    # CPython's TLS observation hook sees decrypted handshake messages.
    # Abort before sending any application bytes if a check is absent.
    def observe(conn, direction, version, content_type, message_type, data):
        if direction != "read" or content_type != 22:
            return
        if message_type in (1, 2):
            require(message_type == (1 if server else 2))
            _hello(data, server)
            events.append("hello")
        elif message_type == 15:  # CertificateVerify, separately for each peer
            require(data[4:6] == SIGNATURE and int.from_bytes(data[6:8], "big") == len(data) - 8 == 3309)
            events.append("signature")

    ctx._msg_callback = observe
    return ctx


def _authenticated(tls, events, pin):
    require(events == ["hello", "signature"] and tls.version() == "TLSv1.3"
            and tls.cipher()[0] == CIPHER and not tls.session_reused)
    require(compare_digest(sha256(tls.getpeercert(binary_form=True)).digest(), pin))


def _read(tls, size):
    data = bytearray()
    while len(data) < size:
        chunk = tls.recv(size - len(data))
        require(chunk)
        data.extend(chunk)
    return bytes(data)


def _exchange(payload, pins, fds):
    require(0 < len(payload) <= MAX_PAYLOAD and len(pins) == 64)
    left_events, right_events = [], []
    client = _context(False, fds[0], left_events)
    server = _context(True, fds[1], right_events)

    def receive(sock):
        with server.wrap_socket(sock, server_side=True) as tls:
            _authenticated(tls, right_events, pins[:32])
            tls.sendall(b"\x01")
            size = int.from_bytes(_read(tls, 4), "big")
            require(0 < size <= MAX_PAYLOAD)
            result = _read(tls, size)
            tls.sendall(b"\x02")
            return result

    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    with a, b, ThreadPoolExecutor(max_workers=1) as pool:
        a.settimeout(5)
        b.settimeout(5)
        peer = pool.submit(receive, b)
        with client.wrap_socket(a, server_hostname="receiver.invalid") as tls:
            _authenticated(tls, left_events, pins[32:])
            require(_read(tls, 1) == b"\x01")
            tls.sendall(len(payload).to_bytes(4, "big") + payload)
            require(_read(tls, 1) == b"\x02")
        return peer.result()


class SecureLink:
    def __init__(self):
        self._stack = None
        self._sessions = self._total = 0

    def __enter__(self):
        if self._stack is not None:
            raise RuntimeError("link already open")
        with ExitStack() as stack:
            self._directory = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="rld-tls-")))
            (self._directory / "tls.cnf").write_text(POLICY)
            identities = [_identity(stack, self._directory, role) for role in ("sender", "receiver")]
            self._fds = tuple(fd for fd, _ in identities)
            self._pins = b"".join(pin for _, pin in identities)
            self._sessions = self._total = 0
            self._stack = stack.pop_all()
        return self

    def __exit__(self, *exc):
        self._stack.close()
        self._stack = self._fds = self._pins = None

    def transfer(self, payload):
        if self._stack is None:
            raise RuntimeError("use an open SecureLink context")
        if type(payload) is not bytes or not 0 < len(payload) <= MAX_PAYLOAD:
            raise ValueError("payload must contain 1..131072 bytes")
        proc = subprocess.run([sys.executable, "-I", "-B", Path(__file__).resolve(), *map(str, self._fds)],
                              cwd=self._directory, pass_fds=self._fds,
                              env={"OPENSSL_CONF": str(self._directory / "tls.cnf"), "PATH": os.defpath},
                              input=self._pins + payload, capture_output=True, timeout=15)
        if proc.returncode or proc.stdout != payload:
            raise ValueError("private TLS transfer rejected")
        self._sessions += 1
        self._total += len(payload)
        return proc.stdout

    def report(self):
        result = dict(transport="AF_UNIX socketpair", sessions=self._sessions, payload_bytes=self._total)
        if self._sessions:
            result.update(tls="1.3", cipher=CIPHER, key_exchange="X25519MLKEM768",
                          certificate="ML-DSA-65", certificate_verify="ML-DSA-65",
                          mutual_authentication=True, both_der_pins_verified=True, session_reuse=False)
        return result


if __name__ == "__main__":
    try:
        require(len(sys.argv) == 3)
        raw = sys.stdin.buffer.read(MAX_PAYLOAD + 65)
        sys.stdout.buffer.write(_exchange(raw[64:], raw[:64], tuple(map(int, sys.argv[1:]))))
    except Exception:
        sys.exit("local TLS handshake or delivery rejected")

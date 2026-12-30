"""Exercise both Rust TLS directions on a running disposable V5 loopback network.

Requires OpenSSL 3.5+, a V5 rld binary and private endpoints.json created by
network.py. Reads only /v1/status. No ledger or wallet material is needed.
"""
import argparse
import json
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "research-vm"))
from network import HOST, STATUS, check_folder, get, load, private_file, require
sys.path.insert(0, str(Path(__file__).resolve().parent))
import certs
import hashlib


def rsa_endpoint(folder, role, port, env):
    cert = folder / (role + '.pem')
    cmd = ['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '30',
           '-sha256', '-subj', '/CN=' + HOST, '-addext', 'subjectAltName=IP:' + HOST,
           '-addext', 'basicConstraints=critical,CA:FALSE', '-addext', 'extendedKeyUsage=serverAuth',
           '-addext', 'keyUsage=critical,digitalSignature', '-out', cert,
           '-keyout', folder / (role + '.key')]
    subprocess.run(cmd, env=env, stdin=subprocess.DEVNULL, capture_output=True,
                   check=True, timeout=30, umask=0o077)
    der = ssl.PEM_cert_to_DER_cert(private_file(cert).read_text())
    return dict(node=f'https://{HOST}:{port}', tls_certificate=str(cert),
                tls_pin=hashlib.sha256(der).hexdigest())


def client(binary, url, *args):
    return subprocess.run([binary, "node", "status", "--node", url, *args],
                          capture_output=True, stdin=subprocess.DEVNULL,
                          timeout=15, env={"PATH": os.defpath})


def probe(binary, work):
    info = load(check_folder(work) / "endpoints.json")
    require(info["network"] == "research" and info.get("full_replay") is True
            and re.fullmatch("session-[a-z0-9_-]+", info["session"]), "unexpected session")
    session = check_folder(work / info["session"])
    peer = info["validator"]
    cert = private_file(session / "validator.pem")
    require(peer["tls_certificate"] == str(cert), "unexpected certificate path")
    # network.get validates literal loopback, certificate, hostname and pin.
    certs.verify_leaf(cert)
    status = json.loads(get(peer, STATUS))
    url = peer["node"]
    auth = ["--tls-certificate", str(cert), "--tls-pin", peer["tls_pin"]]
    live = client(binary, url, *auth)
    require(live.returncode == 0 and json.loads(live.stdout)["currency"] == status["currency"]
            == info["currency"], "pinned status check failed")
    require(client(binary, url, *auth[:-1], "0" * 64).returncode != 0, "incorrect pin accepted")
    require(client(binary, url).returncode != 0, "unpinned endpoint accepted")
    require(client(binary, url.replace("https:", "http:"), *auth).returncode != 0,
            "plaintext endpoint accepted")

    def connect(group, algorithms):
        return subprocess.run(["openssl", "s_client", "-brief", "-tls1_3", "-groups", group,
                               "-sigalgs", algorithms,
                               "-connect", url.removeprefix("https://"), "-CAfile", cert,
                               "-verify_ip", HOST, "-verify_return_error"], input=b"",
                              capture_output=True, timeout=10, env={"PATH": os.defpath})

    hybrid = connect("X25519MLKEM768", "mldsa65")
    require(hybrid.returncode == 0 and b"Verification: OK" in hybrid.stderr
            and b"X25519MLKEM768" in hybrid.stderr, "hybrid exchange not observed")
    old_sig = connect("X25519MLKEM768", "rsa_pss_rsae_sha256")
    require(old_sig.returncode != 0 and b"alert handshake failure" in old_sig.stderr,
            "missing rejection of RSA-only client")
    classic = connect("X25519", "mldsa65")
    require(classic.returncode != 0 and b"alert handshake failure" in classic.stderr,
            "missing rejection of classical-only client")

    with tempfile.TemporaryDirectory() as scratch:
        reject_classical_server(binary, Path(scratch), rsa=False)
        reject_classical_server(binary, Path(scratch), rsa=True)
    return {"key_exchange": "X25519MLKEM768", "tls": "1.3", "certificate": "ML-DSA-65",
            "rsa_only_rejected": ["client", "server"],
            "classical_only_rejected": ["client", "server"], "wrong_pin_rejected": True}


def reject_classical_server(binary, scratch, *, rsa):
    """Offer either a matching RSA pin with hybrid exchange or ML-DSA with X25519 only."""
    with socket.create_server((HOST, 0)) as listener:
        listener.settimeout(10)
        port = listener.getsockname()[1]
        role = "rsa" if rsa else "pq"
        generate = rsa_endpoint if rsa else certs.endpoint
        local = generate(scratch, role, port, {"PATH": os.defpath})
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.load_cert_chain(local["tls_certificate"], scratch / (role + ".key"))
        if not rsa:
            context.set_ecdh_curve("X25519")
        command = [binary, "node", "status", "--node", local["node"], "--tls-certificate",
                   local["tls_certificate"], "--tls-pin", local["tls_pin"]]
        with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, env={"PATH": os.defpath}) as child:
            try:
                with listener.accept()[0] as conn:
                    conn.settimeout(10)
                    try:
                        context.wrap_socket(conn, server_side=True).close()
                    except ssl.SSLError as error:
                        expected = "NO_SUITABLE_SIGNATURE_ALGORITHM" if rsa else "NO_SUITABLE_KEY_SHARE"
                        require(error.reason == expected, f"unexpected TLS error: {error.reason}")
                    else:
                        raise RuntimeError("classical-only server accepted")
                require(child.wait(timeout=10) != 0, "CLI ignored handshake failure")
            finally:
                if child.poll() is None:
                    child.kill()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--bin-dir", type=Path, required=True)
    opts = parser.parse_args()
    print(json.dumps(probe(opts.bin_dir.resolve() / "rld", opts.work.resolve())))

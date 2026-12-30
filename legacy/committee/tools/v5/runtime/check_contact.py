"""Verify one signed, public hello per loopback node with OpenSSL ML-DSA."""
import argparse
from hashlib import sha256
import http.client
import json
from pathlib import Path
import re
import ssl
import sys
import time

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_admission import check, ident, label
from check_tls import HOST, check_folder, load, private_file


def hello(peer, cert):
    address = re.fullmatch(r"https://127\.0\.0\.1:([1-9][0-9]{3,4})", peer["node"])
    check(address and 1024 <= int(address[1]) <= 65535 and peer["tls_certificate"] == str(cert))
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.minimum_version = ssl.TLSVersion.TLSv1_3
    tls.load_verify_locations(cafile=private_file(cert))
    # Contending peers can occupy both public execution slots. Only retry a
    # pre-admission busy response. Validate TLS and the pin on every attempt.
    for attempt in range(6):
        connection = http.client.HTTPSConnection(HOST, int(address[1]), timeout=15, context=tls)
        try:
            connection.connect()
            check(sha256(connection.sock.getpeercert(binary_form=True)).hexdigest() == peer["tls_pin"])
            connection.request("GET", "/v1/hello", headers={"Connection": "close"})
            response = connection.getresponse()
            if response.status == 200:
                return response.read(8192)
            if response.status != 503 or attempt == 5:
                raise ValueError(f"unexpected hello response {response.status}")
        finally:
            connection.close()
        time.sleep(0.15 * (attempt + 1))


def verify(work):
    info = load(check_folder(work) / "endpoints.json")
    check(info["network"] == "research" and info.get("full_replay") is True
          and re.fullmatch("session-[a-z0-9_-]+", info["session"])
          and info["replicas"] in ([], ["replica-2", "replica-3", "replica-4"]))
    session = check_folder(work / info["session"])
    roles = ["validator", *info["replicas"]]
    contacts = {}
    for role in [*roles, "observer"]:
        peer = info[role]
        data = hello(peer, session / (role + ".pem"))
        # Definite-length CBOR [currency, domain, identity, nonce, [key, bytes]].
        # The first four entries are each 32 bytes with a two-byte length prefix.
        prefix = b"\x85" + ident(info["currency"]) + ident(info["domain"])
        check(data.startswith(prefix) and data[69:71] == data[103:105] == b"\x58\x20")
        key = data[71:103]
        framing = b"\x82" + ident(key.hex()) + b"\x59" + (5263).to_bytes(2, "big") + b"\x05\x01"
        check(len(data) == 137 + len(framing) + 1952 + 3309 and data[137:].startswith(framing))
        pk = data[-(1952 + 3309):-3309]
        check(sha256(b"RLD-RESEARCH-PQ-KEY-ID-V1\x01" + pk).digest() == key)
        msg = (b"\x86" + label(b"RLD-CONTACT-CHALLENGE") + label(b"RLD-PAYMENT-CTRL-5")
               + data[1:137])
        MLDSA65PublicKey.from_public_bytes(pk).verify(
            data[-3309:], msg, b"RLD-V5-RESEARCH-REPLAY-MLDSA65-CBOR5")
        contacts[peer["node"]] = key.hex()
    check(len(set(contacts.values())) == len(roles) + 1)
    for role in roles:
        peers = load(session / (role + ".json"))["peers"]
        expected = {info[r]["node"]: contacts[info[r]["node"]] for r in roles if r != role}
        check(len(peers) == len(expected) and {p["endpoint"]: p["identity"] for p in peers} == expected)
    return {"signed_hellos_verified": len(contacts), "peer_bindings_checked": len(roles) * (len(roles) - 1)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, required=True)
    print(json.dumps(verify(parser.parse_args().work.resolve())))

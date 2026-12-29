"""Verify fresh announcements on every directed link of a local four-validator V5 lab."""
import argparse
from hashlib import sha256
import http.client
import json
from pathlib import Path
import re
import ssl
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent / "runtime"))
from check_contact import (HOST, MLDSA65PublicKey, check_folder, ident, label,
                           load, private_file, verify as verify_contact)


def require(ok):
    if not ok:
        raise ValueError("unexpected V5 announcement")


def decode(data, currency, domain, expected):
    pos = 0

    def take(n):
        nonlocal pos
        require(n >= 0 and pos + n <= len(data))
        pos += n
        return data[pos-n:pos]

    def number(tag):
        prefix = take(1)[0] - tag
        require(0 <= prefix <= 27)
        if prefix < 24:
            return prefix
        width = 1 << (prefix - 24)
        n = int.from_bytes(take(width), "big")
        require(n >= (24 if width == 1 else 1 << (4 * width)))
        return n

    result = {}
    count = number(0x80)
    require(count <= len(expected) == 3)
    for _ in range(count):
        require(take(1) == b"\x86")
        start = pos
        require(take(34) == ident(currency))
        sender = take(34)[2:].hex()
        require(sender in expected and sender not in result and data[pos-34:pos] == ident(sender))
        sequence = number(0)
        require(number(0x80) == 1 and take(34) == ident(domain))
        hints = number(0x80)
        require(hints <= 32)
        for _ in range(hints):
            require(take(34)[:2] == b"\x58\x20")
        tag = b"RLD-CONTACT-ADVERTISEMENT"
        msg = (b"\x87\x78" + bytes([len(tag)]) + tag + label(b"RLD-PAYMENT-CTRL-5")
               + data[start:pos])
        require(take(35) == b"\x82" + ident(sender) and take(5) == b"\x59\x14\x8f\x05\x01")
        pk, signature = take(1952), take(3309)
        require(sha256(b"RLD-RESEARCH-PQ-KEY-ID-V1\x01" + pk).hexdigest() == sender)
        MLDSA65PublicKey.from_public_bytes(pk).verify(
            signature, msg, b"RLD-V5-RESEARCH-REPLAY-MLDSA65-CBOR5")
        result[sender] = sequence
    require(pos == len(data))
    return result


def read(peer, cert):
    address = re.fullmatch(r"https://127\.0\.0\.1:([1-9][0-9]{3,4})", peer["node"])
    require(address and 1024 <= int(address[1]) <= 65535 and peer["tls_certificate"] == str(cert))
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.minimum_version = ssl.TLSVersion.TLSv1_3
    tls.load_verify_locations(cafile=private_file(cert))
    conn = http.client.HTTPSConnection(HOST, int(address[1]), timeout=8, context=tls)
    try:
        conn.connect()
        require(sha256(conn.sock.getpeercert(binary_form=True)).hexdigest() == peer["tls_pin"])
        conn.request("GET", "/v1/routes", headers={"Connection": "close"})
        response = conn.getresponse()
        if response.status == 503:
            return None
        require(response.status == 200)
        return response.read(65536)
    finally:
        conn.close()


def run(work):
    verified = verify_contact(work)
    require(verified["peer_bindings_checked"] == 12)
    endpoint = check_folder(work) / "endpoints.json"
    info = load(endpoint)
    session = check_folder(work / info["session"])
    roles = ["validator", *info["replicas"]]
    peers = {r: {x["identity"] for x in load(session / (r + ".json"))["peers"]} for r in roles}
    first, last = {}, {}
    started = time.monotonic()
    while time.monotonic() - started < 75:
        require(load(endpoint) == info)
        for role in roles:
            raw = read(info[role], session / (role + ".pem"))
            if raw is None:
                continue
            for key, seq in decode(raw, info["currency"], info["domain"], peers[role]).items():
                pair = (role, key)
                first.setdefault(pair, seq)
                last[pair] = seq
        if len(first) == 12 and all(last[pair] > seq for pair, seq in first.items()):
            return dict(**verified, status="FRESH_ANNOUNCEMENTS_VERIFIED", directed_links=12,
                        minimum_sequence_advance=min(last[p] - first[p] for p in first),
                        elapsed_seconds=round(time.monotonic() - started, 3))
        time.sleep(2)
    raise ValueError("did not observe fresh signed announcements on all 12 links")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, required=True)
    print(json.dumps(run(parser.parse_args().work.resolve())))

"""Cross-check public V5 admission signatures with a second ML-DSA implementation.

Only reads identity.json, config.json and public signatures from a local lab.
Use the staged CLI to encode Configuration. Rebuild the tagged message here.
"""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import tempfile

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey


def check(test):
    if not test:
        raise ValueError("invalid public V5 admission fixture")


def ident(value):
    data = bytes.fromhex(value)
    check(len(data) == 32)
    return b"\x58\x20" + data


def label(value):
    check(len(value) < 24)
    return bytes([0x60 + len(value)]) + value


def verify(work, binary):
    def read(name):
        path = work / (name + ".json")
        check(not path.is_symlink() and path.is_file() and path.stat().st_size <= 65536)
        return json.loads(path.read_bytes())

    owner, config = read("identity"), read("config")
    ids = {v["identity"] for v in config["validators"]}
    check(len(ids) == len(config["validators"]) and len(ids) in (1, 4) and owner["key"] not in ids)
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "config.cbor"
        subprocess.run([binary, "encode", "--kind", "configuration", "--input",
                        work / "config.json", "--output", path], check=True,
                       stdin=subprocess.DEVNULL, env={"PATH": os.defpath}, timeout=15)
        msg = (b"\x85" + label(b"RLD-DOMAIN-ADMISSION") + label(b"RLD-PAYMENT-CTRL-5")
               + ident(config["currency"]) + b"\x82" + ident(owner["key"]) + ident(owner["nonce"])
               + path.read_bytes())
    profiles = {
        sha256(b"RLD-V5-MLDSA65-COMMITTED-HEIGHT-POOL-PBFT-1").hexdigest():
            b"RLD-V5-RESEARCH-REPLAY-MLDSA65-CBOR5",
        sha256(b"RLD-V5-MLDSA65-SUCCINCT-HEIGHT-POOL-PBFT-1").hexdigest():
            b"RLD-V5-RESEARCH-SUCCINCT-MLDSA65-CBOR5",
    }
    check(config["signature_profile"] in profiles)
    context = profiles[config["signature_profile"]]
    names = ["owner", *(f"v{i + 1}" for i in range(len(ids)))]
    for name in names:
        signed = read(name + ".sig")
        if name == "owner":
            check(signed["key"] == owner["key"])
        else:
            ids.remove(signed["key"])
        wire = bytes.fromhex(signed["bytes"])
        check(len(wire) == 5263 and wire[:2] == b"\x05\x01")
        pk, sig = wire[2:1954], wire[1954:]
        check(sha256(b"RLD-RESEARCH-PQ-KEY-ID-V1\x01" + pk).hexdigest() == signed["key"])
        key = MLDSA65PublicKey.from_public_bytes(pk)
        key.verify(sig, msg, context)
        for data, ctx in [(msg, b""), (msg + b"\0", context)]:
            try:
                key.verify(sig, data, ctx)
            except InvalidSignature:
                continue
            raise ValueError("unexpected signature acceptance")
    return {"admission_signatures_verified": len(names), "negative_checks": 2 * len(names)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True)
    opts = parser.parse_args()
    print(json.dumps(verify(opts.work.resolve(), opts.bin_dir.resolve() / "rld")))

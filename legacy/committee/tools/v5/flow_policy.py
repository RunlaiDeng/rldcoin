"""Verify a V5 payment suffix under a local history and independently compiled key.

No worker-supplied trace, expected statement or verifier parameters are accepted.
"""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import tempfile


KEYS = {
    2: "aa3d00782bc55ad1d47d624c38151783751ab3237b9eeb162d8e9003c3f000cf",
    4: "e303fe963d6c5c706e2612481d2722aaabcf5a98702ae90ff7a4058c0c5031f3",
    8: "3a5bf23a920b702acbb35b3f659790fd937e2047cc713939dab241a891fb4083",
    16: "ad1be0a867b1c65fe55dd5ea4d112f7964adb1da6c67ffeb87b318a3784dc1f5",
}
TAG = b"RLD-V5-FLOW-1"


def check_id(value):
    if len(value) != 64 or bytes.fromhex(value).hex() != value or not int(value, 16):
        raise ValueError("expected a pinned lowercase nonzero ID")
    return value


def check_arithmetic(binaries, root, count, trace, proof):
    # trace is local output of the caller's history verifier.
    if (count not in KEYS or trace.stat().st_size != len(TAG) + 564 * count
            or not trace.read_bytes().startswith(TAG)):
        raise ValueError("unexpected trace shape")
    compiler = binaries / "rld-flow"
    checker = binaries / "rld-flow-check"
    key, claim = root / "vk", root / "claim"
    subprocess.run([compiler, "key", str(count), key], check=True, timeout=600)
    if sha256(key.read_bytes()).hexdigest() != KEYS[count]:
        raise ValueError("unrecognized payment verification key")
    subprocess.run([compiler, "claim", trace, claim], check=True, timeout=60)
    statement = claim.read_bytes()
    if len(statement) != len(TAG) + 104 or not statement.startswith(TAG + count.to_bytes(8, "big")):
        raise ValueError("unexpected statement shape")
    subprocess.run([checker, key, claim, proof], check=True, stdout=subprocess.DEVNULL, timeout=60)
    return dict(profile=TAG.decode(), steps=count, claim_sha256=sha256(statement).hexdigest(),
                vk_sha256=KEYS[count], ledger_authority=False, full_history_compressed=False)


def main():
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("bin-dir", "exporter", "inventory", "certificate", "proof"):
        p.add_argument("--" + name, required=True, type=Path)
    for name in ("currency", "domain", "configuration", "tip"):
        p.add_argument("--" + name, required=True, type=check_id)
    p.add_argument("--count", choices=KEYS.keys(), type=int, required=True)
    args = p.parse_args()
    pins = [args.currency, args.domain, args.configuration, args.tip]
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        trace = root / "replayed"
        subprocess.run([args.exporter.resolve(strict=True), args.certificate, *pins, str(args.count), trace],
                       check=True, timeout=1800, stdout=subprocess.DEVNULL,
                       env=dict(os.environ, RLD_PUBLIC_INVENTORY=str(args.inventory.resolve(strict=True))))
        result = check_arithmetic(args.bin_dir.resolve(strict=True), root, args.count, trace, args.proof)
        print(json.dumps(dict(result, replay_verified=True, checkpoint=args.tip), indent=2))


if __name__ == "__main__":
    os.umask(0o077)
    main()

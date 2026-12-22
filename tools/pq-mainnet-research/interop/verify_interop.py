#!/usr/bin/env python3
"""Independent CBOR + OpenSSL functional fixture interop, not a protocol."""
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import cbor2

CONTEXT = b"RLD-RESEARCH-ONLY-PQ-AUTH-V1"
PK_TAG = b"RLD-RESEARCH-PQ-KEY-ID-V1\x01"
POLICY_TAG = b"RLD-RESEARCH-PQ-POLICY-ID-V1"
OVERSIZE = 440_000
ARGS: list[Path] = []

def digest(payload: bytes) -> bytes:
    return hashlib.sha256(payload).digest()

def canonical(value) -> bytes:
    return cbor2.dumps(value, canonical=True)

def check_strict(wire: bytes, expected_stmt: bytes, key_ids: set[bytes]):
    if len(wire) > OVERSIZE:
        raise ValueError("bounded fixture size")
    value = cbor2.loads(wire)
    if canonical(value) != wire or type(value) is not list or len(value) != 2:
        raise ValueError("canonical envelope")
    stmt, votes = value
    if stmt != expected_stmt or type(votes) is not list or not 3 <= len(votes) <= 4:
        raise ValueError("scope or threshold")
    prev = None
    for vote in votes:
        if type(vote) is not list or len(vote) != 2:
            raise ValueError("vote shape")
        key_id, sig = vote
        if type(key_id) is not bytes or len(key_id) != 32 or key_id not in key_ids:
            raise ValueError("signer not in registry")
        if prev is not None and key_id <= prev:
            raise ValueError("order or duplicate")
        if type(sig) is not bytes or len(sig) != 3309:
            raise ValueError("wrong signature width")
        prev = key_id
    return votes

def read_rust_fixture(path: Path):
    fields = {}
    keys = {}
    for ln in path.read_text().splitlines():
        if not ln.startswith("RLD_PUBLIC_FIXTURE "):
            continue
        _, key, *values = ln.split(" ")
        if key == "key" and len(values) == 2:
            name, public_key = map(bytes.fromhex, values)
            if name in keys or len(public_key) != 1952 or digest(PK_TAG + public_key) != name:
                raise ValueError("wrong fixture key ID")
            keys[name] = public_key
        elif len(values) == 1 and key in ("wire", "statement") and key not in fields:
            fields[key] = bytes.fromhex(values[0])
        else:
            raise ValueError("unexpected fixture line")
    if len(keys) != 4 or set(fields) != {"wire", "statement"}:
        raise ValueError("incomplete fixture")
    return fields["wire"], fields["statement"], keys

def openssl_verify(pk, sig, msg, ctx):
    with tempfile.TemporaryDirectory(prefix="rld-public-interop-") as wd:
        parts = []
        for name, val in zip(("pk", "sig", "msg", "ctx"), (pk, sig, msg, ctx)):
            part = Path(wd) / name
            part.write_bytes(val)
            parts.append(part)
        result = subprocess.run([ARGS[0], *parts], capture_output=True, timeout=10, check=False)
    if result.returncode not in (0, 1):
        raise RuntimeError(result.stderr.decode(errors="replace").strip())
    return result.returncode == 0

class CrossChecks(unittest.TestCase):
    def test_openssl_matches_all_fifteen_nist_external_pure_samples(self):
        observed = []
        ids = []
        for row in ARGS[1].read_text().splitlines():
            tc, expected, pk, sig, msg, ctx = row.split("\t")
            ids.append(int(tc))
            with self.subTest(tc=tc):
                actual = openssl_verify(*map(bytes.fromhex, (pk, sig, msg, ctx)))
                self.assertEqual(actual, expected == "1")
                observed.append(actual)
        self.assertEqual(ids, list(range(31, 46)))
        self.assertEqual(sum(observed), 3)

    def test_independently_encoded_statement_and_libcrux_signature_interoperate(self):
        wire, rust_statement, keys = read_rust_fixture(ARGS[2])
        policy = digest(POLICY_TAG + canonical([1, 1, 3, 3, sorted(keys)]))
        statement = canonical([1, 1, 3, b"\x0b"*32, b"\x0c"*32, b"\x0d"*32,
                               policy, b"\x0e"*32, b"\x0f"*32, 2, 6, 4])
        self.assertEqual(rust_statement, statement)
        votes = check_strict(wire, statement, set(keys))
        self.assertEqual(len(votes), 3)
        for key_id, sig in votes:
            with self.subTest(key_id=key_id.hex()):
                self.assertTrue(openssl_verify(keys[key_id], sig, statement, CONTEXT))
        print("Canonical fixture SHA256:", digest(wire).hex())

    def test_other_context_message_key_and_changed_signature_refuse(self):
        wire, statement, keys = read_rust_fixture(ARGS[2])
        votes = check_strict(wire, statement, set(keys))
        id1, sig1 = votes[0]
        id2, _ = votes[1]
        self.assertFalse(openssl_verify(keys[id1], sig1, statement, CONTEXT + b"!"))
        self.assertFalse(openssl_verify(keys[id1], sig1, statement + b"!", CONTEXT))
        self.assertFalse(openssl_verify(keys[id2], sig1, statement, CONTEXT))
        changed = bytes([sig1[0] ^ 1]) + sig1[1:]
        self.assertFalse(openssl_verify(keys[id1], changed, statement, CONTEXT))

    def test_duplicate_order_legacy_nonminimum_and_trailing_material_refuse(self):
        wire, statement, keys = read_rust_fixture(ARGS[2])
        votes = check_strict(wire, statement, set(keys))
        decoded_stmt = cbor2.loads(statement)
        decoded_stmt[1] = 0
        cases = [
            canonical([statement, [votes[0], *votes[:2]]]),
            canonical([statement, list(reversed(votes))]),
            canonical([canonical(decoded_stmt), votes]),
            b"\x98\x02" + wire[1:],
            wire + b"\x00",
            wire[:-1],
            canonical([statement, [[votes[0][0], bytes(64)], *votes[1:]]]),
        ]
        for modified in cases:
            with self.subTest(bytes=len(modified)):
                with self.assertRaises((ValueError, cbor2.CBORDecodeError)):
                    check_strict(modified, statement, set(keys))

if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("usage: verify_interop.py OPENSSL_HELPER NIST_TSV PUBLIC_RUST_FIXTURE")
    ARGS = [Path(x).resolve() for x in sys.argv[1:]]
    unittest.main(argv=[sys.argv[0]], verbosity=2)

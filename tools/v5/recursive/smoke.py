"""Independent verifier process sees neither the stream nor any child proofs."""
from pathlib import Path
from subprocess import run
import hashlib
import tempfile
import sys

inventory, verify = map(lambda x: Path(x).resolve(), sys.argv[1:])

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    stream, key, claim, proof, bad = [root / x for x in ('ids', 'vk', 'claim', 'proof', 'bad')]
    def digest(x):
        return hashlib.sha256(f"RLD-V5-ORDER-TEST-{x}".encode()).digest()
    def reject(*args):
        result = run(args, capture_output=True, cwd=root)
        if result.returncode != 1 or b"panicked" in result.stderr:
            raise RuntimeError(f"expected clean rejection: {result.returncode} {result.stderr[:500]}")
    n = 2049
    ids = sorted(digest(i) for i in range(n))
    stream.write_bytes(digest('journal') + b"".join(ids))
    run([inventory, 'key', str(n), key], check=True)
    run([inventory, 'claim', stream, claim], check=True)
    run([inventory, 'prove', stream, proof], check=True)
    stream.unlink()
    run([verify, key, claim, proof], check=True, cwd=root)
    p = proof.read_bytes()
    c = claim.read_bytes()
    for sample in (p[:-1], p+b'X', b'X'*(2**20+1), bytes([p[0]^1])+p[1:]):
        bad.write_bytes(sample)
        reject(verify, key, claim, bad)
    for offset in (0, 21, 85, 93, 131, -1):
        data = bytearray(c)
        data[offset] ^= 1
        bad.write_bytes(data)
        reject(verify, key, bad, proof)
    print('Proof bytes', len(p), 'Verifier key bytes', key.stat().st_size)

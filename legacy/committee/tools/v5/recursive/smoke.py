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

    # The aggregator receives independent child proof bytes, no full stream.
    join = inventory.with_name("rld-aggregate")
    left, right, tail = root / "left", root / "right", root / "tail"
    domain = digest("separate workers")
    for offset, out in ((0, left), (512, right)):
        stream.write_bytes(domain + b"".join(ids[offset:offset+512]))
        run([inventory, 'leaf', str(offset), stream, out], check=True)
        stream.unlink()
    tail.write_bytes(ids[1024])
    reject(join, '512', left, left, root / 'unexpected', tail)
    reject(join, '512', right, left, root / 'unexpected', tail)
    bad.write_bytes(left.read_bytes()[:-1])
    reject(join, '512', bad, right, root / 'unexpected', tail)
    seal = root / "joined"
    run([join, '512', left, right, seal, tail], check=True)
    third, fourth, batch = root / "third", root / "fourth", root / "batch"
    for offset, out in ((1024, third), (1536, fourth)):
        stream.write_bytes(domain + b"".join(ids[offset:offset+512]))
        run([inventory, 'leaf', str(offset), stream, out], check=True)
        stream.unlink()
    tail.write_bytes(ids[2048])
    cmd = [join, "batch", "512", tail, batch]
    reject(*cmd, left, right, third)
    reject(*cmd, left, right, right, fourth)
    reject(*cmd, right, left, third, fourth)
    reject(*cmd, bad, right, third, fourth)
    run([*cmd, left, right, third, fourth], check=True)
    stream.write_bytes(domain + b"".join(ids))
    run([inventory, "claim", stream, root / "batch-claim"], check=True)
    stream.unlink()
    run([verify, key, root / "batch-claim", batch], check=True, cwd=root)
    reject(verify, key, claim, batch)
    left.unlink()
    right.unlink()
    tail.unlink()
    stream.write_bytes(domain + b"".join(ids[:1025]))
    run([inventory, 'key', '1025', root / 'key2'], check=True)
    run([inventory, 'claim', stream, root / 'claim2'], check=True)
    stream.unlink()
    run([verify, root / 'key2', root / 'claim2', seal], check=True, cwd=root)
    reject(verify, key, claim, seal)

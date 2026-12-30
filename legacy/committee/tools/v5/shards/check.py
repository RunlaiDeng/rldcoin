"""Verify fused proofs using the unmodified ORDER-2 claim function and checker."""
from hashlib import sha256
from pathlib import Path
from subprocess import run
import tempfile
import sys


def reject(*command):
    p = run(command, capture_output=True, timeout=300)
    if p.returncode != 1 or b"panicked" in p.stderr:
        raise ValueError((command, p.returncode, p.stderr[:256]))


def check(tools, root):
    inventory, fast, verify = (tools / s for s in ("rld-inventory", "rld-shards", "rld-check"))
    context = sha256(b"RLD-ORDER-EQUIVALENCE-1").digest()
    header = lambda n: sha256(n.to_bytes(8, "big")).digest()
    ids = sorted(header(i) for i in range(4100))
    src, claim, key, proof, bad = (root / s for s in ("src", "claim", "vk", "proof", "bad"))
    src.write_bytes(context + b"".join(ids))
    run([inventory, "claim", src, claim], check=True)
    for width in ("512", "1024", "2048"):
        run([fast, "key", width, "4100", key], check=True)
        run([fast, "prove", width, "0", src, proof], check=True)
        run([verify, key, claim, proof], check=True)
        print(width, "bytes", proof.stat().st_size, "vk", sha256(key.read_bytes()).hexdigest())
        bad.write_bytes(proof.read_bytes()[:-1])
        reject(verify, key, claim, bad)
        if width == "2048":
            break
        key.unlink()
        proof.unlink()
    left, right, tail, combined = (root / s for s in ("left","right","tail","combined"))
    for i, part in ((0,left),(2048,right)):
        src.write_bytes(context + b"".join(ids[i:i+2048]))
        run([fast,"prove","2048",str(i),src,part],check=True)
    tail.write_bytes(b"".join(ids[-4:]))
    cmd = [fast, "batch","2048","2048",tail,combined]
    reject(*cmd, right, left)
    reject(*cmd, left, left)
    run([*cmd,left,right],check=True)
    run([verify,key,claim,combined],check=True)
    for i in (0, 512, 1024, 1536, 2047):
        modified = ids[:2048]
        modified[i] = modified[i-1] if i else bytes(32)
        src.write_bytes(context + b"".join(modified))
        reject(fast, "prove", "2048", "0", src, root / "wrong")
    reject(fast, "prove", "2048", "1", src, root / "unaligned")
    reject(fast, "key", "128", "4100", root / "wrong")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        check(Path(sys.argv[1]).resolve(), Path(tmp))

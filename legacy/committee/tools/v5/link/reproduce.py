"""Reproduce the public four-validator test. Its arithmetic trace is synthetic."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
V5 = HERE.parent
sys.path.insert(0, str(V5))
from link import policy
from membership import verify as opening
sys.path.insert(0, str(V5 / "combined"))
import combined_policy as combined

E = V5 / "evidence"
A = E / "combined-524292"
P = E / "path-65535"
EXPECTED = "54517a343eda807d6e911b9365c402ec3be50a3a1b4b88531470b2dbe5ebb998"
TRUSTED = {"combined.vk": "5b16083e6f460330c5230eac11611d13eb5435dfcc55f1de67d23c327dade107",
           "membership.vk": "095f32100d2fd6cfed6274c004433fefca1ad93c1c8fe2d4817a9098e072c77e"}
STREAM = "e0016a971fdd9d262157642a3c6da20a0f5565cc47af29934c10cb82793da7fd"


def require(ok, why):
    if not ok:
        raise ValueError(why)


def run(*args, reject=False):
    proc = subprocess.run(args, capture_output=True, timeout=1200)
    if proc.returncode != int(reject) or b"panicked" in proc.stderr:
        raise RuntimeError((args[0], proc.returncode, proc.stderr[-500:]))


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def reconstruct(tools, host, inventory, stream, tmp):
    row, = (r for r in json.loads((E / "v5-native-host.json").read_text())["public_test_inventories"]
            if r["count"] == 524292)
    pins = [row["test_" + k] for k in ("currency", "domain", "configuration")]
    run(host / "admission_stream", "export", inventory, *pins, stream)
    require(digest(stream) == STREAM, "expected deterministic public roster")
    path = tmp / "path"
    run(host / "inventory_path", inventory, *pins, "3", "1", "65535", path)
    member = opening.local_claim(path.read_bytes(), pins, 1, 65535, EXPECTED)
    require(member == (P / "claim").read_bytes(), "membership differs")
    raw = stream.read_bytes()
    key = bytes.fromhex(EXPECTED)
    index, = (i for i in range(524292) if raw[32*(i+1):32*(i+2)] == key)
    order, flow = tmp / "order", tmp / "flow"
    run(tools / "rld-inventory", "claim", stream, order)
    require(order.read_bytes() == (E / "order-524292/claim").read_bytes(), "different order")
    require(digest(A / "trace") == "da951b88f2849b0e226b6d551e3cfd9f1ad92077f4421383d3976dc2c87f5ac2",
            "expected synthetic four-step trace")
    run(tools / "rld-flow", "claim", A / "trace", flow)
    tip = (A / "trace").read_bytes()[-564+160:-564+192].hex()
    parent = combined.statement(order.read_bytes(), flow.read_bytes(), pins + [tip], 524292, 4)
    require(parent == (A / "claim").read_bytes(), "combined differs")
    return index, policy.statement(parent, member, index)


def exercise(args, tmp):
    tools = args.tools.resolve()
    stream = tmp / "ids"
    index, expected = reconstruct(tools, args.host.resolve(), args.inventory, stream, tmp)
    key, claim, seal = tmp / "keys", tmp / "expected", tmp / "seal"
    claim.write_bytes(expected)
    compiler = tools / "rld-link"
    verifier = tools / "rld-link-check"
    run(compiler, "key", "524292", "4", key)
    for name, pin in TRUSTED.items():
        require(digest(key / name) == pin, "unexpected child key")
    run(tools / "rld-combined-check", key / "combined.vk", A / "claim", A / "proof")
    run(tools / "rld-path-check", key / "membership.vk", P / "claim", P / "proof")
    if args.proof:
        seal.write_bytes(opening.bounded(args.proof, 1 << 20))
    else:
        worker = tmp / "worker"
        inputs = [compiler, "prove", "524292", "4", A / "proof", P / "proof", stream]
        run(*inputs, str(index), worker)
        require(all(digest(worker / name) == digest(key / name) for name in [*TRUSTED, "vk"]),
                "worker keys differ")
        seal.write_bytes(opening.bounded(worker / "proof", 1 << 20))
        # Two valid child proofs, but an adjacent, incorrect ordered row.
        run(*inputs, str(index ^ 1), tmp / "wrong-row", reject=True)
        require(not (tmp / "wrong-row").exists(), "unexpected seal for wrong row")
    stream.unlink()
    run(verifier, key / "vk", claim, seal)
    bad = tmp / "bad"
    for word in (0, 20, 25, 37, 61, 69, 93, 101, 102, 103, 111, 119, 127):
        changed = bytearray(expected)
        changed[len(policy.TAG) + 8*word + 7] ^= 1
        bad.write_bytes(changed)
        run(verifier, key / "vk", bad, seal, reject=True)
    data = seal.read_bytes()
    for payload in (data[:-1], data + b"\0", data[:-1] + bytes([data[-1] ^ 1]), (A / "proof").read_bytes()):
        bad.write_bytes(payload)
        run(verifier, key / "vk", claim, bad, reject=True)
    if args.out:
        args.out.mkdir(mode=0o700)
        for name, path in [("claim", claim), ("proof", seal), ("vk", key / "vk")]:
            (args.out / name).write_bytes(path.read_bytes())
        (args.out / "SHA256SUMS").write_text("".join(
            f"{digest(args.out / name)}  {name}\n" for name in ("claim", "proof", "vk")))
    print(json.dumps(dict(row=index, claim_sha256=digest(claim), key_sha256=digest(key / "vk"),
                          proof_sha256=digest(seal), proof_bytes=len(data), verifier_rejections=17,
                          wrong_row_proving_tested=bool(args.out), synthetic_payment=True,
                          signed_history_replayed=False, ledger_authority=False)))


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for param in ("tools", "host", "inventory"):
        p.add_argument(param, type=Path)
    group = p.add_mutually_exclusive_group(required=True)
    group.add_argument("--proof", type=Path)
    group.add_argument("--out", type=Path)
    with tempfile.TemporaryDirectory() as root:
        exercise(p.parse_args(), Path(root))

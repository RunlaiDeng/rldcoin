"""Prepare trusted inputs for a standalone check of an RLD order proof.

Run locally against an independently trusted descriptor. Worker-supplied
verification keys, claims and configuration IDs are never used. The host
still replays admission. This utility deliberately issues no ledger receipt.
"""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import tempfile


# SHA-256 of the unmodified RLD-V5-ORDER-2 keys. Regenerate from a reviewed
# circuit on a separate host before updating a pin. No first-use enrollment.
KEYS = {
    131073: "8b53de510c38fd5a07ba0ae53df10b290032a92219e71753fb5350b43d9cae9b",
    524292: "727da353eb0a8e71db814c7e7c27c15307056378964840c246a251709dbff7fe",
}
TAG = b"RLD-V5-ORDER-2"


def checked(value):
    if len(value) != 64 or value != bytes.fromhex(value).hex() or int(value, 16) == 0:
        raise ValueError("invalid descriptor ID")
    return value


def run(args):
    builder = args.bin_dir.resolve(strict=True) / "rld-inventory"
    checker = args.bin_dir.resolve(strict=True) / "rld-check"
    hint = getattr(args, "positions", None)
    positions_tool = getattr(args, "positions_tool", None)
    if hint is not None:
        if args.proof is None or positions_tool is None or args.admission_stream is not None:
            raise ValueError("a position hint requires a trusted positions tool and proof")
        export = positions_tool.resolve(strict=True)
    else:
        if positions_tool is not None or args.admission_stream is None:
            raise ValueError("supply an admission stream tool or both position arguments")
        export = args.admission_stream.resolve(strict=True)
    pins = list(map(checked, (args.currency, args.domain, args.configuration)))
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        stream, key, claim = (root / name for name in ("ids", "vk", "claim"))
        if hint is not None:
            cmd = [export, "restore", args.witness, *pins, hint, stream]
        else:
            cmd = [export, "export", args.witness, *pins, stream]
        row = json.loads(subprocess.check_output(cmd, timeout=120))
        n = row["count"]
        if (n not in KEYS or n != args.validators * 131073 or row["ledger_authority"] is not False
                or stream.stat().st_size != 32 * (1 + n)):
            raise ValueError("unexpected V5 roster")
        if hint is not None and (row["roots_recomputed"] != 2 * args.validators
                or row["linear_unique"] is not True
                or row["positions_bytes"] != (n * (n - 1).bit_length() + 7) // 8):
            raise ValueError("incomplete public inventory check")
        if sha256(stream.read_bytes()).hexdigest() != row["stream_sha256"]:
            raise ValueError("incorrect stream digest")
        with stream.open("rb") as f:
            raw_context = f.read(32)
        if raw_context.hex() != row["context"]:
            raise ValueError("admission journal mismatch")

        subprocess.run([builder, "key", str(n), key], check=True, timeout=900)
        if sha256(key.read_bytes()).hexdigest() != KEYS[n]:
            raise ValueError("unexpected order verification key")
        subprocess.run([builder, "claim", stream, claim], check=True, timeout=120)
        public = claim.read_bytes()
        context = b"".join(bytes(4) + raw_context[i:i+4] for i in range(0, 32, 4))
        if len(public) != 206 or not public.startswith(TAG + context + bytes(8) + n.to_bytes(8, 'big')):
            raise ValueError("order statement mismatch")
        stream.unlink()
        result = dict(profile=TAG.decode(), count=n, context=row["context"],
                      stream_sha256=row["stream_sha256"], vk_sha256=KEYS[n],
                      claim_sha256=sha256(public).hexdigest(), ledger_authority=False,
                      full_admission_proof=False, order_proof_verified=False)
        if args.proof:
            subprocess.run([checker, key, claim, args.proof], check=True, timeout=60,
                           stdout=subprocess.DEVNULL)
            result["order_proof_verified"] = True
            if hint is not None:
                result.update(roots_recomputed=row["roots_recomputed"],
                              positions_bytes=row["positions_bytes"], admission_host_verified=True)
        if args.out:
            args.out.mkdir(mode=0o700)
            for source in (key, claim):
                with (args.out / source.name).open("xb") as out:
                    out.write(source.read_bytes())
        return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--admission-stream", type=Path)
    parser.add_argument("--positions-tool", type=Path, help="local streaming root checker")
    parser.add_argument("--positions", type=Path, help="untrusted fixed-size rank permutation")
    parser.add_argument("--witness", type=Path, required=True)
    parser.add_argument("--validators", type=int, choices=(1, 4), required=True)
    for pin in ("currency", "domain", "configuration"):
        parser.add_argument("--" + pin, required=True, type=checked)
    parser.add_argument("--proof", type=Path, help="untrusted order proof")
    parser.add_argument("--out", type=Path, help="new directory for independently derived vk and claim")
    options = parser.parse_args()
    if not options.proof and not options.out:
        parser.error("supply --proof or --out")
    os.umask(0o077)
    print(json.dumps(run(options), indent=2))

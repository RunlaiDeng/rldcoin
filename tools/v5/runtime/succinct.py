"""Stage a distinct, research-only ML-DSA RISC Zero candidate outside the checkout.

No guest identifiers are inferred from source hashes. Real images and an
independent rebuild must agree before the staged node can be compiled.
"""
import argparse
import hashlib
from pathlib import Path
import shutil
import sys
import tomllib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import stage
import admission
from stage import ROOT, replace

CONTEXT = "RLD-V5-RESEARCH-SUCCINCT-MLDSA65-CBOR5"
SCHEME = "RLD-V5-MLDSA65-SUCCINCT-HEIGHT-POOL-PBFT-1"
EXTRA = ["crates/node/Cargo.toml", "crates/node/src/custody.rs",
         "crates/node/src/service.rs", "crates/cli/src/main.rs"]


def audit_lock(out):
    def graph(path):
        return {(p["name"], p["version"], p.get("source"), p.get("checksum"))
                for p in tomllib.loads(path.read_text())["package"]}
    original = graph(ROOT / "methods/guest/Cargo.lock")
    locked = graph(out / "Cargo.lock")
    guest = graph(out / "methods/guest/Cargo.lock")
    if not original <= guest or not guest <= original | locked:
        raise ValueError("unexpected guest dependency changes")
    for key in ("libcrux-ml-dsa", "libcrux-sha3", "libcrux-intrinsics", "libcrux-traits"):
        selected = {p for p in guest if p[0] == key}
        if len(selected) != 1 or selected != {p for p in locked if p[0] == key}:
            raise ValueError(f"guest/host lock mismatch for {key}")


def build_tree(out):
    stage.stage(out)
    # Discard only the newly generated replay binding. A missing pin blocks
    # the node build until the two independent real guest builds agree.
    (out / "spec/EXECUTABLE_PROFILE.json").unlink()
    shutil.copytree(ROOT / "spec/history", out / "spec/history")
    shutil.copyfile(ROOT / "crates/node/build.rs", out / "crates/node/build.rs")
    pin = out / "tools/pin-executable-profile.py"
    shutil.copyfile(ROOT / "tools/pin-executable-profile.py", pin)
    replace(pin, '        "Cargo.toml", "Cargo.lock",',
            ''.join(f'        "{name}",\n' for name in EXTRA) + '        "Cargo.toml", "Cargo.lock",')
    src = out / "crates/protocol/src"
    model = src / "model.rs"
    replace(model, '                && self.full_replay()\n',
            '                && self.proof.backend == "risc0-zkvm-3.2.0-succinct"\n')
    replace(model, 'self.network == "research" && matches!(self.bootstrap_validators.len(), 1 | 4)',
            'self.network == "research"')
    for file in (model, out / "crates/cli/src/main.rs", out / "crates/cli/src/builder.rs"):
        replace(file, stage.SCHEME, SCHEME)
    replace(src / "pq.rs", "RLD-V5-RESEARCH-REPLAY-MLDSA65-CBOR5", CONTEXT)
    replace(src / "pq.rs", "V5 research replay.", "V5 succinct research.")
    replace(src / "pq.rs", "use sha2::{Digest, Sha256};\n", "")
    stage.section(src / "pq.rs", "    let mut h = Sha256::new();", "\n}\n\npub fn public",
                  """    let mut input = Vec::with_capacity(32 + PUBLIC);
    input.extend_from_slice(b"RLD-RESEARCH-PQ-KEY-ID-V1");
    input.push(HEADER[1]);
    input.extend_from_slice(key);
    Id::digest(&input)""")
    replace(out / "crates/node/src/custody.rs", "RLD-V5-MLDSA65-CUSTODY-1",
            "RLD-V5-MLDSA65-SUCCINCT-CUSTODY-1", 3)
    replace(out / "tools/research-vm/genesis.py", "require(full_replay is True, 'V5 requires --full-replay')",
            "require(full_replay is False, 'V5 succinct requires a real prover')")
    # Use the native length + contiguous byte encoding for both programs.
    controller = out / "methods/guest/src/bin/controller.rs"
    replace(controller, "    let bytes: Vec<u8> = risc0_zkvm::guest::env::read();",
            """    let length: u32 = risc0_zkvm::guest::env::read();
    assert!((1..=1024 * 1024 * 1024).contains(&length));
    let mut bytes = vec![0u8; length as usize];
    risc0_zkvm::guest::env::read_slice(&mut bytes);""")
    prover = out / "crates/prover/src/main.rs"
    stage.section(prover, "    if image == profile().native_image {", "    drop(bytes);\n    drop(witness);",
                  "    write_native(&mut builder, &bytes)?;\n")
    admission.apply(out, replace)
    (out / "tools/v5").mkdir()
    for name in ("cost_gate.py", "meter.py", "worker.py", "paired_execution.py"):
        shutil.copyfile(ROOT / "tools/v5" / name, out / "tools/v5" / name)
    # No imported Ed25519 authority and no replay fallback in this profile.
    lock = HERE / "succinct-guest.lock"
    if hashlib.sha256(lock.read_bytes()).hexdigest() != "21114408a00de8987c946a1140e4fd6f386fcb37fa0fb2d8562d3cfdcf834b2a":
        raise ValueError("review changed guest lock")
    shutil.copyfile(lock, out / "methods/guest/Cargo.lock")
    audit_lock(out)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("--audit-lock", action="store_true")
    args = parser.parse_args()
    if args.audit_lock:
        audit_lock(args.out.resolve())
    else:
        build_tree(args.out.resolve())

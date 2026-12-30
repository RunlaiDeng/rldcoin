"""Build a private, replay-only Rust network using the existing RLD ledger."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import shutil
import sys

HERE = Path(__file__).resolve().parent
CHECKOUT = HERE.parents[2]
# Reproduce the archived experiments from their original, isolated input.
ROOT = CHECKOUT / "legacy/v4"
sys.path.insert(0, str(HERE))
import locks
import transport

BACKEND = "rld-v5-ml-dsa-65-replay-1"
SCHEME = "RLD-V5-MLDSA65-COMMITTED-HEIGHT-POOL-PBFT-1"
PROTOCOL = "RLD-PAYMENT-CTRL-5"
VERSION = "RLD-V5-RESEARCH-REPLAY-1"


def replace(path, old, new, count=1):
    text = path.read_text()
    if text.count(old) != count:
        raise ValueError(f"review changed source in {path.name}: {old[:60]}")
    path.write_text(text.replace(old, new))


def section(path, start, stop, replacement):
    text = path.read_text()
    if text.count(start) != 1 or text.count(stop) != 1:
        raise ValueError(f"unexpected source in {path}")
    lo = text.index(start)
    hi = text.index(stop, lo)
    path.write_text(text[:lo] + replacement + text[hi:])


def bind(out, original, long_run=False):
    backend = BACKEND
    # Each host recomputes the inventory with binding.rs during compilation.
    # The four legacy-shaped fields are namespaced replay IDs, not guest IDs.
    extra = ["crates/node/Cargo.toml", "crates/node/src/custody.rs",
             "crates/node/src/service.rs", "crates/cli/src/main.rs"]
    if long_run:
        import longrun
        extra.append("crates/node/src/runtime.rs")
        backend = longrun.BACKEND
    replace(out / "methods/binding.rs", '        root.join("Cargo.toml"),',
            '        root.join("Cargo.toml"),\n' +
            "\n".join(f'        root.join("{name}"),' for name in extra))
    replace(out / "crates/node/build.rs", '"RLD-EXECUTABLE-PROFILE-2"', f'"{VERSION}"')
    digest = sha256()
    files = []
    for name in sorted([f["path"] for f in original["source_files"]] +
                       ["crates/protocol/src/pq.rs", *extra]):
        data = (out / name).read_bytes()
        for part in (name.encode(), data):
            digest.update(len(part).to_bytes(8, "big"))
            digest.update(part)
        files.append({"path": name, "sha256": sha256(data).hexdigest()})
    profile = {"backend": backend}
    for field in ("native_image", "controller_image", "control_root", "verifier_parameters"):
        profile[field] = sha256(backend.encode() + b"/" + field.encode() + digest.digest()).hexdigest()
    result = dict(format=VERSION, source_digest=digest.hexdigest(), source_files=files,
                  proof_profile=profile, succinct=False, signature_scheme=SCHEME)
    (out / "spec/EXECUTABLE_PROFILE.json").write_text(json.dumps(result, indent=2) + "\n")
    return result["source_digest"]


def stage(out, *, long_run=False):
    out = out.resolve()
    if out.is_relative_to(CHECKOUT):
        raise ValueError("use a fresh build directory outside the checkout")
    original = json.loads((ROOT / "spec/EXECUTABLE_PROFILE.json").read_bytes())
    for file in original["source_files"]:
        if sha256((ROOT / file["path"]).read_bytes()).hexdigest() != file["sha256"]:
            raise ValueError(f"stale baseline: {file['path']}")
    out.mkdir(mode=0o700)
    for name in ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml"):
        shutil.copyfile(ROOT / name, out / name)
    for name in ("crates", "methods", "tools/research-vm", "tools/settlement"):
        shutil.copytree(ROOT / name, out / name,
                        ignore=shutil.ignore_patterns("target", "__pycache__", ".git"))
    (out / "spec").mkdir()
    locks.apply(out)
    transport.apply(out)
    src = out / "crates/protocol/src"
    custody = out / "crates/node/src/custody.rs"
    cli = out / "crates/cli/src/main.rs"
    vm = out / "tools/research-vm"
    shutil.copyfile(HERE / "pq.rs", src / "pq.rs")
    replace(src / "lib.rs", "pub mod crypto;", "pub mod crypto;\npub mod pq;")
    for file in (src / "lib.rs", vm / "network.py", vm / "payments.py"):
        replace(file, "RLD-PAYMENT-CTRL-2", PROTOCOL)
    replace(src / "lib.rs", "RLD-CBOR-2", "RLD-CBOR-5")
    for file in (src / "model.rs", cli, cli.with_name("builder.rs")):
        replace(file, "RLD-ED25519-HEIGHT-POOL-PBFT-SUMMARY-2", SCHEME)
    replace(src / "model.rs",
            '(self.proof.backend == "risc0-zkvm-3.2.0-succinct" || self.full_replay())',
            "self.full_replay()")
    replace(src / "model.rs", 'self.network == "research" || self.network == "monetary"',
            'self.network == "research" && matches!(self.bootstrap_validators.len(), 1 | 4)')
    section(src / "crypto.rs", "use ed25519_dalek::", "pub fn authorize_use(",
            "pub use crate::pq::{validate_public_key, verify_signature};\n")
    replace(custody, "use ed25519_dalek::{Signer, SigningKey};\n", "")
    replace(custody, "RLD-CUSTODY-1", "RLD-V5-MLDSA65-CUSTODY-1", 3)
    replace(custody, "RLD-NATIVE-ED25519-SEED", "RLD-NATIVE-MLDSA65-SEED")
    section(custody, "pub fn public(seed:", "fn native_key(", """pub fn public(seed: &[u8]) -> Result<Id> {
    Ok(rld_protocol::pq::public(seed.try_into()?))
}
fn sign(seed: &[u8], bytes: &[u8]) -> Result<Signature> {
    let mut rnd = Zeroizing::new([0u8; 32]);
    OsRng.try_fill_bytes(&mut *rnd).map_err(|_| anyhow::anyhow!("signing randomness"))?;
    rld_protocol::pq::sign(seed.try_into()?, bytes, *rnd)
}
""")
    # Authorize each distinct policy once per operation, never per input.
    # Compare the entire policy, including its threshold and ordered keys.
    state = src / "state.rs"
    replace(state, "        let mut result = Vec::new();\n        for id in ids {",
            """        let mut result = Vec::new();
        let bytes = op.signing_bytes();
        let mut checked = Vec::new();
        for id in ids {""")
    replace(state, "            crypto::authorize(&o.owner, &op.authorizations, &op.signing_bytes())?;",
            """            if !checked.contains(&o.owner) {
                crypto::authorize(&o.owner, &op.authorizations, &bytes)?;
                checked.push(o.owner.clone());
            }""")
    replace(state, "            result.push(o.components.clone());\n        }\n        Ok(result)",
            """            result.push(o.components.clone());
        }
        if matches!(&op.command, Command::LocalTransfer { .. }) {
            ensure!(
                checked.len() == op.authorizations.len()
                    && op.authorizations.windows(2).all(|w|
                        w[0].owner.id(self.currency) < w[1].owner.id(self.currency)),
                "exactly one ordered authorization per owner"
            );
        }
        Ok(result)""")
    # Each fresh wallet has its own vault, path, lock and password pipe.
    # Join all generators before doing the original global inventory check.
    setup = vm / "genesis.py"
    replace(setup, "        seen = set(pub.values())\n        for name in names:",
            """        from concurrent.futures import ThreadPoolExecutor
        seen = set(pub.values())
        def generate(name):""")
    replace(setup, "            inventory = load(self.work / (name + '.json'))",
            """        with ThreadPoolExecutor(max_workers=len(names)) as pool:
            list(pool.map(generate, names))
        for name in names:
            inventory = load(self.work / (name + '.json'))""")
    replay = src / "replay.rs"
    replace(replay, "            Command::Mint(_) => {}",
            '            Command::Mint(_) => ensure!(op.authorizations.is_empty(), "extra Mint authorization"),')
    for file in (replay, vm / "genesis.py"):
        replace(file, "rld-research-full-replay-1", BACKEND)
    replace(vm / "genesis.py", "require(type(full_replay) is bool, 'Expected a boolean full_replay marker')",
            "require(full_replay is True, 'V5 requires --full-replay')")
    # The original 1 MiB receipt cap stays fixed. Reserve room for genesis,
    # sixteen batches of up to 24 KiB, all four votes and paths per QC.
    replace(replay, "MAX_STEPS: u64 = 64", "MAX_STEPS: u64 = 16")
    replace(replay, "encode_bounded(batch, 8192)?", "encode_bounded(batch, 24 * 1024)?")
    tail = "    let mut state = State::genesis(c, &t.genesis)?;"
    code = replay.read_text()
    if code.count(tail) != 1 or not code.endswith("    Ok(())\n}\n"):
        raise ValueError("review prefix verifier")
    replay.write_text(code[:code.index(tail)] + "    verify_steps(c, t)\n}\n\n" +
                      (HERE / "prefix.rs").read_text())
    tests = cli.with_name("builder.rs")
    section(tests, "        // A compact, zero-value offline state fixture.",
            "        let owner = Owner {",
            "        let public = rld_protocol::pq::public(&[7; 32]);\n")
    replace(tests, "let currency = Id([31; 32]);", "let currency = fixture_currency().id();")
    replace(tests, "    fn draft_fixture()", '    include!("v5_tests.rs");\n    fn draft_fixture()')
    shutil.copyfile(HERE / "payment_tests.rs", cli.with_name("v5_tests.rs"))
    if long_run:
        import longrun
        longrun.apply(out)
    return bind(out, original, long_run)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("--long-run", action="store_true")
    args = parser.parse_args()
    print(stage(args.out, long_run=args.long_run))

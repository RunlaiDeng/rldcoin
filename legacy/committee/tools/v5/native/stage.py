"""Stage a local V5 segmented replay host without a guest, VM or external prover."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tomllib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from runtime import stage as replay
from runtime.stage import ROOT, replace, section


# Cargo 1.98 resolves these optional edges away with the prover removed.
# This is the exact graph from the locked Linux build, including all targets.
LOCK_SHA256 = "b22ddacef5393ce4382f2036ff77e15ae7cae84d13293208ffe58607cb6ab9fe"
REMOVED = {
    "rld-protocol": ("bincode", "risc0-zkvm", "ed25519-dalek"),
    "rld-node": ("ed25519-dalek",),
    "bytes": ("serde",),
    "digest": ("const-oid",),
    "indexmap 2.14.2": ("serde", "serde_core"),
    "lazy_static": ("spin",),
    "num-traits": ("libm",),
}


def packages(raw):
    records = tomllib.loads(raw)["package"]
    counts = Counter(p["name"] for p in records)
    graph = {p["name"] if counts[p["name"]] == 1 else p["name"] + " " + p["version"]: p
             for p in records}
    if len(graph) != len(records) or any(edge not in graph for pkg in records
                                         for edge in pkg.get("dependencies", [])):
        raise ValueError("ambiguous or incomplete lock graph")
    return graph


def prune(raw):
    """Keep the locked closure of the node and CLI, preserving Cargo's version order."""
    graph = packages(raw)
    header, *blocks = raw.rstrip().split("\n\n")
    blocks = dict(zip(graph, blocks, strict=True))
    for key, edges in REMOVED.items():
        for dep in edges:
            graph[key]["dependencies"].remove(dep)
            blocks[key] = blocks[key].replace(f' "{dep}",\n', "")
        if not graph[key]["dependencies"]:
            blocks[key] = blocks[key].removesuffix("\ndependencies = [\n]")
    keep, pending = set(), ["rld"]
    while pending:
        key = pending.pop()
        if key not in keep:
            keep.add(key)
            pending.extend(graph[key].get("dependencies", []))
    counts = Counter(graph[k]["name"] for k in keep)
    # Cargo disambiguates a dependency label only while multiple versions remain.
    result = [header]
    for key, block in blocks.items():
        if key in keep:
            for dep in graph[key].get("dependencies", []):
                name = graph[dep]["name"]
                if dep != name and counts[name] == 1:
                    block = block.replace(f' "{dep}",', f' "{name}",')
            result.append(block)
    return "\n\n".join(result) + "\n"


def audit_lock(original, candidate):
    def identity(p):
        return p["name"], p["version"], p.get("source"), p.get("checksum")

    reviewed = {identity(p) for p in packages(original).values()}
    graph = packages(candidate)
    for p in graph.values():
        if identity(p) not in reviewed or p["name"].startswith("risc0") or p["name"] in (
                "rld-prover", "rld-methods", "bincode", "ed25519", "ed25519-dalek", "curve25519-dalek"):
            raise ValueError(f"unexpected dependency {p['name']}")
    if {p["name"] for p in graph.values() if "source" not in p} != {"rld", "rld-protocol", "rld-node"}:
        raise ValueError("unexpected workspace")
    if "libcrux-ml-dsa" not in graph["rld-protocol"]["dependencies"]:
        raise ValueError("missing ML-DSA")


def _host(out):
    if out.resolve(strict=True).is_relative_to(ROOT):
        raise ValueError("expected a staging directory outside the checkout")
    src = out / "crates/protocol/src"
    proof = src / "proof.rs"
    section(proof, "use bincode::Options;", "pub struct Verifier", "\n")
    section(proof, "pub fn default_parameters()", "pub fn native_journal(", "")
    # Both replay handlers already run require_profile(), including currency
    # validation. No failure, profile or seal can select another verifier.
    section(proof, '        #[cfg(not(target_os = "zkvm"))]\n        if self.currency.full_replay() {\n'
                   '            return crate::replay::check_inventory', "    pub fn native(&self,",
            '''        crate::replay::check_inventory(self.currency, config, &p.receipt)
    }
    pub fn receipt(&self, _image: Id, _journal: &[u8], _seal: &Blob) -> Result<()> {
        anyhow::bail!("compact receipts are not supported by the replay-only host")
    }
''')
    section(proof, '        #[cfg(not(target_os = "zkvm"))]', "    pub fn witness(",
            '''        crate::replay::check_checkpoint(self.currency, p)
    }
''')
    section(proof, "pub fn encode_receipt(", "#[derive(", "")
    codec = src / "codec.rs"
    replace(codec, '#[cfg(not(target_os = "zkvm"))]\nuse sha2', "use sha2")
    section(codec, '        #[cfg(target_os = "zkvm")]', "    pub fn parse(",
            "        Self(Sha256::digest(bytes).into())\n    }\n")

    service = out / "crates/node/src/service.rs"
    proofs = service.parent / "service/proofs.rs"
    # Keep configuration defaults for existing local orchestration. Never
    # launch a prover, even for an explicitly supplied executable path.
    worker = proofs.read_text()
    defaults = worker[worker.index("pub(super) fn default_bytes()"):worker.index("/// This workspace owns")]
    replace(service, "mod proofs;", "mod proofs {\n" + defaults + "}")
    replace(service, "pub use proofs::check_prover_profile;", '''pub async fn check_prover_profile(_: &Path) -> Result<()> {
    anyhow::bail!("external proving disabled in the replay-only host")
}''')
    replace(service, "store::{private_create, read_bounded}", "store::read_bounded")
    replace(service, "    fs,\n", "")
    section(service, "    let proof_workspace = config", "    let currency = node.core.state.currency;",
            '    ensure!(config.proof_executable.is_none(), "replay requires no proof executable");\n')
    section(service, "        let proof_task =", "        tasks\n    })\n    .await", "")
    proofs.unlink()
    shutil.rmtree(proofs.with_suffix(""))
    # The complete repository also has a transport acknowledgement fixture.
    # Exercise the same acknowledgement logic with the actual V5 signatures.
    fixture = service.parent / "transport/receipt_tests.rs"
    if fixture.exists():
        replace(fixture, "use ed25519_dalek::{Signer, SigningKey};", "use rld_protocol::pq;")
        replace(fixture, "Id(SigningKey::from_bytes(&[2; 32]).verifying_key().to_bytes())",
                "pq::public(&[2; 32])")
        section(fixture, "    let key = SigningKey::from_bytes(", "    ack\n}",
                '    ack.signature = pq::sign(&[2; 32], &ack_bytes(&ack), [9; 32]).unwrap();\n')
    with (out / "crates/cli/src/v5_tests.rs").open("a") as suite:
        suite.write("\n" + (HERE / "tests.rs").read_text())


def stage(out, *, resolve=False, settlement=False):
    out = out.resolve()
    replay.stage(out, long_run=True)
    profile = out / "spec/EXECUTABLE_PROFILE.json"
    profile.unlink()
    _host(out)
    manifest = out / "Cargo.toml"
    replace(manifest, ', "crates/prover", "methods"', "")
    replace(manifest, 'exclude = ["methods/guest"]\n', "")
    section(manifest, "ed25519-dalek = ", "argon2 = ", "")
    for crate in ("protocol", "node"):
        replace(out / "crates" / crate / "Cargo.toml", "ed25519-dalek.workspace = true\n", "")
    section(manifest, 'risc0-zkvm = ', "[profile.release]", "\n")
    replace(out / "crates/protocol/Cargo.toml", "risc0-zkvm.workspace = true\nbincode.workspace = true\n", "")
    shutil.rmtree(out / "crates/prover")
    shutil.rmtree(out / "methods")
    (out / "methods").mkdir()
    binding = out / "methods/binding.rs"
    shutil.copyfile(ROOT / "methods/binding.rs", binding)
    section(binding, '        root.join("methods/Cargo.toml"),', "    ];",
            '        root.join("methods/binding.rs"),\n')
    replace(binding, ', "methods/src", "methods/guest/src"', "")
    shutil.copyfile(ROOT / "crates/node/build.rs", out / "crates/node/build.rs")

    lock = out / "Cargo.lock"
    reviewed = lock.read_text()
    candidate = prune(reviewed)
    audit_lock(reviewed, candidate)
    lock.write_text(candidate)
    if sha256(lock.read_bytes()).hexdigest() != LOCK_SHA256:
        raise ValueError("review changed replay lock before building")
    if resolve:
        subprocess.run(["cargo", "metadata", "--locked", "--format-version", "1"], cwd=out,
                       stdout=subprocess.DEVNULL, check=True)
        if lock.read_bytes() != candidate.encode():
            raise ValueError("unexpected dependency change during locked resolution")
    original = json.loads((ROOT / "spec/EXECUTABLE_PROFILE.json").read_bytes())
    original["source_files"] = [f for f in original["source_files"]
                                if not f["path"].startswith("methods/") or f["path"] == "methods/binding.rs"]
    if settlement:
        from settle import install
        install.apply(out, original)
    return replay.bind(out, original, long_run=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("--resolve", action="store_true", help="check the exact graph with cargo metadata --locked")
    parser.add_argument("--settlement", action="store_true", help="add the offline checkpoint verifier")
    args = parser.parse_args()
    print(stage(args.out, resolve=args.resolve, settlement=args.settlement))

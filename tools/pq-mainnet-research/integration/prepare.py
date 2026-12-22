#!/usr/bin/env python3
"""Prepare a disposable copy; never edit a repository checkout or its locks."""
import argparse
import hashlib
import pathlib
import shutil
import tomllib

here = pathlib.Path(__file__).resolve().parent
parser = argparse.ArgumentParser()
parser.add_argument("--destination", required=True, type=pathlib.Path)
parser.add_argument("--lock-profile", choices=("host", "guest"), default="host")
parser.add_argument("--accelerate-sha256", action="store_true", help="use official full SHA-256 guest acceleration in the research copy")
parser.add_argument("--dedup-owner-verification", action="store_true", help="cache complete successful owner checks only within one isolated local operation")
args = parser.parse_args()
repo, dst = here.parents[2], args.destination.resolve()
if dst.exists() or dst.is_relative_to(repo):
    parser.error("use a new disposable destination outside the repository")
checks = {
    "Cargo.toml": "1bebe75fb10e58e9f5e58bdee82e29b7e507e5ec394825b368a6580af4ef196b",
    "Cargo.lock": "ca0537810764cf03c067b103402ca94f42262c9e95d13b95a8bcff38e9b162ee",
    "methods/guest/Cargo.lock": "9c4942dd1f2398e495a85b7246f21784172e2d78043613047627bf9ca1d982c8",
    "crates/protocol/Cargo.toml": "d5c0d4c8c685d885f2c92ecbd01ec95f32a633b0e2b5e071fabff33bd6716875",
    "crates/protocol/src/codec.rs": "27a4bb4418e243e1c60b8e02800b776bb0c964eaa7170e2c806012e9631bce95",
    "crates/protocol/src/state.rs": "08604c0f05c238fc371899f3a65076cd44c4d4e172b72240a1d16d2af5929c17",
    "crates/protocol/src/lib.rs": "1847e4440d414016fd4d2e89d815a938665701e0d037102a3aacf8dee08feb4c",
}
for path, expected in checks.items():
    if hashlib.sha256((repo / path).read_bytes()).hexdigest() != expected:
        raise SystemExit(f"baseline changed; cannot apply reviewed overlay: {path}")
source = repo / "crates/protocol"
dst.mkdir(parents=True)
shutil.copytree(source, dst / "crates/protocol")
shutil.copyfile(repo / "rust-toolchain.toml", dst / "rust-toolchain.toml")
root_manifest = (repo / "Cargo.toml").read_text()
old = 'members = ["crates/protocol", "crates/node", "crates/cli", "crates/prover", "methods"]\ndefault-members = ["crates/protocol", "crates/node", "crates/cli"]\nexclude = ["methods/guest"]'
new = 'members = ["crates/protocol"]'
def replace_once(text, old, new):
    if text.count(old) != 1:
        raise SystemExit("baseline changed; re-review the overlay (record/re-check file bytes)")
    return text.replace(old, new)
(dst / "Cargo.toml").write_text(replace_once(root_manifest, old, new))
protocol = dst / "crates/protocol"
manifest = protocol / "Cargo.toml"
text = manifest.read_text()
assert tomllib.loads(text)["package"]["name"] == "rld-protocol"
text = replace_once(text, "[dependencies]\n",
"""[features]
fixture-guest = []

[dependencies]
libcrux-ml-dsa = { version = "=0.0.13", default-features = false, features = ["mldsa65"] }
""")
text += """
[[bin]]
name = "pq-local-fixture-guest"
path = "src/pq_guest.rs"
required-features = ["fixture-guest"]
"""
manifest.write_text(text)
for overlay, target in [("pq_transfer.rs", "src/pq_transfer.rs"), ("pq_guest.rs", "src/pq_guest.rs"),
                        ("transfer_test.rs", "src/pq_transfer/tests.rs")]:
    path = protocol / target
    path.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(here / overlay, path)
lib = protocol / "src/lib.rs"
lib.write_text(lib.read_text() + "\n#[doc(hidden)]\npub mod pq_transfer;\n")
state = protocol / "src/state.rs"
s = replace_once(state.read_text(), "        let old = self.root()?;\n        let cfg = self.configuration.id();",
                 "        crate::pq_transfer::preflight(self, currency, predecessor, batch)?;\n        let old = self.root()?;\n        let cfg = self.configuration.id();")
s = replace_once(s, "next.apply(currency, op, old)?;", "next.apply(currency, op, old, predecessor)?;")
s = replace_once(s, "op: &Operation, committed_prestate: Id) -> Result<()>",
                 "op: &Operation, committed_prestate: Id, research_predecessor: Id) -> Result<()>")
s = replace_once(s, 'profile: "RLD-NATIVE-RELATION-1".into(),',
                 'profile: crate::pq_transfer::FIXTURE_RELATION.into(),')
s = replace_once(s, "    fn input_parts(&self, ids: &[Id], op: &Operation) -> Result<Vec<Vec<Component>>> {\n",
"""    fn input_parts(&self, ids: &[Id], op: &Operation) -> Result<Vec<Vec<Component>>> {
        self.input_parts_with(ids, |owner| crypto::authorize(owner, &op.authorizations, &op.signing_bytes()))
    }
    fn input_parts_with(&self, ids: &[Id], authorize: impl Fn(&Owner) -> Result<()>) -> Result<Vec<Vec<Component>>> {
""")
s = replace_once(s, "            crypto::authorize(&o.owner, &op.authorizations, &op.signing_bytes())?;",
                 "            authorize(&o.owner)?;")
s = replace_once(s,
"""                let values = self.input_parts(inputs, op)?;
                ensure!(
                    !outputs.is_empty() && outputs.len() + fees.len() <= 64,""",
"""                let values = self.input_parts_with(inputs, |owner|
                    crate::pq_transfer::authorize(owner, op, self, committed_prestate, research_predecessor))?;
                ensure!(
                    !outputs.is_empty() && outputs.len() + fees.len() <= 64,""")
if args.dedup_owner_verification:
    s = replace_once(s, "authorize: impl Fn(&Owner) -> Result<()>", "mut authorize: impl FnMut(&Owner) -> Result<()>")
    s = replace_once(s, """                let values = self.input_parts_with(inputs, |owner|
                    crate::pq_transfer::authorize(owner, op, self, committed_prestate, research_predecessor))?;""",
"""                // Cache only successful complete checks in this one operation.
                // The closure's signed operation, domain, pre-state, predecessor
                // and sequence cannot change during input validation. Cache keys
                // use full Owner equality, not a caller's key or signature IDs.
                let mut fully_checked_owners: Vec<Owner> = Vec::new();
                let values = self.input_parts_with(inputs, |owner| {
                    if !fully_checked_owners.contains(owner) {
                        crate::pq_transfer::authorize(
                            owner, op, self, committed_prestate, research_predecessor,
                        )?;
                        fully_checked_owners.push(owner.clone());
                    }
                    Ok(())
                })?;""")
state.write_text(s)
if args.accelerate_sha256:
    codec = protocol / "src/codec.rs"
    code = replace_once(codec.read_text(), "use sha2::{Digest, Sha256};",
                        '#[cfg(not(target_os = "zkvm"))]\nuse sha2::{Digest, Sha256};')
    code = replace_once(code, "        Self(Sha256::digest(bytes).into())", """        #[cfg(not(target_os = "zkvm"))]
        {
            Self(Sha256::digest(bytes).into())
        }
        #[cfg(target_os = "zkvm")]
        {
            // RISC Zero's full FIPS 180-4 SHA-256 API, not its compression or
            // raw-word APIs. No changes to framing, tags or digest bytes.
            use risc0_zkvm::sha::{Impl, Sha256};
            let mut digest = [0; 32];
            digest.copy_from_slice(Impl::hash_bytes(bytes).as_bytes());
            Self(digest)
        }""")
    codec.write_text(code)
lockfile = here / ("Cargo.guest-research.lock" if args.lock_profile == "guest" else "Cargo.research.lock")
if not lockfile.is_file() and args.lock_profile == "guest":
    # Seed only the disposable copy. The honest next step is to derive and
    # review a separate guest research lock, not write the production lock.
    lockfile = repo / "methods/guest/Cargo.lock"
    print("Seeded from frozen guest dependencies; derive/review the experimental lock before locked compilation.")
if not lockfile.is_file():
    raise SystemExit(f"expected reviewed experimental lock: {lockfile.name}")
shutil.copyfile(lockfile, dst / "Cargo.lock")


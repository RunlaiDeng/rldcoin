"""Stage a fresh read-only D2 import experiment on top of bounded controller replay."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from controller_replay import stage as controller
from runtime.stage import replace

BASE_DIGEST = "ce621172b7219be46c18900be88b28e70da1c8d738e236dc080402535f28aa13"
BACKEND = "rld-v5-ml-dsa-65-import-replay-1"


def stage(out):
    out = out.resolve()
    if controller.stage(out) != BASE_DIGEST:
        raise ValueError("review changed controller replay before extending it")
    profile = out / "spec/EXECUTABLE_PROFILE.json"
    data = json.loads(profile.read_bytes())
    profile.unlink()
    src = out / "crates/protocol/src"
    replay, proof, state = (src / name for name in ("replay.rs", "proof.rs", "state.rs"))
    replace(replay, controller.BACKEND, BACKEND)
    replace(replay, "if p.header.domain == c.bootstrap { 5 } else { 1 }",
            "if p.header.domain == c.bootstrap { 5 } else { 2 }")
    replace(replay, '        _ => anyhow::bail!("unsupported controller topology, height or command"),',
            '''        (false, 1, Command::Import(r)) => {
            no_extra()?;
            check_reservation(c, home, parent, r)?;
        }
        _ => anyhow::bail!("unsupported controller topology, height or command"),''')
    replace(replay, "// be imported as a compact release or used for destination credit.",
            "// be used for destination credit without a verified S5 export and D1 reservation.")
    with replay.open("a") as f:
        f.write("\n" + (HERE / "import.rs").read_text())
    # Preserve every pre-existing check. A compact receipt is still required
    # for the legacy release API. Only the D2 route uses a full replay receipt.
    receipt = """        self.receipt(
            self.currency.proof.controller_image,
            &terminal_journal(&r.terminal),
            &r.receipt,
        )?;"""
    replace(proof, receipt, "")
    replace(proof, "    pub fn release(&self, r: &Release) -> Result<()> {", """    pub fn release(&self, r: &Release) -> Result<()> {
        self.release_checks(r)?;
""" + receipt + """
        Ok(())
    }
    pub(crate) fn import_release(&self, r: &Release) -> Result<()> {
        self.release_checks(r)?;
        crate::replay::verify_import(self.currency, r)
    }
    fn release_checks(&self, r: &Release) -> Result<()> {""")
    replace(state, """        v.release(r)?;
        let c = &r.creation.controller;""", """        if reject {
            v.release(r)?;
        } else {
            v.import_release(r)?;
        }
        self.apply_destination(op, r, reject, index)
    }
    fn apply_destination(&mut self, op: &Operation, r: &Release, reject: bool, index: &mut u32) -> Result<()> {
        let c = &r.creation.controller;""")
    replace(state, "fn controller_replay_signed_domains_and_private_transition_effects() -> Result<()> {",
            "fn controller_replay_import_replay_exact_credit_and_refusals() -> Result<()> {")
    anchor = "    let mut stale = c.clone();"
    replace(state, anchor, (HERE / "tests.rs").read_text() + "\n" + anchor)
    with (src.parent / "examples/verify_import_history.rs").open("xb") as f:
        f.write((HERE / "verify.rs").read_bytes())

    digest = sha256()
    for row in data["source_files"]:
        path = row["path"]
        raw = (out / path).read_bytes()
        row["sha256"] = sha256(raw).hexdigest()
        for part in (path.encode(), raw):
            digest.update(len(part).to_bytes(8, "big"))
            digest.update(part)
    data["source_digest"] = digest.hexdigest()
    data["proof_profile"] = {"backend": BACKEND, **{
        key: sha256(BACKEND.encode() + b"/" + key.encode() + digest.digest()).hexdigest()
        for key in ("native_image", "controller_image", "control_root", "verifier_parameters")
    }}
    profile.write_text(json.dumps(data, indent=2) + "\n")
    return data["source_digest"]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    print(stage(parser.parse_args().out))

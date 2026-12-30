"""Build a fresh read-only controller replay experiment without touching the checkout."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from native import stage as native
from runtime.stage import replace, section

BASE = "rld-v5-ml-dsa-65-segmented-replay-1"
BACKEND = "rld-v5-ml-dsa-65-controller-replay-1"


def split_state(state):
    # Keep all cross-domain history checks mandatory in the sole public path.
    # Private effects are tested independently using synthetic State values.
    replace(state, "crate::replay::check_batch(self.sequence, batch)?;",
            "crate::replay::check_batch(currency, self.domain, self.sequence, predecessor, batch)?;")
    replace(state, """            Command::ObserveExport(release) => {
                verifier.release(release)?;""", """            Command::ObserveExport(release) => {
                crate::replay::verify_export(currency, release)?;""")
    text = state.read_text()
    a = "            Command::CreateFamily(f) => {"
    b = "            Command::Handoff(h) => {"
    if text.count(a) != 1 or text.count(b) != 1:
        raise ValueError("review CreateFamily")
    body = text[text.index(a) + len(a):text.index(b)].rstrip()
    body = body.removesuffix("            }").rstrip()
    for path in ("f.source_funding.source", "f.funding.source"):
        guard = f"                verifier.native(&{path})?;"
        if body.count(guard) != 1:
            raise ValueError("review family source guards")
        body = body.replace(guard, "")
    section(state, a, b, """            Command::CreateFamily(f) => {
                verifier.native(&f.source_funding.source)?;
                verifier.native(&f.funding.source)?;
                self.apply_family(currency, op, f)?;
            }
""")
    replace(state, "    fn prepare(\n", """    fn apply_family(&mut self, currency: &Currency, op: &Operation, f: &FamilyFunding) -> Result<()> {
        let verifier = Verifier { currency };
""" + body + """
        Ok(())
    }
    fn prepare(
""")
    replace(state, """        let v = Verifier { currency };
        let Preparation {""", """        Verifier { currency }.coupon(preparation.evidence)?;
        self.apply_preparation(currency, op, preparation, index)
    }
    fn apply_preparation(
        &mut self, currency: &Currency, op: &Operation,
        preparation: Preparation<'_>, index: &mut u32,
    ) -> Result<()> {
        let Preparation {""")
    replace(state, "        v.coupon(e)?;\n        let coupon = &e.coupon;",
            "        let coupon = &e.coupon;")
    with state.open("a") as f:
        f.write('\n#[cfg(test)]\nmod controller_replay_tests {\n')
        f.write((HERE / "tests.rs").read_text())
        f.write("\n}\n")


def stage(out):
    out = out.resolve()
    native.stage(out)
    profile = out / "spec/EXECUTABLE_PROFILE.json"
    data = json.loads(profile.read_bytes())
    profile.unlink()
    src = out / "crates/protocol/src"
    replay = src / "replay.rs"
    replace(replay, BASE, BACKEND)
    replace(replay, '    c.validate()?;\n    ensure!(', '''    c.validate()?;
    let binding: serde_json::Value = serde_json::from_str(
        include_str!("../../../spec/EXECUTABLE_PROFILE.json"))?;
    let local: ProofProfile = serde_json::from_value(binding["proof_profile"].clone())?;
    ensure!(c.proof == local && c.bootstrap != Id::ZERO, "wrong local controller profile");
    ensure!(''')
    replace(replay, 'w.configuration.domain == w.currency.bootstrap && w.configuration.epoch == 0,\n        "bootstrap inventory only"',
            'w.configuration.domain != Id::ZERO && w.configuration.epoch == 0,\n        "genesis inventory only"')
    replace(replay, '''    let path = std::env::var_os("RLD_PUBLIC_INVENTORY").context("public inventory required")?;''',
            '''    let name = if cfg.domain == c.bootstrap {
        "RLD_PUBLIC_INVENTORY"
    } else {
        "RLD_DESTINATION_INVENTORY"
    };
    let path = std::env::var_os(name).context("public inventory required")?;''')
    section(replay, "// Exclude cross-domain proofs", "// The currency's version", (HERE / "route.rs").read_text() + "\n")
    section(replay, "struct VerifiedPrefix {", "fn apply_steps(", "")
    section(replay, "// Walk backwards with one segment", "#[cfg(test)]\nmod longrun_tests", "")
    replace(replay, '''        let empty = Batch { operations: vec![] };
        assert!(check_batch(65536, &empty).is_err());
''', '')
    replace(src / "pq.rs", "const SIZE: usize =", "pub(crate) const SIZE: usize =")
    replace(src / "proof.rs", "bytes: Blob(vec![0; 64]),", "bytes: Blob(vec![0; crate::pq::SIZE]),")
    split_state(src / "state.rs")
    examples = src.parent / "examples"
    examples.mkdir(exist_ok=True)
    with (examples / "verify_controller_history.rs").open("xb") as target:
        target.write((HERE / "verify.rs").read_bytes())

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

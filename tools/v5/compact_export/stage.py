"""New research-only receipt encoding. Never select it from an untrusted packet."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent))
import importlib.util
spec = importlib.util.spec_from_file_location("committee_stage", HERE.parent / "committee/stage.py")
committee = importlib.util.module_from_spec(spec)
spec.loader.exec_module(committee)
from runtime.stage import replace
# Use a private copy of the checker. The original node build includes the
# exact profile_check.py source in its own reproducible tree fingerprint.
validator = importlib.util.spec_from_file_location("compact_profiles", HERE.parent / "profile_check.py")
profiles = importlib.util.module_from_spec(validator)
validator.loader.exec_module(profiles)
check = profiles.check

BACKEND = "rld-v5-ml-dsa-65-single-copy-1"
profiles.REVIEWED["single-copy"] = (
    "251f409af4e509fb4fd5f9deb95cb96d072146bb1bb535a82ff3385771b7bf15", BACKEND)


def assemble(root):
    committee.prepare(root)
    check(root,"import")
    spec = root / "spec/EXECUTABLE_PROFILE.json"
    metadata = json.loads(spec.read_bytes())
    protocol = root / "crates/protocol"
    replay = protocol / "src/replay.rs"
    replace(replay, 'rld-v5-ml-dsa-65-import-replay-1', BACKEND)
    replace(replay, '// ObserveExport uses a canonical, uncompressed controller witness.',
            '// ObserveExport reconstructs the complete canonical controller witness before execution.')
    replace(replay, 'let w: proof::ControllerWitness = decode(&r.receipt.0, limit)?;',
            'let w = rehydrate(c, r, limit)?;')
    replace(replay, 'observed.receipt = Blob(encode_bounded(&proof::ControllerWitness {',
            'observed.receipt = witness_reference(&proof::ControllerWitness {')
    replace(replay, '    }, limit)?);\n    let batch = Batch', '    }, limit)?;\n    let batch = Batch')
    with replay.open("a") as f:
        f.write("\n" + (HERE / "witness.rs").read_text())
    trial = protocol / "examples/joint/trial.rs"
    replace(trial, """    let receipt = Blob(rld_protocol::codec::encode_bounded(
        &witness, s.currency.limits.receipt_bytes as usize,
    )?);""", """    let receipt = replay::witness_reference(
        &witness, s.currency.limits.receipt_bytes as usize,
    )?;""")
    replace(trial, 'let s5 = s4 + 2*(s4+s) + 2*s;', 'let s5 = s4 + (s4+s) + 2*s;')
    # Exercise the reference's decision and the same complete controller
    # witness before any signatures on the new S5 can be produced.
    replace(trial, '    s.submit(Command::ObserveExport(observed), 72, None, vec![])?;', '''    let mut bad = observed.clone();
    bad.receipt.0[0] ^= 1;
    let mut invalid = s.clone_for_diagnostic();
    ensure!(invalid.submit(Command::ObserveExport(bad), 72, None, vec![]).is_err(),
            "accepted a changed witness reference");
    s.submit(Command::ObserveExport(observed), 72, None, vec![])?;''')
    replace(trial, "impl<'a> History<'a> {", """impl<'a> History<'a> {
    fn clone_for_diagnostic(&self) -> Self {
        Self { currency:self.currency, domain:self.domain, state:self.state.clone(), steps:self.steps.clone() }
    }
""")
    # Bind all original source files and the new profile name.
    h = sha256()
    for entry in metadata["source_files"]:
        path = entry["path"]
        data = (root / path).read_bytes()
        entry["sha256"] = sha256(data).hexdigest()
        for v in (path.encode(), data):
            h.update(len(v).to_bytes(8, "big"))
            h.update(v)
    metadata["source_digest"] = h.hexdigest()
    metadata["proof_profile"] = {"backend":BACKEND, **{
        k:sha256(BACKEND.encode()+b"/"+k.encode()+h.digest()).hexdigest()
        for k in ("native_image","controller_image","control_root","verifier_parameters")}}
    spec.write_text(json.dumps(metadata,indent=2)+"\n")
    variants = {mode:committee.optimized.install(root, mode) for mode in ("verify_pair","settlement_trial")}
    return dict(reference=check(root,"single-copy"), separate_example_sources=variants)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    print(json.dumps(assemble(parser.parse_args().root.resolve()),indent=2))

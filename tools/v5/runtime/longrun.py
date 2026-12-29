"""Enable a distinct segmented V5 replay currency in a fresh staging tree."""
from pathlib import Path


HERE = Path(__file__).resolve().parent
BASE = "rld-v5-ml-dsa-65-replay-1"
BACKEND = "rld-v5-ml-dsa-65-segmented-replay-1"


def _once(data, old, new):
    if data.count(old) != 1:
        raise ValueError(f"review segmented replay integration at {old[:48]!r}")
    return data.replace(old, new)


def apply(out: Path):
    """Call only after staging the V5 replay host and before binding its sources."""
    out = out.resolve(strict=True)
    if out.is_relative_to(HERE.parents[2]):
        raise ValueError("segmented replay requires a separate staging tree")
    src = out / "crates"
    verifier = src / "protocol/src/replay.rs"
    node = src / "node/src/runtime.rs"
    setup = out / "tools/research-vm/genesis.py"
    tests = src / "cli/src/v5_tests.rs"
    for file in (verifier, node, setup, tests):
        if file.resolve(strict=True) != file or file.stat().st_nlink != 1:
            raise ValueError("expected independent staged files")
    replay = _once(verifier.read_text(), BASE, BACKEND)
    replay = _once(replay, "const MAX_STEPS: u64 = 16;",
                   "const SEGMENT: u64 = 16;\nconst MAX_STEPS: u64 = crate::KEY_COUNT as u64;")
    replay = _once(replay, "steps:Vec<NativeStep> => 2});",
                   "steps:Vec<NativeStep> => 2,prior:Option<Id> => 3});")
    start = "pub fn transcript(g:"
    if replay.count(start) != 1 or replay.count("struct VerifiedPrefix {") != 1:
        raise ValueError("expected the V5 prefix verifier")
    replay = replay[:replay.index(start)] + (HERE / "longrun.rs").read_text()

    runtime = _once(node.read_text(), """                    let mut steps = Vec::new();
                    for block in self.history.range(0, h.sequence) {""",
                    """                    let start = rld_protocol::replay::segment_start(h.sequence)?;
                    let prior = if start == 0 {
                        None
                    } else {
                        let boundary = self.proofs.get(start)?.context("missing prior segment")?;
                        Some(Id::digest(&boundary.receipt.0))
                    };
                    let mut steps = Vec::new();
                    for block in self.history.range(start, h.sequence) {""")
    runtime = _once(runtime, "replay::transcript(&self.initial.genesis, steps)?",
                    "replay::transcript(&self.initial.genesis, steps, prior)?")
    runtime = _once(runtime, "                    self.proofs.insert_verified(&proof)?;",
                    """                    rld_protocol::replay::retain_segment(&proof)?;
                    self.proofs.insert_verified(&proof)?;""")
    vm = _once(setup.read_text(), BASE, BACKEND)
    suite = tests.read_text() + "\n" + (HERE / "longrun_tests.rs").read_text()
    verifier.write_text(replay)
    node.write_text(runtime)
    setup.write_text(vm)
    tests.write_text(suite)

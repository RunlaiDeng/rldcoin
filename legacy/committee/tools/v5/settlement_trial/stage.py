"""Assemble a public research fixture generator alongside the independent verifier."""
import argparse
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from receipt import stage as pair
from profile_check import check


def stage(out, sample_only=False):
    pair.stage(out)
    examples = out / "crates/protocol/examples"
    code = (examples / "verify_pair.rs").read_text()
    code = code[:code.index("fn main() -> Result<()>")]
    code = code.replace("#[derive(serde::Deserialize)]", "#[derive(serde::Serialize, serde::Deserialize)]")
    body = (HERE / "mint.rs").read_text()
    if not sample_only:
        body += '\n' + (HERE / 'settle.rs').read_text() + '\n' + (HERE / 'legs.rs').read_text() + '\n' + (HERE / 'run.rs').read_text()
    else:
        body += '\npub(super) fn run() -> Result<()> { sample() }\n'
    (examples / "joint/trial.rs").write_text(body)
    (examples / "settlement_trial.rs").write_text(code + '''
#[path = "joint/trial.rs"]
mod trial;

fn main() -> Result<()> {
    trial::run()
}
''')
    return check(out, "import")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("out", type=Path)
    ap.add_argument("--sample-only", action="store_true")
    a = ap.parse_args()
    stage(a.out.resolve(), a.sample_only)

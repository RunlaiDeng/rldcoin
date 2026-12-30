"""Create a dedicated bridge compiler stage, leaving source profiles unchanged."""
import argparse
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "transitions"))
import install as staging


def install(out):
    staging.install_circuits(out)
    for name, dest in [
        ("bridge.rs", "src/bridge.rs"),
        ("journal.rs", "src/bridge/journal.rs"),
        ("rld-bridge.rs", "src/bin/rld-bridge.rs"),
        ("rld-bridge-check.rs", "check/src/bin/rld-bridge-check.rs"),
    ]:
        staging.copy(HERE / name, out / dest)
    with (out / "src/lib.rs").open("a") as f:
        f.write("\npub mod bridge;\n")
    path = out / "src/flow.rs"
    src = path.read_text()
    if src.count("const ENDPOINT: usize =") != 1 or src.count("fn boundary<T: Copy>") != 1:
        raise ValueError("review flow endpoint layout")
    src = src.replace("const ENDPOINT: usize =", "pub(crate) const ENDPOINT: usize =")
    src += """
impl Trace {
    pub(crate) fn final_opening(&self) -> Vec<F> {
        let last = self.0.last().unwrap();
        boundary(last, true, fe(ENDPOINT), last[SEQ])
    }
}
"""
    path.write_text(src)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("out", type=Path)
    install(p.parse_args().out.resolve())

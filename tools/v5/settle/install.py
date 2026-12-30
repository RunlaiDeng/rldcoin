"""Install the optional controller auditor before binding the isolated native tree."""
from pathlib import Path
import shutil

from runtime.stage import ROOT, replace

HERE = Path(__file__).resolve().parent


def apply(out, original):
    out = out.resolve(strict=True)
    if out.is_relative_to(ROOT):
        raise ValueError("controller audit requires an isolated native tree")
    src = out / "crates/protocol/src"
    for path in (src / "proof.rs", src / "pq.rs", src / "lib.rs"):
        if path.resolve(strict=True) != path or path.stat().st_nlink != 1:
            raise ValueError("expected fresh, independent staged files")
    replace(src / "pq.rs", "const SIZE: usize =", "pub(crate) const SIZE: usize =")
    proof = src / "proof.rs"
    replace(proof, "bytes: Blob(vec![0; 64]),", "bytes: Blob(vec![0; crate::pq::SIZE]),")
    # Keep the source-history verifier mandatory for the regular path. Only the
    # offline audit against an already trusted checkpoint shares the inner checks.
    replace(proof, """        self.native(&p.source)?;
        let c = &p.controller;""", """        self.native(&p.source)?;
        self.creation_membership(p)
    }
    pub(crate) fn creation_membership(&self, p: &Creation) -> Result<()> {
        let c = &p.controller;""")
    replace(proof, """    v.creation(&w.creation)?;
    let c = &w.creation.controller;""", """    v.creation(&w.creation)?;
    controller_outcome(w)
}
pub(crate) fn controller_outcome(w: &ControllerWitness) -> Result<Terminal> {
    let c = &w.creation.controller;""")
    replace(src / "lib.rs", "pub mod proof;", "pub mod proof;\npub mod settle;")
    examples = src.parent / "examples"
    examples.mkdir(exist_ok=True)
    for name, dst in (("settle.rs", src), ("controller_audit.rs", examples)):
        target = dst / name
        if target.exists() or target.is_symlink() or dst.resolve(strict=True) != dst:
            raise ValueError("unexpected controller module or example")
        shutil.copyfile(HERE / name, target)
    original["source_files"].append({"path": "crates/protocol/src/settle.rs"})

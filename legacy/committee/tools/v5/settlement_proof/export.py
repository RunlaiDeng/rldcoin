"""Stage a read-only signature-path export beside the reference verifier."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "settlement_trial"))
import stage

if __name__ == "__main__":
    root = Path(sys.argv[1]).resolve()
    stage.stage(root, sample_only=True)
    directory = root / "crates/protocol/examples"
    path = directory / "settlement_trial.rs"
    code = path.read_text().split("fn main() -> Result<()>")[0]
    module = """
use anyhow::{Context, Result, ensure};
use rld_protocol::{
    codec::{Amount, Blob, Id, encode, tagged},
    crypto, model::*, pq, work, proof::{self, NativeInput}, replay, state::initial_anchor,
};
use std::{env, fs::{self, File}, io::Write};
include!("domains.rs");
"""
    # Different module so the original fixture remains buildable.
    (directory / "joint/public_paths.rs").write_text(module + """
pub(super) fn fixture_paths(buf: &mut Vec<u8>) -> Result<()> {
    let c = currency()?;
    for (base, name, count) in [(1, "RLD_PUBLIC_INVENTORY", 5), (21, "RLD_DESTINATION_INVENTORY", 2)] {
        let d = Domain::new(&c, base, name)?;
        let cfg = &d.genesis.configuration;
        for i in 0..count { super::append(buf, cfg, false, i, &d.leaf(false, i))?; }
        if count == 5 { super::append(buf, cfg, true, 0, &d.leaf(true, 0))?; }
    }
    Ok(())
}
""")
    with (directory / "settlement_signers.rs").open("x") as dst:
        dst.write(code.replace("joint/trial.rs", "joint/public_paths.rs"))
        dst.write((HERE / "signers.rs").read_text())

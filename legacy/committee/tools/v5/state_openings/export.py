"""Add read-only economic state openings at each signed checkpoint."""
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent


def install(root):
    subprocess.run([sys.executable, "-I", "-B", HERE.parent / "ledger_trace/export.py", root], check=True)
    demo = root / "crates/protocol/examples"
    code = (demo / "ledger_export.rs").read_text()
    for a, b in (
        ("let mut rows = vec![];", "let mut rows = vec![];\n    let mut states = vec![];"),
        ("add_domain(&mut rows,", "add_domain(&mut states, &mut rows,"),
        ("fn add_domain(out:", "fn add_domain(states:&mut Vec<serde_json::Value>, out:"),
        ("next.invariants()?;\n        let op", "next.invariants()?;\n        states.push(accounts(&next)?);\n        let op"),
        ("    File::create_new(out)?.write_all(&buf)?;",
         """    ensure!(states.len() == 7 && buf.len() == 8972, "missing authenticated states");
    let mut file = File::create_new(out)?;
    file.write_all(&buf)?;
    serde_json::to_writer(&mut file, &states)?;"""),
    ):
        if code.count(a) != 1:
            raise ValueError("unexpected export layout: "+a)
        code = code.replace(a, b)
    with (demo / "state_export.rs").open("x") as out:
        out.write(code + "\n" + (HERE / "export.rs").read_text())


if __name__ == "__main__":
    install(Path(sys.argv[1]).resolve())

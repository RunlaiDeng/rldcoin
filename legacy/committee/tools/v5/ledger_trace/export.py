"""Keep the historical signer exporter intact and add the seven-step trace."""
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent


def stage(root):
    subprocess.run([sys.executable, "-I", "-B", HERE.parent / "settlement_proof/export.py", root],
                   check=True)
    demo = root / "crates/protocol/examples"
    code = (demo / "settlement_signers.rs").read_text()
    changes = [
        ('let mut buf = vec![];', 'let mut buf = vec![];\n    let mut rows = vec![];'),
        ('ensure!(t.steps.len() == length, "length");', '''ensure!(t.steps.len() == length, "length");
                add_domain(&mut rows, &c, &t, length == 5)?;'''),
        ('File::create_new(out)?.write_all(&buf)?;', '''ensure!(rows.len() == 7*117*4, "expected full settlement");
    buf.extend(rows);
    File::create_new(out)?.write_all(&buf)?;'''),
    ]
    for old, new in changes:
        if code.count(old) != 1:
            raise ValueError("unexpected reference layout")
        code = code.replace(old, new)
    with (demo / "ledger_export.rs").open("x") as dst:
        dst.write(code + "\n" + (HERE / "export.rs").read_text())


if __name__ == "__main__":
    stage(Path(sys.argv[1]).resolve())

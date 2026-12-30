"""Extend economic roots to all seven public steps without changing the terminal verifier."""
from hashlib import sha256
from pathlib import Path
import subprocess
import sys

HERE=Path(__file__).resolve().parent
TERMINAL=HERE.parent / "state_openings"
sys.path.insert(0,str(TERMINAL))
from layout import Layout

PRIOR_KEY="cc4903346f64d42220ff2cc3d771da2bc9870f10938d584bb328c03912248422"
PLAN="bea0d6d849fa8799ee7d14a1daa45d5ed0acaa2bccbb86762fcaf0e692177d42"


def install(out):
    subprocess.run([sys.executable,"-I","-B",TERMINAL/"stage.py",out],check=True)
    original=(out/"src/layout.bin").read_bytes()
    if sha256(original).hexdigest()!="71ecc5ca36f758955740114dab87375412c61fe78d4daedb41cebabc30dfbbe0":
        raise ValueError("terminal constraints changed")
    key=bytes.fromhex((HERE/"economic.hex").read_text())
    program=Layout(intermediate=True)
    layout=program.encode()
    if (sha256(key).hexdigest()!=PRIOR_KEY or sha256(layout).hexdigest()!=PLAN
            or len(program.rows)!=114 or program.start!=55000 or program.maximum!=127):
        raise ValueError("unrecognized economic key or intermediate layout")
    (out/"src/layout.bin").write_bytes(layout)
    (out/"src/ledger.vk").write_bytes(key)
    target=out/"src/economic.rs"
    source=target.read_text()
    # One child is the entire two-tip proof. The other 127 are SHA rows.
    # There are 114 distinct rows. Copies at the end are checked identically.
    for old,new,count in [
        ("RLD-V5-ECONOMIC-ROOTS-1","RLD-V5-SEVEN-STATES-1",1),
        ("const LEVELS:usize=6;", "const LEVELS:usize=7;",1),
        ("PRIOR+63*ROW","PRIOR+127*ROW",1),
        ("the 63 SHA rows","the 127 SHA rows",1),
        ("26715","53595",2),("30000","55000",3),("35563","60563",2),
        ("for i in 0..63 {","for i in 0..127 {",1),
        ("LEDGER-TRACE-1","ECONOMIC-ROOTS-1",1),
    ]:
        if source.count(old)!=count:
            raise ValueError("review changed relation: "+old)
        source=source.replace(old,new)
    target.write_text(source)
    for folder,suffix in [(out/"src/bin",""),(out/"check/src/bin","-check")]:
        current=folder/("rld-economic"+suffix+".rs")
        new=folder/("rld-states"+suffix+".rs")
        new.write_text(current.read_text().replace("rld-economic","rld-states")
                       .replace("RLD-V5-ECONOMIC-ROOTS-1","RLD-V5-SEVEN-STATES-1")
                       .replace("terminal economic state roots","all seven economic state roots"))
        current.unlink()


if __name__=="__main__":
    install(Path(sys.argv[1]).resolve())

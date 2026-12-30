"""Verify all seven economic states, retaining complete local signature/work replay."""
import argparse
import json
import os
from pathlib import Path
import sys
import tempfile

sys.path.insert(0,str(Path(__file__).resolve().parent))
from prepare import derive, inputs, terminal, TAG

VK="2bfa3ae1c34b585a8195e866baa8ab6a12a8ce1e761fc98ba68317d3e16dc374"
read,run,digest,require = terminal.read,terminal.run,terminal.digest,terminal.require


def check(args,root):
    claim,_,report=derive(args,root)
    key,expected,proof,wrong=[root/n for n in ("key","expected","proof","wrong")]
    tools=args.tools.resolve(strict=True)
    checker=tools/"rld-states-check"
    if args.key:
        key.write_bytes(read(args.key,1<<20))
    else:
        run(tools/"rld-states","key",key,root=root)
    require(digest(read(key,1<<20)).hex()==VK,"unrecognized local seven-state key")
    expected.write_bytes(claim)
    raw=read(args.proof,1<<20)
    proof.write_bytes(raw)
    run(checker,key,expected,proof,root=root)
    # Change the old root, new root, configuration, checkpoint, minted,
    # available, reserved, held and released quantities for every height.
    offsets=[0,32,64,96,143,176,288,320,352,415,431]
    offsets.extend(432+i*232+136 for i in range(8))
    offsets.extend(2288+i*468+j for i in range(7)
                   for j in (96,128,192,256,307,323,339,355,371))
    for offset in offsets:
        pos=len(TAG)+offset
        wrong.write_bytes(claim[:pos]+bytes([claim[pos]^1])+claim[pos+1:])
        run(checker,key,wrong,proof,root=root,reject=True)
    for changed in (raw+b"\0",raw[:-1],raw[:-1]+bytes([raw[-1]^1])):
        wrong.write_bytes(changed)
        run(checker,key,expected,wrong,root=root,reject=True)
    return dict(report,verifier_key_sha256=VK,proof_sha256=digest(raw).hex(),
                proof_bytes=len(raw),negative_checks=len(offsets)+3)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    p.add_argument("tools",type=Path)
    inputs(p)
    p.add_argument("proof",type=Path)
    p.add_argument("--key",type=Path)
    os.umask(0o077)
    args=p.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(check(args,Path(tmp)),indent=2))

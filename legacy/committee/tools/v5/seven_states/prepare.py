"""Derive the full economic witness locally. No supplied public claim is trusted."""
import argparse
import json
from pathlib import Path
import sys
import tempfile

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent))
from state_openings import verify as terminal

TAG=b"RLD-V5-SEVEN-STATES-1"


def derive(args,root):
    before,_,signed,audit,packet,_=terminal.statement(args,root)
    body=before[len(terminal.TAG):]
    data=terminal.read(root/"openings",terminal.audit_maps.LIMIT)
    states=terminal.audit_maps.parse(data[terminal.audit_maps.PREFIX:])
    program=terminal.layout.Layout(intermediate=True)
    witness=program.witness(states,body)
    terminal.require(len(witness)==127*420 and len(body)==5564, "unexpected statement")
    return TAG+body,witness,dict(profile=TAG.decode(),claim_sha256=terminal.digest(TAG+body).hex(),
        layout_sha256=terminal.digest(program.encode()).hex(),packet_sha256=packet.hex(),
        authenticated_economic_states=7,additional_unique_hashes=len(program.rows),
        records=audit["records"],checked_empty_top=audit["checked_empty_top"],
        source_export=signed["source_export"],destination_tip=signed["destination_tip"],
        amounts=signed["amounts"],replayed_both_histories=True,
        full_proof_cost_evaluated=False,succinct_ledger_execution=False,ledger_authority=False,
        signatures_and_work_require_replay=True)


def inputs(p):
    for name in ("exporter","policy","source_inventory","destination_inventory","packet"):
        p.add_argument(name,type=Path)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    inputs(p)
    p.add_argument("folder",type=Path)
    a=p.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        claim,private,report=derive(a,Path(tmp))
        a.folder.mkdir(mode=0o700)
        (a.folder/"claim").write_bytes(claim)
        (a.folder/"private").write_bytes(claim+private)
        print(json.dumps(report,indent=2))

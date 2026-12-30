"""Receive an offline 4+4 transcript using the trusted, local single-copy profile.

This read-only tool accepts a fixed test route and locally supplied binary,
policy and inventory paths. The sender supplies only the compressed packet.
It checks both full histories and does not authorize a payment.
"""
import argparse
import json
import os
from pathlib import Path
import sys
import tempfile

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"settlement_trial"))
import budget
import capsule

POLICY = "758023fd4e81891609baf1466ec5246610537a043b748f58015951016435f80d"
SOURCE = "165dfe90302e312d4968f754eb250c386cadf01ac70f95cd88d1e47b14c4f8b4"
DEST = "71309d4735549b67f87e8adda64879b02e21042a5ba38adca4fb2b3e20980a16"


def receive(args,root):
    snapshots=[root / name for name in ("policy","source","destination")]
    for target,src,cap,pin in zip(snapshots,(args.policy,args.source,args.destination),
                                  (16384,20<<20,20<<20),(POLICY,SOURCE,DEST),strict=True):
        raw=capsule.bounded(src,cap)
        budget.require(capsule.digest(raw).hex()==pin,"unrecognized local research policy or inventory")
        target.write_bytes(raw)
    packet=capsule.bounded(args.packet,capsule.WIRE)
    checked=capsule.replay(args.verifier,*snapshots,packet,single_copy=True)
    result=checked["settlement"]
    budget.require(result["amounts"]["source_service_atoms"]=="11"
                   and result["amounts"]["source_unspent_atoms"]==str(10**24-98),"wrong service reserve")
    return checked


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    for field in ("verifier","policy","source","destination","packet"):
        p.add_argument(field,type=Path)
    args=p.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(receive(args,Path(tmp)),indent=2))

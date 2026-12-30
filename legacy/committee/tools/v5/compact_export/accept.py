"""Reproduce one signed four-by-four, single-copy research transfer offline.

The example uses synthetic public seeds. A caller supplies exactly one public
test vector, without a wallet, a network, or rights to submit transactions.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

V5 = Path(__file__).resolve().parents[1]
sys.path[:0]=[str(V5 / "settlement_trial"),str(V5)]
import acceptance
import budget
import capsule
import delivery
import exchange
from continuity import test_pair

CURRENCY = "e9a75e3df24901ed7884fb4fafcbc12c9990ce9f2468360b451c02fec1f00fe2"
GENESIS = "2f21902564636b6df7cfaaddfbfb7828b6e7886af1d842b925198e4e41326acc"
WORK = "061e0a6b474e913e029a3fb8051672da2100702ebc3fcb3f9b4975e51cd60602"
require = budget.require


def call(home, *args, invalid=False):
    env={"RLD_PUBLIC_INVENTORY":str(home/"src"),"RLD_DESTINATION_INVENTORY":str(home/"dst")}
    proc=subprocess.run(args,cwd=home,env=env,stdin=subprocess.DEVNULL,capture_output=True,timeout=1800)
    require(proc.returncode==(1 if invalid else 0) and b"panicked" not in proc.stderr,
            f"unexpected replay status {proc.returncode}: {proc.stderr[-500:]!r}")
    if invalid:
        require(not proc.stdout,"unexpected receipt on rejection")
    return proc.stdout


def reproduce(kit, vector, root, *, protected_link=False):
    kit=kit.resolve(strict=True)
    ref,opt=kit/"reference",kit/"candidate"
    options=budget.parse(call(root,ref/"settlement_trial","committee"))
    require(options["currency"]==CURRENCY and options["receipt_cap"]==1<<20
            and options["source_validators"]==options["destination_validators"]==4
            and options["source_threshold"]==options["destination_threshold"]==3
            and options["negative_checks"]==22,"wrong research committees")
    sample=budget.parse(call(root,ref/"settlement_trial","sample"))
    require(type(vector["nonce"]) is int and sample["currency"]==vector["currency"]==CURRENCY
            and sample["genesis"]==GENESIS and sample["network"]=="research"
            and sample["work_profile"]==vector["work_profile"]==WORK,"unknown research genesis")
    n=budget.nonce_text(str(vector["nonce"]))
    acceptance.check_public_body(sample,vector)
    histories=[]
    for arm in (opt,ref):
        home=root/arm.name
        home.mkdir()
        result=home/"result"
        out=call(home,arm/"settlement_trial","replay",n,result)
        data={name:capsule.bounded(result/name,budget.LIMITS[name]) for name in budget.HISTORY}
        for key in ("src","dst"):
            data[key]=capsule.bounded(home/key,20<<20)
        histories.append((data,out))
    require(histories[0]==histories[1],"different histories")
    data,generated=histories[0]
    policy=budget.parse(data["policy.json"])
    require(policy["source_genesis"]==GENESIS and policy["currency"]==CURRENCY,"wrong signed history")
    fixture=root/"candidate"
    inputs=fixture/"result/policy.json",fixture/"src",fixture/"dst"
    pins=capsule.context(*inputs)
    parts=tuple(data[k] for k in capsule.FILES)
    require(parts[1].count(b"RLD-CONTROLLER-COPY-1")==1,"missing single witness reference")
    packet=capsule.encode(pins,parts)
    require(capsule.decode(pins,packet)==parts,"lossy transport")
    reports=[capsule.replay(arm/"verify_pair",*inputs,packet,single_copy=True) for arm in (opt,ref)]
    require(reports[0]==reports[1],"independent verifiers disagree")
    verified=budget.check_result(data,generated,json.dumps(reports[0]["settlement"]).encode(),single_copy=True)
    money=delivery.check_report(verified,policy,single_copy=True)
    try:
        budget.check_verification(policy,verified)
    except ValueError:
        pass
    else:
        raise ValueError("accepted under old profile")
    # Change only the witness reference, retaining its framing and original signatures.
    at=parts[1].index(b"RLD-CONTROLLER-COPY-1")
    index=parts[1].index(budget.SINGLE_COPY.encode(),at)+len(budget.SINGLE_COPY)+2+32+2
    require(parts[1][index-2:index]==b"\x58\x20","unexpected witness digest encoding")
    bad=root/"changed.cbor"
    bad.write_bytes(parts[1][:index]+bytes([parts[1][index]^1])+parts[1][index+1:])
    for arm in (opt,ref):
        call(fixture,arm/"verify_pair",inputs[0],fixture/"result/currency.cbor",bad,
             fixture/"result/d2.cbor",invalid=True)
    for sub in ("transit","handover"):
        (root/sub).mkdir()
    transit=exchange.exercise(opt,n,fixture/"result",root/"transit",protected_link=protected_link)
    receive=test_pair.secured if protected_link else test_pair.run
    receipt=receive(opt/"verify_pair",fixture,root/"handover",single_copy=True)
    require(receipt["amounts"]==money and receipt["local_acknowledgments"]==1 and
            receipt["new_credit"] is False and transit["verified_import_matches"],"offline delivery")
    return dict(research_only=True,public_s1_nonce=int(n),committee=options,profile=budget.SINGLE_COPY,
                byte_identical_histories=True,reference_and_candidate_agree=True,
                wrong_witness_rejected_by_both=True,default_profile_rejected=True,
                history_lengths=dict(zip(capsule.FILES,map(len,parts),strict=True)),
                sha256={name:capsule.digest(raw).hex() for name,raw in data.items()},
                exchange=transit,receipt=receipt,packet_bytes=len(packet),ledger_authority=False,
                synthetic_test_keys=True,succinct=False,full_proof_cost_evaluated=False)


if __name__=="__main__":
    ap=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    ap.add_argument("tools",type=Path)
    ap.add_argument("vector",type=Path)
    os.umask(0o077)
    ap.add_argument("--protected-link",action="store_true")
    args=ap.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        result=reproduce(args.tools,budget.parse(capsule.bounded(args.vector,2048)),Path(tmp),protected_link=args.protected_link)
        print(json.dumps(result,indent=2))

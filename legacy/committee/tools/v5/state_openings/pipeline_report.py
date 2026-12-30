"""Offline accounting for an extracted v5-economic-pipeline run.

The inputs are measurements from one process per stage, in a single job.
Checksums test internal consistency only. Re-run the workflow for independent
reproduction. Never execute anything from an untrusted archive.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys

V5 = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(V5))
from batched_paths import time_report as timing

PHASES = ("balance","openings","inspect","joint","headers","economic","receiver")
ARTIFACTS = dict(balance="amount",joint="joint",headers="ledger",economic="economic")
EVIDENCE = V5 / "evidence/paired"
require = timing.require


def obj(raw):
    def keys(items):
        result=dict(items)
        require(len(result)==len(items),"duplicate field")
        return result
    value=json.loads(raw,object_pairs_hook=keys)
    require(type(value) is dict,"expected report")
    return value


def examine(folder):
    names={p+"."+kind for p in PHASES for kind in ("time","json")}
    names.update(p+".proof" for p in ARTIFACTS)
    require(folder.is_dir() and not folder.is_symlink()
            and {f.name for f in folder.iterdir()}==names|{"SHA256SUMS"},"unexpected measurements")
    manifest=timing.read(folder/"SHA256SUMS",4096)
    data={name:timing.read(folder/name,1<<20 if name.endswith(".proof") else 32768) for name in names}
    hashes={k:sha256(v).hexdigest() for k,v in data.items()}
    require(manifest=="".join(hashes[n]+"  "+n+"\n" for n in sorted(names)).encode(),"checksums changed")
    times={name:timing.parse_time(data[name+".time"]) for name in PHASES}
    require(data["economic.json"]==data["receiver.json"],"different receipt")
    timing.counts(data["openings.json"])
    checks=obj(data["inspect.json"])
    require(checks["expected"]==timing.COUNTS and checks["statistics_compared"] is True
            and checks["proofs_verified"]==8 and checks["rotated_claims_rejected"]==8
            and len(set(checks["proof_sha256"]))==8,"membership verification missing")
    for label,name in ARTIFACTS.items():
        record=obj(data[label+".json"])
        reference=obj((EVIDENCE/(name+".json")).read_bytes())
        require(record.pop("proof_sha256")==hashes[label+".proof"]
                and record["proof_bytes"]==len(data[label+".proof"]),"unmatched proof")
        reference.pop("proof_sha256")
        require(record==reference and record["ledger_authority"] is False,"unrecognized relation")
    cpu=sum(t.cpu for t in times.values())
    return dict(scope="Fixed signed transcript to economic proof, including checks, replays and receiver",
                exclusions=["compilation","initial signed histories","inventory preparation","full execution constraints"],
                manifest_sha256=sha256(manifest).hexdigest(),measurements={k:t.output() for k,t in times.items()},
                cpu_seconds=cpu/100,wall_seconds=sum(t.wall for t in times.values())/100,
                membership_generation_share_percent=round(times["openings"].cpu*100/cpu,2),
                proof_sha256={p:hashes[p+".proof"] for p in ARTIFACTS},
                full_proof_cost_evaluated=False,full_proof_cost_reduction_percent=None,
                equivalent_risc_zero_baseline=False,ledger_authority=False)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    p.add_argument("folder",type=Path)
    print(json.dumps(examine(p.parse_args().folder),indent=2))

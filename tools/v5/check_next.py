"""Offline regression checks for the pinned V5 research vectors and reported costs.

These are public test vectors. Never use them as receiver policy for a payment.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from link import policy
from membership import verify as opening
import check_vectors
import deliver_link
import flow_policy
sys.path.insert(0, str(HERE / "combined"))
import combined_policy as combined

E = HERE / "evidence"
FUSED, BRIDGE, PATH, LINK = (E / s for s in (
    "fused-524292", "combined-524292", "path-65535", "link-524292"))
require = combined.require


def check_costs(report):
    require(report["complete_succinct_proof"] is False
            and report["full_cost_reduction_percent"] is None
            and not report["full_system_pq_validated"] and not report["mainnet_authority"],
            "not eligible for a release claim")
    selected = report["paired_order_sample"]
    path = E / "v5-fused-pairs.json"
    require(combined.digest(path) == selected["sha256"], "paired timings")
    pairs = json.loads(path.read_text())
    trials = pairs["trials"]
    require([t["mode"] for t in trials] ==
            ["original", "fused", "fused", "original", "original", "fused"], "pair order")
    for group, stages in [("generation", ["generate_and_combine"]),
                          ("all_order_stages", ["key", "claim", "generate_and_combine", "verify"])]:
        totals = {arm: sum(t["stages"][s]["cpu_ns"] for t in trials if t["mode"] == arm
                           for s in stages) for arm in ("original", "fused")}
        reduction = round(100*(1-totals["fused"]/totals["original"]), 5)
        require(selected[group] == pairs[group] == dict(cpu_ns=totals, reduction_percent=reduction),
                "CPU summary")
    four = report["order_four"]
    previous = json.loads((E / "v5-offline.json").read_text())["order_four"]
    jobs = four["workers"]
    require([j["job"] for j in jobs] == list(range(9)), "incomplete roster")
    elapsed = [round(j["user_cpu_s"] + j["kernel_cpu_s"], 2) for j in jobs]
    require(four["original_cpu_s"] == previous["summed_cpu_s"]
            and round(sum(elapsed), 2) == four["fused_cpu_s"]
            and round(sum(elapsed[:8]), 2) == four["fused_shards_cpu_s"]
            and elapsed[-1] == four["fused_fold_cpu_s"]
            and four["observed_change_percent"] ==
            round(100*(four["fused_cpu_s"]/four["original_cpu_s"]-1), 6), "CI summary")


def exercise(tools, tmp):
    report = json.loads((E / "v5-next.json").read_text())
    check_costs(report)
    old = check_vectors.run(tools)
    for directory in (FUSED, BRIDGE, PATH, LINK):
        entries = sorted(f for f in directory.iterdir() if f.name != "SHA256SUMS")
        require("".join(f"{combined.digest(f)}  {f.name}\n" for f in entries)
                == (directory / "SHA256SUMS").read_text(), f"{directory.name} checksums")
    order = (FUSED / "claim").read_bytes()
    require(order == (E / "order-524292/claim").read_bytes()
            and combined.digest(FUSED / "vk") == combined.KEYS[524292], "roster equivalence")
    pins = report["fused_bridge"]["pins"]
    parent = combined.statement(order, (BRIDGE / "flow.claim").read_bytes(), pins, 524292, 4)
    member = opening.local_claim((E / "path-fixtures/controller-65535").read_bytes(), pins[:3],
                                 1, 65535, report["selected_opening"]["commitment"])
    require(parent == (BRIDGE / "claim").read_bytes() and member == (PATH / "claim").read_bytes()
            and policy.statement(parent, member, 171782) == (LINK / "claim").read_bytes()
            and combined.digest(LINK / "vk") == deliver_link.KEY
            and combined.digest(LINK / "claim") == deliver_link.CLAIM, "linked fixture")
    flow_key = tmp / "flow.vk"
    subprocess.run([tools / "rld-flow", "key", "4", flow_key], check=True, timeout=600)
    require(combined.digest(flow_key) == flow_policy.KEYS[4], "unexpected flow compiler")
    sizes = {}
    for entry, binary, key, claim, seal in [
        ("flow", "rld-flow-check", flow_key, BRIDGE / "flow.claim", BRIDGE / "flow.proof"),
        ("order", "rld-check", FUSED / "vk", FUSED / "claim", FUSED / "proof"),
        ("combined", "rld-combined-check", BRIDGE / "vk", BRIDGE / "claim", BRIDGE / "proof"),
        ("membership", "rld-path-check", PATH / "vk", PATH / "claim", PATH / "proof"),
        ("linked", "rld-link-check", LINK / "vk", LINK / "claim", LINK / "proof")
    ]:
        subprocess.run([tools / binary, key, claim, seal], check=True, capture_output=True, timeout=60)
        sizes[entry] = seal.stat().st_size
        if entry != "combined":
            require(sizes[entry] == report["proof_bytes"][entry], "proof size mismatch")
        bad = tmp / "changed"
        for raw in (seal.read_bytes()[:-1], seal.read_bytes() + b"\0"):
            bad.write_bytes(raw)
            r = subprocess.run([tools / binary, key, claim, bad], capture_output=True, timeout=60)
            require(r.returncode == 1 and b"panicked" not in r.stderr, "expected clean rejection")
    require(deliver_link.trial(tools / "rld-link-check", tmp) == report["delivery"], "courier result")
    return dict(original_vectors=len(old["vectors"]), proof_bytes=sizes, offline_delivery=True,
                complete_succinct_proof=False, ledger_authority=False)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("tools", type=Path)
    with tempfile.TemporaryDirectory() as t:
        print(json.dumps(exercise(p.parse_args().tools.resolve(strict=True), Path(t)), indent=2))

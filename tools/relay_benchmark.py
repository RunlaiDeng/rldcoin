"""Measure relay traffic or archive recovery for a signed branch from relay_history."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import select
import shutil
import socket
import socketserver
import sys
import tempfile
import threading
import time

from network_trial import Trial, check


class Forward(socketserver.BaseRequestHandler):
    """Pass encrypted TCP payload unchanged. Count each read exactly once."""

    def handle(self):
        try:
            with socket.create_connection(self.server.target, timeout=10) as node:
                client = self.request
                for sock in (client, node):
                    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    sock.settimeout(10)
                sources = [client, node]
                while sources:
                    ready = select.select(sources, [], [], 20)[0]
                    if not ready:
                        return
                    for src in ready:
                        dst = node if src is client else client
                        data = src.recv(65536)
                        if not data:
                            sources.remove(src)
                            dst.shutdown(socket.SHUT_WR)
                            continue
                        self.server.record("to_node" if src is client else "from_node", len(data))
                        dst.sendall(data)
        except OSError:
            # Peers may close with a TCP reset, especially on publisher restart.
            self.server.record("disconnects", 1)


class Meter(socketserver.ThreadingTCPServer):
    daemon_threads = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), Forward)
        self.address = "%s:%d" % self.server_address
        self.lock = threading.Lock()
        self.counts = dict(to_node=0, from_node=0, connections=0, disconnects=0)
        self.worker = threading.Thread(target=self.serve_forever, args=(0.02,), daemon=True)

    def connect_to(self, contact):
        host, port = contact.split(":")
        self.target = (host, int(port))
        self.worker.start()

    def finish_request(self, request, client_address):
        self.record("connections", 1)
        super().finish_request(request, client_address)

    def record(self, field, delta):
        with self.lock:
            self.counts[field] += delta

    def snapshot(self):
        with self.lock:
            return self.counts.copy()

    def close(self):
        if self.worker.is_alive():
            self.shutdown()
        self.server_close()


class History:
    def __init__(self, path, binary):
        self.binary = binary
        self.path = path.resolve()
        with path.open("rb") as source:
            self.header = json.loads(next(source))
            self.lines = source.readlines()
        self.blocks = [json.loads(line) for line in self.lines]
        self.height = len(self.blocks)
        check(self.height >= 3 and self.header["height"] == self.height, "missing paid blocks")
        self.start = self.blocks[0]["timestamp"] - 10
        self.tip = self.header["tip"]
        self.root = self.blocks[-1]["state_root"]

    def describe(self):
        payments = [tx for b in self.blocks[2:] for tx in b["transactions"]]
        return dict(height=self.height, tip=self.tip, state_root=self.root,
                    paid_blocks=self.height - 2, payments=len(payments),
                    senders=len({tx["sender"] for tx in payments}),
                    slh=sum(len(tx["signature"]) == 2 * 16224 for tx in payments),
                    funding_payments=len(self.blocks[1]["transactions"]),
                    jsonl_bytes=self.path.stat().st_size)

    def trial(self, root):
        t = Trial(self.binary, root, True)
        t.cmd += ["--mainnet-candidate", str(self.start)]
        return t

    def load(self, trial, name, height):
        # For a prefix the next block's parent is the independent expected tip.
        tip, path = self.tip, self.path
        if height < self.height:
            tip = self.blocks[height]["parent"]
            path = trial.root / f"{height}.jsonl"
            if not path.exists():
                with path.open("wb") as out:
                    out.write(json.dumps(dict(self.header, height=height, tip=tip)).encode() + b"\n")
                    out.writelines(self.lines[:height])
        actual = trial.run("import", "--data", name, "--input", str(path), "--expected-tip", tip)
        check(actual["tip"] == tip and actual["state_root"] == self.blocks[height - 1]["state_root"],
              "publisher prefix mismatch")
        return tip

    def prepare(self, root):
        # Import each prefix offline. No live peers or contact hints in the snapshots.
        self.templates = {}
        t = self.trial(root)
        for h in range(2, self.height + 1):
            tip = self.load(t, str(h), h)
            self.templates[h] = (root / str(h), tip)

    def provision(self, height, destination):
        source, tip = self.templates[height]
        shutil.copytree(source, destination)
        return tip

    def validate(self, report):
        check(report["network"] == self.header["network"]
              and report["height"] == self.height and report["tip"] == self.tip
              and report["state_root"] == self.root and report["pruned_through"] == 0
              and report["pending"] == 0, "incomplete or divergent history")


def total(snapshot):
    return sum(v["to_node"] + v["from_node"] for v in snapshot.values())


def run_network(root, history, mode, idle, peers):
    """Run a metered mesh with no wallets. Cold sync starts with one complete node."""
    t = history.trial(root)
    labels = "bcd"[:peers - 1]
    hot = mode != "cold"
    initial = 2 if hot else history.height
    expected = history.provision(initial, root / "a")
    steps = []
    if hot:
        for label in labels:
            history.provision(initial, root / label)
        # Stage each successor before measuring. Only the publisher restarts.
        for h, block in enumerate(history.blocks[2:], 3):
            name = f"a-{h}"
            tip = history.provision(h, root / name)
            args = []
            for i, payment in enumerate(block["transactions"]):
                path = root / f"tx-{h}-{i}.json"
                path.write_text(json.dumps(payment, separators=(",", ":")), encoding="utf-8")
                args.append(str(path))
            steps.append((name, tip, args))

    incoming = Meter()
    receivers = {label: Meter() for label in labels}
    meters = {"to_a": incoming, **{f"to_{label}": m for label, m in receivers.items()}}
    addresses = {m.address for m in meters.values()}
    if hot:
        meters["client"] = Meter()

    def snapshot():
        return {name: m.snapshot() for name, m in meters.items()}

    def synced():
        reports = [(incoming, t.status(active))]
        reports.extend((meter, t.status(label)) for label, meter in receivers.items())
        for meter, report in reports:
            expected_peers = addresses - {meter.address}
            actual = set(report["peers"])
            check(actual <= expected_peers, "unmetered peer route")
            if report["tip"] != expected or report["pending"] or actual != expected_peers:
                return False
            check(report["state_root"] == reports[0][1]["state_root"], "mismatched state root")
        return True

    try:
        active = "a"
        started = time.monotonic()
        t.start(active, "--advertise", incoming.address)
        incoming.connect_to(t.contacts[active])
        if hot:
            meters["client"].connect_to(t.contacts[active])
        for label, meter in receivers.items():
            t.start(label, "--advertise", meter.address, "--seed", incoming.address)
            meter.connect_to(t.contacts[label])
        t.wait("initial sync and reverse discovery", synced, timeout=120)
        idle_bytes = 0
        if hot:
            before = total(snapshot())
            time.sleep(idle)
            idle_bytes = total(snapshot()) - before
        per_round = []
        for name, tip, files in steps:
            before = total(snapshot())
            groups = [files] if mode == "batch" else [[path] for path in files]
            for group in groups:
                inputs = [arg for path in group for arg in ("--input", path)]
                result = t.run("submit", "--peer", meters["client"].address, *inputs)
                if len(group) > 1:
                    check(result["submitted"] == len(group), "partial batch")
            t.wait("every signed transaction on all receivers",
                   lambda: all(t.status(label)["pending"] == len(files) for label in labels),
                   timeout=120)
            # Keep the funded pool live across a normal inventory refresh.
            time.sleep(1.1)
            t.stop(active)
            t.contacts[name] = t.contacts[active]
            active, expected = name, tip
            t.start(active, "--advertise", incoming.address, "--seed", receivers["b"].address)
            t.wait("verified block and empty pool", synced, timeout=120)
            per_round.append(total(snapshot()) - before)
        for label in (active, *labels):
            history.validate(t.status(label))
        end = snapshot()
        check(all(x["to_node"] and x["from_node"] for x in end.values()), "unused proxy")
        p2p = total({k: v for k, v in end.items() if k != "client"})
        return dict(bytes=total(end), p2p_bytes=p2p, client_bytes=total(end) - p2p,
                    idle_bytes=idle_bytes, round_bytes=per_round,
                    seconds=round(time.monotonic() - started, 3), links=end)
    finally:
        for name in list(t.nodes):
            t.stop(name)
        for meter in meters.values():
            meter.close()


def sizes(root, name):
    ledger = (root / name / "ledger.redb").stat()
    return dict(ledger_bytes=ledger.st_size,
                allocated_bytes=ledger.st_blocks * 512 if hasattr(ledger, "st_blocks") else None,
                directory_bytes=sum(p.stat().st_size for p in (root / name).rglob("*") if p.is_file()))


def storage(root, history):
    t = history.trial(root)
    history.load(t, "node", history.height)
    before = sizes(root, "node")
    # Trigger database compaction with the entire history inside the retention window.
    kept = t.run("prune", "--data", "node", "--keep", str(max(history.height + 1, 32)))
    check(kept["removed_bodies"] == 0, "unexpected pruning")
    history.validate(kept)
    after = sizes(root, "node")
    history.validate(t.run("audit", "--data", "node"))

    def replay(source, destination):
        restored = t.run("recover", "--source", source, "--data", destination,
                         "--expected-tip", history.tip)
        history.validate(restored)
        check(restored["archive"]["blocks"] == history.height, "partial replay")
        history.validate(t.run("audit", "--data", destination))
        return restored["archive"]["blocks"]

    # Test the surviving node before creating a portable backup.
    from_node = replay("node", "from-node")
    backup = root / "archive.bin"
    report = t.run("backup", "--data", "node", "--out", str(backup))
    history.validate(report)
    check(report["archive"]["blocks"] == history.height, "incomplete backup")
    from_backup = replay(backup.name, "from-backup")
    return dict(before_compact=before, after_compact=after, backup_bytes=backup.stat().st_size,
                backup_sha256=hashlib.sha256(backup.read_bytes()).hexdigest(),
                replayed_and_audited_blocks=dict(node=from_node, backup=from_backup))


def network(history, runs, idle, peers):
    results = []
    with tempfile.TemporaryDirectory() as templates:
        history.prepare(Path(templates))
        for i in range(runs):
            # Alternate the hot trials. Both use the same cold sync sample for this run.
            order = ("batch", "single") if i % 2 else ("single", "batch")
            sample = {}
            for mode in (*order, "cold"):
                with tempfile.TemporaryDirectory() as folder:
                    sample[mode] = run_network(Path(folder), history, mode, idle, peers)
                print(f"run {i + 1}/{runs} {mode}={sample[mode]['bytes']} B", file=sys.stderr)
            results.append(sample)
    return results


def summarize(runs):
    def stats(values):
        return dict(total=sum(values), minimum=min(values), maximum=max(values))

    cold = [run["cold"]["bytes"] for run in runs]
    summary = {"cold": stats(cold)}
    for mode in ("single", "batch"):
        hot = [run[mode] for run in runs]
        summary[mode] = dict(
            hot=stats([h["bytes"] for h in hot]),
            p2p=stats([h["p2p_bytes"] for h in hot]),
            submit=stats([h["client_bytes"] for h in hot]),
            hot_plus_cold=stats([h["bytes"] + c for h, c in zip(hot, cold)]))
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path,
                        default="target/release/rld" + (".exe" if os.name == "nt" else ""))
    parser.add_argument("--history", type=Path, required=True)
    parser.add_argument("--idle", type=float, default=3, help="seconds of idle time in each hot trial")
    parser.add_argument("--storage-only", action="store_true", help="measure disk use and audit recovery")
    parser.add_argument("--peers", type=int, choices=(2, 3, 4), default=2, help="full mesh size")
    parser.add_argument("--runs", type=int, default=1, help="rounds of single, batch and cold sync")
    args = parser.parse_args()
    check(args.runs > 0 and args.idle >= 0, "expected positive runs and nonnegative idle")
    h = History(args.history, args.binary.resolve())
    result = {"history": h.describe(), "binary_sha256": hashlib.sha256(h.binary.read_bytes()).hexdigest()}
    if args.storage_only:
        with tempfile.TemporaryDirectory() as folder:
            result["storage"] = storage(Path(folder), h)
    else:
        result["idle_seconds"] = args.idle
        result["peers"] = args.peers
        result["runs"] = network(h, args.runs, args.idle, args.peers)
        result["summary"] = summarize(result["runs"])
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

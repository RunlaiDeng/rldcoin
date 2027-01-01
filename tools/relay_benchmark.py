"""Compare released nodes on the same signed V2 branch from examples/relay_history.rs."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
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
    def __init__(self, path):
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

    def trial(self, binary, root):
        t = Trial(binary, root, True)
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

    def prepare(self, root, binaries):
        # Offline, separate stopped stores per version and height. No peer hints.
        self.templates = {}
        for version, binary in binaries.items():
            base = root / version
            base.mkdir()
            trial = self.trial(binary, base)
            for h in range(2, self.height + 1):
                tip = self.load(trial, str(h), h)
                self.templates[binary, h] = (base / str(h), tip)

    def provision(self, binary, height, destination):
        source, tip = self.templates[binary, height]
        shutil.copytree(source, destination)
        return tip

    def validate(self, report):
        check(report["height"] == self.height and report["tip"] == self.tip
              and report["state_root"] == self.root and report["pruned_through"] == 0
              and report["pending"] == 0, "incomplete or divergent history")


def total(snapshot):
    return sum(v["to_node"] + v["from_node"] for v in snapshot.values())


def run_network(root, history, publisher, receiver, client, batch, idle, peers=2):
    """No wallet in either node. A missing client selects a fresh cold sync."""
    a = history.trial(publisher, root)
    b = history.trial(receiver, root)
    labels = "bcd"[:peers - 1]
    hot = client is not None
    initial = 2 if hot else history.height
    expected = history.provision(publisher, initial, root / "a")
    steps = []
    if hot:
        submit = history.trial(client, root)
        for label in labels:
            history.provision(receiver, initial, root / label)
        # Stage each identical successor before measuring. Swap publisher processes
        # at the same port. Each receiver stays up with its own pending transactions.
        for h, block in enumerate(history.blocks[2:], 3):
            name = f"a-{h}"
            tip = history.provision(publisher, h, root / name)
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
        reports = [(incoming, a.status(active))]
        reports.extend((meter, b.status(label)) for label, meter in receivers.items())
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
        a.start(active, "--advertise", incoming.address)
        incoming.connect_to(a.contacts[active])
        if hot:
            meters["client"].connect_to(a.contacts[active])
        for label, meter in receivers.items():
            b.start(label, "--advertise", meter.address, "--seed", incoming.address)
            meter.connect_to(b.contacts[label])
        b.wait("initial sync and reverse discovery", synced, timeout=120)
        idle_bytes = 0
        if hot:
            before = total(snapshot())
            time.sleep(idle)
            idle_bytes = total(snapshot()) - before
        per_round = []
        for name, tip, files in steps:
            before = total(snapshot())
            groups = [files] if batch else [[path] for path in files]
            for group in groups:
                inputs = [arg for path in group for arg in ("--input", path)]
                result = submit.run("submit", "--peer", meters["client"].address, *inputs)
                if len(group) > 1:
                    check(result["submitted"] == len(group), "partial batch")
            b.wait("every signed transaction on all receivers",
                   lambda: all(b.status(label)["pending"] == len(files) for label in labels),
                   timeout=120)
            # Keep the funded pool live across a normal inventory refresh.
            time.sleep(1.1)
            a.stop(active)
            a.contacts[name] = a.contacts[active]
            active, expected = name, tip
            a.start(active, "--advertise", incoming.address, "--seed", receivers["b"].address)
            b.wait("verified block and empty pool", synced, timeout=120)
            per_round.append(total(snapshot()) - before)
        for label in labels:
            history.validate(b.status(label))
        end = snapshot()
        check(all(x["to_node"] and x["from_node"] for x in end.values()), "unused proxy")
        p2p = total({k: v for k, v in end.items() if k != "client"})
        return dict(bytes=total(end), p2p_bytes=p2p, client_bytes=total(end) - p2p,
                    idle_bytes=idle_bytes, round_bytes=per_round,
                    seconds=round(time.monotonic() - started, 3), links=end)
    finally:
        for t in (a, b):
            for name in list(t.nodes):
                t.stop(name)
        for meter in meters.values():
            meter.close()


def sizes(root, name):
    ledger = (root / name / "ledger.redb").stat()
    return dict(ledger_bytes=ledger.st_size,
                allocated_bytes=ledger.st_blocks * 512 if hasattr(ledger, "st_blocks") else None,
                directory_bytes=sum(p.stat().st_size for p in (root / name).rglob("*") if p.is_file()))


def storage(root, history, binaries):
    def build(name):
        binary = binaries[name]
        t = history.trial(binary, root)
        history.load(t, name, history.height)
        before = sizes(root, name)
        # Compact using the existing CLI path without deleting a single body.
        kept = t.run("prune", "--data", name, "--keep", str(max(history.height + 1, 32)))
        check(kept["removed_bodies"] == 0, "unexpected pruning")
        history.validate(kept)
        after = sizes(root, name)
        history.validate(t.run("audit", "--data", name))
        backup = root / f"{name}.bin"
        report = t.run("backup", "--data", name, "--out", str(backup))
        history.validate(report)
        check(report["archive"]["blocks"] == history.height, "incomplete backup")
        return dict(before_compact=before, after_compact=after, backup_bytes=backup.stat().st_size,
                    backup_sha256=hashlib.sha256(backup.read_bytes()).hexdigest())

    def validate(name):
        t = history.trial(binaries[name], root)
        sources = [name] + [f"{other}.bin" for other in binaries]
        for i, source in enumerate(sources):
            destination = f"recovered-{name}-{i}"
            restored = t.run("recover", "--source", source, "--data", destination,
                             "--expected-tip", history.tip)
            history.validate(restored)
            check(restored["archive"]["blocks"] == history.height, "partial replay")
            history.validate(t.run("audit", "--data", destination))
        return sources

    with ThreadPoolExecutor(max_workers=len(binaries)) as pool:
        results = dict(zip(binaries, pool.map(build, binaries)))
        check(len({item["backup_sha256"] for item in results.values()}) == 1,
              "portable backup changed for identical input")
        for name, sources in zip(binaries, pool.map(validate, binaries)):
            results[name]["replayed_and_audited"] = sources
    return results


def network(history, binaries, runs, idle, peers=2):
    old = binaries["old"]
    cases = [("old", old, old, old, False)]
    mixed = []
    if "new" in binaries:
        new = binaries["new"]
        cases.extend([("new_single", new, new, new, False), ("new_batch", new, new, new, True)])
        # Exercise both older clients and new clients with old servers.
        mixed = [("old_to_new", old, new, new, True), ("new_to_old", new, old, old, False)]
    results = {}
    with tempfile.TemporaryDirectory() as templates:
        history.prepare(Path(templates), binaries)
        for run in range(runs):
            # Rotate the order, including all samples. Mixed versions are smoke tests.
            offset = run % len(cases)
            ordered = cases[offset:] + cases[:offset] + (mixed if run == 0 else [])
            for name, a, b, client, batch in ordered:
                record = results.setdefault(name, dict(hot=[], cold=[]))
                with tempfile.TemporaryDirectory() as folder:
                    hot = run_network(Path(folder), history, a, b, client, batch, idle, peers)
                    record["hot"].append(hot)
                # Cold sync has no submitting client. Run it once per version pair.
                if name != "new_single":
                    with tempfile.TemporaryDirectory() as folder:
                        cold = run_network(Path(folder), history, a, b, None, False, 0, peers)
                        record["cold"].append(cold)
                print(f"run {run + 1}/{runs} {name} hot={hot['bytes']} B", file=sys.stderr)
    return results


def summarize(results):
    def stats(values, baseline):
        data = dict(total=sum(values), minimum=min(values), maximum=max(values))
        data["saved_percent"] = round(100 * (1 - sum(values) / sum(baseline)), 3)
        return data

    def samples(name):
        hot = results[name]["hot"]
        cold = results["new_batch" if name == "new_single" else name]["cold"]
        return dict(hot=[h["bytes"] for h in hot], p2p=[h["p2p_bytes"] for h in hot],
                    submit=[h["client_bytes"] for h in hot], cold=[c["bytes"] for c in cold],
                    hot_plus_cold=[h["bytes"] + c["bytes"] for h, c in zip(hot, cold)])

    baseline = samples("old")
    return {name: {key: stats(values, baseline[key]) for key, values in samples(name).items()}
            for name in results if name in ("old", "new_single", "new_batch")}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--old", type=Path, required=True)
    parser.add_argument("--new", type=Path, help="omit to measure the baseline only")
    parser.add_argument("--history", type=Path, required=True)
    parser.add_argument("--idle", type=float, default=3, help="seconds of idle time in the hot trial")
    parser.add_argument("--storage-only", action="store_true")
    parser.add_argument("--peers", type=int, choices=(2, 3, 4), default=2, help="full mesh size")
    parser.add_argument("--runs", type=int, default=1, help="homogeneous network trials per case")
    args = parser.parse_args()
    check(args.runs > 0 and args.idle >= 0, "expected positive runs and nonnegative idle")
    h = History(args.history)
    old = args.old.resolve()
    new = args.new.resolve() if args.new else None
    bins = {"old": old}
    if new:
        bins["new"] = new
    result = {"history": h.describe(), "binary_sha256": {
        name: hashlib.sha256(path.read_bytes()).hexdigest() for name, path in bins.items()}}
    if args.storage_only:
        with tempfile.TemporaryDirectory() as folder:
            result["storage"] = storage(Path(folder), h, bins)
    else:
        result["idle_seconds"] = args.idle
        result["peers"] = args.peers
        result["runs"] = network(h, bins, args.runs, args.idle, args.peers)
        result["summary"] = summarize(result["runs"])
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

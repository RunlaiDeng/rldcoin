"""Observe the public Rldcoin testnet from Linux. Never starts a miner.

The samples are local observations from untrusted endpoints, not consensus
votes or security attestations. There is no option to shorten the 30 days.
"""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import time

NETWORK = "17de0fa7768f711175ee0476ba89dd90f68ea5176bb972bcf79666f62a50abc0"
ATOMS = 10**24
CAP = 4_096_000_000 * ATOMS
PERIOD = 60
DURATION_MS = 30 * 86400 * 1000
MAX_GAP_MS = 120_000
MAX_STALL_MS = 600_000
RETAIN = 48_000  # 43,201 samples at 60-second intervals span 30 days.
DIGEST = re.compile("[0-9a-f]{64}")


def endpoints(values, minimum=3):
    if not minimum <= len(values) <= 8:
        raise ValueError(f"expected {minimum} to 8 public IPv4:port endpoints")
    result = set()
    for value in values:
        host, _, port = value.rpartition(":")
        ip = ipaddress.IPv4Address(host)
        if (not ip.is_global or ip.is_multicast or ip.is_reserved or host in result
                or not re.fullmatch("[1-9][0-9]{3,4}", port)
                or not 1024 <= int(port) <= 65535):
            raise ValueError("expected distinct public IPv4 addresses with TCP ports >=1024")
        result.add(host)
    return sorted(values)


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def call(binary, *args):
    p = subprocess.run([str(binary), "--testnet", *args], stdin=subprocess.DEVNULL,
                       stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=12, check=True)
    return json.loads(p.stdout)


def profile(binary, peers):
    network = call(binary, "network")
    if (network.get("domain") != "open-testnet-1" or network.get("network") != NETWORK
            or network.get("testnet") is not True or network.get("development") is not False
            or network.get("monetary") is not False
            or network.get("issuance_cap_atoms") != str(CAP)):
        raise ValueError("wrong binary, network, monetary flag or supply cap")
    return {"network": NETWORK, "peers": endpoints(peers),
            "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
            "monitor_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}


def check(row):
    if row["network"] != NETWORK or type(row["height"]) is not int or not 0 < row["height"] < 2**64:
        raise ValueError("wrong network or no mined block")
    for field in ("tip", "state_root"):
        if not DIGEST.fullmatch(row[field]) or row[field] in ("0" * 64, NETWORK):
            raise ValueError("unexpected digest")
    for field, limit in (("issued", CAP), ("total_work", 2**128 - 1)):
        if not re.fullmatch("[1-9][0-9]{0,38}", row[field]) or int(row[field]) > limit:
            raise ValueError("out-of-range chain summary")
    # Necessary conditions only. A remote summary never replaces full replay.
    height, issued, work = row["height"], int(row["issued"]), int(row["total_work"])
    initial = min(height, 32)
    later = height - initial
    if (issued % ATOMS or issued > height * ATOMS
            or not initial * 64 + later <= work <= initial * 64 + later * 2**48):
        raise ValueError("impossible issuance or work for this height")
    return {k: row[k] for k in ("network", "height", "tip", "state_root", "issued", "total_work")}


def probe(binary, peer):
    try:
        return check(call(binary, "status", "--peer", peer))
    except (ValueError, TypeError, KeyError, subprocess.SubprocessError, OSError, RecursionError):
        return None


def common(rows):
    # Includes missing respondents in the denominator, never just responders.
    counts = Counter(encode(check(r)) for r in rows if r is not None)
    return next((json.loads(k) for k, v in counts.items() if 2 * v > len(rows)), None)


@dataclass
class Streak:
    boot: str = ""
    utc: int = 0
    mono: int = 0
    start: int = 0
    start_utc: int = 0
    changed: int = 0
    work: int = 0
    samples: int = 0
    reason: str = "waiting"
    last: dict | None = None
    participants: frozenset = frozenset()

    @property
    def elapsed(self):
        return min(self.utc - self.start_utc, self.mono - self.start) if self.samples else 0

    @property
    def complete(self):
        return self.elapsed >= DURATION_MS and len(self.participants) >= 3

    def observe(self, boot, utc, mono, agreed, rows):
        if not agreed:
            return Streak(reason="no_majority")
        work = int(agreed["total_work"])
        matches = frozenset(i for i, row in enumerate(rows) if row == agreed)
        if not self.samples:
            reason = "started"
        elif boot != self.boot:
            reason = "reboot"
        elif not (0 < mono - self.mono <= MAX_GAP_MS and 0 < utc - self.utc <= MAX_GAP_MS):
            reason = "gap"
        elif (abs((utc - self.utc) - (mono - self.mono)) > 5_000 or
              abs((utc - self.start_utc) - (mono - self.start)) > 60_000):
            reason = "clock_step"
        elif work < self.work:
            reason = "work_regression"
        elif agreed["tip"] == self.last["tip"] and agreed != self.last:
            reason = "inconsistent_tip"
        elif mono - self.changed > MAX_STALL_MS:
            reason = "stalled"
        else:
            return Streak(boot, utc, mono, self.start, self.start_utc,
                          mono if work > self.work else self.changed, work,
                          self.samples + 1, "observing", agreed, self.participants | matches)
        return Streak(boot, utc, mono, mono, utc, mono, work, 1, reason, agreed, matches)


def prepare(db, config):
    db.execute("PRAGMA synchronous=FULL")
    with db:
        db.execute("CREATE TABLE IF NOT EXISTS config(id INTEGER PRIMARY KEY, value TEXT NOT NULL)")
        db.execute("INSERT OR IGNORE INTO config VALUES (1, ?)", (encode(config),))
        if read_config(db) != config:
            raise ValueError("different endpoints or build; preserve this DB and use a fresh one")
        db.execute("""CREATE TABLE IF NOT EXISTS samples(
          seq INTEGER PRIMARY KEY, boot TEXT, utc INTEGER, mono INTEGER, replies TEXT)""")


def read_config(db):
    cfg = json.loads(db.execute("SELECT value FROM config WHERE id=1").fetchone()[0])
    if (cfg["network"] != NETWORK or endpoints(cfg["peers"]) != cfg["peers"]
            or not all(DIGEST.fullmatch(cfg.get(k, "")) for k in ("binary_sha256", "monitor_sha256"))):
        raise ValueError("invalid observer configuration")
    return cfg


def record(db, stamp, rows):
    with db:
        seq = db.execute("INSERT INTO samples(boot,utc,mono,replies) VALUES (?,?,?,?)",
                         (*stamp, encode(rows))).lastrowid
        db.execute("DELETE FROM samples WHERE seq<=?", (seq - RETAIN,))


def replay(db, count, metrics=None):
    streak, last, seen, previous = Streak(), None, 0, None
    if metrics is not None:
        digest = hashlib.sha256((encode(read_config(db)) + "\n").encode())
    for seq, boot, utc, mono, data in db.execute("SELECT * FROM samples ORDER BY seq"):
        rows = json.loads(data)
        if (not isinstance(boot, str) or not boot or type(utc) is not int or type(mono) is not int
                or utc < 0 or mono < 0 or (previous is not None and previous + 1 != seq)
                or not isinstance(rows, list) or len(rows) != count
                or any(row is not None and check(row) != row for row in rows)):
            raise ValueError("incomplete observation log")
        agreed = common(rows)
        streak = streak.observe(boot, utc, mono, agreed, rows)
        if metrics is not None:
            digest.update((encode([seq, boot, utc, mono, rows]) + "\n").encode())
            metrics.setdefault("first_utc_ms", utc)
            if last:
                gap = utc - last["observed_utc_ms"]
                metrics["max_gap_ms"] = max(gap, metrics.get("max_gap_ms", 0))
            reasons = metrics.setdefault("sample_counts", Counter())
            reasons[streak.reason] += 1
            if "peers" not in metrics:
                metrics["peers"] = [dict(valid=0, agreed=0, last_height=None) for _ in rows]
            for row, stats in zip(rows, metrics["peers"]):
                if row:
                    stats["valid"] += 1
                    stats["agreed"] += int(row == agreed)
                    stats["last_height"] = row["height"]
        last = summary(streak, utc, rows, agreed)
        seen += 1
        previous = seq
    if metrics is not None:
        metrics["observations_sha256"] = digest.hexdigest()
    return streak, last, seen


def summary(streak, utc, rows, agreed):
    return {"observed_utc_ms": utc, "replies": sum(r is not None for r in rows),
            "matching": rows.count(agreed) if agreed else 0, "endpoints": len(rows),
            "agreed": agreed, "reason": streak.reason, "streak_samples": streak.samples,
            "streak_seconds": streak.elapsed // 1000, "started_utc_ms": streak.start_utc or None,
            "streak_matching_endpoints": len(streak.participants),
            "completed_30_days": streak.complete}


def identity(path):
    st = path.stat()
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def observe(args):
    import fcntl
    binary = args.binary.resolve(strict=True)
    tools = (binary, Path(__file__))
    original = tuple(map(identity, tools))
    cfg = profile(binary, args.peer)
    peers = cfg["peers"]
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    with open(str(args.db) + ".lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        db = sqlite3.connect(args.db, timeout=30)
        prepare(db, cfg)
        streak, _, _ = replay(db, len(peers))
        with ThreadPoolExecutor(max_workers=len(peers)) as pool:
            while not streak.complete:
                rows = list(pool.map(lambda ip: probe(binary, ip), peers))
                if tuple(map(identity, tools)) != original:
                    raise ValueError("observation tools changed during sampling")
                stamp = boot, time.time_ns() // 10**6, time.monotonic_ns() // 10**6
                record(db, stamp, rows)
                agreed = common(rows)
                streak = streak.observe(*stamp, agreed, rows)
                print(encode(summary(streak, stamp[1], rows, agreed)), flush=True)
                if not streak.complete:
                    time.sleep(PERIOD)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, required=True)
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", help="observe three to eight independent public IPv4 nodes")
    run.add_argument("--binary", type=Path, required=True)
    run.add_argument("--peer", action="append", required=True)
    sub.add_parser("report", help="recompute from recorded samples, never extrapolate")
    verify = sub.add_parser("verify", help="require complete samples and matching observation tools")
    verify.add_argument("--binary", type=Path, required=True, help="original client (hashed, never executed)")
    args = parser.parse_args()
    if args.command == "run":
        observe(args)
    else:
        db = sqlite3.connect(args.db.resolve(strict=True).as_uri() + "?mode=ro", uri=True)
        db.execute("BEGIN")  # One read-only snapshot for the config and all samples.
        cfg = read_config(db)
        metrics = {}
        streak, last, n = replay(db, len(cfg["peers"]), metrics)
        db.close()
        if n:
            metrics["peers"] = dict(zip(cfg["peers"], metrics["peers"]))
        if args.command == "verify":
            if (hashlib.sha256(args.binary.read_bytes()).hexdigest() != cfg["binary_sha256"]
                    or hashlib.sha256(Path(__file__).read_bytes()).hexdigest() != cfg["monitor_sha256"]):
                sys.exit("observation tools do not match the recorded fingerprints")
            if not streak.complete or streak.utc > time.time_ns() // 10**6:
                sys.exit("a completed 30-day interval ending by the current time is required")
        print(json.dumps({"config": cfg, "retained_samples": n, "last_sample": last,
                          "retained_metrics": metrics}, indent=2))


if __name__ == "__main__":
    main()

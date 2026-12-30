"""Run three timed, idle V5 segmented sessions on one disposable loopback ledger."""
import argparse
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import check_admission
import check_contact
import check_tls
import longrun
import stage

PYTHON = [sys.executable, "-I", "-B"]
ROUNDS = 3


def require(condition, message):
    if not condition:
        raise ValueError(message)


def identifier(value):
    require(isinstance(value, str) and re.fullmatch("[a-f0-9]{64}", value)
            and value != "0" * 64, "invalid public identifier")
    return value


def fingerprint(mapping):
    return sha256(json.dumps(mapping, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def settings(validators, seconds, interval):
    require(type(validators) is int and validators in (1, 4), "invalid validator count")
    require(type(seconds) is int and 1 <= seconds <= 86400 and type(interval) is int
            and 1 <= interval <= seconds, "require 1 <= interval <= seconds per round <= 86400")


def inspect(status, initial, roles):
    require(status["network"] == "research" and status["synchronized"] is True
            and status["currency"] == initial["currency"] and status["domain"] == initial["domain"]
            and set(status["nodes"]) == set(roles), "network mismatch")
    heads, warnings = {}, set()
    for role, row in status["nodes"].items():
        require(type(row["height"]) is int and row["height"] == 0
                and type(row["queued"]) is int and row["queued"] == 0
                and row["latest_execution_receipt"] is None
                and row["checkpoint"] == initial["genesis"]
                and row["state_index_error"] is None and row["last_error"] is None
                and (role != "observer" or row["mining_upstream_synced"] is True),
                "unexpected ledger activity or error")
        heads[role] = identifier(row["journal_head"])
        if row["last_contact_error"] is not None:
            # A retained startup error is not a count of failed connections.
            warnings.add(role)
    return fingerprint(heads), warnings


def identity(peer, cert, initial):
    # check_contact.verify checks peer bindings. This second, separately
    # signed challenge binds every role (including the observer) across boots.
    data = check_contact.hello(peer, cert)
    prefix = b"\x85" + check_contact.ident(initial["currency"]) + check_contact.ident(initial["domain"])
    require(len(data) == 5438 and data.startswith(prefix)
            and data[69:71] == data[103:105] == b"\x58\x20", "bad hello")
    pk, sig = data[-5261:-3309], data[-3309:]
    key = sha256(b"RLD-RESEARCH-PQ-KEY-ID-V1\x01" + pk).digest()
    frame = b"\x82\x58\x20" + key + b"\x59\x14\x8f\x05\x01"
    require(data[71:103] == key and data[137:-5261] == frame, "wrong hello identity")
    msg = (b"\x86" + check_contact.label(b"RLD-CONTACT-CHALLENGE")
           + check_contact.label(stage.PROTOCOL.encode()) + data[1:137])
    check_contact.MLDSA65PublicKey.from_public_bytes(pk).verify(
        sig, msg, b"RLD-V5-RESEARCH-REPLAY-MLDSA65-CBOR5")
    return key.hex()


def check_session(work, info, initial, digest, sessions, pins):
    roles = ["validator", "observer", *(f"replica-{n}" for n in range(2, initial["validators"] + 1))]
    session = info["session"]
    require(info["network"] == "research" and info["full_replay"] is True
            and info["source_digest"] == digest and info["replicas"] == roles[2:]
            and all(info[k] == initial[k] for k in ("currency", "domain", "genesis"))
            and re.fullmatch("session-[a-z0-9_-]+", session) and session not in sessions,
            "unexpected or reused research session")
    current = {identifier(info[r]["tls_pin"]) for r in roles}
    require(len(current) == len(roles) and current.isdisjoint(pins), "TLS pin was reused")
    folder = check_tls.check_folder(work / session)
    identities = {}
    for role in roles:
        cert = folder / (role + ".pem")
        require(info[role]["tls_certificate"] == str(cert), "invalid certificate path")
        require(sha256(check_tls.certs.verify_leaf(cert)).hexdigest() == info[role]["tls_pin"],
                "unexpected certificate")
        identities[role] = identity(info[role], cert, initial)
    require(len(set(identities.values())) == len(roles), "duplicate node identity")
    sessions.add(session)
    pins.update(current)
    return roles, fingerprint(identities)


def command(*args, timeout=30, env=None):
    raw = subprocess.check_output(args, timeout=timeout, env=env, stdin=subprocess.DEVNULL,
                                  stderr=subprocess.PIPE)
    return json.loads(raw)


def elapsed(start):
    return round(time.monotonic() - start, 3)


def existing(work, binary, validators, digest):
    work = check_tls.check_folder(work).resolve(strict=True)
    require(not work.is_relative_to(stage.ROOT)
            and not any((p / ".git").exists() for p in (work, *work.parents)),
            "keep test data outside the checkout")
    fd = os.open(work, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        require(not os.path.lexists(work / "endpoints.json"), "expected a stopped network")
        manifest = check_tls.load(work / "manifest.json")
        initial = check_tls.load(work / "initialized.json")
        profile = check_tls.load(work / "profile.json")
        require(manifest["source_digest"] == digest and profile["backend"] == longrun.BACKEND
                and manifest["network"] == "research" and manifest["full_replay"] is True
                and initial["full_replay"] is True and initial["backend"] == longrun.BACKEND
                and initial["status"] == "INITIALIZED" and initial["height"] == 0
                and initial["issued_RLD"] == "0" and initial["validators"] == validators
                and all(initial[k] == manifest[k] for k in ("network", "currency", "domain", "validators")),
                "wrong existing research domain")
        env = {"PATH": os.defpath, "HOME": str(work), "RISC0_PROVER": "local",
               "RLD_PUBLIC_INVENTORY": str(check_tls.private_file(work / "admission.cbor"))}
        require(command(binary, "profile", env=env) == dict(proof_profile=profile, source_digest=digest),
                "wrong executable profile")
        for role in ["validator", "observer", *(f"replica-{n}" for n in range(2, validators + 1))]:
            home = check_tls.check_folder(work / role)
            for file in ("transport.head", "transport.wallet", "head.cbor"):
                check_tls.private_file(home / file)
            row = command(binary, "node", "inspect", "--store", check_tls.check_folder(home / "store"),
                          "--latest-head", home / "head.cbor", env=env, timeout=300)
            require(row["currency"] == initial["currency"] and row["domain"] == initial["domain"]
                    and row["height"] == row["queued"] == 0 and row["head"] == initial["genesis"],
                    "unexpected existing store")
        return work, manifest, initial
    finally:
        os.close(fd)


def run(root, binaries, validators, seconds, interval, existing_work=None):
    settings(validators, seconds, interval)
    started = time.monotonic()
    source, work = root / "source", root / "ledger"
    digest = stage.stage(source, long_run=True)
    vm = source / "tools/research-vm"
    if binaries is None:
        subprocess.run(["cargo", "build", "--release", "--locked", "-p", "rld", "--bin", "rld"],
                       cwd=source, check=True, env=dict(os.environ, CARGO_TARGET_DIR=str(root / "target")))
        binaries = root / "target/release"
    binary = binaries / "rld"
    prepare_seconds = inventory_seconds = None
    if existing_work is not None:
        work, manifest, initial = existing(existing_work, binary, validators, digest)
    common = ["--work", work, "--bin-dir", binaries]
    genesis = [*PYTHON, vm / "genesis.py"]
    network = [*PYTHON, vm / "network.py"]
    if existing_work is None:
        prepare = time.monotonic()
        manifest = command(*genesis, "prepare", *common, "--validators", str(validators),
                           "--full-replay", timeout=1500)
        prepare_seconds = elapsed(prepare)
    require(manifest["network"] == "research" and manifest["full_replay"] is True
            and manifest["source_digest"] == digest
            and manifest["inventory_keys"] == validators * 131072, "wrong admission inputs")
    interop = check_admission.verify(work, binary)
    if existing_work is None:
        admission = command(*genesis, "prove", *common, timeout=1500)
        initial = command(*genesis, "init", *common, timeout=1500)
        require(admission["status"] == "FULL_INVENTORY_VERIFIED", "expected full inventory")
        inventory_seconds = admission["elapsed_seconds"]
    require(initial["backend"] == longrun.BACKEND and initial["full_replay"] is True
            and initial["status"] == "INITIALIZED" and initial["network"] == "research"
            and initial["validators"] == validators and initial["height"] == 0
            and initial["issued_RLD"] == "0" and identifier(initial["genesis"])
            and all(identifier(initial[k]) == manifest[k] for k in ("currency", "domain")),
            "expected a new zero-balance segmented domain")

    active = work / "endpoints.json"
    sessions, pins, rounds = set(), set(), []
    transport = journals = None
    for index in range(ROUNDS):
        require(not os.path.lexists(active), "stale endpoint listing")
        launched = time.monotonic()
        with subprocess.Popen([*network, "run", *common, "--base-port", "20443",
                               "--read-port", "20081"], stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as child:
            try:
                while not active.exists():
                    require(child.poll() is None and elapsed(launched) < 300, "startup failed")
                    time.sleep(0.25)
                startup = elapsed(launched)
                info = check_tls.load(active)
                roles, observed = check_session(work, info, initial, digest, sessions, pins)
                require(transport in (None, observed), "node identity changed across restart")
                transport = observed
                tls = check_tls.probe(binary, work)
                contact = check_contact.verify(work)
                require(contact["signed_hellos_verified"] == validators + 1
                        and contact["peer_bindings_checked"] == validators * (validators - 1),
                        "incomplete signed hello checks")
                begin = time.monotonic()
                samples, warnings = 0, set()
                while True:
                    require(child.poll() is None and check_tls.load(active) == info, "session changed")
                    status = command(*network, "status", "--work", work)
                    observed, noted = inspect(status, initial, roles)
                    require(journals in (None, observed), "journal head changed")
                    journals = observed
                    samples += 1
                    warnings.update(noted)
                    remaining = begin + seconds - time.monotonic()
                    if remaining <= 0 and samples >= 2:
                        break
                    time.sleep(min(interval, max(0, remaining)))
                duration = elapsed(begin)
                require(child.poll() is None, "node supervisor stopped unexpectedly")
                shutdown = time.monotonic()
                stopped = command(*network, "stop", "--work", work, timeout=55)
                require(stopped == {"status": "STOPPED"} and child.wait(timeout=15) == 0
                        and not os.path.lexists(active), "controlled shutdown failed")
                rounds.append(dict(round=index + 1, startup_seconds=startup,
                                   monitored_seconds=duration, samples=samples,
                                   shutdown_seconds=elapsed(shutdown),
                                   nodes_with_retained_contact_error=len(warnings),
                                   tls=tls, **contact))
            finally:
                if child.poll() is None:
                    child.terminate()
                    try:
                        child.wait(timeout=60)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait()

    return dict(status="IDLE_RESTART_VERIFIED", backend=longrun.BACKEND, source_digest=digest,
                validators=validators, synchronized_nodes=validators + 1, height=0, issued_RLD="0",
                controlled_restarts=len(rounds) - 1, fresh_tls_pins=len(pins),
                stable_transport_digest=transport, stable_journal_digest=journals,
                genesis=initial["genesis"], prepare_seconds=prepare_seconds,
                inventory_check_seconds=inventory_seconds, reused_workspace=existing_work is not None,
                rounds=rounds,
                monitored_seconds=round(sum(r["monitored_seconds"] for r in rounds), 3),
                elapsed_seconds=elapsed(started), **interop)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path)
    parser.add_argument("--existing-work", type=Path, help="preserve and restart a stopped private V5 lab")
    parser.add_argument("--validators", type=int, choices=(1, 4), default=4)
    parser.add_argument("--seconds-per-round", type=int, default=30)
    parser.add_argument("--interval", type=int, default=2)
    args = parser.parse_args()
    if not sys.platform.startswith("linux"):
        sys.exit("Linux required")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="rld-v5-soak-") as folder:
        result = run(Path(folder), args.bin_dir.resolve() if args.bin_dir else None,
                     args.validators, args.seconds_per_round, args.interval, args.existing_work)
        print(json.dumps(result, indent=2))

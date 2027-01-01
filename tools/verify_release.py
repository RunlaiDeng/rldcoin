"""Offline cross-language genesis and file verification. Never execute the kit.

Obtain the trusted verifier, launch pins and manifest digest independently.
Without external pins this verifier accepts only the research distribution.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct

MAINNET = "open-mainnet-2"
CANDIDATE = "mainnet-rehearsal-2"
GENESIS_MESSAGE = "铸造于地球\n愿有一天，地球二字不再多余"
COMMON = {"open_node.py", "LICENSE", "spec/OPEN_POW.md", "spec/ARCHIVE.md", "tools/verify_release.py"}
V2_DOCS = {"docs/RELEASE.zh-CN.md", "docs/HISTORY.zh-CN.md", "spec/SPENDING.md", "spec/V2.md"}
PRODUCTION = COMMON | V2_DOCS | {"mainnet.json"}
RESEARCH = COMMON | V2_DOCS | {"README.md", "network.json", "testnet.json", "rotation.json",
                     "docs/ECONOMY.zh-CN.md", "docs/RESOURCES.zh-CN.md", "docs/TESTNET.zh-CN.md",
                     "docs/READINESS.zh-CN.md", "docs/OPERATIONS.zh-CN.md", "deploy/install_testnet.py",
                     "tools/soak.py", "tools/soak_test.py"}


def profile(domain, start, limit, *, plan=False):
    name = domain.encode("ascii")
    atoms, cap = 10**24, 4_096_000_000 * 10**24
    rotation = domain == "open-rotation-1"
    v2 = domain in (MAINNET, CANDIDATE)
    if v2 and (type(start) is not int or not 0 < start <= 2**64 - 4_096_000_000 or limit != 64):
        raise ValueError("invalid start time or transaction limit for the proposed rules")
    size = 409_600 if rotation else limit * 12_800
    suite = b"/ADD-MLDSA87-TAG02" + struct.pack(">Q", 3) if rotation else b""
    window, difficulty = 32, 64
    if v2:
        suite = b"/V2/MERKLE16/W8-SLOW60/SLH-DSA-SHA2-192s-TAG03" + struct.pack(">Q", 3)
        window, difficulty = 8, 4
    fields = (10, window, 30, difficulty, 2**48, limit, size)
    genesis = (b"RLD-OPEN-POW-1/MLDSA65/ARGON2ID19/ACCOUNTS/NO-ALLOC" + suite +
               struct.pack(">Q", len(name)) + name + b"\x00" +
               struct.pack(">QII7Q", start, 65_536, 3, *fields) +
               cap.to_bytes(16, "big") + atoms.to_bytes(16, "big"))
    if v2:
        message = GENESIS_MESSAGE.encode("utf-8")
        genesis += struct.pack(">Q", len(message)) + message
    net = hashlib.sha256(genesis).hexdigest()
    prefix = b"RLD-OPEN-STATE-2" if v2 else b"RLD-OPEN-STATE-1"
    empty = prefix + struct.pack(">Q", 64) + net.encode("ascii") + bytes(24)
    if v2:
        empty += bytes(32)
    result = dict(domain=domain, start=start, network=net, genesis_parent=net,
                  genesis_state=hashlib.sha256(empty).hexdigest(), genesis_allocation="0",
                  issuance_cap_atoms=str(cap), atoms_per_rld=str(atoms), max_transactions=limit,
                  max_block_bytes=size, monetary=domain == MAINNET and not plan, development=False,
                  plan_only=plan, testnet=domain == "open-testnet-1", candidate=domain == CANDIDATE,
                  target_seconds=10, initial_difficulty=difficulty, window=window, spending="ML-DSA-65",
                  transport="TLS1.3/X25519MLKEM768/ML-DSA-65", mining="Argon2id")
    if rotation:
        result["additional_spending"] = dict(suite="ML-DSA-87", tag="02", from_height=3)
    if v2:
        result["genesis_message"] = GENESIS_MESSAGE
        result["additional_spending"] = dict(suite="SLH-DSA-SHA2-192s", tag="03", from_height=3)
        result["state_commitment"] = "merkle16-v2"
        result["slow_seconds"] = 60
    return result


def pinned(start, network):
    expected = profile(MAINNET, start, 64)
    if network != expected["network"]:
        raise ValueError("mainnet ID does not match the independent genesis calculation")
    return expected


def check_profile(raw, expected):
    def unique(pairs):
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise ValueError("duplicate profile field")
        return obj

    actual = json.loads(raw, object_pairs_hook=unique)
    # Avoid Python's False == 0 and True == 1 when checking flags.
    if json.dumps(actual, sort_keys=True) != json.dumps(expected, sort_keys=True):
        raise ValueError(f"genesis or economics differ for {expected['domain']}")


def inventory(folder):
    lines = []
    for f in sorted(folder.rglob("*")):
        if f.is_symlink():
            raise ValueError("unexpected symlink in release")
        name = f.relative_to(folder).as_posix()
        if f.is_file() and name != "SHA256SUMS":
            data = f.read_bytes()
            if not data:
                raise ValueError(f"empty file in release: {name}")
            lines.append(f"{hashlib.sha256(data).hexdigest()}  {name}\n")
    return "".join(lines).encode("ascii")


def verify(folder, start=None, network=None, manifest_sha256=None):
    monetary = start is not None or network is not None
    if monetary:
        profiles = {"mainnet.json": pinned(start, network)}
    else:
        profiles = {"network.json": profile("open-research", 1798588800, 32),
                    "rotation.json": profile("open-rotation-1", 1798588800, 25),
                    "testnet.json": profile("open-testnet-1", 1798588800, 64)}
    checksums = folder / "SHA256SUMS"
    required = PRODUCTION if monetary else RESEARCH
    files = {f.relative_to(folder).as_posix() for f in folder.rglob("*") if f.is_file() and f != checksums}
    # The previous research distribution (830abb6d) predates the rehearsal documents.
    if not monetary and files.isdisjoint(V2_DOCS):
        required = RESEARCH - V2_DOCS
    if files != required | {"rld"} and files != required | {"rld.exe"}:
        raise ValueError("unexpected files or wrong kit type, check the mainnet pins")
    expected = inventory(folder)
    manifest = checksums.read_bytes()
    digest = hashlib.sha256(manifest).hexdigest()
    if manifest_sha256 is not None and manifest_sha256 != digest:
        raise ValueError("published manifest digest does not match")
    if sorted(expected.splitlines()) != sorted(manifest.splitlines()):
        raise ValueError("file or digest differs from release inventory")
    for filename, expected_profile in profiles.items():
        check_profile((folder / filename).read_bytes(), expected_profile)
    result = dict(files=len(files), manifest_sha256=digest, monetary=monetary)
    if monetary:
        result.update(network=network, start=start)
    else:
        result.update(testnet=profiles["testnet.json"]["network"])
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--start", type=int)
    parser.add_argument("--network")
    parser.add_argument("--manifest-sha256", help="digest of SHA256SUMS from an independent source")
    args = parser.parse_args()
    try:
        print(json.dumps(verify(args.directory, args.start, args.network, args.manifest_sha256)))
    except (ValueError, OSError) as error:
        parser.error(str(error))

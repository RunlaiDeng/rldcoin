"""Offline cross-language check of the public genesis and packaged files.

Compare the SHA256SUMS digest to an independent publication before use. This
script does not execute any code from the directory it checks.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct


def profile(domain, start, limit):
    name = domain.encode("ascii")
    atoms, cap = 10**24, 4_096_000_000 * 10**24
    rotation = domain == "open-rotation-1"
    size = 409_600 if rotation else limit * 12_800
    suite = b"/ADD-MLDSA87-TAG02" + struct.pack(">Q", 3) if rotation else b""
    fields = (10, 32, 30, 64, 2**48, limit, size)
    genesis = (b"RLD-OPEN-POW-1/MLDSA65/ARGON2ID19/ACCOUNTS/NO-ALLOC" + suite +
               struct.pack(">Q", len(name)) + name + b"\x00" +
               struct.pack(">QII7Q", start, 65_536, 3, *fields) +
               cap.to_bytes(16, "big") + atoms.to_bytes(16, "big"))
    net = hashlib.sha256(genesis).hexdigest()
    empty = b"RLD-OPEN-STATE-1" + struct.pack(">Q", 64) + net.encode("ascii") + bytes(24)
    result = dict(domain=domain, start=start, network=net, genesis_parent=net,
                genesis_state=hashlib.sha256(empty).hexdigest(), genesis_allocation="0",
                issuance_cap_atoms=str(cap), atoms_per_rld=str(atoms), max_transactions=limit,
                max_block_bytes=size, monetary=False, development=False, plan_only=False,
                testnet=domain == "open-testnet-1", candidate=False, target_seconds=10,
                initial_difficulty=64, window=32, spending="ML-DSA-65",
                transport="TLS1.3/X25519MLKEM768/ML-DSA-65", mining="Argon2id")
    if rotation:
        result["additional_spending"] = dict(suite="ML-DSA-87", tag="02", from_height=3)
    return result


def verify(folder):
    checksums = folder / "SHA256SUMS"
    files = {f.relative_to(folder).as_posix(): f for f in folder.rglob("*")
             if f.is_file() and f != checksums}
    if any(f.is_symlink() for f in folder.rglob("*")):
        raise ValueError("unexpected symlink in release")
    lines = checksums.read_text(encoding="ascii").splitlines()
    expected = [f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {name}" for name, f in files.items()]
    if sorted(lines) != sorted(expected):
        raise ValueError("file or digest differs from release inventory")
    required = {"rotation.json", "docs/ECONOMY.zh-CN.md", "docs/RESOURCES.zh-CN.md", "network.json", "testnet.json", "open_node.py", "docs/TESTNET.zh-CN.md",
                "docs/READINESS.zh-CN.md", "docs/OPERATIONS.zh-CN.md", "spec/OPEN_POW.md", "spec/ARCHIVE.md",
                "deploy/install_testnet.py", "tools/soak.py", "tools/soak_test.py", "tools/verify_release.py"}
    if not required <= files.keys() or len({"rld", "rld.exe"} & files.keys()) != 1:
        raise ValueError("incomplete deployment kit")
    for filename, name, limit in [("network.json", "open-research", 32),
                                  ("rotation.json", "open-rotation-1", 25),
                                  ("testnet.json", "open-testnet-1", 64)]:
        actual = json.loads(files[filename].read_bytes())
        if actual != profile(name, 1798588800, limit):
            raise ValueError(f"genesis or economics differ for {name}")
    print(json.dumps(dict(files=len(files), manifest_sha256=hashlib.sha256(checksums.read_bytes()).hexdigest(),
                          testnet=actual["network"], monetary=False)))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    verify(parser.parse_args().directory)

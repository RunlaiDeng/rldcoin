#!/usr/bin/env python3
"""Check an actual compiled prover against this tree. Never rewrite the active pin."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
PIN = ROOT / "spec/EXECUTABLE_PROFILE.json"
HISTORY = ROOT / "spec/history/EXECUTABLE_PROFILE_2026-10-20.json"
V4_METER = ROOT / "spec/history/EXECUTABLE_PROFILE_2026-12-29-meter.json"
V4_METER_SHA = "cdc21b0e660750fc5987050449cd54dca6a569ee084d27e58490d62c9c643835"
V4_REPLAY = ROOT / "spec/history/EXECUTABLE_PROFILE_2026-12-29-replay.json"
V4_REPLAY_SHA = "ae09cb5bcb369699222ff11bc861e9312d92c71b2dd9c2386020c153d18a9930"
V4 = ROOT / "spec/history/EXECUTABLE_PROFILE_2026-12-29-v4.json"
V4_SHA = "94b2c66c9ab22319957f4ac2dc015ca2affbe78c33d75e281331e7179adae238"
V3 = ROOT / "spec/history/EXECUTABLE_PROFILE_2026-12-28-v3.json"
V3_SHA = "4810a5639711ab688c45fa3fa791b5cc53846a6594302efbeff6db29338d5c97"
V2 = ROOT / "spec/history/EXECUTABLE_PROFILE_2026-12-26.json"
V2_SHA = "4569c92d5033984611526bd527895d7487ef8514401fc42083c198a34ede56b8"
HISTORY_SHA = "ecb5203df68518bec3048b46aef34986a50c40acfb8c3aec91c1ad903914f4fa"
KERNEL_SHA = "7ffd942e4e8babd771094f549ad080cfea8ecb2c05c986e275c011f41979d921"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def inventory():
    files = [ROOT / n for n in (
        "Cargo.toml", "Cargo.lock", "rust-toolchain.toml", "crates/protocol/Cargo.toml",
        "methods/Cargo.toml", "methods/build.rs", "methods/binding.rs", "methods/guest_build.py",
        "methods/guest/Cargo.toml", "methods/guest/Cargo.lock",
    )]
    for directory in ("crates/protocol/src", "methods/src", "methods/guest/src"):
        files.extend((ROOT / directory).rglob("*.rs"))
    digest = hashlib.sha256()
    entries = []
    for path in sorted(files, key=lambda p: p.relative_to(ROOT).as_posix()):
        name = path.relative_to(ROOT).as_posix().encode()
        data = path.read_bytes()
        for part in (name, data):
            digest.update(len(part).to_bytes(8, "big"))
            digest.update(part)
        entries.append({"path": name.decode(), "sha256": hashlib.sha256(data).hexdigest()})
    return digest.hexdigest(), entries


def observe(prover, second):
    def run(command):
        return json.loads(subprocess.check_output(
            [prover.resolve(), command], cwd=ROOT, timeout=30
        ))

    history = HISTORY.read_bytes()
    require(hashlib.sha256(history).hexdigest() == HISTORY_SHA, "historical profile changed")
    require(hashlib.sha256(V2.read_bytes()).hexdigest() == V2_SHA, "historical v2 changed")
    require(hashlib.sha256(V3.read_bytes()).hexdigest() == V3_SHA, "historical v3 changed")
    require(hashlib.sha256(V4.read_bytes()).hexdigest() == V4_SHA, "historical v4 changed")
    require(hashlib.sha256(V4_REPLAY.read_bytes()).hexdigest() == V4_REPLAY_SHA,
            "historical v4 replay profile changed")
    require(hashlib.sha256(V4_METER.read_bytes()).hexdigest() == V4_METER_SHA,
            "historical 3.0.6 cost profile changed")
    binding = run("binding")
    require(binding["format"] == "RLD-EXECUTABLE-PROFILE-2", "unknown binding format")
    source, files = inventory()
    require(binding["source_digest"] == source and binding["source_files"] == files,
            "stale prover or incomplete source inventory")
    measured = run("profile")
    require(binding["proof_profile"] == measured, "embedded/runtime profiles differ")
    # Observed independently with the locked 3.2.0 SDK. Earlier control
    # roots and receipts are incompatible and retained for history only.
    original = {
        "backend": "risc0-zkvm-3.2.0-succinct",
        "control_root": "361e9e5b78c94f38bce5bb51b4c8c0464ade2e6b1a57500bb857a33443d0d775",
        "verifier_parameters": "d6f799c1857ba2e9471f6eaae59ddea2e2763c2cc9489429ae4ef10b073dd5c2",
        "native_image": None,
        "controller_image": None,
    }
    require(set(measured) == set(original), "unexpected proof fields")
    for key in ("backend", "control_root", "verifier_parameters"):
        require(measured[key] == original[key], f"unreviewed change to {key}")
    artifacts = binding["guest_artifacts"]
    require(artifacts["kernel_sha256"] == KERNEL_SHA, "unexpected compatibility kernel")
    if second:
        log = json.loads((second / "build.json").read_bytes())
        command = log["command"]
        require(log["status"] == 0 and
                all(flag in command for flag in ("--offline", "--locked", "--release")) and
                "-Dwarnings" in log["flags"], "missing locked clean build record")
    for role in ("native", "controller"):
        image = bytes.fromhex(measured[role + "_image"])
        require(len(image) == 32 and any(image), f"invalid {role} image")
        program = artifacts[role]
        require(len(bytes.fromhex(program["program_sha256"])) == 32 and
                len(bytes.fromhex(program["user_sha256"])) == 32 and
                program["program_bytes"] > program["user_bytes"] > 0, f"invalid {role} evidence")
        if second:
            data = (second / (role + ".elf")).read_bytes()
            require(log[role] == program["user_sha256"] and
                    len(data) == program["user_bytes"] and
                    hashlib.sha256(data).hexdigest() == program["user_sha256"],
                    f"second independent {role} build differs")
    require(measured["controller_image"] != measured["native_image"], "identical program IDs")
    return binding


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prover", type=Path, default=ROOT / "target/release/rld-prover")
    parser.add_argument("--second", type=Path, help="directory from an independent clean guest build")
    parser.add_argument("--candidate", type=Path, help="write a NEW review file instead of checking the active pin")
    args = parser.parse_args()
    if args.candidate and not args.second:
        parser.error("a new candidate needs an independent clean build via --second")
    try:
        binding = observe(args.prover, args.second)
        if args.candidate:
            require(args.candidate.resolve() not in (PIN, HISTORY, V2, V3, V4, V4_REPLAY, V4_METER), "cannot overwrite profiles")
            with args.candidate.open("x", encoding="utf-8") as output:
                json.dump(binding, output, indent=2)
                output.write("\n")
        else:
            require(json.loads(PIN.read_bytes()) == binding, "measured build differs from active profile")
        print(json.dumps({"source_digest": binding["source_digest"],
                          "proof_profile": binding["proof_profile"],
                          "second_pair_compared": args.second is not None}, indent=2))
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError) as error:
        parser.exit(1, f"profile check failed: {error}\n")


if __name__ == "__main__":
    main()

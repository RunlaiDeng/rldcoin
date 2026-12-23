#!/usr/bin/env python3
"""Observe the two *already compiled* executables and guest build artifacts.

Runs only their read-only "profile" commands. Does not compile, execute a
guest, produce or verify a receipt, authenticate an independent environment,
or qualify A01. The normal CI target is one debug host build.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

PROFILE_FIELDS = {"native_image", "controller_image", "control_root",
                  "verifier_parameters", "backend"}
DIGEST = re.compile(r"[0-9a-f]{64}")
MAX_JSON = 64 * 1024


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_pairs(items):
    result = {}
    for key, value in items:
        require(key not in result, "duplicate JSON key")
        result[key] = value
    return result


def parse_json(data):
    require(len(data) <= MAX_JSON, "profile JSON exceeds size bound")
    return json.loads(data, object_pairs_hook=unique_pairs)


def describe(path):
    require(path.is_file(), "expected regular build artifact")
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(256 * 1024), b""):
            digest.update(chunk)
            size += len(chunk)
    require(size > 0, "empty build artifact")
    return {"bytes": size, "sha256": digest.hexdigest()}


def read_profile(path):
    path = path.resolve(strict=True)
    require(path.is_file(), "compiled profile executable missing")
    completed = subprocess.run([str(path), "profile"], capture_output=True,
                               check=True, timeout=20)
    return parse_json(completed.stdout)


def read_binding(path):
    with path.open("rb") as handle:
        spec = parse_json(handle.read(MAX_JSON + 1))
    require(type(spec) is dict and spec.get("format") == "RLD-EXECUTABLE-PROFILE-1",
            "unexpected binding format")
    source = spec.get("source_digest")
    wanted = spec.get("proof_profile")
    require(type(source) is str and DIGEST.fullmatch(source), "invalid source digest")
    require(type(wanted) is dict and set(wanted) == PROFILE_FIELDS, "unexpected binding fields")
    for k in PROFILE_FIELDS - {"backend"}:
        require(type(wanted[k]) is str and DIGEST.fullmatch(wanted[k]), "invalid binding digest")
    require(type(wanted["backend"]) is str and bool(wanted["backend"]), "invalid backend")
    return source, wanted


def observe_methods(target, build):
    target = target.resolve(strict=True)
    generated = list(build.glob("rld-methods-*/out/methods.rs"))
    require(len(generated) == 1, "expected exactly one generated rld-methods methods.rs")
    methods = generated[0].resolve(strict=True)
    require(methods.is_relative_to(target), "generated methods.rs outside build target")
    with methods.open("rb") as stream:
        raw = stream.read(MAX_JSON + 1)
    require(len(raw) <= MAX_JSON, "generated methods.rs exceeds size bound")
    source = raw.decode("utf-8")
    evidence = {"generated_methods": describe(methods)}
    paths = set()
    for role in ("NATIVE", "CONTROLLER"):
        path_values = re.findall(r"^pub const " + role + r'_PATH: &str = ("[^"\n]+");$', source, re.M)
        included = re.findall(r"^pub const " + role + r'_ELF: &\[u8\] = include_bytes!\(("[^"\n]+")\);$', source, re.M)
        require(len(path_values) == len(included) == 1 and path_values == included,
                role + ": expected a single explicit embedded program path")
        recorded_path = Path(json.loads(path_values[0]))
        require(recorded_path.is_absolute() and recorded_path.suffix == ".bin",
                role + ": unexpected RISC Zero combined program path")
        program = recorded_path.resolve(strict=True)
        user_elf = recorded_path.with_suffix("").resolve(strict=True)
        require(program.is_relative_to(target) and user_elf.is_relative_to(target),
                role + ": program outside build target")
        require(program not in paths and user_elf not in paths and program != user_elf,
                role + ": duplicate program paths")
        paths.update((program, user_elf))
        evidence[role.lower()] = {"combined_program": describe(program), "user_elf": describe(user_elf)}
    return evidence


def observe(spec, host, prover, target, build):
    report = {
        "format": "RLD-COMPILED-PROFILE-OBSERVATION-1",
        "scope": "one existing local build",
        "performed_proving": False,
        "cross_platform_reproduction_established": False,
        "a01_passed": False,
        "mainnet_ready": False,
    }
    try:
        source, expected = read_binding(spec)
        report["binding"] = {"file": describe(spec), "source_digest": source,
                             "expected_profile": expected}
        report["host_executable"] = describe(host)
        report["actual_host_profile"] = read_profile(host)
        report["prover_executable"] = describe(prover)
        report["actual_prover_profile"] = read_profile(prover)
        report["host_matches_lock"] = report["actual_host_profile"] == {
            "source_digest": source, "proof_profile": expected}
        actual_prover = report["actual_prover_profile"]
        require(type(actual_prover) is dict, "unexpected actual prover profile")
        report["prover_matches_lock"] = actual_prover == expected
        report["prover_mismatched_fields"] = sorted(
            k for k in set(actual_prover) | set(expected) if
            k not in actual_prover or k not in expected or actual_prover[k] != expected[k])
        report["risc0_build_artifacts"] = observe_methods(target, build)
    except (ValueError, TypeError, OSError, subprocess.SubprocessError) as error:
        report["result"] = "COMPILED_PROFILE_OBSERVATION_INCOMPLETE"
        # Do not include child output or arbitrary environment data on errors.
        report["error"] = str(error) if isinstance(error, ValueError) else type(error).__name__
        return report, 2
    if not (report["host_matches_lock"] and report["prover_matches_lock"]):
        report["result"] = "COMPILED_PROFILE_MISMATCH"
        return report, 3
    report["result"] = "COMPILED_PROFILE_OBSERVATION_MATCH_ONLY"
    return report, 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("spec", "host", "prover", "target", "build"):
        parser.add_argument("--" + key, required=True, type=Path)
    args = parser.parse_args()
    report, status = observe(args.spec, args.host, args.prover, args.target, args.build)
    print(json.dumps(report, indent=2, sort_keys=True))
    raise SystemExit(status)


if __name__ == "__main__":
    main()

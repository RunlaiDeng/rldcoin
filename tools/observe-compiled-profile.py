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
import shutil
import subprocess

PROFILE_FIELDS = {"native_image", "controller_image", "control_root",
                  "verifier_parameters", "backend"}
DIGEST = re.compile(r"[0-9a-f]{64}")
MAX_JSON = 64 * 1024
MAX_BINARY = 32 * 1024 * 1024
ROLES = ("native", "controller")
METHOD_FILES = {"methods.rs", *(role + ext for role in ROLES for ext in (".bin", ".user.elf"))}
BUNDLE_FORMAT = "RLD-COMPILED-PROFILE-EVIDENCE-1"
BUNDLE_FILES = METHOD_FILES | {"binding.json", "build-inputs.txt", "observation.json"}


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


def locate_methods(target, build):
    target = target.resolve(strict=True)
    generated = list(build.glob("rld-methods-*/out/methods.rs"))
    require(len(generated) == 1, "expected exactly one generated rld-methods methods.rs")
    methods = generated[0].resolve(strict=True)
    require(methods.is_relative_to(target), "generated methods.rs outside build target")
    with methods.open("rb") as stream:
        raw = stream.read(MAX_JSON + 1)
    require(len(raw) <= MAX_JSON, "generated methods.rs exceeds size bound")
    source = raw.decode("utf-8")
    files = {"methods.rs": methods}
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
        files[role.lower() + ".bin"] = program
        files[role.lower() + ".user.elf"] = user_elf
    return files


def evidence_limit(name):
    return MAX_BINARY if name.endswith((".elf", ".bin")) else MAX_JSON


def evidence_fingerprint(path, limit):
    require(path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= limit,
            "missing, oversized, or non-regular evidence file")
    fingerprint = describe(path)
    require(fingerprint["bytes"] <= limit, "evidence file grew across read")
    return fingerprint


def method_fingerprints(files):
    return {
        "generated_methods": evidence_fingerprint(files["methods.rs"], MAX_JSON),
        **{role: {"combined_program": evidence_fingerprint(files[role + ".bin"], MAX_BINARY),
                  "user_elf": evidence_fingerprint(files[role + ".user.elf"], MAX_BINARY)}
           for role in ROLES},
    }


def json_text(value):
    return json.dumps(value, indent=2, sort_keys=True) + "\n"


def preserve(directory, provenance, spec, files, report):
    # Input files are explicitly selected; no workspace, env dump or wallet.
    inputs = {**files, "binding.json": spec, "build-inputs.txt": provenance}
    manifest = {"format": BUNDLE_FORMAT, "files": {}}
    directory.mkdir(mode=0o700, exist_ok=False)
    try:
        for name, src in sorted(inputs.items()):
            limit = evidence_limit(name)
            before = evidence_fingerprint(src, limit)
            dst = directory / name
            with src.open("rb") as reader, dst.open("xb") as writer:
                for chunk in iter(lambda: reader.read(256 * 1024), b""):
                    writer.write(chunk)
                    require(writer.tell() <= limit, "evidence copy exceeded bound")
            after = evidence_fingerprint(dst, limit)
            require(before == after, "build evidence changed during copy")
            manifest["files"][name] = after
        require(method_fingerprints({name: directory / name for name in METHOD_FILES}) ==
                report["risc0_build_artifacts"] and
                manifest["files"]["binding.json"] == report["binding"]["file"],
                "archived build files differ from the observation")
        with (directory / "observation.json").open("x", encoding="utf-8") as stream:
            stream.write(json_text(report))
        manifest["files"]["observation.json"] = evidence_fingerprint(directory / "observation.json", MAX_JSON)
        with (directory / "manifest.json").open("x", encoding="utf-8") as stream:
            stream.write(json_text(manifest))
    except (ValueError, OSError):
        shutil.rmtree(directory)
        raise


def read_bundle(directory):
    def json_file(name):
        path = directory / name
        evidence_fingerprint(path, MAX_JSON)
        with path.open("rb") as stream:
            return parse_json(stream.read(MAX_JSON + 1))

    manifest = json_file("manifest.json")
    require(type(manifest) is dict and manifest.get("format") == BUNDLE_FORMAT and
            type(manifest.get("files")) is dict and set(manifest["files"]) == BUNDLE_FILES and
            {path.name for path in directory.iterdir()} == BUNDLE_FILES | {"manifest.json"},
            "unexpected evidence bundle layout")
    for name, expected in manifest["files"].items():
        require(evidence_fingerprint(directory / name, evidence_limit(name)) == expected,
                "evidence digest mismatch: " + name)
    report = json_file("observation.json")
    require(type(report) is dict and report.get("format") == "RLD-COMPILED-PROFILE-OBSERVATION-1" and
            all(report.get(key) is False for key in
                ("a01_passed", "performed_proving", "mainnet_ready", "cross_platform_reproduction_established")),
            "expected a non-qualifying build observation")
    require(report.get("risc0_build_artifacts") ==
            method_fingerprints({name: directory / name for name in METHOD_FILES}) and
            type(report.get("binding")) is dict and
            report["binding"].get("file") == manifest["files"]["binding.json"],
            "observation does not describe its evidence files")
    _, expected = read_binding(directory / "binding.json")
    prover = report.get("actual_prover_profile")
    require(type(prover) is dict and set(prover) == set(expected) and
            all(type(prover[key]) is str and DIGEST.fullmatch(prover[key])
                for key in PROFILE_FIELDS - {"backend"}),
            "invalid observed prover profile")
    return report, manifest["files"]


def compare_evidence(left, right):
    first, one = read_bundle(left)
    second, two = read_bundle(right)
    return {
        "format": "RLD-COMPILED-PROFILE-EVIDENCE-COMPARISON-1",
        "a01_passed": False,
        "mainnet_ready": False,
        "same_binding": one["binding.json"] == two["binding.json"],
        "same_recorded_build_inputs": one["build-inputs.txt"] == two["build-inputs.txt"],
        "roles": {role: {
            "same_user_elf": one[role + ".user.elf"] == two[role + ".user.elf"],
            "same_combined_program": one[role + ".bin"] == two[role + ".bin"],
            "same_observed_image": first["actual_prover_profile"][role + "_image"] ==
                                   second["actual_prover_profile"][role + "_image"],
        } for role in ROLES},
    }


def observe(spec, host, prover, target, build, capture=None, provenance=None):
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
        files = locate_methods(target, build)
        report["risc0_build_artifacts"] = method_fingerprints(files)
        match = report["host_matches_lock"] and report["prover_matches_lock"]
        report["result"] = "COMPILED_PROFILE_OBSERVATION_MATCH_ONLY" if match else "COMPILED_PROFILE_MISMATCH"
        if capture:
            preserve(capture, provenance, spec, files, report)
    except (ValueError, TypeError, OSError, subprocess.SubprocessError) as error:
        report["result"] = "COMPILED_PROFILE_OBSERVATION_INCOMPLETE"
        # Do not include child output or arbitrary environment data on errors.
        report["error"] = str(error) if isinstance(error, ValueError) else type(error).__name__
        return report, 2
    return report, 0 if match else 3


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("spec", "host", "prover", "target", "build"):
        parser.add_argument("--" + key, type=Path)
    parser.add_argument("--capture", type=Path, help="new directory for verified build evidence")
    parser.add_argument("--provenance", type=Path, help="allowlisted runner and exact guest build inputs")
    parser.add_argument("--compare-evidence", nargs=2, type=Path, metavar=("LEFT", "RIGHT"))
    args = parser.parse_args()
    inputs = (args.spec, args.host, args.prover, args.target, args.build)
    if args.compare_evidence:
        if any((*inputs, args.capture, args.provenance)):
            parser.error("comparison cannot be combined with observation inputs")
        try:
            print(json_text(compare_evidence(*args.compare_evidence)), end="")
        except (OSError, ValueError, TypeError) as error:
            print(json_text({"result": "INVALID_EVIDENCE_BUNDLE",
                             "error": str(error) if isinstance(error, ValueError) else type(error).__name__}), end="")
            raise SystemExit(2)
        return
    if not all(inputs) or bool(args.capture) != bool(args.provenance):
        parser.error("observation requires --spec, --host, --prover, --target and --build; "
                     "--capture requires --provenance and vice versa")
    report, status = observe(*inputs, capture=args.capture, provenance=args.provenance)
    print(json_text(report), end="")
    raise SystemExit(status)


if __name__ == "__main__":
    main()

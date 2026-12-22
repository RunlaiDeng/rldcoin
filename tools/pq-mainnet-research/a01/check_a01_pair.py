#!/usr/bin/env python3
"""Compare two exported A01 provenance manifests against exact published spec.

This is a read-only comparison helper. It does not build, launch, independently
authenticate an operator, validate a proof, or qualify A01 by itself.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import unittest

MAX_BYTES = 64 * 1024
LOCK_SHA = "ecb5203df68518bec3048b46aef34986a50c40acfb8c3aec91c1ad903914f4fa"
SOURCE = "7a63a391b3b142d581657e1d2f905609a2008813"
EXPECTED_SOURCE_DIGEST = "59d9f434ac9a3aec35932742dd0c79096e52c811e00b517bf963fd14b79e596c"
T1 = "ca0537810764cf03c067b103402ca94f42262c9e95d13b95a8bcff38e9b162ee"
T2 = "9c4942dd1f2398e495a85b7246f21784172e2d78043613047627bf9ca1d982c8"
IMAGES = {
    "native_image": "19d1c0f2ac0ed06c0d50906dd1c6f616b003f971397c2849df31888d3f6741aa",
    "controller_image": "2a8d75f7bcbf29359122f8785e5372ac0000f7b25368d90615756418c9577b8b",
    "control_root": "a54dc85ac99f851c92d7c96d7318af41dbe7c0194edfcc37eb4d422a998c1f56",
    "verifier_parameters": "ece5e9b8ae2cd6ea6b1827b464ff0348f9a7f4decd269c0087fdfd75098da013",
    "backend": "risc0-zkvm-3.0.6-succinct",
}
DIGEST = re.compile(r"[a-f0-9]{64}", re.ASCII)
LABEL = re.compile(r"[a-zA-Z0-9_.-]{1,64}", re.ASCII)

def require(flag, failure: str):
    if not flag:
        raise ValueError(failure)

def pairs_equal_fields(have: dict, wanted: dict, stage: str):
    require(type(have) is dict and set(have) == set(wanted), stage + ":field_set")
    wrong = [k for k in wanted if have[k] != wanted[k]]
    require(not wrong, stage + ":mismatch:" + ",".join(wrong))

def uniquify(fields):
    result = {}
    for key, value in fields:
        require(key not in result, "duplicate_json_key")
        result[key] = value
    return result

def read_json(path: Path, expected_sha256: str | None = None):
    with path.open("rb") as f:
        data = f.read(MAX_BYTES + 1)
    require(len(data) <= MAX_BYTES, "large_input")
    if expected_sha256 is not None:
        require(hashlib.sha256(data).hexdigest() == expected_sha256, "published_profile_sha")
    return json.loads(data, object_pairs_hook=uniquify)

def check_one(build: dict, profile: dict, name: str):
    for k, value in (
        ("format", "RLD-A01-OBSERVED-BUILD-1"),
        ("source_commit", SOURCE),
        ("profile_file_sha256", LOCK_SHA),
        ("source_digest", EXPECTED_SOURCE_DIGEST),
        ("host_lock_sha256", T1),
        ("guest_lock_sha256", T2),
        ("tested_originals", True),
        ("worktree_clean_pre_and_post", True),
        ("guest_locked_flag_observed", True),
    ):
        require(type(build.get(k)) is type(value) and build.get(k) == value, name + ":" + k)
    for k in ("build_scope", "platform", "operator"):
        require(type(build.get(k)) is str and LABEL.fullmatch(build[k]), name + ":" + k)
    for k in (
        "rustc_version_vv_sha256", "cargo_version_vv_sha256", "guest_toolchain_archive_sha256",
        "guest_rustc_version_vv_sha256", "guest_rustc_args_log_sha256",
        "rld_sha256", "rld_prover_sha256", "native_embedded_program_sha256",
        "controller_embedded_program_sha256", "full_release_log_sha256",
    ):
        v = build.get(k)
        require(type(v) is str and DIGEST.fullmatch(v) and v != "0"*64, name + ":" + k)
    pairs_equal_fields(build.get("actual_host_profile"), profile, name + ":host")
    pairs_equal_fields(build.get("actual_prover_profile"), profile, name + ":prover")

def compare(spec: dict, a: dict, b: dict) -> dict:
    require(spec.get("source_digest") == EXPECTED_SOURCE_DIGEST, "spec_source_digest")
    pairs_equal_fields(spec.get("proof_profile"), IMAGES, "spec")
    check_one(a, IMAGES, "first")
    check_one(b, IMAGES, "second")
    for k in ("build_scope", "platform", "operator"):
        require(a[k] != b[k], "duplicate_" + k)
    # Not a substitute for the human's verification of the original logs, independent
    # environments and direct execution. Platform executables needn't be byte identical.
    return {
        "result": "RECORDED_FIELDS_MATCH_ONLY",
        "independence_established_by_this_script": False,
        "executed_build_or_prover": False,
        "a01_passed_by_this_script": False,
        "mainnet_readiness_established": False,
    }

def sample(i: int):
    fields = {
        "format": "RLD-A01-OBSERVED-BUILD-1", "source_commit": SOURCE,
        "profile_file_sha256": LOCK_SHA, "source_digest": EXPECTED_SOURCE_DIGEST,
        "host_lock_sha256": T1, "guest_lock_sha256": T2,
        "tested_originals": True, "worktree_clean_pre_and_post": True,
        "guest_locked_flag_observed": True,
        "build_scope": "synthetic-" + str(i), "platform": "test-platform-" + str(i),
        "operator": "mock-" + str(i), "actual_host_profile": dict(IMAGES),
        "actual_prover_profile": dict(IMAGES),
    }
    for label in (
        "rustc_version_vv_sha256", "cargo_version_vv_sha256", "guest_toolchain_archive_sha256",
        "guest_rustc_version_vv_sha256", "guest_rustc_args_log_sha256",
        "rld_sha256", "rld_prover_sha256", "native_embedded_program_sha256",
        "controller_embedded_program_sha256", "full_release_log_sha256",
    ):
        fields[label] = hashlib.sha256(f"fixture{i}:{label}".encode()).hexdigest()
    return fields

SPEC_FIXTURE = {"source_digest": EXPECTED_SOURCE_DIGEST, "proof_profile": IMAGES}

class CompareTests(unittest.TestCase):
    def test_matching_manifests_never_qualify_themselves(self):
        result = compare(SPEC_FIXTURE, sample(1), sample(2))
        self.assertEqual(result["result"], "RECORDED_FIELDS_MATCH_ONLY")
        self.assertFalse(result["a01_passed_by_this_script"])

    def test_original_linux_prover_pair_refuses_even_if_host_agrees(self):
        linux = sample(1)
        linux["actual_prover_profile"].update(
            native_image="e20310a833c570adf4812433e31c29a05d7628da24c7838639284755a4dca932",
            controller_image="8fd5d5a987476256fc18af2b9ec28f8c98041a5e15379287f7e0ca0496e538e1",
        )
        with self.assertRaisesRegex(ValueError, "actual_prover_profile|prover:mismatch:native_image,controller_image"):
            compare(SPEC_FIXTURE, linux, sample(2))

    def test_cannot_replace_the_expected_image_spec_or_relabel_guest_lock(self):
        changed_spec = {"source_digest": EXPECTED_SOURCE_DIGEST,
                        "proof_profile": {**IMAGES, "native_image": "f"*64}}
        with self.assertRaisesRegex(ValueError, "spec:mismatch:native_image"):
            compare(changed_spec, sample(1), sample(2))
        changed = sample(1)
        changed["guest_locked_flag_observed"] = False
        with self.assertRaisesRegex(ValueError, "guest_locked_flag_observed"):
            compare(SPEC_FIXTURE, changed, sample(2))

    def test_renamed_same_platform_and_duplicate_json_refuse(self):
        other = sample(2)
        other["platform"] = sample(1)["platform"]
        with self.assertRaisesRegex(ValueError, "duplicate_platform"):
            compare(SPEC_FIXTURE, sample(1), other)
        with self.assertRaisesRegex(ValueError, "duplicate_json_key"):
            json.loads('{"probe":1,"probe":2}', object_pairs_hook=uniquify)

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--published-profile", type=Path)
    p.add_argument("--first", type=Path)
    p.add_argument("--second", type=Path)
    p.add_argument("--self-test", action="store_true")
    args = p.parse_args()
    if args.self_test:
        unittest.main(argv=["a01-comparison"], verbosity=2)
        return
    if not (args.published_profile and args.first and args.second):
        p.error("supply --published-profile, --first and --second; or --self-test")
    try:
        spec = read_json(args.published_profile, LOCK_SHA)
        result = compare(spec, read_json(args.first), read_json(args.second))
    except (ValueError, TypeError, AttributeError, OSError) as e:
        p.exit(2, f"A01 recorded comparison failed: {e}\n")
    print(json.dumps(result, indent=2))

if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Compare two exported A01 provenance manifests against exact published spec.

This is a read-only comparison helper. It does not build, launch, independently
authenticate an operator, validate a proof, or qualify A01 by itself.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile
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
# Published SHA-256 and exact byte sizes from risc0/rust release r0.1.88.0.
# Different host architectures legitimately use different vendor archives.
GUEST_RELEASE = "r0.1.88.0"
GUEST_ASSETS = {
    "x86_64-unknown-linux-gnu": {
        "file": "rust-toolchain-x86_64-unknown-linux-gnu.tar.gz",
        "bytes": 490_849_318,
        "sha256": "222651797ba58f0bafd959191a48d23b35b3266d9e082fc49fb4d84733064fce",
    },
    "aarch64-apple-darwin": {
        "file": "rust-toolchain-aarch64-apple-darwin.tar.gz",
        "bytes": 406_152_725,
        "sha256": "f3d6a3dbe09536f7166cff53fd5ded632a0b5409b7cfaa5202423f6c3323c04c",
    },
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

def verify_archive_bytes(path: Path, expected: dict) -> None:
    """Stream an already authorized local file only; do not fetch/extract it."""
    require(stat.S_ISREG(path.stat().st_mode), "guest_archive_not_regular")
    digest = hashlib.sha256()
    with path.open("rb") as archive:
        st = os.fstat(archive.fileno())
        require(stat.S_ISREG(st.st_mode), "guest_archive_not_regular")
        require(st.st_size == expected["bytes"], "guest_archive_size")
        remaining = expected["bytes"]
        while remaining:
            block = archive.read(min(1 << 20, remaining))
            require(bool(block), "guest_archive_short_read")
            digest.update(block)
            remaining -= len(block)
        require(not archive.read(1), "guest_archive_grew_during_read")
    require(digest.hexdigest() == expected["sha256"], "guest_archive_sha256")


def check_guest_archive(platform: str, path: Path) -> dict:
    require(platform in GUEST_ASSETS, "guest_archive_platform_not_in_reviewed_release_matrix")
    expected = GUEST_ASSETS[platform]
    verify_archive_bytes(path, expected)
    return {"platform": platform, **expected}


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
    platform = build["platform"]
    require(platform in GUEST_ASSETS, name + ":platform_not_in_reviewed_release_matrix")
    require(
        build.get("guest_toolchain_archive_sha256") == GUEST_ASSETS[platform]["sha256"],
        name + ":guest_toolchain_archive_platform_mismatch",
    )
    for k in (
        "rustc_version_vv_sha256", "cargo_version_vv_sha256",
        "guest_rustc_version_vv_sha256", "guest_rustc_args_log_sha256",
        "rld_sha256", "rld_prover_sha256", "native_embedded_program_sha256",
        "controller_embedded_program_sha256", "full_release_log_sha256",
    ):
        v = build.get(k)
        require(type(v) is str and DIGEST.fullmatch(v) and v != "0"*64, name + ":" + k)
    pairs_equal_fields(build.get("actual_host_profile"), profile, name + ":host")
    pairs_equal_fields(build.get("actual_prover_profile"), profile, name + ":prover")

def compare(spec: dict, a: dict, b: dict, first_archive: Path | None = None,
            second_archive: Path | None = None) -> dict:
    require(spec.get("source_digest") == EXPECTED_SOURCE_DIGEST, "spec_source_digest")
    pairs_equal_fields(spec.get("proof_profile"), IMAGES, "spec")
    check_one(a, IMAGES, "first")
    check_one(b, IMAGES, "second")
    for k in ("build_scope", "platform", "operator"):
        require(a[k] != b[k], "duplicate_" + k)
    archives_checked = {}
    for label, build, artifact in (("first", a, first_archive), ("second", b, second_archive)):
        if artifact is not None:
            archives_checked[label] = check_guest_archive(build["platform"], artifact)
    # Not a substitute for the human's verification of the original logs, independent
    # environments and direct execution. Platform executables needn't be byte identical.
    return {
        "result": "RECORDED_FIELDS_MATCH_ONLY",
        "guest_toolchain_release": GUEST_RELEASE,
        "guest_toolchain_archives_read_and_hashed": archives_checked,
        "independence_established_by_this_script": False,
        "executed_build_or_prover": False,
        "a01_passed_by_this_script": False,
        "mainnet_readiness_established": False,
    }

def sample(i: int):
    platform = tuple(GUEST_ASSETS)[i - 1]
    fields = {
        "format": "RLD-A01-OBSERVED-BUILD-1", "source_commit": SOURCE,
        "profile_file_sha256": LOCK_SHA, "source_digest": EXPECTED_SOURCE_DIGEST,
        "host_lock_sha256": T1, "guest_lock_sha256": T2,
        "tested_originals": True, "worktree_clean_pre_and_post": True,
        "guest_locked_flag_observed": True,
        "build_scope": "synthetic-" + str(i), "platform": platform,
        "guest_toolchain_archive_sha256": GUEST_ASSETS[platform]["sha256"],
        "operator": "mock-" + str(i), "actual_host_profile": dict(IMAGES),
        "actual_prover_profile": dict(IMAGES),
    }
    for label in (
        "rustc_version_vv_sha256", "cargo_version_vv_sha256",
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
        self.assertEqual(result["guest_toolchain_archives_read_and_hashed"], {})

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
        other["guest_toolchain_archive_sha256"] = sample(1)["guest_toolchain_archive_sha256"]
        with self.assertRaisesRegex(ValueError, "duplicate_platform"):
            compare(SPEC_FIXTURE, sample(1), other)
        with self.assertRaisesRegex(ValueError, "duplicate_json_key"):
            json.loads('{"probe":1,"probe":2}', object_pairs_hook=uniquify)

    def test_wrong_but_genuine_vendor_archive_refuses_for_the_other_platform(self):
        first, second = sample(1), sample(2)
        second["guest_toolchain_archive_sha256"] = first["guest_toolchain_archive_sha256"]
        with self.assertRaisesRegex(ValueError, "second:guest_toolchain_archive_platform_mismatch"):
            compare(SPEC_FIXTURE, first, second)

    def test_unknown_architecture_and_unpinned_archive_refuse(self):
        unknown = sample(2)
        unknown["platform"] = "unreviewed-platform"
        with self.assertRaisesRegex(ValueError, "platform_not_in_reviewed_release_matrix"):
            compare(SPEC_FIXTURE, sample(1), unknown)
        other = sample(2)
        other["guest_toolchain_archive_sha256"] = "f" * 64
        with self.assertRaisesRegex(ValueError, "guest_toolchain_archive_platform_mismatch"):
            compare(SPEC_FIXTURE, sample(1), other)

    def test_archive_bytes_are_measured_not_accepted_as_declared_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "local-fixture.archive"
            content = b"fixture"
            expected = {"bytes": len(content), "sha256": hashlib.sha256(content).hexdigest()}
            path.write_bytes(content)
            verify_archive_bytes(path, expected)
            path.write_bytes(b"differs")
            with self.assertRaisesRegex(ValueError, "guest_archive_sha256"):
                verify_archive_bytes(path, expected)
            path.write_bytes(b"size")
            with self.assertRaisesRegex(ValueError, "guest_archive_size"):
                verify_archive_bytes(path, expected)
            with self.assertRaisesRegex(ValueError, "guest_archive_not_regular"):
                verify_archive_bytes(Path(tmp), expected)

    def test_an_optional_file_cannot_be_counted_without_recalculation(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "wrong-size.archive"
            path.write_bytes(b"fixture")
            with self.assertRaisesRegex(ValueError, "guest_archive_size"):
                compare(SPEC_FIXTURE, sample(1), sample(2), first_archive=path)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--published-profile", type=Path)
    p.add_argument("--first", type=Path)
    p.add_argument("--second", type=Path)
    p.add_argument("--first-guest-archive", type=Path)
    p.add_argument("--second-guest-archive", type=Path)
    p.add_argument("--check-guest-archive", nargs=2, metavar=("PLATFORM", "PATH"))
    p.add_argument("--self-test", action="store_true")
    args = p.parse_args()
    if args.self_test:
        unittest.main(argv=["a01-comparison"], verbosity=2)
        return
    if args.check_guest_archive:
        if any((args.published_profile, args.first, args.second,
                args.first_guest_archive, args.second_guest_archive)):
            p.error("standalone archive mode cannot be combined with comparison mode")
        platform, path = args.check_guest_archive
        try:
            artifact = check_guest_archive(platform, Path(path))
        except (ValueError, OSError) as e:
            p.exit(2, f"A01 guest archive check failed: {e}\n")
        print(json.dumps({
            "result": "GUEST_ARCHIVE_BYTES_MATCH_ONLY",
            "guest_toolchain_release": GUEST_RELEASE,
            "archive": artifact,
            "executed_build_or_prover": False,
            "a01_passed_by_this_script": False,
        }, indent=2))
        return
    if not (args.published_profile and args.first and args.second):
        p.error("supply comparison arguments, --check-guest-archive or --self-test")
    try:
        spec = read_json(args.published_profile, LOCK_SHA)
        result = compare(spec, read_json(args.first), read_json(args.second),
                         args.first_guest_archive, args.second_guest_archive)
    except (ValueError, TypeError, AttributeError, OSError) as e:
        p.exit(2, f"A01 recorded comparison failed: {e}\n")
    print(json.dumps(result, indent=2))

if __name__ == "__main__":
    main()

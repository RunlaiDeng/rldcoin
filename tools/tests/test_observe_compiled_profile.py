#!/usr/bin/env python3
"""Synthetic no-value fixture regressions for the read-only collector."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

COLLECT = Path(__file__).resolve().parents[1] / "observe-compiled-profile.py"
EXPECTED = {
    "native_image": "1" * 64, "controller_image": "2" * 64,
    "control_root": "3" * 64, "verifier_parameters": "4" * 64, "backend": "fixture-only",
}
SOURCE = "5" * 64


class ObserveProfileTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.target = self.root / "target"
        self.build = self.target / "debug" / "build"
        self.methods = self.build / "rld-methods-fixture" / "out" / "methods.rs"
        self.methods.parent.mkdir(parents=True)
        self.host = self.target / "debug" / "rld-fixture"
        self.prover = self.target / "debug" / "rld-prover-fixture"
        self.spec = self.root / "binding-fixture.json"
        self.spec.write_text(json.dumps({
            "format": "RLD-EXECUTABLE-PROFILE-1", "source_digest": SOURCE,
            "proof_profile": EXPECTED,
        }))
        self.executable(self.host, {"source_digest": SOURCE, "proof_profile": EXPECTED})
        self.executable(self.prover, EXPECTED)
        program_dir = self.target / "riscv-guest" / "fixture"
        program_dir.mkdir(parents=True)
        self.contents = {}
        for role in ("NATIVE", "CONTROLLER"):
            user = program_dir / role.lower()
            user.write_bytes(b"user-elf-fixture:" + role.encode())
            combined = user.with_suffix(".bin")
            combined.write_bytes(b"combined-program-fixture:" + role.encode())
            self.contents[role] = json.dumps(str(combined))
        self.write_methods()

    def executable(self, path, payload):
        path.write_text("#!" + sys.executable + "\n" +
            "import sys\nassert sys.argv[1:] == ['profile']\nprint(" +
            repr(json.dumps(payload)) + ")\n")
        path.chmod(0o700)

    def write_methods(self):
        self.methods.write_text("\n".join(
            f"pub const {role}_ELF: &[u8] = include_bytes!({self.contents[role]});\n"
            f"pub const {role}_PATH: &str = {self.contents[role]};\n"
            for role in self.contents))

    def run_collector(self, expected_status, *extra):
        proc = subprocess.run([sys.executable, "-B", str(COLLECT),
            "--spec", str(self.spec), "--host", str(self.host), "--prover", str(self.prover),
            "--target", str(self.target), "--build", str(self.build), *map(str, extra)],
            text=True, capture_output=True, timeout=30, check=False)
        self.assertEqual(proc.returncode, expected_status, proc.stderr + proc.stdout)
        report = json.loads(proc.stdout)
        self.assertFalse(report["a01_passed"])
        self.assertFalse(report["performed_proving"])
        self.assertFalse(report["mainnet_ready"])
        return report

    def test_fixture_match_records_actual_bytes_but_never_qualifies(self):
        import hashlib
        result = self.run_collector(0)
        self.assertEqual(result["result"], "COMPILED_PROFILE_OBSERVATION_MATCH_ONLY")
        self.assertTrue(result["prover_matches_lock"])
        expected_bytes = b"combined-program-fixture:NATIVE"
        self.assertEqual(result["risc0_build_artifacts"]["native"]["combined_program"], {
            "bytes": len(expected_bytes), "sha256": hashlib.sha256(expected_bytes).hexdigest()})

    def test_reproduces_historical_two_field_mismatch_shape(self):
        self.executable(self.prover, {**EXPECTED, "native_image": "6" * 64,
                                     "controller_image": "7" * 64})
        result = self.run_collector(3)
        self.assertTrue(result["host_matches_lock"])
        self.assertFalse(result["prover_matches_lock"])
        self.assertEqual(result["prover_mismatched_fields"], ["controller_image", "native_image"])
        self.assertEqual(result["result"], "COMPILED_PROFILE_MISMATCH")

    def test_ambiguous_generated_file_does_not_select_stale_copy(self):
        duplicate = self.build / "rld-methods-stale" / "out" / "methods.rs"
        duplicate.parent.mkdir(parents=True)
        duplicate.write_bytes(self.methods.read_bytes())
        result = self.run_collector(2)
        self.assertEqual(result["result"], "COMPILED_PROFILE_OBSERVATION_INCOMPLETE")
        self.assertIn("exactly one generated", result["error"])
        self.assertIn("actual_prover_profile", result)

    def test_missing_prover_never_borrows_host_result(self):
        self.prover.unlink()
        result = self.run_collector(2)
        self.assertIn("actual_host_profile", result)
        self.assertNotIn("actual_prover_profile", result)

    def test_generated_path_must_match_include_bytes(self):
        altered = self.methods.read_text().replace(
            f"NATIVE_PATH: &str = {self.contents['NATIVE']}",
            f"NATIVE_PATH: &str = {self.contents['CONTROLLER']}")
        self.methods.write_text(altered)
        result = self.run_collector(2)
        self.assertIn("explicit embedded program path", result["error"])

    def test_missing_original_user_elf_leaves_observation_incomplete(self):
        Path(json.loads(self.contents["NATIVE"])).with_suffix("").unlink()
        result = self.run_collector(2)
        self.assertEqual(result["result"], "COMPILED_PROFILE_OBSERVATION_INCOMPLETE")

    def capture(self, expected_status, destination):
        provenance = self.root / "provenance.txt"
        provenance.write_text("fixture only: cargo build --locked")
        return self.run_collector(expected_status, "--capture", destination, "--provenance", provenance)

    def compare(self, left, right, exit_code=0):
        proc = subprocess.run([sys.executable, "-B", str(COLLECT),
            "--compare-evidence", str(left), str(right)],
            text=True, capture_output=True, timeout=30, check=False)
        self.assertEqual(proc.returncode, exit_code, proc.stderr + proc.stdout)
        return json.loads(proc.stdout)

    def test_mismatch_retains_the_originals_and_preserves_failure(self):
        self.executable(self.prover, {**EXPECTED, "native_image": "9" * 64})
        destination = self.root / "evidence"
        result = self.capture(3, destination)
        self.assertEqual(json.loads((destination / "observation.json").read_text()), result)
        self.assertEqual((destination / "methods.rs").read_bytes(), self.methods.read_bytes())
        for role in self.contents:
            combined = Path(json.loads(self.contents[role]))
            self.assertEqual((destination / (role.lower() + ".bin")).read_bytes(), combined.read_bytes())
            self.assertEqual((destination / (role.lower() + ".user.elf")).read_bytes(),
                             combined.with_suffix("").read_bytes())
        self.assertEqual(set(p.name for p in destination.iterdir()), {
            "methods.rs", "binding.json", "build-inputs.txt", "observation.json", "manifest.json",
            "native.bin", "native.user.elf", "controller.bin", "controller.user.elf",
        })

    def test_offline_comparison_separates_user_combined_and_observed_image_differences(self):
        first = self.root / "first"
        second = self.root / "second"
        self.capture(0, first)
        self.executable(self.prover, {**EXPECTED, "native_image": "9" * 64})
        Path(json.loads(self.contents["NATIVE"])).write_bytes(b"new combined file")
        Path(json.loads(self.contents["CONTROLLER"])).with_suffix("").write_bytes(b"new user file")
        self.capture(3, second)
        result = self.compare(first, second)
        self.assertTrue(result["same_binding"])
        self.assertTrue(result["same_recorded_build_inputs"])
        self.assertFalse(result["a01_passed"])
        self.assertFalse(result["mainnet_ready"])
        self.assertEqual(result["roles"], {
            "native": {"same_user_elf": True, "same_combined_program": False, "same_observed_image": False},
            "controller": {"same_user_elf": False, "same_combined_program": True, "same_observed_image": True},
        })

    def test_corrupted_or_extra_file_is_refused(self):
        first = self.root / "first"
        self.capture(0, first)
        (first / "native.bin").write_bytes(b"corrupted")
        self.assertIn("digest mismatch", self.compare(first, first, 2)["error"])
        (first / "unexpected.txt").write_bytes(b"not listed in the archive")
        self.assertIn("unexpected evidence bundle layout", self.compare(first, first, 2)["error"])

    def test_failed_capture_does_not_overwrite_or_publish_partial_destination(self):
        first = self.root / "first"
        self.capture(0, first)
        previous = (first / "manifest.json").read_bytes()
        self.capture(2, first)
        self.assertEqual((first / "manifest.json").read_bytes(), previous)
        destination = self.root / "incomplete"
        missing = self.root / "absent-provenance"
        self.run_collector(2, "--capture", destination, "--provenance", missing)
        self.assertFalse(destination.exists())

    def test_cannot_archive_provenance_from_symlink(self):
        outside = self.root / "unselected.txt"
        outside.write_text("outside archive source")
        link = self.root / "provenance-link"
        link.symlink_to(outside)
        destination = self.root / "archive"
        self.run_collector(2, "--capture", destination, "--provenance", link)
        self.assertFalse(destination.exists())


if __name__ == "__main__":
    unittest.main()

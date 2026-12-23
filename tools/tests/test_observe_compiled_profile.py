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

    def run_collector(self, expected_status):
        proc = subprocess.run([sys.executable, "-B", str(COLLECT),
            "--spec", str(self.spec), "--host", str(self.host), "--prover", str(self.prover),
            "--target", str(self.target), "--build", str(self.build)],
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


if __name__ == "__main__":
    unittest.main()

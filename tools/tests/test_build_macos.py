#!/usr/bin/env python3
"""Exercise the documented macOS Cargo wrapper without compiling or proving."""
import json, os
from pathlib import Path
import shutil, subprocess, sys
import tempfile
import unittest

SOURCE = Path(__file__).resolve().parents[1] / "build-macos.sh"

class CargoEntryTests(unittest.TestCase):
    def run_wrapper(self, *command, inherited_lock=None, status=0):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "project"
            tools = root / "tools"
            tools.mkdir(parents=True)
            shutil.copyfile(SOURCE, tools / "build-macos.sh")
            cargo_bin = Path(temporary) / "bin"
            cargo_bin.mkdir()
            cargo = cargo_bin / "cargo"
            cargo.write_text("#!" + sys.executable + "\n" +
                "import json, os, sys\n" +
                "print(json.dumps({'args':sys.argv[1:], 'cwd':os.getcwd(), 'guest_lock':os.environ.get('RISC0_BUILD_LOCKED'), 'metal_path':os.environ['PATH'].split(os.pathsep)[0]}))\n" +
                "sys.exit(int(os.environ['TEST_CARGO_EXIT']))\n")
            cargo.chmod(0o700)
            env = os.environ.copy()
            env["PATH"] = str(cargo_bin) + os.pathsep + env["PATH"]
            env["TEST_CARGO_EXIT"] = str(status)
            if inherited_lock is None:
                env.pop("RISC0_BUILD_LOCKED", None)
            else:
                env["RISC0_BUILD_LOCKED"] = inherited_lock
            completed = subprocess.run(
                ["/bin/sh", str(tools / "build-macos.sh"), *command],
                cwd=temporary, env=env, text=True, capture_output=True, check=False,
                timeout=10)
            self.assertEqual(completed.returncode, status, completed.stderr)
            observed = json.loads(completed.stdout)
            self.assertEqual(Path(observed["cwd"]), root.resolve())
            self.assertEqual(Path(observed["metal_path"]), tools.resolve() / "macos-toolchain")
            self.assertEqual(observed["guest_lock"], "1")
            return observed["args"]

    def test_default_workspace_release_sets_guest_and_host_lock(self):
        self.assertEqual(self.run_wrapper(), ["build", "--release", "--workspace", "--locked"])

    def test_explicit_prover_release_preserves_arguments_and_sets_guest_lock(self):
        command = ("build", "--release", "-p", "rld-prover", "--locked")
        self.assertEqual(self.run_wrapper(*command, inherited_lock=""), list(command))

    def test_nonempty_inherited_value_is_normalized_and_cargo_exit_is_preserved(self):
        self.assertEqual(self.run_wrapper("check", "--locked", inherited_lock="0", status=78),
                         ["check", "--locked"])

if __name__ == "__main__":
    unittest.main()

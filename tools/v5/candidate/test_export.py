"""Offline checks for the exported Linux workspace. No Rust toolchain needed."""
from pathlib import Path
import json
import subprocess
import sys
import tarfile
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import export


class Candidate(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.base = Path(scratch.name)
        self.tree = self.base / "client"

    def run_driver(self, root, *options):
        return subprocess.run([sys.executable, "-I", "-B", root / "build.py", *options],
                              cwd=self.base, capture_output=True, text=True, timeout=20)

    def test_reproducible_and_standalone(self):
        archive = self.base / "one.tar.gz"
        first = export.export(self.tree, archive)
        second = export.export(self.base / "second", self.base / "two.tar.gz")
        self.assertEqual(first, second)
        with tarfile.open(archive) as files:
            self.assertTrue(all(x.isfile() and x.name.startswith("rld-v5-candidate/")
                                and ".." not in Path(x.name).parts for x in files))
            files.extractall(self.base, filter="data")
        root = self.base / "rld-v5-candidate"
        result = self.run_driver(root, "--check-only")
        self.assertEqual(result.returncode, 0, result.stderr)
        note = json.loads(result.stdout)
        self.assertEqual(note, {k: v for k, v in first.items() if k != "archive_sha256"})
        self.assertFalse(note["succinct"])
        self.assertFalse(note["full_quantum_security_assessed"])
        self.assertEqual({x.name for x in (root / "crates").iterdir()}, {"node", "protocol", "cli"})
        self.assertEqual([x.name for x in (root / "methods").iterdir()], ["binding.rs"])
        self.assertNotIn("endpoint as rsa_endpoint", (root / "tools/v5/runtime/check_tls.py").read_text())
        self.assertIn("rsa:2048", (root / "tools/v5/runtime/check_tls.py").read_text())
        self.assertIn("from v5_certs import endpoint", (root / "tools/research-vm/network.py").read_text())

    def test_refuse_modified_inputs_before_build(self):
        export.export(self.tree)
        for name in ("Cargo.lock", "crates/node/build.rs", "crates/node/src/transport.rs",
                     "tools/v5/recursive/Cargo.lock", "tools/v5/runtime/check_tls.py",
                     "spec/EXECUTABLE_PROFILE.json", "crates/cli/src/bin/extra.rs", ".cargo/config.toml"):
            with self.subTest(name=name):
                path = self.tree / name
                original = path.read_bytes() if path.exists() else None
                path.parent.mkdir(exist_ok=True, parents=True)
                path.write_bytes((original or b"") + b"\n")
                result = self.run_driver(self.tree, "--check-only")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("unexpected source tree digest", result.stderr)
                if original is None:
                    path.unlink()
                else:
                    path.write_bytes(original)
        (self.tree / "target").symlink_to(self.base)
        self.assertIn("symlinks not allowed", self.run_driver(self.tree, "--check-only").stderr)

    def test_refuse_in_place_or_overwrite(self):
        for path in (HERE / "forbidden", self.base):
            with self.assertRaises(ValueError):
                export.export(path)
        file = self.base / "prior.tar.gz"
        file.write_bytes(b"prior")
        with self.assertRaises(ValueError):
            export.export(self.tree, file)
        self.assertEqual(file.read_bytes(), b"prior")
        self.assertFalse(self.tree.exists())


if __name__ == "__main__":
    unittest.main()

"""Exercise deterministic packaging and offline integrity checks without Cargo."""
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import import_export as package


class ImportBundle(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.base = Path(scratch.name)
        self.source = self.base / "source"

    def inspect(self, root, *args):
        return subprocess.run([sys.executable, "-I", "-B", root / "check.py", *args],
                              cwd=self.base, capture_output=True, text=True, timeout=30)

    def test_repeated_archive_and_standalone_checker(self):
        one, two = self.base / "a.tar.gz", self.base / "b.tar.gz"
        first = package.export(self.source, one)
        second = package.export(self.base / "other", two)
        self.assertEqual(first, second)
        self.assertEqual(one.read_bytes(), two.read_bytes())
        self.assertEqual(first.pop("archive_sha256"), sha256(one.read_bytes()).hexdigest())
        with tarfile.open(one) as archive:
            entries = archive.getmembers()
            self.assertEqual(len({x.name for x in entries}), len(entries))
            self.assertTrue(all(x.isfile() and x.name.startswith("rld-v5-import/")
                                and ".." not in Path(x.name).parts for x in entries))
            archive.extractall(self.base, filter="data")
        root = self.base / "rld-v5-import"
        result = self.inspect(root, "--manifest-sha256", first["manifest_sha256"])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), json.loads(json.dumps(first)))
        self.assertNotEqual(self.inspect(root, "--manifest-sha256", "0" * 64).returncode, 0)
        self.assertEqual(first["source_digest"], package.PIN)
        self.assertTrue(first["cached_dependencies_required"])
        self.assertFalse(first["succinct"])
        demo = root / "crates/protocol/examples"
        examples = {f.stem for f in demo.glob("*.rs")} | {f.parent.name for f in demo.glob("*/main.rs")}
        self.assertEqual(examples, {"verify_pair", "settlement_trial",
                                    "session_verify_pair", "session_settlement_trial"})
        self.assertFalse((root / "tools").exists())
        self.assertFalse((root / "crates/prover").exists())
        self.assertFalse((root / "methods/guest").exists())
        packages = tomllib.loads((root / "Cargo.lock").read_text())["package"]
        self.assertFalse(any(p["name"].startswith(("risc0", "ed25519")) for p in packages))
        for path in root.rglob("*.rs"):
            for ref in re.findall(r'(?:include(?:_str|_bytes)?!\(\s*|#\[path = )"([^"]+)"',
                                  path.read_text()):
                target = (path.parent / ref).resolve(strict=True)
                self.assertTrue(target.is_file() and target.is_relative_to(root))
        for path in ("joint/trial.rs", "joint/domains.rs", "joint/tests.rs",
                     "session_settlement_trial/joint/domains.rs", "session_verify_pair/session.rs"):
            self.assertTrue((demo / path).is_file())
        (root / "target/release").mkdir(parents=True)
        (root / "target/release/binary").write_bytes(b"build artifact")
        self.assertEqual(self.inspect(root).returncode, 0)

    def test_reject_missing_or_relisted_sources(self):
        package.export(self.source)
        listing = self.source / "SHA256SUMS"
        original = listing.read_bytes()
        for name in ("spec/EXECUTABLE_PROFILE.json", "Cargo.lock", "crates/protocol/src/replay.rs",
                     "crates/protocol/examples/verify_pair.rs",
                     "crates/protocol/examples/session_verify_pair/session.rs",
                     "crates/protocol/examples/session_settlement_trial/joint/trial.rs"):
            with self.subTest(name=name):
                path = self.source / name
                data = path.read_bytes()
                path.unlink()
                self.assertNotEqual(self.inspect(self.source).returncode, 0)
                path.write_bytes(data + b"\n")
                listing.write_bytes(original.replace(sha256(data).hexdigest().encode() + b"  " + name.encode(),
                                                      package.digest(path).encode() + b"  " + name.encode()))
                self.assertIn("unexpected import source tree", self.inspect(self.source).stderr)
                path.write_bytes(data)
                listing.write_bytes(original)
        (self.source / "target").symlink_to(self.base)
        self.assertIn("unexpected symlink", self.inspect(self.source).stderr)

    def test_vendor_file_and_package_checks(self):
        root = self.source
        (root / ".cargo").mkdir(parents=True)
        (root / ".cargo/config.toml").write_bytes(package.VENDOR_CONFIG)
        folder = root / "vendor/demo-1.0.0"
        folder.mkdir(parents=True)
        code = folder / "source.rs"
        code.write_bytes(b"fixture")
        record = {"package": "2" * 64, "files": {"source.rs": package.digest(code)}}
        (folder / ".cargo-checksum.json").write_text(json.dumps(record))
        locked = {"demo-1.0.0": record["package"]}

        def check(packages):
            hashes = {name: package.digest(root / name) for name in package.files(root)}
            package.check_vendor(root, hashes, packages)

        check(locked)
        with self.assertRaisesRegex(ValueError, "vendor identity"):
            check({"demo-1.0.0": "1" * 64})
        extra = folder / "unexpected"
        extra.touch()
        with self.assertRaisesRegex(ValueError, "vendor inventory"):
            check(locked)
        extra.unlink()
        code.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "vendor content"):
            check(locked)

    def test_protect_existing_paths(self):
        for dest in (HERE / "forbidden", self.base):
            with self.assertRaises(ValueError):
                package.export(dest)
        old = self.base / "old.tar.gz"
        old.write_bytes(b"prior")
        with self.assertRaises(ValueError):
            package.export(self.source, old)
        self.assertEqual(old.read_bytes(), b"prior")
        self.assertFalse(self.source.exists())


if __name__ == "__main__":
    unittest.main()

"""Local, network-free checks for the isolated V5 replay-only host."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from native import stage
from runtime import longrun


class NativeStage(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.tree = self.folder / "host"

    def test_replay_semantics_and_binding(self):
        baseline = self.folder / "base"
        original = stage.replay.stage(baseline, long_run=True)
        digest = stage.stage(self.tree)
        self.assertNotEqual(digest, original)
        for name in ("crates/protocol/src/replay.rs", "crates/protocol/src/consensus.rs",
                     "crates/protocol/src/state.rs", "crates/protocol/src/model.rs",
                     "crates/protocol/src/work.rs", "crates/protocol/src/pq.rs",
                     "crates/node/src/runtime.rs", "crates/node/src/custody.rs"):
            self.assertEqual((self.tree / name).read_bytes(), (baseline / name).read_bytes())
        profile = json.loads((self.tree / "spec/EXECUTABLE_PROFILE.json").read_bytes())
        self.assertFalse(profile["succinct"])
        self.assertEqual(profile["proof_profile"]["backend"], longrun.BACKEND)
        result = sha256()
        paths = set()
        for row in profile["source_files"]:
            paths.add(row["path"])
            data = (self.tree / row["path"]).read_bytes()
            self.assertEqual(sha256(data).hexdigest(), row["sha256"])
            for part in (row["path"].encode(), data):
                result.update(len(part).to_bytes(8, "big"))
                result.update(part)
        self.assertTrue({"Cargo.lock", "methods/binding.rs", "crates/protocol/src/proof.rs",
                         "crates/node/src/service.rs", "crates/node/src/runtime.rs"} <= paths)
        self.assertEqual(result.hexdigest(), digest)
        self.assertEqual(profile["source_digest"], digest)
        proof = (self.tree / "crates/protocol/src/proof.rs").read_text()
        self.assertIn("crate::replay::check_inventory(self.currency, config, &p.receipt)", proof)
        self.assertIn("crate::replay::check_checkpoint(self.currency, p)", proof)
        self.assertIn('anyhow::bail!("compact receipts', proof)
        service = (self.tree / "crates/node/src/service.rs").read_text()
        self.assertIn("config.proof_executable.is_none()", service)
        self.assertNotIn("proofs::worker", service)
        for path in (self.tree / "crates").glob("*/src/**/*.rs"):
            self.assertNotIn("risc0_zkvm::", path.read_text())
            self.assertNotIn("ed25519_dalek::", path.read_text())

    def test_only_reachable_locked_nodes_and_reproducible_staging(self):
        digest = stage.stage(self.tree)
        output = subprocess.check_output([sys.executable, "-I", "-B", stage.__file__,
                                          self.folder / "second"], text=True)
        self.assertEqual(output.strip(), digest)
        self.assertFalse((self.tree / "crates/prover").exists())
        self.assertEqual([p.name for p in (self.tree / "methods").iterdir()], ["binding.rs"])
        manifest = tomllib.loads((self.tree / "Cargo.toml").read_text())["workspace"]
        self.assertEqual(set(manifest["members"]), {"crates/node", "crates/cli", "crates/protocol"})
        self.assertNotIn("risc0-zkvm", manifest["dependencies"])
        self.assertNotIn("ed25519-dalek", manifest["dependencies"])
        lock = (self.tree / "Cargo.lock").read_text()
        self.assertEqual(sha256(lock.encode()).hexdigest(), stage.LOCK_SHA256)
        packages = stage.packages(lock)
        seen, pending = set(), ["rld"]
        while pending:
            name = pending.pop()
            if name not in seen:
                seen.add(name)
                pending.extend(packages[name].get("dependencies", []))
        self.assertEqual(seen, set(packages))
        self.assertEqual(packages["libcrux-ml-dsa"]["version"], "0.0.13")
        self.assertFalse(any(n.startswith("risc0") for n in packages))
        self.assertTrue({"rld-methods", "rld-prover", "bincode", "ed25519", "ed25519-dalek",
                         "curve25519-dalek"}.isdisjoint(seen))
        with self.assertRaisesRegex(ValueError, "incomplete"):
            stage.packages(lock.replace(' "libcrux-ml-dsa",', ' "missing",'))
        with self.assertRaisesRegex(ValueError, "unexpected dependency"):
            stage.audit_lock(lock, lock.replace('checksum = "', 'checksum = "1', 1))

    def test_refuse_checkout_or_rebinding_after_unknown_cargo_change(self):
        with self.assertRaises(ValueError):
            stage.stage(stage.ROOT)
        with self.assertRaises(ValueError):
            stage._host(stage.ROOT)

        def bad_resolver(command, *, cwd, **_):
            self.assertEqual(command[:3], ["cargo", "metadata", "--locked"])
            path = cwd / "Cargo.lock"
            path.write_text(path.read_text().replace('checksum = "', 'checksum = "f', 1))

        with patch.object(stage.subprocess, "run", side_effect=bad_resolver):
            with self.assertRaisesRegex(ValueError, "unexpected dependency"):
                stage.stage(self.tree, resolve=True)
        self.assertFalse((self.tree / "spec/EXECUTABLE_PROFILE.json").exists())


if __name__ == "__main__":
    unittest.main()

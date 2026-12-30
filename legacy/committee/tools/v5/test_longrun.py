"""The segmented host is a new, pinned replay currency, never a runtime toggle."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from runtime import longrun, stage


PROFILE = Path("spec/EXECUTABLE_PROFILE.json")
REPLAY = Path("crates/protocol/src/replay.rs")
NODE = Path("crates/node/src/runtime.rs")
SETUP = Path("tools/research-vm/genesis.py")


class SegmentedHostTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def test_default_and_segmented_builds_are_separate(self):
        untouched = {path: (stage.ROOT / path).read_bytes()
                     for path in (PROFILE, NODE, REPLAY, SETUP, Path("Cargo.lock"))}
        standard, segmented = self.root / "base", self.root / "long"
        short_id = stage.stage(standard)
        long_id = stage.stage(segmented, long_run=True)
        self.assertNotEqual(short_id, long_id)
        for tree, backend in ((standard, stage.BACKEND), (segmented, longrun.BACKEND)):
            config = json.loads((tree / PROFILE).read_bytes())
            self.assertEqual(config["proof_profile"]["backend"], backend)
            self.assertFalse(config["succinct"])
            self.assertIn(backend, (tree / SETUP).read_text())
            self.assertIn(backend, (tree / REPLAY).read_text())
        self.assertIn("MAX_STEPS: u64 = 16", (standard / REPLAY).read_text())
        self.assertEqual((standard / NODE).read_bytes(), untouched[NODE])
        self.assertIn("MAX_STEPS: u64 = crate::KEY_COUNT as u64", (segmented / REPLAY).read_text())
        self.assertIn("self.history.range(start, h.sequence)", (segmented / NODE).read_text())
        self.assertEqual((standard / "Cargo.lock").read_bytes(), (segmented / "Cargo.lock").read_bytes())
        for path, data in untouched.items():
            self.assertEqual((stage.ROOT / path).read_bytes(), data)

    def test_cli_binding_matches_library_and_includes_segment_publication(self):
        tree = self.root / "cli"
        result = subprocess.check_output(
            [sys.executable, "-I", "-B", stage.__file__, "--long-run", tree], text=True)
        config = json.loads((tree / PROFILE).read_bytes())
        self.assertEqual(result.strip(), stage.stage(self.root / "api", long_run=True))
        self.assertIn(str(NODE), {r["path"] for r in config["source_files"]})
        digest = sha256()
        for row in config["source_files"]:
            data = (tree / row["path"]).read_bytes()
            self.assertEqual(row["sha256"], sha256(data).hexdigest())
            for part in (row["path"].encode(), data):
                digest.update(len(part).to_bytes(8, "big"))
                digest.update(part)
        self.assertEqual(digest.hexdigest(), config["source_digest"])

    def test_refuses_source_and_changed_node_before_writing(self):
        with self.assertRaises(ValueError):
            longrun.apply(stage.ROOT)
        staged = self.root / "staged"
        stage.stage(staged)
        before = (staged / REPLAY).read_bytes()
        path = staged / NODE
        path.write_text(path.read_text().replace("self.history.range(0, h.sequence)", "unexpected"))
        with self.assertRaisesRegex(ValueError, "review segmented replay"):
            longrun.apply(staged)
        self.assertEqual(before, (staged / REPLAY).read_bytes())


if __name__ == "__main__":
    unittest.main()

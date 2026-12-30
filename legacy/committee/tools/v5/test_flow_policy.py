"""Arithmetic-vector tests. The public trace has a synthetic opening balance."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from flow_policy import check_arithmetic, check_id


class FlowVector(unittest.TestCase):
    def test_pins(self):
        for invalid in ("00" * 32, "AB" * 32, "0x" + "01"*31, "11" * 31, "01" * 31 + "  "):
            with self.assertRaises(ValueError):
                check_id(invalid)
        self.assertEqual(check_id("01"*32), "01"*32)

    @unittest.skipUnless(os.environ.get("RLD_FLOW_DIR"), "set RLD_FLOW_DIR to trusted binaries")
    def test_rebuild_and_check(self):
        tools = Path(os.environ["RLD_FLOW_DIR"]).resolve()
        v = HERE / "evidence/flow-16"
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            result = check_arithmetic(tools, root, 16, v / "trace", v / "proof")
            self.assertFalse(result["ledger_authority"])
            self.assertFalse(result["full_history_compressed"])
            for name in ("vk", "claim"):
                self.assertEqual((root / name).read_bytes(), (v / name).read_bytes())
            checker = tools / "rld-flow-check"
            # The same proof must fail under another validly encoded input statement.
            data = bytearray((v / "trace").read_bytes())
            data[-1] ^= 1
            (root / "substitute").write_bytes(data)
            subprocess.run([tools / "rld-flow", "claim", root / "substitute", root / "other"], check=True)
            for claim, seal in [(root / "other", v / "proof"),
                                (root / "claim", HERE / "evidence/order-131073/proof")]:
                proc = subprocess.run([checker, root / "vk", claim, seal], capture_output=True)
                self.assertEqual(proc.returncode, 1, proc.stderr[:200])


if __name__ == "__main__":
    unittest.main()

"""Policy separation and canonical journal checks without proving."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from combined_policy import KEYS, PROFILE, base, keys, statement
from verify import snapshot

EVIDENCE = HERE.parent / "evidence"


class Combined(unittest.TestCase):
    def test_disjoint_profiles(self):
        entries = json.loads((EVIDENCE / "v5-native-host.json").read_bytes())["public_test_inventories"]
        for entry in entries:
            n = entry["count"]
            ordinary = EVIDENCE / f"order-{n}"
            self.assertNotEqual(KEYS[n], base.order_policy.KEYS[n])
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / "order.vk").write_bytes((ordinary / "vk").read_bytes())
                (root / "flow.vk").write_bytes((EVIDENCE / "flow-16/vk").read_bytes())
                with self.assertRaisesRegex(ValueError, "2048-order key"):
                    keys(root, n, 16)
            order = (ordinary / "claim").read_bytes()
            flow = (EVIDENCE / "flow-16/claim").read_bytes()
            pins = [entry["test_" + k] for k in ("currency", "domain", "configuration")] + ["fe"*32]
            # Only check the format. Proof binding is mandatory and exercised
            # separately by smoke.py with both a matched and a foreign trace.
            current = statement(order, flow, pins, n, 16)
            old = base.statement(order, flow, pins, n, 16)
            self.assertTrue(current.startswith(PROFILE.encode()))
            self.assertNotEqual(current, old)
            self.assertEqual(old[len(base.TAG):], current[len(PROFILE):])
            pins[2] = "01"*32
            with self.assertRaises(ValueError):
                statement(order, flow, pins, n, 16)


if __name__ == "__main__":
    unittest.main()

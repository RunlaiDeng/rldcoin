"""Independent local checks of the host-side admission and payment binding."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from history import snapshot, copy_bounded
from policy import TAG, statement, keys

EVIDENCE = HERE.parent / "evidence"


class Policy(unittest.TestCase):
    def test_journal_reconstruction_and_schemas(self):
        data = json.loads((EVIDENCE / "v5-native-host.json").read_bytes())
        payment = (EVIDENCE / "flow-16/claim").read_bytes()
        # This check computes a prospective statement. Only the recursive
        # circuit can confirm that the flow opens the stated descriptor.
        for row in data["public_test_inventories"]:
            n = row["count"]
            roster = (EVIDENCE / f"order-{n}/claim").read_bytes()
            pins = [row["test_" + key] for key in ("currency", "domain", "configuration")] + ["01"*32]
            result = statement(roster, payment, pins, n, 16)
            self.assertEqual(len(result), len(TAG) + 69*8)
            for i in range(4):
                with self.assertRaises(ValueError):
                    bad = list(pins)
                    bad[i] = "00"*32 if i == 3 else "02"*32
                    statement(roster, payment, bad, n, 16)
            for r, p in [(roster[:-1], payment), (roster, payment+b"X"), (payment, roster)]:
                with self.assertRaises(ValueError):
                    statement(r, p, pins, n, 16)
            for a, b in [(n, 8), (n, 3), (1024, 16), (524292 if n == 131073 else 131073, 16)]:
                with self.assertRaises(ValueError):
                    statement(roster, payment, pins, a, b)

    def test_separate_verifier_parameters(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            order = (EVIDENCE / "order-131073/vk").read_bytes()
            flow = (EVIDENCE / "flow-16/vk").read_bytes()
            (root / "order.vk").write_bytes(order)
            (root / "flow.vk").write_bytes(flow)
            # The parent is independently compiled by the receiver. This
            # helper checks child pins, without approving a parent key.
            (root / "vk").write_bytes(b"test only")
            self.assertEqual(keys(root, 131073, 16), hashlib.sha256(b"test only").hexdigest())
            with self.assertRaises(ValueError):
                keys(root, 524292, 16)
            with self.assertRaises(ValueError):
                keys(root, 131073, 8)
            (root / "flow.vk").write_bytes(order)
            with self.assertRaises(ValueError):
                keys(root, 131073, 16)

    def test_snapshot_immutable_and_content_addressed(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            inventory, cert, archive, root = [folder / x for x in ("raw", "cert", "archive", "local")]
            inventory.write_bytes(b"inventory")
            cert.write_bytes(b"cert")
            archive.mkdir()
            root.mkdir()
            name = hashlib.sha256(b"segment").hexdigest() + ".cbor"
            segment = archive / name
            segment.write_bytes(b"segment")
            snapshot(root, inventory, cert, archive)
            inventory.write_bytes(b"changed")
            segment.write_bytes(b"changed")
            cert.write_bytes(b"changed")
            self.assertEqual((root / "inventory").read_bytes(), b"inventory")
            self.assertEqual((root / "certificate").read_bytes(), b"cert")
            self.assertEqual((root / "v5-segments" / name).read_bytes(), b"segment")
            other = folder / "other"
            other.mkdir()
            with self.assertRaises(ValueError):
                snapshot(other, inventory, cert, archive)

    def test_bounds_and_links(self):
        with tempfile.TemporaryDirectory() as tmp:
            source, link, dest = [Path(tmp) / x for x in ("raw", "link", "dest")]
            source.write_bytes(b"123")
            link.symlink_to(source)
            with self.assertRaises(ValueError):
                copy_bounded(link, dest, 3)
            with self.assertRaises(ValueError):
                copy_bounded(source, dest, 2)
            source.write_bytes(b"")
            with self.assertRaises(ValueError):
                copy_bounded(source, dest, 3)
            self.assertFalse(dest.exists())


if __name__ == "__main__":
    unittest.main()

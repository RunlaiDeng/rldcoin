"""Public vectors only. These tests do not give an order proof ledger authority."""
from hashlib import sha256
import os
from pathlib import Path
import subprocess
import tempfile
import tomllib
import unittest

from order_policy import checked, KEYS, TAG

HERE = Path(__file__).resolve().parent
SAMPLE = HERE / "evidence/order-8196"


class OrderPolicy(unittest.TestCase):
    def test_descriptor_ids(self):
        value = sha256(b"configuration").hexdigest()
        self.assertEqual(checked(value), value)
        for invalid in ("0"*64, value[:-2], value.upper(), value+"00", "z"*64, value[:62]+"  "):
            with self.assertRaises(ValueError):
                checked(invalid)
        self.assertEqual(set(KEYS), {131073, 524292})
        self.assertEqual(len(set(KEYS.values())), 2)

    def test_expected_sample_boundary(self):
        for line in (SAMPLE / "SHA256SUMS").read_text().splitlines():
            digest, file = line.split()
            self.assertIn(file, ("vk", "claim", "proof"))
            self.assertEqual(sha256((SAMPLE / file).read_bytes()).hexdigest(), digest)
        fields = (SAMPLE / "claim").read_bytes()
        self.assertEqual(len(fields), len(TAG)+192)
        self.assertEqual(fields[:len(TAG)], TAG)
        raw = fields[len(TAG):]
        values = [int.from_bytes(raw[i:i+8], "big") for i in range(0, len(raw), 8)]
        self.assertEqual(values[8:10], [0, 8196])
        self.assertNotIn(values[9], KEYS)
        context = b"".join(x.to_bytes(4, "big") for x in values[:8])
        self.assertEqual(context, sha256(b"RLD-V5-ORDER-TEST-4x2x1024").digest())
        self.assertLess(values[10:15], values[15:20])
        self.assertLess((SAMPLE / "proof").stat().st_size, 8196*32)

    def test_locked_verifier_graph(self):
        packages = tomllib.loads((HERE / "recursive/Cargo.lock").read_text())["package"]
        names = {item["name"] for item in packages}
        self.assertTrue(all(not name.startswith("risc0") for name in names))
        deps = next(item["dependencies"] for item in packages if item["name"] == "rld-check")
        self.assertEqual(set(deps), {"anyhow", "qp-plonky2-verifier"})

    @unittest.skipUnless(os.getenv("RLD_ORDER_BIN_DIR"), "provide the two local order binaries")
    def test_public_proof_from_another_build(self):
        bins = Path(os.environ["RLD_ORDER_BIN_DIR"]).resolve()
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            raw, claim, key = [folder / n for n in ("input", "expected", "key")]
            import sys
            subprocess.run([sys.executable, "-I", "-B", HERE / "recursive/sample.py", raw, "1024"],
                           stdout=subprocess.DEVNULL, check=True)
            for mode, value, out in (("key", "8196", key), ("claim", raw, claim)):
                subprocess.run([bins / "rld-inventory", mode, value, out], check=True)
            raw.unlink()
            self.assertEqual(claim.read_bytes(), (SAMPLE / "claim").read_bytes())
            self.assertEqual(key.read_bytes(), (SAMPLE / "vk").read_bytes())
            cmd = [bins / "rld-check", key, claim, SAMPLE / "proof"]
            subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, cwd=work)
            altered = bytearray(claim.read_bytes())
            altered[-1] ^= 1
            claim.write_bytes(altered)
            self.assertEqual(subprocess.run(cmd, capture_output=True, cwd=work).returncode, 1)


if __name__ == "__main__":
    unittest.main()

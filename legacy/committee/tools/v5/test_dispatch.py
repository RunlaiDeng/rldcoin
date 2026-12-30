"""Exercise independent quorum, flight disruption and proof gates with public test data."""
from dataclasses import replace
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from dispatch import Dispatch, ROW, TYPE
from auth import MLDSA65PrivateKey, Policy, Purpose
from courier import Route, Verified, digest, split


class SignedDelivery(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db = Path(self.temp.name) / "delivery.db"
        self.keys = [MLDSA65PrivateKey.generate() for _ in range(4)]
        self.members = [k.public_key().public_bytes_raw() for k in self.keys]
        self.committee = Policy(Purpose.COURIER_MANIFEST, 3, self.members)
        route = Route(*map(digest, [b"currency", b"source", b"destination", b"ticket"]))
        self.d = Dispatch(route, self.committee, digest(b"genesis"), digest(b"checkpoint"), 3, 42)
        self.golden = HERE / "evidence/order-131073"
        self.seal = (self.golden / "proof").read_bytes()
        self.manifest, chunks = split(route, self.seal)
        self.frames = list(chunks)
        self.votes = [self.d.endorse(k, self.manifest) for k in self.keys[:3]]
        self.cert = self.d.certificate(self.manifest, self.votes)

    def test_canonical_quorum(self):
        start = len(TYPE) + 33
        c = self.cert
        self.assertEqual(c, self.d.certificate(self.manifest, self.votes[::-1]))
        for invalid in (self.votes[:2], self.votes[:2] + [self.votes[1]]):
            with self.assertRaises(ValueError):
                self.d.certificate(self.manifest, invalid)
        for wrong in [c[:-1], c + b"!", c[:start] + c[start+ROW:start+2*ROW] + c[start:start+ROW]
                      + c[start+2*ROW:], c[:start+ROW] + c[start:start+ROW] + c[start+2*ROW:],
                      c[:-1] + bytes([c[-1] ^ 1]), bytes(64)]:
            with self.assertRaises(ValueError):
                self.d.open(self.db, self.manifest, wrong)
        self.assertFalse(self.db.exists())

    def test_pinned_receiver_state(self):
        for wrong in [replace(self.d, epoch=4), replace(self.d, sequence=43),
                      replace(self.d, checkpoint=digest(b"old")), replace(self.d, genesis=digest(b"other")),
                      replace(self.d, route=replace(self.d.route, destination=digest(b"other"))),
                      replace(self.d, committee=Policy(Purpose.NATIVE_COMMIT, 3, self.members))]:
            with self.assertRaises(ValueError):
                wrong.open(self.db, self.manifest, self.cert)
        alternate, _ = split(self.d.route, self.seal[:-1])
        with self.assertRaises(ValueError):
            self.d.open(self.db, alternate, self.cert)
        self.assertFalse(self.db.exists())

    def test_resume_and_require_proof(self):
        binary = os.environ.get("RLD_ORDER_CHECK")
        if not binary:
            self.skipTest("RLD_ORDER_CHECK not configured")
        first = self.d.open(self.db, self.manifest, self.cert)
        self.assertGreater(len(self.frames), 2)
        first.receive(self.frames[-1])
        second = self.d.open(self.db, self.manifest, self.cert)
        self.assertFalse(second.receive(self.frames[-1]))
        for i in reversed(second.missing()):
            second.receive(self.frames[i])

        def verified(data):
            proof = self.db.parent / "received"
            proof.write_bytes(data)
            subprocess.run([binary, self.golden / "vk", self.golden / "claim", proof],
                           check=True, capture_output=True, timeout=60)
            return Verified(self.d.route, digest(data))

        self.assertTrue(second.consume(verified))
        self.assertFalse(first.consume(verified))
        # A valid transport quorum can carry bytes that fail the proof.
        wrong, chunks = split(self.d.route, self.seal[:-1])
        votes = [self.d.endorse(k, wrong) for k in self.keys]
        inbox = self.d.open(self.db.parent / "invalid.db", wrong, self.d.certificate(wrong, votes))
        for frame in chunks:
            inbox.receive(frame)
        with self.assertRaises(subprocess.CalledProcessError):
            inbox.consume(verified)
        self.assertFalse(inbox.consumed)


if __name__ == "__main__":
    unittest.main()

"""Offline relay and local proof-verifier interoperability, with no asset issuance."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import unittest

from courier import CHUNK, FRAME, HEADER, MAX_BYTES, TAG, Inbox, Route, Verified, digest, split


ROUTE = Route(*map(digest, [b"test-currency", b"origin", b"destination", b"ticket"]))
DATA = b"".join(bytes([i]) * CHUNK for i in range(3)) + b"RLD"


class CourierTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.db = self.root / "spool.sqlite3"
        self.manifest, parts = split(ROUTE, DATA)
        self.pin = digest(self.manifest)
        self.parts = list(parts)

    def reopen(self):
        return Inbox(self.db, ROUTE, self.pin, self.manifest)

    def test_reorder_two_hops_resume_and_repeat(self):
        relay = Inbox(self.root / "relay", ROUTE, self.pin, self.manifest)
        sink = self.reopen()
        for i in (3, 0):
            self.assertTrue(relay.receive(self.parts[i]))
            self.assertTrue(sink.receive(relay.forward(i)))
            self.assertFalse(sink.receive(relay.forward(i)))
        with self.assertRaises(ValueError):
            sink.consume(lambda _: self.fail("incomplete bytes reached the verifier"))
        with self.assertRaises(ValueError):
            relay.forward(1)
        sink = self.reopen()
        self.assertEqual(sink.missing(), (1, 2))
        for i in reversed(sink.missing()):
            relay.receive(self.parts[i])
            sink.receive(relay.forward(i))
        self.assertFalse(sink.consumed)
        self.assertTrue(sink.consume(self.verify_fixture))
        self.assertFalse(relay.consumed)
        again = self.reopen()
        self.assertEqual(again.missing(), ())
        self.assertTrue(again.consumed)
        self.assertFalse(again.receive(self.parts[3]))
        self.assertFalse(again.consume(lambda _: self.fail("duplicate handoff")))
        with self.assertRaises(ValueError):
            again.forward(1)

    def verify_fixture(self, received):
        self.assertEqual(DATA, received)
        return Verified(ROUTE, digest(DATA))

    def test_conflicting_ticket_and_wrong_route(self):
        box = self.reopen()
        for field in ("currency", "source", "destination", "ticket"):
            other = replace(ROUTE, **{field: digest(b"foreign")})
            with self.assertRaises(ValueError):
                Inbox(self.db, other, self.pin, self.manifest)
            foreign, frames = split(other, DATA)
            with self.assertRaises(ValueError):
                box.receive(next(frames))
            if field in ("source", "destination"):
                with self.assertRaises(ValueError):
                    Inbox(self.db, other, digest(foreign), foreign)
        changed, _ = split(ROUTE, DATA[:-1])
        with self.assertRaises(ValueError):
            Inbox(self.db, ROUTE, digest(changed), changed)
        for p in self.parts:
            box.receive(p)
        box.consume(self.verify_fixture)
        with self.assertRaises(ValueError):
            Inbox(self.db, ROUTE, digest(changed), changed)
        independent = replace(ROUTE, ticket=digest(b"second ticket"))
        another, _ = split(independent, DATA)
        self.assertFalse(Inbox(self.db, independent, digest(another), another).consumed)

    def test_invalid_transport_input(self):
        with self.assertRaises(ValueError):
            replace(ROUTE, ticket=bytes(32))
        with self.assertRaises(ValueError):
            replace(ROUTE, destination=ROUTE.source)
        with self.assertRaises(ValueError):
            split(ROUTE, b"")
        wrong_size = TAG + HEADER.pack(ROUTE.currency, ROUTE.source, ROUTE.destination, ROUTE.ticket,
                                       MAX_BYTES + 1, digest(DATA)) + digest(b"one")
        for m in (b"", self.manifest[:-1], self.manifest + bytes(32), wrong_size):
            with self.assertRaises(ValueError):
                Inbox(self.db, ROUTE, digest(m), m)
        with self.assertRaises(ValueError):
            Inbox(self.db, ROUTE, digest(b"wrong"), self.manifest)
        box = self.reopen()
        first = self.parts[0]
        for p in (b"", first[:-1], first + b"X", first[:-1] + b"X",
                  FRAME.pack(self.pin, 1) + first[FRAME.size:],
                  FRAME.pack(self.pin, 2**32 - 1) + DATA[:CHUNK]):
            with self.assertRaises(ValueError):
                box.receive(p)
        self.assertEqual(box.missing(), (0, 1, 2, 3))

    def test_integrity_is_checked_before_forwarding_or_consumption(self):
        box = self.reopen()
        for p in self.parts:
            box.receive(p)
        with sqlite3.connect(self.db) as con:
            con.execute("UPDATE frames SET content=? WHERE idx=0", (b'x' * CHUNK,))
        con.close()
        with self.assertRaises(ValueError):
            box.forward(0)
        with self.assertRaises(ValueError):
            box.consume(lambda _: self.fail("damaged data reached verifier"))
        self.assertEqual(box.missing(audit=True), (0,))
        self.assertTrue(box.receive(self.parts[0]))
        self.assertTrue(box.consume(self.verify_fixture))

    def test_verifier_failure_and_crash_recovery(self):
        box = self.reopen()
        for p in self.parts:
            box.receive(p)
        wrong = replace(ROUTE, destination=digest(b"wrong"))
        for result in (None, False, True, Verified(wrong, digest(DATA)), Verified(ROUTE, digest(b""))):
            with self.assertRaises(ValueError):
                box.consume(lambda _: result)
            self.assertFalse(self.reopen().consumed)

        def interrupted(_):
            raise InterruptedError("power loss")

        with self.assertRaises(InterruptedError):
            box.consume(interrupted)
        resumed = self.reopen()
        self.assertFalse(resumed.consumed)
        self.assertTrue(resumed.consume(self.verify_fixture))

    def test_parallel_delivery_serializes_local_acknowledgment(self):
        a, b = self.reopen(), self.reopen()
        with ThreadPoolExecutor(4) as workers:
            stored = list(workers.map(a.receive, self.parts * 3))
            self.assertEqual(sum(stored), len(self.parts))
            records = list(workers.map(lambda inbox: inbox.consume(self.verify_fixture), [a, b]))
        self.assertCountEqual(records, [True, False])

    def test_exact_full_frame_and_one_byte(self):
        for item in (b"x", DATA[:CHUNK]):
            route = replace(ROUTE, ticket=digest(item))
            manifest, packets = split(route, item)
            box = Inbox(self.db, route, digest(manifest), manifest)
            self.assertEqual(box.missing(), (0,))
            box.receive(next(packets))
            self.assertTrue(box.consume(lambda payload: Verified(route, digest(payload))))

    @unittest.skipUnless(os.environ.get("RLD_ORDER_CHECK"), "set RLD_ORDER_CHECK to compiled rld-check")
    def test_real_order_proof_across_offline_relay(self):
        # Route tags belong to this public fixture only. An order proof authorizes no payment.
        vector = Path(os.environ.get("RLD_ORDER_VECTOR",
                                    Path(__file__).resolve().parents[1] / "evidence/order-131073"))
        checker = Path(os.environ["RLD_ORDER_CHECK"]).resolve(strict=True)
        key, claim, proof = (vector / name for name in ("vk", "claim", "proof"))
        public = proof.read_bytes()
        self.assertEqual(digest(public).hex(), "26b8036e4ea9c2dab9a6d2ef2b8661aca257ae25cc205fb0b04328c0402906a4")
        self.assertEqual(digest(key.read_bytes()).hex(), "8b53de510c38fd5a07ba0ae53df10b290032a92219e71753fb5350b43d9cae9b")
        self.assertEqual(digest(claim.read_bytes()).hex(), "210886489dfe2f79fe89a5f00337520b0f4a9a2e63e86d1bb51a4dcf0fd4e4be")

        def local_verify(payload):
            path = self.root / "received"
            path.write_bytes(payload)
            result = subprocess.run([checker, key, claim, path], capture_output=True, timeout=30, check=True)
            self.assertEqual(result.stdout, b"RLD-V5-ORDER-2 verified 131073 commitments. No ledger authorization.\n")
            return Verified(ROUTE, digest(payload))

        manifest, frames = split(ROUTE, public)
        pin = bytes.fromhex("721612f32d71c8898a3b9a4b13ddec7ca07b94eeab9d1cee81dbfab1ec7aabd2")
        self.assertEqual(len(manifest), 276)
        self.assertEqual(digest(manifest), pin)
        relay = Inbox(self.root / "relay", ROUTE, pin, manifest)
        receiver = Inbox(self.db, ROUTE, pin, manifest)
        parts = list(frames)
        self.assertEqual([len(p) for p in parts], [65572, 65572, 3900])
        self.assertEqual([digest(p).hex() for p in parts], [
            "a135fc9395f1b03bea4376ee2541fa017804060d172d8d335bb7cd40980cca45",
            "cc9b3c4611cbf69965e885f0e25997790b131bd2de5a257f0e6cf00faede7ad1",
            "7f0a1d5c8a5a46f633f53f2d08b9a6deff3e01b64048b02999ca74a8b9a7f758",
        ])
        for i in (2, 0, 0, 1):
            relay.receive(parts[i])
            receiver.receive(relay.forward(i))
        self.assertTrue(Inbox(self.db, ROUTE, pin, manifest).consume(local_verify))
        self.assertFalse(receiver.consume(local_verify))
        # Transport integrity alone cannot authenticate a substituted proof.
        invalid, chunks = split(ROUTE, bytes([public[0] ^ 1]) + public[1:])
        another = Inbox(self.root / "invalid", ROUTE, digest(invalid), invalid)
        for chunk in chunks:
            another.receive(chunk)
        with self.assertRaises(subprocess.CalledProcessError):
            another.consume(local_verify)
        self.assertFalse(another.consumed)


if __name__ == "__main__":
    unittest.main()

"""Offline continuity tests. Crash cases terminate child processes at SQLite commit."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import os
from pathlib import Path
import shutil
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import receiver
from receiver import Dispatch, Receiver, Route, State, auth, digest
from courier import CHUNK, Verified, split
from test_pair import members, transition, endorse


def flipped(raw, i):
    return raw[:i] + bytes([raw[i] ^ 1]) + raw[i + 1:]


class Continuity(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.db = Path(temp.name) / "inbox.db"
        self.route = Route(*map(digest, [b"currency", b"bootstrap", b"destination", b"ticket"]))
        self.keys, policy = members()
        self.next, self.successor = members()
        self.d = Dispatch(self.route, policy, digest(b"genesis"), digest(b"S5"), 11, 5)
        self.app = digest(b"local verification profile")
        self.rx = self.open(create=True)
        self.payload = b"A" * CHUNK + b"B" * CHUNK + b"last"
        self.manifest, frames = split(self.route, self.payload)
        self.frames = list(frames)
        self.cert = endorse(self.d, self.manifest, self.keys)

    def open(self, **kw):
        return Receiver(self.db, self.d, self.app, **kw)

    def handoff(self, state):
        return transition(state, self.successor, self.keys, self.next)

    def fill(self):
        self.rx.admit(self.manifest, self.cert)
        for frame in reversed(self.frames):
            self.assertTrue(self.rx.inbox.receive(frame))

    def verified(self, raw):
        self.assertEqual(raw, self.payload)
        return Verified(self.route, digest(raw))

    def test_both_quorums_and_canonical_wire(self):
        state = self.rx.state
        policy = self.successor
        outgoing = [state.endorse(policy, k, incoming=False) for k in self.keys]
        incoming = [state.endorse(policy, k, incoming=True) for k in self.next]
        for before, after in ((outgoing[:2], incoming), (outgoing, incoming[:2]),
                              (outgoing, [incoming[0]] * 3), (incoming, outgoing)):
            with self.assertRaises(ValueError):
                state.certificate(policy, before, after)
        wire = state.certificate(policy, outgoing, incoming)
        self.assertEqual(wire, state.certificate(policy, outgoing[::-1], incoming[::-1]))
        start = receiver.BODY + 1
        row = receiver.ROW
        duplicate = wire[:start + row] + wire[start:start + row] + wire[start + 2*row:]
        mutations = [wire[:-1], wire + b"x", wire[:start], duplicate]
        for i in [0, len(receiver.TURN) - 2, len(receiver.TURN) - 1, len(receiver.TURN),
                  receiver.START - 33, receiver.START - 1, receiver.START, receiver.BODY,
                  start + row - 1, start + 4*row, len(wire) - 1]:
            mutations.append(flipped(wire, i))
        for bad in mutations:
            with self.assertRaises(ValueError):
                self.rx.rotate(bad)
        self.assertEqual(self.open().state, state)
        self.rx.rotate(wire)
        self.assertEqual(self.open().state.dispatch.committee, policy)
        with self.assertRaises(ValueError):
            self.rx.rotate(wire)

    def test_pinned_route_suite_and_predecessor(self):
        state = self.rx.state
        wire = self.handoff(state)
        with self.assertRaises(ValueError):
            state.proposal(self.d.committee)
        for field in ("currency", "source", "destination", "ticket"):
            route = replace(self.route, **{field: digest(b"elsewhere")})
            other = State.initial(replace(self.d, route=route), self.app)
            with self.assertRaises(ValueError):
                other.rotated(wire)
        for changed in (replace(self.d, genesis=digest(b"other")), replace(self.d, epoch=2),
                        replace(self.d, checkpoint=digest(b"S4")), replace(self.d, sequence=6)):
            with self.assertRaises(ValueError):
                Receiver(self.db, changed, self.app)
        with self.assertRaises(ValueError):
            Receiver(self.db, self.d, digest(b"prior verifier"))
        with patch.object(auth, "SUITE", 0), self.assertRaises(ValueError):
            self.open()
        wrong = auth.Policy(auth.Purpose.NATIVE_COMMIT, 3,
                            [k.public_key().public_bytes_raw() for k in self.keys])
        with self.assertRaises(ValueError):
            state.proposal(wrong)
        with self.assertRaises(ValueError):
            state.proposal(auth.Policy(auth.Purpose.COURIER_MANIFEST, 1,
                                       [self.keys[0].public_key().public_bytes_raw()]))
        self.rx.admit(self.manifest, self.cert)
        with self.assertRaises(ValueError):
            self.rx.rotate(wire)  # pre-admission state no longer current
        other, _ = split(self.route, b"different payment")
        with self.assertRaises(ValueError):
            self.rx.admit(other, endorse(self.d, other, self.keys))
        with self.assertRaises(FileExistsError):
            self.open(create=True)

    def test_many_offline_rotations_and_stale_handles(self):
        first = self.rx.state
        self.rx.rotate(self.handoff(first))
        with self.assertRaises(ValueError):
            self.rx.admit(self.manifest, self.cert)
        fresh = endorse(self.rx.state.dispatch, self.manifest, self.next)
        self.assertTrue(self.rx.admit(self.manifest, fresh))
        self.assertTrue(self.rx.inbox.receive(self.frames[-1]))
        stale = self.open()
        keys = self.next
        for year in (50, 200, -100):
            with patch("time.time", return_value=year * 365 * 86400):
                new, policy = members()
                prior = self.rx.checkpoint
                self.rx = self.open(checkpoint=prior)
                self.rx.rotate(transition(self.rx.state, policy, keys, new))
                keys = new
        self.assertEqual(self.rx.state.dispatch.epoch, self.d.epoch + 4)
        self.assertEqual(self.open().inbox.missing(audit=True), (0, 1))
        with self.assertRaises(ValueError):
            stale.inbox.receive(self.frames[0])
        with self.assertRaises(ValueError):
            stale.inbox.consume(self.verified)
        for frame in self.frames[:-1]:
            self.assertTrue(self.open().inbox.receive(frame))
        self.assertTrue(self.open().inbox.consume(self.verified))
        self.assertFalse(self.open().inbox.consume(lambda _: self.fail("duplicate replay")))

    def test_corrupt_event_and_database_rollback(self):
        self.fill()
        old_copy = self.db.with_suffix(".backup")
        shutil.copyfile(self.db, old_copy)
        self.rx.rotate(self.handoff(self.rx.state))
        tip = self.rx.checkpoint
        with sqlite3.connect(self.db) as db:
            db.execute("UPDATE events SET certificate=zeroblob(length(certificate)) WHERE n=2")
        with self.assertRaises(ValueError):
            self.open()
        db.close()
        shutil.copyfile(old_copy, self.db)
        with self.assertRaises(ValueError):
            self.open(checkpoint=tip)
        self.db.unlink()
        with self.assertRaises(ValueError):
            self.open()
        self.assertFalse(self.db.exists())

    def test_interrupted_admission_and_frame_repair(self):
        # The admission commit survived but the spool had not opened yet.
        with patch.object(receiver, "_Spool", side_effect=InterruptedError):
            with self.assertRaises(InterruptedError):
                self.rx.admit(self.manifest, self.cert)
        restored = self.open()
        self.assertFalse(restored.admit(self.manifest, self.cert))
        for frame in self.frames:
            restored.inbox.receive(frame)
        with sqlite3.connect(self.db) as db:
            db.execute("UPDATE frames SET content=zeroblob(length(content)) WHERE idx=1")
        db.close()
        self.assertEqual(self.open().inbox.missing(audit=True), (1,))
        with self.assertRaises(ValueError):
            self.open().inbox.consume(self.verified)
        self.assertTrue(restored.inbox.receive(self.frames[1]))
        self.assertTrue(self.open().inbox.consume(self.verified))

    def test_concurrent_consumption_and_sealed_ticket(self):
        self.fill()
        with self.assertRaises(ValueError):
            self.rx.inbox.consume(lambda _: Verified(self.route, digest(b"other")))
        calls = []

        def check(raw):
            calls.append(1)
            return self.verified(raw)

        saved = self.db.with_suffix(".prior")
        shutil.copyfile(self.db, saved)
        consumers = [self.open() for _ in range(4)]
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(lambda r: r.inbox.consume(check), consumers))
        self.assertEqual(sum(results), 1)
        self.assertEqual(len(calls), 1)
        sealed = self.rx.checkpoint
        self.assertTrue(self.open(checkpoint=sealed).inbox.consumed)
        with self.assertRaisesRegex(ValueError, "closed ticket"):
            self.rx.rotate(self.handoff(self.rx.state))
        self.assertFalse(self.open().inbox.receive(self.frames[0]))
        shutil.copyfile(saved, self.db)
        with self.assertRaises(ValueError):
            self.open(checkpoint=sealed)

    def crash(self, task, before_commit):
        # Kill the process after the last SQL mutation, before COMMIT can return.
        pid = os.fork()
        if pid == 0:
            original = sqlite3.connect

            def monitored(*args, **kwargs):
                con = original(*args, **kwargs)
                armed = False

                def trace(stmt):
                    nonlocal armed
                    if stmt.startswith(before_commit):
                        armed = True
                    if armed and stmt == "COMMIT":
                        os._exit(77)

                con.set_trace_callback(trace)
                return con

            try:
                with patch.object(sqlite3, "connect", monitored):
                    task()
            finally:
                os._exit(91)
        _, status = os.waitpid(pid, 0)
        self.assertEqual(os.waitstatus_to_exitcode(status), 77)

    @unittest.skipUnless(hasattr(os, "fork"), "Linux crash recovery")
    def test_power_loss_mid_rotation_and_mid_consume(self):
        self.fill()
        prior = self.rx.checkpoint
        rotation = self.handoff(self.rx.state)
        self.crash(lambda: self.rx.rotate(rotation), "UPDATE continuity SET tip=")
        restored = self.open(checkpoint=prior)
        self.assertEqual(restored.state, self.rx.state)
        restored.rotate(rotation)
        latest = restored.checkpoint
        self.crash(lambda: restored.inbox.consume(self.verified), "UPDATE continuity SET receipt=")
        restored = self.open(checkpoint=latest)
        self.assertEqual(restored.inbox.missing(audit=True), ())
        self.assertFalse(restored.inbox.consumed)
        self.assertTrue(restored.inbox.consume(self.verified))
        self.assertFalse(self.open().inbox.consume(self.verified))


if __name__ == "__main__":
    unittest.main()

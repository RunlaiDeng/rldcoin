"""One persistent, clock-independent courier ticket. No wallet or ledger operations.

Provision the original Dispatch and application digest independently. Retain
Receiver.checkpoint externally to detect restoration of a complete old database.
Signature checks alone cannot detect rollback of all local copies at once.
"""
from contextlib import contextmanager
from dataclasses import dataclass, replace
import os
from pathlib import Path
import sqlite3
from struct import pack
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import auth
from dispatch import Dispatch, ROW
from courier import Inbox, Route, digest

VERSION = bytes([5, 1])
ROOT = b"RLD-V5-COURIER-ORIGIN-1" + VERSION
TURN = b"RLD-V5-COURIER-ROTATE-1" + VERSION
BIND = b"RLD-V5-COURIER-ADMIT-1" + VERSION
ACK = b"RLD-V5-COURIER-ACK-1" + VERSION
START = len(TURN) + 32 + 8 + 32
BODY = START + 4 * auth.PUBLIC_BYTES


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def committee(policy):
    require(type(policy) is auth.Policy and policy.purpose is auth.Purpose.COURIER_MANIFEST
            and policy.threshold == 3 and len(policy.keys) == 4, "expected 3 of 4 courier committee")
    return b"".join(policy.keys[k].public_bytes_raw() for k in sorted(policy.keys))


@dataclass(frozen=True)
class State:
    dispatch: Dispatch
    head: bytes
    manifest: bytes | None = None

    @classmethod
    def initial(cls, trusted, application):
        require(VERSION == bytes([auth.VERSION, auth.SUITE]), "unsupported authorization suite")
        require(type(trusted) is Dispatch and type(trusted.route) is Route, "trusted dispatch")
        committee(trusted.committee)
        for name in (trusted.genesis, trusted.checkpoint, application):
            require(type(name) is bytes and len(name) == 32 and any(name), "required local anchor")
        for n in (trusted.epoch, trusted.sequence):
            require(type(n) is int and 0 <= n < 2**64, "counter")
        r = trusted.route
        return cls(trusted, digest(ROOT + application + r.currency + r.source + r.destination + r.ticket
                                   + trusted.genesis + trusted.checkpoint + trusted.committee.id
                                   + pack(">QQ", trusted.epoch, trusted.sequence)))

    def admitted(self, manifest, certificate):
        # Use the original authorization path before writing any persistent
        # frames. The on-disk Inbox is opened only for an authenticated event.
        self.dispatch.open(":memory:", manifest, certificate)
        require(self.manifest is None, "ticket already bound")
        return replace(self, head=digest(BIND + self.head + digest(manifest)), manifest=manifest)

    def proposal(self, successor):
        d = self.dispatch
        require(d.epoch < 2**64 - 1, "epoch exhausted")
        keys = committee(successor)
        require(successor.id != d.committee.id, "unchanged committee")
        return TURN + self.head + pack(">Q", d.epoch + 1) + d.committee.id + keys

    def scope(self, successor, incoming):
        # Head commits to the complete route, pinned source checkpoint, local
        # policy context, preceding committees and any admitted manifest.
        d = self.dispatch
        require(type(incoming) is bool, "rotation side")
        return auth.Scope(digest(TURN + bytes([incoming])), d.route.currency, d.genesis,
                          d.route.source, d.epoch + 1, d.sequence, 0, self.head,
                          digest(self.proposal(successor) + d.route.destination + d.route.ticket
                                 + d.checkpoint))

    def endorse(self, successor, private, *, incoming):
        policy = successor if incoming else self.dispatch.committee
        return auth.sign(private, policy, self.scope(successor, incoming))

    def certificate(self, successor, outgoing, incoming):
        wire = self.proposal(successor)
        for policy, votes, side in ((self.dispatch.committee, outgoing, False),
                                    (successor, incoming, True)):
            require(type(votes) in (tuple, list) and 3 <= len(votes) <= 4, "rotation quorum")
            ordered = sorted(votes)
            auth.verify(policy, self.scope(successor, side), ordered)
            wire += bytes([len(ordered)]) + b"".join(k + signature for k, signature in ordered)
        return wire

    def rotated(self, wire):
        require(type(wire) is bytes and BODY + 2 + 6 * ROW <= len(wire) <= BODY + 2 + 8 * ROW
                and wire.startswith(TURN + self.head), "rotation version, length or predecessor")
        keys = [wire[i:i + auth.PUBLIC_BYTES] for i in range(START, BODY, auth.PUBLIC_BYTES)]
        successor = auth.Policy(auth.Purpose.COURIER_MANIFEST, 3, keys)
        require(self.proposal(successor) == wire[:BODY], "rotation epoch, committee or key order")
        offset = BODY
        for policy, side in ((self.dispatch.committee, False), (successor, True)):
            require(offset < len(wire) and wire[offset] in (3, 4), "rotation signature count")
            offset, stop = offset + 1, offset + 1 + wire[offset] * ROW
            require(stop <= len(wire), "truncated rotation signatures")
            votes = [(wire[i:i + 32], wire[i + 32:i + ROW]) for i in range(offset, stop, ROW)]
            auth.verify(policy, self.scope(successor, side), votes)
            offset = stop
        require(offset == len(wire), "trailing rotation bytes")
        new = replace(self.dispatch, committee=successor, epoch=self.dispatch.epoch + 1)
        # Equivalent valid quorum subsets advance to the same logical state.
        return replace(self, dispatch=new, head=digest(wire[:BODY]))


@contextmanager
def transaction(path):
    con = sqlite3.connect(path.as_uri() + "?mode=rw", uri=True, isolation_level=None, timeout=30)
    try:
        con.execute("PRAGMA synchronous=FULL")
        con.execute("BEGIN IMMEDIATE")
        yield con
        con.commit()
    finally:
        con.close()


def guard(con, head):
    current = con.execute("SELECT tip,receipt FROM continuity WHERE id=1").fetchone()
    require(current is not None and current[0] == head, "stale receiver state")
    require(current[1] in (None, digest(ACK + head)), "damaged local receipt")
    return current[1]


class _Spool(Inbox):
    """Check freshness inside the existing Inbox transaction, including consume."""

    def __init__(self, path, state):
        self._head = state.head
        self._ready = False
        super().__init__(path, state.dispatch.route, digest(state.manifest), state.manifest)
        self._ready = True

    @contextmanager
    def _transaction(self):
        with super()._transaction() as con:
            sealed = guard(con, self._head) is not None
            if self._ready:
                require(self._consumed(con) == sealed, "inconsistent receipt")
            yield con
            if self._ready and not sealed and self._consumed(con):
                con.execute("UPDATE continuity SET receipt=? WHERE id=1", (digest(ACK + self._head),))
            else:
                require(self._consumed(con) == sealed, "lost delivery record")


class Receiver:
    """Reopen using only receiver-selected bootstrap state and its local database."""

    def __init__(self, path, trusted, application, *, create=False, checkpoint=None):
        self.path = Path(path).absolute()
        state = State.initial(trusted, application)
        if create:
            require(checkpoint is None, "cannot replace trusted history")
            os.close(os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        require(not self.path.is_symlink() and self.path.is_file(), "missing local receiver")
        with transaction(self.path) as db:
            if create:
                db.execute("""CREATE TABLE continuity(id INTEGER PRIMARY KEY CHECK(id=1),
                           origin BLOB NOT NULL, tip BLOB NOT NULL, receipt BLOB)""")
                db.execute("INSERT INTO continuity VALUES (1,?,?,NULL)", (state.head, state.head))
                db.execute("""CREATE TABLE events(n INTEGER PRIMARY KEY,
                           manifest BLOB, certificate BLOB NOT NULL)""")
            row = db.execute("SELECT origin FROM continuity WHERE id=1").fetchone()
            require(row == (state.head,), "incorrect initial route, application or committee")
            for n, event in enumerate(db.execute("SELECT n,manifest,certificate FROM events ORDER BY n"), 1):
                index, manifest, certificate = event
                require(index == n, "missing continuity event")
                state = (state.rotated(certificate) if manifest is None
                         else state.admitted(manifest, certificate))
            receipt = guard(db, state.head)
            require(receipt is None or state.manifest is not None, "receipt without a manifest")
            if checkpoint is not None:
                require(checkpoint == (receipt or state.head), "different retained checkpoint")
        self.state = state
        self._spool = _Spool(self.path, state) if state.manifest is not None else None

    @property
    def checkpoint(self):
        with transaction(self.path) as db:
            return guard(db, self.state.head) or self.state.head

    def _advance(self, before, after, manifest, certificate):
        with transaction(self.path) as db:
            require(guard(db, before.head) is None, "closed ticket")
            db.execute("INSERT INTO events(manifest,certificate) VALUES (?,?)", (manifest, certificate))
            db.execute("UPDATE continuity SET tip=? WHERE id=1", (after.head,))
        # A crash here is recoverable. Reopening rechecks the entire log and
        # constructs the same idempotent Inbox from the persisted manifest.
        self.state = after
        self._spool = _Spool(self.path, after) if after.manifest is not None else None

    def rotate(self, certificate):
        state = self.state
        self._advance(state, state.rotated(certificate), None, certificate)

    def admit(self, manifest, certificate):
        state = self.state
        if state.manifest is not None:
            state.dispatch.open(":memory:", manifest, certificate)
            require(manifest == state.manifest, "conflicting ticket")
            with transaction(self.path) as db:
                guard(db, state.head)
            return False
        self._advance(state, state.admitted(manifest, certificate), manifest, certificate)
        return True

    @property
    def inbox(self):
        require(self._spool is not None, "no authenticated manifest")
        return self._spool

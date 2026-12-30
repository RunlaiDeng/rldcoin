"""Offline transport of bounded opaque RLD bundles. No wallet or ledger authority.

The receiving application supplies the local route, authenticated manifest
digest, durable database and a trusted, side-effect-free proof verifier.
A relay can forward individual checked frames without possessing a verifier.
"""
from contextlib import contextmanager
from dataclasses import dataclass
from hashlib import sha256
import sqlite3
from struct import Struct
from typing import Callable

CHUNK = 64 * 1024
MAX_BYTES = 32 * 1024 * 1024
TAG = b"RLD-V5-COURIER-1"
HEADER = Struct(">32s32s32s32sI32s")  # currency, source, destination, ticket, length, digest
FRAME = Struct(">32sI")               # manifest digest, absolute chunk index
PREFIX = len(TAG) + HEADER.size


def digest(data: bytes) -> bytes:
    return sha256(data).digest()


@dataclass(frozen=True)
class Route:
    currency: bytes
    source: bytes
    destination: bytes
    ticket: bytes

    def __post_init__(self):
        for item in (self.currency, self.source, self.destination, self.ticket):
            if type(item) is not bytes or len(item) != 32 or not any(item):
                raise ValueError("expected a nonzero 32-byte route identifier")
        if self.source == self.destination:
            raise ValueError("cross-domain delivery requires distinct endpoints")


@dataclass(frozen=True)
class Verified:
    """Result returned directly by the receiver's trusted verifier, never decoded from wire."""
    route: Route
    payload_digest: bytes


def split(route: Route, payload: bytes):
    """Return manifest bytes and an iterator of independently forwardable frames."""
    if type(payload) is not bytes or not 0 < len(payload) <= MAX_BYTES:
        raise ValueError("payload size")
    header = HEADER.pack(route.currency, route.source, route.destination, route.ticket,
                         len(payload), digest(payload))

    def parts():
        for pos in range(0, len(payload), CHUNK):
            yield payload[pos:pos + CHUNK]

    manifest = TAG + header + b"".join(map(digest, parts()))
    pin = digest(manifest)
    return manifest, (FRAME.pack(pin, i) + part for i, part in enumerate(parts()))


class Inbox:
    """One pinned transfer in a local persistent SQLite spool shared by many tickets."""

    def __init__(self, path, route: Route, pin: bytes, manifest: bytes):
        if (type(manifest) is not bytes or not PREFIX < len(manifest) <= PREFIX + 32 * (MAX_BYTES // CHUNK)
                or not manifest.startswith(TAG) or type(pin) is not bytes or digest(manifest) != pin):
            raise ValueError("manifest or independently provided digest")
        c, src, dst, ticket, size, expected = HEADER.unpack_from(manifest, len(TAG))
        if Route(c, src, dst, ticket) != route:
            raise ValueError("untrusted currency, source, destination or ticket")
        count = (size + CHUNK - 1) // CHUNK
        if not 0 < size <= MAX_BYTES or len(manifest) != PREFIX + count * 32:
            raise ValueError("manifest lengths")
        self._path = path
        self._route = route
        self._pin = pin
        self._size = size
        self._expected = expected
        self._hashes = tuple(manifest[i:i + 32] for i in range(PREFIX, len(manifest), 32))

        with self._transaction() as con:
            con.execute("""CREATE TABLE IF NOT EXISTS deliveries(
                currency BLOB NOT NULL, ticket BLOB NOT NULL, pin BLOB UNIQUE NOT NULL,
                consumed INTEGER NOT NULL DEFAULT 0 CHECK(consumed IN (0,1)),
                PRIMARY KEY(currency, ticket)) WITHOUT ROWID""")
            con.execute("""CREATE TABLE IF NOT EXISTS frames(
                pin BLOB NOT NULL REFERENCES deliveries(pin), idx INTEGER NOT NULL,
                content BLOB NOT NULL, PRIMARY KEY(pin, idx)) WITHOUT ROWID""")
            con.execute("""INSERT INTO deliveries(currency,ticket,pin) VALUES (?,?,?)
                           ON CONFLICT(currency,ticket) DO NOTHING""", (c, ticket, pin))
            self._consumed(con)  # Reject changed destinations or bytes even after consumption.

    @contextmanager
    def _transaction(self):
        con = sqlite3.connect(self._path, isolation_level=None, timeout=30)
        try:
            con.execute("PRAGMA synchronous=FULL")
            con.execute("PRAGMA foreign_keys=ON")
            con.execute("BEGIN IMMEDIATE")
            yield con
            con.commit()
        finally:
            con.close()  # An uncommitted transaction rolls back on any error.

    def _consumed(self, con) -> bool:
        row = con.execute("SELECT consumed FROM deliveries WHERE currency=? AND ticket=? AND pin=?",
                          (self._route.currency, self._route.ticket, self._pin)).fetchone()
        if row is None:
            raise ValueError("ticket conflict or missing delivery")
        return bool(row[0])

    @property
    def consumed(self) -> bool:
        with self._transaction() as con:
            return self._consumed(con)

    def missing(self, *, audit=False) -> tuple[int, ...]:
        """Request absent indices. Set audit=True to recheck stored bytes after a fault."""
        with self._transaction() as con:
            if self._consumed(con):
                return ()
            if audit:
                have = set()
                for i, data in con.execute("SELECT idx,content FROM frames WHERE pin=?", (self._pin,)):
                    try:
                        self._check(i, data)
                    except ValueError:
                        continue
                    have.add(i)
            else:
                have = {row[0] for row in con.execute("SELECT idx FROM frames WHERE pin=?", (self._pin,))}
            return tuple(i for i in range(len(self._hashes)) if i not in have)

    def _check(self, index: int, data: bytes):
        if (not 0 <= index < len(self._hashes)
                or len(data) != min(CHUNK, self._size - index * CHUNK)
                or digest(data) != self._hashes[index]):
            raise ValueError("unexpected frame index, size or hash")

    def receive(self, frame: bytes) -> bool:
        """True for new data. Repeated valid frames are idempotent, including after restart."""
        if type(frame) is not bytes or not FRAME.size < len(frame) <= FRAME.size + CHUNK:
            raise ValueError("frame size")
        pin, index = FRAME.unpack_from(frame)
        if pin != self._pin:
            raise ValueError("frame belongs to a different manifest")
        data = frame[FRAME.size:]
        self._check(index, data)
        with self._transaction() as con:
            if self._consumed(con):
                return False
            # Allow a validated retransmission to repair a damaged local frame.
            result = con.execute("""INSERT INTO frames VALUES (?,?,?)
                ON CONFLICT(pin,idx) DO UPDATE SET content=excluded.content
                WHERE content!=excluded.content""", (pin, index, data))
            return result.rowcount == 1

    def forward(self, index: int) -> bytes:
        """Store-and-forward does not require full reassembly or a payment key."""
        if type(index) is not int or not 0 <= index < len(self._hashes):
            raise ValueError("frame index")
        with self._transaction() as con:
            if self._consumed(con):
                raise ValueError("delivery already consumed")
            row = con.execute("SELECT content FROM frames WHERE pin=? AND idx=?",
                              (self._pin, index)).fetchone()
            if row is None:
                raise ValueError("frame missing")
            self._check(index, row[0])
            return FRAME.pack(self._pin, index) + row[0]

    def consume(self, verify: Callable[[bytes], Verified]) -> bool:
        """Acknowledge once locally. The callback may be retried after interruption.

        It must verify the proof and bind the expected route independently.
        No clock, timeout or relay message can authorize this transition.
        """
        with self._transaction() as con:
            if self._consumed(con):
                return False
            rows = con.execute("SELECT idx,content FROM frames WHERE pin=? ORDER BY idx", (self._pin,))
            payload = bytearray()
            for index, data in rows:
                if index * CHUNK != len(payload):
                    raise ValueError("incomplete delivery")
                self._check(index, data)
                payload.extend(data)
            if len(payload) != self._size or digest(payload) != self._expected:
                raise ValueError("incomplete delivery or payload digest")
            result = verify(bytes(payload))
            if (type(result) is not Verified or type(result.route) is not Route
                    or type(result.payload_digest) is not bytes
                    or result != Verified(self._route, self._expected)):
                raise ValueError("missing or mismatched local verification")
            con.execute("UPDATE deliveries SET consumed=1 WHERE pin=?", (self._pin,))
            con.execute("DELETE FROM frames WHERE pin=?", (self._pin,))
            return True

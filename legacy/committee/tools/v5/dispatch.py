"""ML-DSA quorum authentication before allocating an offline inbox.

The caller obtains a separate courier committee, source checkpoint and epoch
from local trusted state. Transport keys confer no payment or PBFT authority.
"""
from dataclasses import dataclass
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE / "courier"))
from auth import Policy, Purpose, Scope, SIGNATURE_BYTES, sign, verify
from courier import CHUNK, HEADER, MAX_BYTES, PREFIX, TAG, Inbox, Route, digest

TYPE = b"RLD-V5-MANIFEST-QUORUM-1"
ROW = 32 + SIGNATURE_BYTES


@dataclass(frozen=True)
class Dispatch:
    route: Route
    committee: Policy
    genesis: bytes
    checkpoint: bytes
    epoch: int
    sequence: int

    def scope(self, manifest):
        if (type(self.committee) is not Policy
                or self.committee.purpose is not Purpose.COURIER_MANIFEST
                or type(self.route) is not Route
                or type(manifest) is not bytes or not manifest.startswith(TAG)
                or not PREFIX < len(manifest) <= PREFIX + 32 * (MAX_BYTES // CHUNK)):
            raise ValueError("manifest or application")
        c, src, dst, ticket, length, _ = HEADER.unpack_from(manifest, len(TAG))
        if (self.route != Route(c, src, dst, ticket) or not 0 < length <= MAX_BYTES
                or len(manifest) != PREFIX + 32 * ((length + CHUNK - 1) // CHUNK)):
            raise ValueError("untrusted route or byte count")
        return Scope(digest(TYPE), c, self.genesis, src, self.epoch, self.sequence, 0,
                     self.checkpoint, digest(manifest))

    def endorse(self, private, manifest):
        return sign(private, self.committee, self.scope(manifest))

    def certificate(self, manifest, votes):
        scope = self.scope(manifest)
        if type(votes) not in (list, tuple) or len(votes) > len(self.committee.keys):
            raise ValueError("unexpected signer count")
        ordered = sorted(votes, key=lambda vote: vote[0])
        count = verify(self.committee, scope, ordered)
        return (TYPE + self.committee.id + bytes([count])
                + b"".join(key + signature for key, signature in ordered))

    def open(self, path, manifest, certificate):
        scope = self.scope(manifest)
        start = len(TYPE) + 33
        if (type(certificate) is not bytes or not certificate.startswith(TYPE + self.committee.id)
                or len(certificate) < start):
            raise ValueError("certificate header")
        count = certificate[start - 1]
        if (not self.committee.threshold <= count <= len(self.committee.keys)
                or len(certificate) != start + count * ROW):
            raise ValueError("certificate length")
        votes = [(certificate[i:i+32], certificate[i+32:i+ROW])
                 for i in range(start, len(certificate), ROW)]
        verify(self.committee, scope, votes)
        return Inbox(path, self.route, digest(manifest), manifest)

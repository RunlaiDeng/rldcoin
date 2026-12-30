"""Local V5 authorization experiment. Requires cryptography 50 with ML-DSA.

Policy keys and the expected scope come from trusted state. This module checks
signatures only. It does not establish key ownership, membership paths, PBFT
state, replay protection, or compatibility with the production wire format.
"""
from dataclasses import dataclass, field
from enum import IntEnum
from hashlib import sha256
from struct import pack
from types import MappingProxyType
from typing import Mapping, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA65PrivateKey, MLDSA65PublicKey,
)

PUBLIC_BYTES = 1952
SIGNATURE_BYTES = 3309
CONTEXT = b"RLD-RESEARCH-ONLY-PQ-AUTH-V5"
VERSION, SUITE = 5, 1
Vote = tuple[bytes, bytes]


def _fixed(value: bytes, size: int) -> None:
    if type(value) is not bytes or len(value) != size:
        raise ValueError(f"expected {size} bytes")


def _parse_public(public: bytes) -> MLDSA65PublicKey:
    _fixed(public, PUBLIC_BYTES)
    key = MLDSA65PublicKey.from_public_bytes(public)
    if key.public_bytes_raw() != public:
        raise ValueError("noncanonical public key")
    return key


def validate_public(public: bytes) -> None:
    """Check raw provider encoding. Import alone does not prove possession."""
    _parse_public(public)


def key_id(public: bytes) -> bytes:
    """Keep the ML-DSA-65 identifier from pq-mainnet-research/src/strict_auth.rs."""
    _fixed(public, PUBLIC_BYTES)
    return sha256(b"RLD-RESEARCH-PQ-KEY-ID-V1" + bytes([SUITE]) + public).digest()


class Purpose(IntEnum):
    OWNER_TRANSFER = 1
    NATIVE_PREPARE = 2
    NATIVE_COMMIT = 3
    NATIVE_VIEW_CHANGE = 4
    CONTROLLER_PREPARE = 5
    CONTROLLER_COMMIT = 6
    CONTROLLER_VIEW_CHANGE = 7
    IDENTITY = 8
    COURIER_MANIFEST = 9


@dataclass(frozen=True, init=False)
class Policy:
    purpose: Purpose
    threshold: int
    keys: Mapping[bytes, MLDSA65PublicKey] = field(repr=False, compare=False)
    id: bytes

    def __init__(self, purpose: Purpose, threshold: int, keys: Sequence[bytes]):
        if type(purpose) is not Purpose or type(threshold) is not int:
            raise ValueError("invalid purpose or threshold")
        owner = purpose == Purpose.OWNER_TRANSFER
        n = len(keys)
        if not 1 <= threshold <= n <= (16 if owner else 127):
            raise ValueError("policy bounds")
        if not owner and (n % 3 != 1 or threshold != 2 * ((n - 1) // 3) + 1):
            raise ValueError("PBFT quorum")
        members = {key_id(public): _parse_public(public) for public in keys}
        if len(members) != n:
            raise ValueError("duplicate policy key")
        header = bytes([VERSION, SUITE, purpose, threshold, n])
        digest = sha256(b"RLD-RESEARCH-PQ-POLICY-ID-V5" + header + b"".join(sorted(members)))
        object.__setattr__(self, "purpose", purpose)
        object.__setattr__(self, "threshold", threshold)
        object.__setattr__(self, "keys", MappingProxyType(members))
        object.__setattr__(self, "id", digest.digest())


@dataclass(frozen=True)
class Scope:
    profile: bytes
    currency: bytes
    genesis: bytes
    domain: bytes
    epoch: int
    sequence: int
    view: int
    predecessor: bytes
    operation: bytes
    namespace: bytes | None = None
    pool_index: int | None = None

    def statement(self, policy: Policy) -> bytes:
        """A fixed-width test transcript. No suite is supplied by the signer."""
        controller = policy.purpose in (
            Purpose.CONTROLLER_PREPARE, Purpose.CONTROLLER_COMMIT,
            Purpose.CONTROLLER_VIEW_CHANGE,
        )
        if controller:
            if (self.sequence != 0 or self.namespace is None
                    or type(self.pool_index) is not int or not 0 <= self.pool_index < 65536):
                raise ValueError("controller position")
            namespace, index = self.namespace, self.pool_index
        else:
            if self.namespace is not None or self.pool_index is not None:
                raise ValueError("unexpected controller position")
            namespace, index = self.domain, 65536
        if policy.purpose == Purpose.OWNER_TRANSFER and self.view != 0:
            raise ValueError("owner view")
        ids = (self.profile, self.currency, self.genesis, self.domain, policy.id,
               self.predecessor, self.operation, namespace)
        for item in ids:
            _fixed(item, 32)
            if item == bytes(32):
                raise ValueError("empty scope ID")
        counters = (self.epoch, self.sequence, self.view)
        if any(type(v) is not int or not 0 <= v < 2**64 for v in counters):
            raise ValueError("invalid counter")
        return (bytes([VERSION, SUITE, policy.purpose]) + b"".join(ids)
                + pack(">QQQI", *counters, index))


def sign(private: MLDSA65PrivateKey, policy: Policy, scope: Scope) -> Vote:
    if not isinstance(private, MLDSA65PrivateKey):
        raise ValueError("ML-DSA-65 required")
    signer = key_id(private.public_key().public_bytes_raw())
    if signer not in policy.keys:
        raise ValueError("unknown signer")
    return signer, private.sign(scope.statement(policy), context=CONTEXT)


def verify(policy: Policy, scope: Scope, votes: Sequence[Vote]) -> int:
    """Require all supplied votes to be valid and strictly ordered by key ID."""
    message = scope.statement(policy)
    if type(votes) not in (list, tuple) or len(votes) > len(policy.keys):
        raise ValueError("vote count")
    batch = tuple(votes)
    if not policy.threshold <= len(batch) <= len(policy.keys):
        raise ValueError("vote count")
    previous = b""
    for vote in batch:
        if type(vote) is not tuple or len(vote) != 2:
            raise ValueError("vote shape")
        signer, signature = vote
        _fixed(signer, 32)
        _fixed(signature, SIGNATURE_BYTES)
        if signer <= previous or signer not in policy.keys:
            raise ValueError("unknown, duplicate or unsorted signer")
        previous = signer
    for signer, signature in batch:
        try:
            policy.keys[signer].verify(signature, message, context=CONTEXT)
        except InvalidSignature as error:
            raise ValueError("invalid ML-DSA-65 signature") from error
    return len(batch)

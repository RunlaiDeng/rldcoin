"""Research handoff signature checks only. No activation or ledger writes.

All inputs except the signatures come from the verifier's independently
reconstructed boundary state, local allowlist and fully checked inventories.
The caller must still establish finality of the old checkpoint and persist
the boundary atomically. No V4 signature or external algorithm negotiation.
"""
from dataclasses import dataclass
from auth import Purpose, Policy, Scope, key_id, verify
from committee import Committee
from inventory import KEYS, check, digest, fixed_id, uint64


@dataclass(frozen=True)
class Version:
    revision: int
    proof_programs: bytes
    verifier: bytes
    transport: bytes
    evidence: bytes

    def id(self):
        # Fixed signature, hash and key encoding. A different suite requires new code.
        return digest(b"RLD-V5-HOST-HANDOFF/ML-DSA-65/SHA-256/RAW-1952/"
                      + uint64(self.revision) + fixed_id(self.proof_programs)
                      + fixed_id(self.verifier) + fixed_id(self.transport)
                      + fixed_id(self.evidence))


@dataclass(frozen=True)
class Boundary:
    genesis: bytes
    height: int
    head: bytes
    state: bytes
    obligations: bytes
    issuance: bytes
    issued_slots: int

    def commitment(self):
        check(type(self.issued_slots) is int and 0 <= self.issued_slots <= 4_096_000_000,
              "issuance range")
        return digest(b"RLD-V5-BOUNDARY" + fixed_id(self.genesis) + uint64(self.height)
                      + fixed_id(self.head) + fixed_id(self.state) + fixed_id(self.obligations)
                      + fixed_id(self.issuance) + uint64(self.issued_slots))


@dataclass(frozen=True)
class Side:
    version: Version
    committee: Committee
    public: tuple

    def policy(self):
        roster = self.committee.inventory.roster
        check(len(self.public) == len(roster) <= 127, "membership count")
        check(tuple(key_id(k) for k in self.public) == tuple(row[0] for row in roster),
              "identity roster mismatch")
        return Policy(Purpose.IDENTITY, 2 * ((len(roster) - 1) // 3) + 1, self.public)

    def id(self):
        return digest(b"RLD-V5-ERA" + self.version.id() + self.committee.profile()
                      + self.policy().id + uint64(self.committee.context.epoch)
                      + uint64(self.committee.context.pool_epoch))


def statements(old, new, boundary, approved):
    """Return separate outgoing and incoming identity statements for one exact edge."""
    a, b = old.committee.context, new.committee.context
    check((a.currency, a.domain) == (b.currency, b.domain), "different domain")
    check(b.epoch == a.epoch + 1 and b.pool_epoch > a.pool_epoch, "invalid handoff epochs")
    check(0 <= boundary.height - old.committee.first_sequence < KEYS
          and new.committee.first_sequence == boundary.height + 1, "activation height")
    check(old.version == new.version or new.version.revision > old.version.revision,
          "version rollback or silent replacement")
    check((old.version.id(), new.version.id()) in approved, "unsupported profile transition")
    pair = digest(b"RLD-V5-HANDOFF" + old.id() + new.id() + boundary.commitment())
    return tuple(Scope(side.version.id(), a.currency, boundary.genesis, a.domain,
                       side.committee.context.epoch, boundary.height + 1, 0, boundary.head,
                       digest(direction + pair))
                 for side, direction in ((old, b"OUT"), (new, b"IN")))


def check_handoff(old: Side, new: Side, boundary: Boundary, approved, outgoing, incoming):
    before, after = statements(old, new, boundary, approved)
    verify(old.policy(), before, outgoing)
    verify(new.policy(), after, incoming)

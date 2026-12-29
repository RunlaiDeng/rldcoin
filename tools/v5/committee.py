"""Bind research vote verification to the independent inventory check.

Use the configuration saved at creation for outstanding controllers, even if
a new epoch has since started. No PBFT state transitions or settlement here.
"""
from dataclasses import dataclass
from auth import Policy, Purpose, key_id, verify
from inventory import (PROFILE, Context, Inventory, SHARD, SHARDS, RAW, PUBLIC_BYTES,
                       check, digest, uint64, fold, evaluate, read_exact, verify_member)


@dataclass(frozen=True)
class Member:
    identity: bytes
    public: bytes
    path: tuple


def opening(folder, context, pool, index):
    """Reference wallet path, using only one raw shard at a time."""
    check(type(index) is int and 0 <= index < SHARDS * SHARD, "pool position")
    identity = key_id(read_exact(folder / "identity", PUBLIC_BYTES))
    prefix = context.prefix(identity, pool)
    which, local = divmod(index, SHARD)
    roots = []
    for i in range(SHARDS):
        data = read_exact(folder / f"{pool}-{i:02}", RAW)
        root, _, siblings = evaluate(data, prefix, i, local if i == which else None)
        roots.append(root)
        if i == which:
            lower = siblings
            public = data[local * PUBLIC_BYTES:(local + 1) * PUBLIC_BYTES]
    _, upper = fold(roots, which)
    return Member(identity, public, lower + upper)


@dataclass(frozen=True)
class Committee:
    context: Context
    inventory: Inventory
    first_sequence: int

    def profile(self):
        return digest(b"RLD-V5-COMMITTEE" + PROFILE + self.inventory.commitment
                      + uint64(self.first_sequence))

    def policy(self, purpose, scope, members):
        check(type(purpose) is Purpose and purpose not in (Purpose.OWNER_TRANSFER, Purpose.IDENTITY),
              "vote purpose")
        check(scope.profile == self.profile() and scope.currency == self.context.currency
              and scope.domain == self.context.domain and scope.epoch == self.context.epoch,
              "configuration scope")
        controller = purpose in (Purpose.CONTROLLER_PREPARE, Purpose.CONTROLLER_COMMIT,
                                 Purpose.CONTROLLER_VIEW_CHANGE)
        pool = "controller" if controller else "native"
        index = scope.pool_index if controller else scope.sequence - self.first_sequence
        roster = self.inventory.roster
        check(len(members) == len(roster), "roster size")
        keys = []
        for (identity, native_root, controller_root), member in zip(roster, members, strict=True):
            check(member.identity == identity, "validator order")
            verify_member(self.context, identity, pool, controller_root if controller else native_root,
                          index, member.public, member.path)
            keys.append(member.public)
        policy = Policy(purpose, 2 * ((len(roster) - 1) // 3) + 1, keys)
        scope.statement(policy)
        return policy

    def verify_votes(self, purpose, expected_scope, members, votes):
        return verify(self.policy(purpose, expected_scope, members), expected_scope, votes)

from dataclasses import replace
import unittest

from auth import key_id, sign
from committee import Committee
from fixture import test_key as fixture_key
from handoff import Boundary, Side, Version, check_handoff, statements
from inventory import Context, Inventory, digest


def side(epoch):
    keys = [fixture_key(epoch * 4 + i) for i in range(4)]
    identities = tuple(sorted([k.public_key().public_bytes_raw() for k in keys], key=key_id))
    # Here inventory verification is a precondition. fixture_check.py exercises real pools.
    rows = tuple((key_id(p), digest(b"native"), digest(b"controller")) for p in identities)
    inv = Inventory(digest(b"fixture" + bytes([epoch])), rows, 0)
    context = Context(digest(b"coin"), digest(b"local"), epoch, epoch)
    version = Version(epoch, digest(b"test programs"), digest(b"test verifier"),
                      digest(b"test transport"), digest(b"test evidence"))
    return Side(version, Committee(context, inv, 1 + 100 * epoch), identities), keys


class HandoffTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.old, a = side(0)
        cls.new, b = side(1)
        cls.boundary = Boundary(digest(b"genesis"), 100, digest(b"head"), digest(b"state"),
                                digest(b"open controllers"), digest(b"issuance"), 2)
        cls.edges = {(cls.old.version.id(), cls.new.version.id())}
        first, second = statements(cls.old, cls.new, cls.boundary, cls.edges)
        cls.out = sorted(sign(key, cls.old.policy(), first) for key in a[:3])
        cls.inc = sorted(sign(key, cls.new.policy(), second) for key in b[:3])

    def test_both_quorums_required(self):
        check_handoff(self.old, self.new, self.boundary, self.edges, self.out, self.inc)
        for a, b in [(self.out[:2], self.inc), (self.out, self.inc[:2]), (self.inc, self.out)]:
            with self.assertRaises(ValueError):
                check_handoff(self.old, self.new, self.boundary, self.edges, a, b)

    def test_all_prior_state_bound(self):
        for key in ("genesis", "head", "state", "obligations", "issuance", "issued_slots", "height"):
            changed = 99 if key in ("issued_slots", "height") else digest(b"other")
            with self.subTest(key=key), self.assertRaises(ValueError):
                check_handoff(self.old, self.new, replace(self.boundary, **{key:changed}),
                              self.edges, self.out, self.inc)
        with self.assertRaises(ValueError):
            replace(self.boundary, issued_slots=4_096_000_001).commitment()

    def test_unknown_transition_and_replacement_rejected(self):
        with self.assertRaises(ValueError):
            statements(self.old, self.new, self.boundary, set())
        for key in ("proof_programs", "verifier", "evidence", "transport"):
            new = replace(self.new, version=replace(self.new.version, **{key:digest(b"other")}))
            with self.assertRaises(ValueError):
                statements(self.old, new, self.boundary, self.edges)
        mismatch = replace(self.new, public=self.old.public)
        with self.assertRaises(ValueError):
            statements(self.old, mismatch, self.boundary, self.edges)
        same_revision = replace(self.new, version=replace(self.new.version, revision=0,
                                                         verifier=digest(b"other")))
        with self.assertRaises(ValueError):
            statements(self.old, same_revision, self.boundary,
                       {(self.old.version.id(), same_revision.version.id())})


if __name__ == "__main__":
    unittest.main()

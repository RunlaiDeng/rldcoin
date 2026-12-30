"""Synthetic handoff fixtures, not signed ledger evidence."""
import hashlib
import json
import unittest
from copy import deepcopy
from pathlib import Path

if __package__:
    from . import native
else:
    import native


def _id(label):
    return hashlib.sha256(label.encode()).hexdigest()


def _committee(label):
    return [dict(identity=v, native_root=_id(v + "/n"), controller_root=_id(v + "/c"))
            for v in sorted(_id(label + str(i)) for i in range(4))]


def sample():
    """Return independent mutable objects in check_draft argument order."""
    profile = json.loads((Path(__file__).resolve().parents[2] /
                          "spec/EXECUTABLE_PROFILE.json").read_text(encoding="utf-8"))
    policy = {k: dict(threshold=2, keys=sorted(_id(k + str(i)) for i in range(3)))
              for k in native.OWNERS}
    policy.update(minimum_service=str(10**20), minimum_archive=str(10**19),
                  minimum_work_author=str(10**19))
    c = dict(bootstrap=_id("domain"), roots=4096, slots=1_000_000, reward=str(10**24),
             atoms=str(10**24), cap=str(4096 * 10**30), proof=profile["proof_profile"],
             limits=native.LIMITS.copy(), succession=_id("RLD-HANDOFF-1"),
             work_profile=_id("Argon2id/v19/m65536/t3/p1/out32/target(2^240-1)/"
                              "MintPace2/ClaimSlots/UTC1/W128/T256"),
             encoding="RLD-CBOR-5", network="research", issuance_start=1_800_000_000,
             bootstrap_validators=[v["identity"] for v in _committee("genesis")])
    old = dict(currency=native.currency_id(c), domain=c["bootstrap"], epoch=1,
               pool_epoch=1, first_sequence=501, validators=_committee("old"),
               initial_anchor=_id("anchor"), succession=c["succession"],
               signature_profile=_id("RLD-V5-MLDSA65-COMMITTED-HEIGHT-POOL-PBFT-1"),
               custody_profile=_id("RLD-SOFTWARE-CUSTODY-UNQUALIFIED-1"),
               limits=c["limits"].copy(), fee_policy=deepcopy(policy))
    old["fee_policy"]["minimum_service"] = "1"
    new = dict(deepcopy(old), epoch=2, pool_epoch=2, first_sequence=1002,
               validators=_committee("new"), fee_policy=deepcopy(policy))
    replay = dict(format="RLD-V5-LOCAL-LEDGER-REPLAY-1", network="research",
                  currency=old["currency"], domain=old["domain"], genesis=_id("genesis"),
                  checkpoint=_id("checkpoint"), state_root=_id("prestate"), height=1000,
                  epoch=1, configuration=native.configuration_id(old), remaining_keys=65036,
                  issued_atomic=str(10**24), retired_atomic="0", outputs=1, mint_records=1,
                  source_digest=profile["source_digest"], succinct=False)
    draft = dict(currency=c, previous=old, next=new, prestate=replay["state_root"])
    return draft, replay, policy, [v["identity"] for v in new["validators"]]


class NativeTests(unittest.TestCase):
    def test_recorded_funded_handoff(self):
        # Only two public digests from the published funded/tip.cbor (height 20).
        # This fixture checks the header link, not certificate validity.
        evidence = Path(__file__).resolve().parents[2] / "docs/roadmap/evidence/v5-epochs"
        before, after = json.loads((evidence / "funded-epochs.json").read_text())["checks"]
        batch = "8b545c3e1c0f69ee44d979fd1c8ad9e4f3fb7787f715fd0b46e996b11c593df0"
        material = "c414eb53f57dff29935b7b36e39addb54240cc4c35206fd129d5901cad47d7c3"
        b = bytes.fromhex
        header = ["RLD-NATIVE-RELATION-1", b(before["currency"]), b(before["domain"]),
                  after["height"], b(before["checkpoint"]), b(before["state_root"]),
                  b(after["state_root"]), b(batch), b(before["configuration"]), b(material)]
        tip = native._cbor([header, b"", [], []])
        native.check_link(tip, before, after)
        with self.assertRaises(ValueError):
            native.check_link(tip, dict(before, checkpoint=_id("unrelated")), after)

    def test_read_only(self):
        args = sample()
        before = deepcopy(args)
        out = native.check_draft(*args)
        self.assertEqual(out, dict(previous_configuration=args[1]["configuration"],
                                   next_configuration=native.configuration_id(args[0]["next"]),
                                   handoff_height=1001, first_sequence=1002,
                                   next_epoch=2, remaining_keys=65036))
        self.assertEqual(args, before)

    def test_cbor_regression_and_json_key_order(self):
        draft = sample()[0]
        c, nxt = draft["currency"], draft["next"]
        for key in c["proof"].keys() - {"backend"}:
            c["proof"][key] = _id(key)
        nxt["currency"] = native.currency_id(c)
        self.assertEqual(nxt["currency"],
                         "dee2249be6a7b39d0e05e29b5c8d584b7a75289743598c7100ebecf72edd48b3")
        self.assertEqual(native.configuration_id(json.loads(json.dumps(nxt, sort_keys=True))),
                         "c023ede9b1296646838bbc0bf3dd641d2eb6dfbf403c8a3fc47f858dea84c2e1")

    def test_last_reserved_position_and_exhaustion(self):
        draft, replay, policy, ids = sample()
        replay.update(height=66035, remaining_keys=1)
        draft["next"]["first_sequence"] = 66037
        self.assertEqual(native.check_draft(draft, replay, policy, ids)["handoff_height"], 66036)
        replay.update(height=66036, remaining_keys=0)
        draft["next"]["first_sequence"] += 1
        with self.assertRaises(ValueError):
            native.check_draft(draft, replay, policy, ids)

    def test_reject_invalid_draft_and_unapproved_changes(self):
        for path, value in [
            ("prestate", _id("stale")), ("currency.network", "monetary"),
            ("currency.proof.native_image", _id("replaced")), ("currency.slots", 2),
            ("previous.validators.0.controller_root", _id("different")),
            ("previous.fee_policy.minimum_service", "2"), ("next.domain", _id("other")),
            ("next.limits.inputs", 1), ("next.first_sequence", 1001), ("next.pool_epoch", 3),
            ("next.validators.1.identity", "00" * 32), ("next.validators.1.native_root", None),
            ("next.fee_policy.minimum_archive", "1"), ("next.fee_policy.minimum_service", "01"),
            ("next.fee_policy.archive_custodians.threshold", 1),
            ("next.fee_policy.archive_owner.threshold", 2.0), ("next.unknown", 1),
            *((f"next.{key}", _id("other")) for key in native.PROFILES),
        ]:
            with self.subTest(path=path):
                args = sample()
                target, fields = args[0], path.split(".")
                for k in fields[:-1]:
                    target = target[int(k) if k.isdigit() else k]
                target[fields[-1]] = value
                with self.assertRaises(ValueError):
                    native.check_draft(*args)

    def test_reject_invalid_replay(self):
        for field, value in dict(configuration=_id("other"), currency=_id("other"),
                                 domain=_id("other"), state_root="00" * 32, succinct=True,
                                 height=499, epoch=True, remaining_keys=65037,
                                 network="monetary", format=None).items():
            with self.subTest(field=field):
                draft, replay, policy, ids = sample()
                replay[field] = value
                with self.assertRaises(ValueError):
                    native.check_draft(draft, replay, policy, ids)

    def test_reject_unapproved_and_noncanonical_roster(self):
        draft, replay, policy, ids = sample()
        with self.assertRaises(ValueError):
            native.check_draft(draft, replay, policy, [v["identity"] for v in _committee("else")])
        for selection in ([0], [0, 1, 2], [0, 0, 2, 3], [1, 0, 2, 3]):
            with self.subTest(selection=selection):
                d = deepcopy(draft)
                d["next"]["validators"] = [draft["next"]["validators"][i] for i in selection]
                with self.assertRaises(ValueError):
                    native.check_draft(d, replay, policy, [ids[i] for i in selection])


if __name__ == "__main__":
    unittest.main()

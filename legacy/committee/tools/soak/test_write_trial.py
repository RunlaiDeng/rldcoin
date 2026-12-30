"""Pure accounting and loopback-client mocks. Never open a network or a wallet."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import tempfile
from threading import Barrier, get_ident
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import write_trial as w


def ident(n):
    return sha256(str(n).encode()).hexdigest()


PLAN = dict(currency=ident(1), genesis=ident(2), domain=ident(3),
            parties=[ident(i) for i in range(4, 7)], operations=[ident(i) for i in range(7, 10)],
            outputs=[ident(i) for i in range(10, 13)], fees=['1'] * 3,
            payments=list(map(str, w.payments.VALUES[1:])))
TIPS = [ident(n) for n in (13, 14, 15)]
PROGRESS = dict(plan=PLAN, mining=False, pending_sha256=None, checkpoints=TIPS, cover=ident(16))
REPLAY = dict(scope='isolated_research_replay_only', mainnet_qualified=False,
              operator_independence_verified=False, reported_source_digest=ident(17),
              issued_atomic=str(w.ATOMS), currency=PLAN['currency'], genesis=PLAN['genesis'],
              operations=PLAN['operations'], outputs=PLAN['outputs'], payments_atomic=PLAN['payments'],
              fees_per_payment_atomic=PLAN['fees'], checkpoints=TIPS)
POLICY = dict(service_owner=w.owner(ident(18)), archive_owner=w.owner(ident(19)),
              archive_custodians=w.owner(ident(20)))


def accounts():
    return w.Accounts(PLAN, PROGRESS['cover'])


def proposal(who):
    state = accounts()
    participants = state.parties
    payees = [POLICY['service_owner'], w.owner(participants['A']), POLICY['archive_owner']]
    fees = [dict(kind=i, mint=None, reserve=None, payout=dict(
        owner=key, components=[dict(cover=state.cover, amount='1')])) for i, key in enumerate(payees)]
    fees[1]['mint'] = dict(record=dict(event=PLAN['operations'][0], owner=payees[1]),
                           certified=None, inclusion=None)
    fees[2]['reserve'] = dict(balance=fees[2]['payout']['components'], owner=payees[2],
                              horizon=1, custodians=POLICY['archive_custodians'], beneficiary=PLAN['domain'])
    outputs = [w.allocation(participants['B'], state.cover, w.PAYMENT),
               w.allocation(participants[who], state.cover, state.remainder(who))]
    transfer = dict(inputs=[state.inputs[who]], lifts=[], outputs=outputs, fees=fees)
    return dict(currency=PLAN['currency'], home=PLAN['domain'], nonce=ident(21),
                authorizations=[], covers=[], command=dict(LocalTransfer=transfer))


def snapshot(h=3):
    rows = {k: dict(height=h, queued=0, checkpoint=ident(12 + h), latest_execution_receipt=h,
                    last_error=None, state_index_error=None, journal_head=ident(i))
            for i, k in enumerate(sorted(w.PEERS))}
    return dict(network='research', synchronized=True, nodes=rows)


class WriteTrialTests(unittest.TestCase):
    def test_no_trial_without_sealed_clean_original_checkpoint_and_explicit_bound(self):
        w.gate(PLAN, REPLAY, PROGRESS, ident(17), 14)
        for rounds in [None, 1, 13, 21, 10**8]:
            with self.assertRaises(w.Failure):
                w.gate(PLAN, REPLAY, PROGRESS, ident(17), rounds)
        for change in (dict(scope='monetary'), dict(mainnet_qualified=True), dict(checkpoints=TIPS[:2]),
                       dict(issued_atomic='0'), dict(reported_source_digest=ident(88))):
            with self.assertRaises(w.Failure):
                w.gate(PLAN, dict(REPLAY, **change), PROGRESS, ident(17), 14)
        for change in (dict(mining=True), dict(pending_sha256=ident(4)), dict(checkpoints=TIPS[:-1])):
            with self.assertRaises(w.Failure):
                w.gate(PLAN, REPLAY, dict(PROGRESS, **change), ident(17), 14)

    def test_each_pair_spends_only_its_own_previous_change_and_conserves_supply(self):
        state = accounts()
        self.assertEqual(state.inputs, dict(A=w.output_id(PLAN['currency'], PLAN['operations'][1], 1),
                                            C=w.output_id(PLAN['currency'], PLAN['operations'][2], 0)))
        self.assertEqual(state.balances(), w.evidence.accounting(PLAN['fees'])['expected_spendable_atomic'])
        seen = set()
        for i in range(1, 21):
            for who in w.SENDERS:
                source = state.request(who)['inputs'][0]
                self.assertIn(source, state.entries[who])
                self.assertNotIn(source, seen)
                seen.add(source)
            ids = dict(A=ident(100 + i), C=ident(200 + i))
            state.advance(ids)
            balances = state.balances()
            self.assertEqual(int(balances['A']), 4 * 10**23 - 1 - i * (w.PAYMENT + 1))
            self.assertEqual(int(balances['B']), 2 * 10**23 - 3 + i * 2 * w.PAYMENT)
            self.assertEqual(int(balances['C']), 4 * 10**23 - i * (w.PAYMENT + 3))
            for who in w.SENDERS:
                self.assertEqual(state.inputs[who], w.output_id(PLAN['currency'], ids[who], 1))
        with self.assertRaises(w.Failure):
            state.advance(ids)
        with self.assertRaises(w.Failure):
            state.advance(dict(A=ident(35), C=ident(35)))

    def test_signing_intent_pins_owner_fee_recipient_event_and_cover(self):
        state = accounts()
        for who in w.SENDERS:
            draft = proposal(who)
            state.check_draft(who, draft, POLICY)
            for path, value in [
                    (('inputs', 0), state.inputs['C' if who == 'A' else 'A']),
                    (('outputs', 0, 'owner'), w.owner(ident(88))),
                    (('outputs', 1, 'components', 0, 'amount'), '0'),
                    (('outputs', 0, 'components', 0, 'cover'), ident(76)),
                    (('fees', 1, 'mint', 'record', 'event'), ident(48)),
                    (('fees', 2, 'reserve', 'horizon'), 7)]:
                changed = deepcopy(draft)
                obj = changed['command']['LocalTransfer']
                for field in path[:-1]:
                    obj = obj[field]
                obj[path[-1]] = value
                with self.subTest(who=who, path=path), self.assertRaises(w.Failure):
                    state.check_draft(who, changed, POLICY)

    def test_wallet_requires_the_exact_unspent_outputs_not_only_the_total(self):
        state = accounts()
        state.advance(dict(A=ident(40), C=ident(50)))
        for who, key in state.parties.items():
            row = dict(currency=PLAN['currency'], domain=PLAN['domain'], height=4,
                       checkpoint=ident(60), initial_anchor=ident(61), prepared_escrow_excluded=True,
                       quarantined_atomic='0', threshold_shared_atomic='0',
                       spendable_atomic=state.balances()[who],
                       outputs=[dict(id=k, home=PLAN['domain'], **w.allocation(key, state.cover, n))
                                for k, n in state.entries[who].items()])
            state.check_wallet(who, row, ident(61), (4, ident(60)))
            row['outputs'][0]['id'] = ident(62)
            with self.assertRaises(w.Failure):
                state.check_wallet(who, row, ident(61), (4, ident(60)))

    def test_an_early_vote_does_not_replace_a_receipt_or_cover_other_errors(self):
        data = snapshot(4)
        peer = data['nodes']['replica-2']
        peer.update(last_error=w.EARLY_VOTE, latest_execution_receipt=3)
        tip = (3, TIPS[-1])
        self.assertIsNone(w.ready(data, tip, True))
        peer.update(latest_execution_receipt=4)
        self.assertEqual(w.ready(data, tip, True), (4, ident(16)))
        peer.update(state_index_error='unavailable')
        with self.assertRaises(w.Failure):
            w.ready(data, tip, True)
        peer.update(state_index_error=None, last_error='unrelated failure')
        with self.assertRaises(w.Failure):
            w.ready(data, tip, True)

    def test_tips_allow_one_or_two_blocks_per_pair_only(self):
        tip = (3, TIPS[-1])
        self.assertEqual(w.ready(snapshot(), tip, False), tip)
        self.assertIsNone(w.ready(snapshot(), tip, True))
        for height in (4, 5):
            self.assertEqual(w.ready(snapshot(height), tip, True), (height, ident(12 + height)))
        for snap, advancing in [(snapshot(0), False), (snapshot(4), False), (snapshot(6), True),
                                (dict(snapshot(), network='monetary'), False)]:
            with self.assertRaises(w.Failure):
                w.ready(snap, tip, advancing)
        for change in [dict(queued=1), dict(latest_execution_receipt=3)]:
            snap = snapshot(4)
            snap['nodes']['validator'].update(change)
            self.assertIsNone(w.ready(snap, tip, True))
        snap = snapshot()
        snap['nodes']['replica-3']['checkpoint'] = ident(23)
        with self.assertRaises(w.Failure):
            w.ready(snap, tip, False)

    def test_parallel_submission_records_intent_first_and_never_retries_on_uncertainty(self):
        ids = dict(A=ident(57), C=ident(58))
        for failed in (False, True):
            with tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                guard = Barrier(2, timeout=3)
                calls = []

                def send(*cmd):
                    who = Path(cmd[-1]).stem
                    self.assertTrue((root / 'intent.json').exists())
                    calls.append((who, get_ident()))
                    guard.wait()
                    if failed and who == 'A':
                        raise w.Failure('No acknowledgement')
                    return json.dumps(dict(operation=ids[who], queued=True, settled=False))

                trial = SimpleNamespace(lab=SimpleNamespace(cli=send), api={'validator': []})
                hashes = {}
                for who in w.SENDERS:
                    path = root / (who + '.signed')
                    w.save(path, dict(id=ids[who]))
                    hashes[who] = w.digest(path)
                if failed:
                    with self.assertRaises(w.Failure):
                        w.submit_once(trial, root, ids, hashes)
                else:
                    w.submit_once(trial, root, ids, hashes)
                with self.assertRaises(FileExistsError):
                    w.submit_once(trial, root, ids, hashes)
                self.assertEqual(sorted(party for party, _ in calls), ['A', 'C'])
                self.assertEqual(len(set(tid for _, tid in calls)), 2)


class ContinuationTests(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.parent = Path(root.name)
        self.folder = self.parent / '1'
        self.folder.mkdir(mode=0o700)
        self.ids = dict(A=ident(410), C=ident(420))
        self.tip = (4, ident(450))
        hashes = {}
        for name in w.SENDERS:
            f = self.folder / (name + '.signed')
            w.save(f, dict(op=self.ids[name]))
            hashes[name] = w.digest(f)
        w.save(self.folder / 'intent.json', dict(operations=self.ids, signed_sha256=hashes))

    def attempt(self, pin):
        with patch.object(w, 'wait', return_value=self.tip), patch.object(w, 'submit_once') as submit:
            result = w.recover(SimpleNamespace(info={}), accounts(), (3, TIPS[-1]), self.parent,
                               pin, 14, 5)
            submit.assert_not_called()
            return result

    def test_only_confirmed_existing_pair_can_continue(self):
        with patch.object(w, 'check_peers') as check:
            tip, logs = self.attempt(self.tip[1])
            self.assertEqual(tip, self.tip)
            self.assertEqual(logs[0]['operations'], self.ids)
            self.assertTrue(logs[0]['confirmed_after_restart'])
            check.assert_called_once()
            self.assertEqual(self.attempt(self.tip[1]), (tip, logs))

    def test_must_reconcile_pinned_checkpoint_and_all_outputs(self):
        with patch.object(w, 'check_peers', side_effect=w.Failure('Missing payment')) as check:
            with self.assertRaises(w.Failure):
                self.attempt(ident(444))
            check.assert_not_called()
            with self.assertRaises(w.Failure):
                self.attempt(self.tip[1])
        self.assertFalse((self.folder / 'confirmed.json').exists())

    def test_incomplete_or_changed_pair_never_resubmitted(self):
        (self.folder / 'A.signed').write_bytes(b'{}')
        with self.assertRaises(w.Failure):
            self.attempt(self.tip[1])
        self.assertFalse((self.folder / 'confirmed.json').exists())


if __name__ == '__main__':
    unittest.main()

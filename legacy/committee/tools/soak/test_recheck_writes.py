"""Reconstruct two committees after a 14-round payment history, without opening a wallet."""
import unittest

from recheck_writes import reconstruct
import test_write_trial as f
import write_trial as w


class Recheck(unittest.TestCase):
    def setUp(self):
        a = f.accounts()
        common = dict(currency=f.PLAN['currency'], genesis=f.PLAN['genesis'], network='research',
                      source_digest=f.ident(17))
        rows = []
        for i in range(1, 15):
            ops = dict(A=f.ident(100 + i), C=f.ident(200 + i))
            inputs = a.inputs.copy()
            a.advance(ops)
            rows.append(dict(round=i, inputs=inputs, operations=ops, height=i+3, from_height=i+2,
                             checkpoint=f.ident(300+i), balances_atomic=a.balances()))
        self.writes = dict(**common, rounds=rows, height=17, start_height=3, payments_confirmed=28,
                           payment_atomic=str(w.PAYMENT), checkpoint=f.ident(314))
        self.changes = dict(**common, active=True, validators=4, synchronized_nodes=5, epoch=2,
                            height=19, checkpoint=f.ident(402), checks=[
                                dict(**common, height=i+17, checkpoint=f.ident(400+i), epoch=i,
                                     remaining_keys=65536, issued_atomic=str(w.ATOMS), retired_atomic='0',
                                     mint_records=1) for i in (1, 2)])

    def run_trial(self):
        return reconstruct(f.PLAN, f.PROGRESS, self.writes, self.changes, f.ident(17))

    def test_exact_balances(self):
        accounts, tip = self.run_trial()
        self.assertEqual(tip, (19, f.ident(402)))
        self.assertEqual({k: len(v) for k, v in accounts.entries.items()}, dict(A=31, B=29, C=1))
        self.assertEqual(sum(map(int, accounts.balances().values())), w.ATOMS - 60)

    def test_supply_consistency(self):
        self.changes['checks'][0]['issued_atomic'] = '0'
        with self.assertRaises(w.Failure):
            self.run_trial()

    def test_change_consistency(self):
        self.writes['rounds'][10]['inputs']['A'] = f.ident(999)
        with self.assertRaises(w.Failure):
            self.run_trial()

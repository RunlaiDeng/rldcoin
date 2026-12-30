"""Offline evidence boundary tests. A mocked verifier never qualifies as a run."""
from hashlib import sha256
from pathlib import Path
from unittest.mock import patch
import json
import os
import subprocess
import tempfile
import unittest

import payment_evidence as evidence
from genesis import ATOMS, Failure, write_new


def ident(i):
    return bytes([i] * 32).hex()


def encoded(value):
    return json.dumps(value, sort_keys=True).encode('ascii')


def fixture():
    plan = dict(currency=ident(1), domain=ident(2), genesis=ident(3),
                operations=[ident(i) for i in range(4, 7)],
                outputs=[ident(i) for i in range(7, 10)],
                parties=[ident(i) for i in range(10, 13)],
                payments=list(map(str, evidence.VALUES[1:])), fees=['1', '2', '3'])
    checkpoints = [ident(i) for i in range(13, 16)]
    data = {k: b'public-test-vector' for k in evidence.LIMITS}
    data['plan.json'] = data['capture/plan.json'] = encoded(plan)
    for i, role in enumerate(evidence.ROLES):
        data[f'capture/{role}/status.json'] = encoded(dict(
            protocol='RLD-PAYMENT-CTRL-5', currency=ident(1), domain=ident(2),
            height=3, latest_execution_receipt=3, journal_head=ident(16 + i),
            checkpoint=checkpoints[-1], executable_source_digest=ident(18)))
    response = dict(scope='isolated_research_replay_only', currency=ident(1), genesis=ident(3),
                    checkpoints=checkpoints, operations=plan['operations'], outputs=plan['outputs'],
                    issued_atomic=str(ATOMS), payments_atomic=plan['payments'],
                    fees_per_payment_atomic=plan['fees'], operator_independence_verified=False,
                    mainnet_qualified=False)
    return data, response


class PublicEvidence(unittest.TestCase):
    def setUp(self):
        self.data, self.response = fixture()
        self.raw = evidence.package(self.data)
        self.digest = sha256(self.data['plan.json']).hexdigest()

    def test_only_explicit_public_inputs_are_loaded(self):
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp)
            capture = work / 'payments' / 'capture-0011223344556677'
            for name, data in self.data.items():
                if name.startswith('capture/'):
                    dest = capture / name.removeprefix('capture/')
                elif name == 'plan.json':
                    dest = work / 'payments' / name
                else:
                    dest = work / name
                dest.parent.mkdir(parents=True, exist_ok=True)
                if dest.name == 'status.json':
                    data = encoded(dict(json.loads(data), last_error='internal log'))
                write_new(dest, data)
            for path in [work / 'password', work / 'payments/A.wallet', capture / 'verified.json']:
                write_new(path, b'never export')
            self.assertEqual(evidence.public_files(work, capture), self.data)
            (capture / 'COLLECTED').unlink()
            (capture / 'COLLECTED').symlink_to(work / 'password')
            with self.assertRaises(Failure):
                evidence.public_files(work, capture)

    def test_live_wallet_amounts_and_tip_must_match_cold_replay(self):
        amounts = evidence.accounting(['1', '2', '3'])
        record = dict(self.response, status='VERIFIED_RESEARCH_REPLAY', full_replay=True,
                      balances_atomic=amounts['expected_spendable_atomic'])
        report = dict(self.response, **amounts)
        evidence.check_online(record, report)
        for change in (dict(full_replay=False), dict(checkpoints=[ident(99)] * 3),
                       dict(balances_atomic=dict(record['balances_atomic'], C='0'))):
            with self.assertRaises(Failure):
                evidence.check_online(dict(record, **change), report)

    def test_file_set_and_encoding_must_be_exact(self):
        self.assertEqual(evidence.unpack(self.raw), self.data)
        for data in (dict(self.data, wallet=b'never export'),
                     {k: v for k, v in self.data.items() if k != 'admission.cbor'}):
            with self.assertRaises(Failure):
                evidence.package(data)
        with self.assertRaises(Failure):
            evidence.unpack(self.raw + b'unexpected')

    @patch.object(subprocess, 'run')
    def test_untrusted_or_changed_plan_is_rejected_before_invoking_verifier(self, run):
        wrong = dict(self.data)
        wrong['capture/plan.json'] += b' '
        for packet, digest in ((self.raw, ident(40)), (evidence.package(wrong), self.digest)):
            with self.assertRaises(Failure):
                evidence.verify(packet, digest, Path(__file__))
        run.assert_not_called()

    @patch.object(subprocess, 'run')
    def test_both_peers_must_report_the_same_verified_tip(self, run):
        path = 'capture/validator/status.json'
        self.data[path] = encoded(dict(json.loads(self.data[path]), checkpoint=ident(25)))
        with self.assertRaises(Failure):
            evidence.verify(evidence.package(self.data), self.digest, Path(__file__))
        run.assert_not_called()

    @patch.object(subprocess, 'run')
    @patch.object(evidence, 'check_mint', return_value={'test_only': True})
    def test_verifier_receives_fresh_directory_and_public_inventory(self, _check, run):
        def inspect(command, cwd, env, **kwargs):
            self.assertEqual(Path(env['RLD_PUBLIC_INVENTORY']).read_bytes(),
                             self.data['admission.cbor'])
            self.assertEqual(set(env), {'PATH', 'HOME', 'TMPDIR', 'RLD_PUBLIC_INVENTORY'})
            self.assertEqual({str(f.relative_to(cwd)) for f in cwd.rglob('*') if f.is_file()},
                             set(evidence.LIMITS))
            return subprocess.CompletedProcess(command, 0, encoded(self.response))
        run.side_effect = inspect
        result = evidence.verify(self.raw, self.digest, Path(__file__))
        self.assertFalse(os.path.exists(run.call_args.kwargs['cwd']))
        self.assertEqual(result['expected_spendable_atomic'],
                         {'A': str(4 * 10**23 - 2), 'B': str(2 * 10**23 - 6),
                          'C': str(4 * 10**23)})
        self.assertEqual(result['service_atomic'], '2')
        self.assertEqual(result['reserved_atomic'], '6')
        self.assertFalse(result['mainnet_qualified'])

    @patch.object(subprocess, 'run')
    def test_failed_or_inconsistent_replay_never_yields_a_report(self, run):
        for code, field in ((1, {}), (0, {'issued_atomic': '0'}),
                            (0, {'mainnet_qualified': True}), (0, {'checkpoints': [ident(7)] * 3})):
            run.return_value = subprocess.CompletedProcess([], code, encoded(dict(self.response, **field)))
            with self.assertRaises(Failure):
                evidence.verify(self.raw, self.digest, Path(__file__))


if __name__ == '__main__':
    unittest.main()

"""Offline shape and failure-path tests. No network, rld, prover or mining."""
import argparse
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

import payments as p
from genesis import Failure, load, save, write_new


def token(value):
    return bytes([value] * 32).hex()


POLICY = dict(minimum_service='2', minimum_work_author='3', minimum_archive='5',
              archive_custodians=p.owner(token(21)), service_owner=p.owner(token(22)),
              archive_owner=p.owner(token(23)))
BINDINGS = dict(currency=token(1), domain=token(6), genesis=token(7))
COVER = token(8)
PARTIES = [token(i) for i in range(9, 12)]
CHECKPOINTS = [token(i) for i in range(12, 15)]
INITIAL_ANCHOR = token(15)


def plan(height):
    ops = [token(i) for i in range(2, 2 + height)]
    return dict(BINDINGS, parties=PARTIES, operations=ops, fees=['2', '3', '5'],
                outputs=[p.output_id(token(1), op) for op in ops],
                payments=[str(6 * 10**23), str(4 * 10**23)])


def draft():
    fees = [dict(kind=i, payout=p.allocation(token(recipient), COVER, amount),
                 mint=None, reserve=None)
            for i, (recipient, amount) in enumerate(((22, 2), (9, 3), (23, 5)))]
    fees[1]['mint'] = dict(record=dict(event=token(2), owner=p.owner(PARTIES[0])))
    fees[2]['reserve'] = dict(horizon=1, owner=p.owner(token(23)), beneficiary=token(6),
                              balance=fees[2]['payout']['components'], custodians=p.owner(token(21)))
    outputs = [p.allocation(PARTIES[1], COVER, 6 * 10**23),
               p.allocation(PARTIES[0], COVER, 4 * 10**23 - 10)]
    transfer = dict(inputs=plan(1)['outputs'], lifts=[], outputs=outputs, fees=fees)
    return dict(currency=token(1), home=token(6), nonce=token(19), authorizations=[],
                covers=[], command=dict(LocalTransfer=transfer))


def balance(party, height, entries):
    outputs = [dict(id=p.output_id(token(1), token(event), index), home=token(6),
                    **p.allocation(PARTIES[party], COVER, value)) for event, index, value in entries]
    return dict(currency=token(1), domain=token(6), height=height, outputs=outputs,
                checkpoint=CHECKPOINTS[height - 1], initial_anchor=INITIAL_ANCHOR,
                threshold_shared_atomic='0', quarantined_atomic='0', prepared_escrow_excluded=True,
                spendable_atomic=str(sum(value for _, _, value in entries)))


class Accounting(unittest.TestCase):
    def test_canonical_output_id_and_requests(self):
        self.assertEqual(p.output_id(token(1), token(2)),
                         '4e03ddb81f61bbe37d462320a9c2d8565bc45f9387360119b6e67568938ef07b')
        self.assertEqual(p.output_id(token(1), token(2), 3),
                         'e4ba2196409e0e55dc8be349f9ddb128a434897f616fe0f2cf8f5a3cb0de68a7')
        for h in (1, 2):
            self.assertEqual(p.request_for(plan(h), h, COVER), {
                'kind': 'local_payment', 'cover': COVER, 'inputs': [plan(h)['outputs'][-1]],
                'recipient': p.owner(PARTIES[h]), 'change': p.owner(PARTIES[h - 1]),
                'amount': str((8 - 2*h) * 10**23),
                'fees': {'service': '2', 'work_author': '3', 'archive': '5',
                         'mint_event': token(2), 'archive_horizon': 1}})
        self.assertEqual(p.prices(POLICY), ['2', '3', '5'])
        self.assertEqual(p.prices(dict(POLICY, minimum_archive=str(2 * 10**23 - 6)))[2],
                         str(2 * 10**23 - 6))
        for minimum in ('0', 1, '01', str(2 * 10**23 - 5)):
            with self.assertRaises(Failure):
                p.prices(dict(POLICY, minimum_archive=minimum))

    def test_check_before_signing(self):
        p.check_draft(draft(), plan(1), 1, COVER, POLICY)
        for path, wrong in [
                (('inputs', 0), token(15)), (('outputs', 0, 'owner'), p.owner(PARTIES[2])),
                (('outputs', 0, 'components', 0, 'amount'), '1'),
                (('outputs', 1, 'components', 0, 'amount'), '1'),
                (('fees', 0, 'payout', 'owner'), p.owner(PARTIES[0])),
                (('fees', 1, 'mint', 'record', 'event'), token(5)),
                (('fees', 2, 'reserve', 'horizon'), 0)]:
            op = draft()
            target = op['command']['LocalTransfer']
            for key in path[:-1]:
                target = target[key]
            target[path[-1]] = wrong
            with self.subTest(path=path), self.assertRaises(Failure):
                p.check_draft(op, plan(1), 1, COVER, POLICY)

    def test_every_balance_and_unspent_id(self):
        change = (3, 1, 4 * 10**23 - 10)
        for height, rows in enumerate([
                [[(2, 0, 10**24)], [], []],
                [[(3, 3, 3), change], [(3, 0, 6 * 10**23)], []],
                [[change, (3, 3, 3), (4, 3, 3)], [(4, 1, 2 * 10**23 - 10)], [(4, 0, 4 * 10**23)]]], 1):
            for party, entries in enumerate(rows):
                row = balance(party, height, entries)
                expected = str(sum(item[-1] for item in entries))
                def check(report):
                    return p.check_balance(report, plan(height), height, party, COVER,
                                           checkpoint=CHECKPOINTS[height - 1],
                                           initial_anchor=INITIAL_ANCHOR)

                self.assertEqual(check(row), expected)
                for key, value in [('spendable_atomic', int(expected)), ('height', 0),
                                   ('checkpoint', token(32)), ('initial_anchor', token(33)),
                                   ('threshold_shared_atomic', '1'), ('quarantined_atomic', '1')]:
                    with self.subTest(height=height, party=party, key=key), self.assertRaises(Failure):
                        check(dict(row, **{key: value}))
                for key in ('checkpoint', 'initial_anchor'):
                    with self.assertRaises(Failure):
                        check({k: v for k, v in row.items() if k != key})
                if entries:
                    row['outputs'][0]['id'] = token(30)
                    with self.assertRaises(Failure):
                        check(row)

    def test_replay_output_must_match_all_three_heights(self):
        result = dict(scope='isolated_research_replay_only', currency=token(1), genesis=token(7),
                      checkpoints=CHECKPOINTS, operations=plan(3)['operations'],
                      outputs=plan(3)['outputs'], issued_atomic=str(p.VALUES[0]),
                      payments_atomic=plan(3)['payments'], fees_per_payment_atomic=['2', '3', '5'],
                      operator_independence_verified=False, mainnet_qualified=False)
        p.verify_result(result, plan(3), CHECKPOINTS)
        for field, wrong in [('outputs', result['outputs'][::-1]), ('checkpoints', CHECKPOINTS[:2]),
                             ('issued_atomic', '0'), ('payments_atomic', ['1', '2']),
                             ('mainnet_qualified', True)]:
            with self.assertRaises(Failure):
                p.verify_result(dict(result, **{field: wrong}), plan(3), CHECKPOINTS)


class Safety(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.lab = Mock(work=self.work, rld=self.work / 'rld', full_replay=False, env={})

    def test_no_ci_or_unbounded_search(self):
        for env, limit in [({'CI': 'true'}, 30), ({}, 0), ({}, 86401)]:
            with patch.dict(os.environ, env, clear=True), self.assertRaises(Failure):
                p.main(['--work', str(self.work), '--bin-dir', str(self.work),
                        '--mine-seconds', str(limit)])

    def test_replay_checks_all_parties_and_matching_cover_before_updating(self):
        trial = object.__new__(p.Trial)
        trial.lab = self.lab
        trial.lab.full_replay = True
        trial.plan = plan(1)
        trial.initial_anchor = INITIAL_ANCHOR
        trial.api = {role: ['--node', role] for role in p.ROLES}
        barrier = threading.Barrier(2, timeout=5)
        queried = {role: [] for role in p.ROLES}

        def wallet(*args):
            role = args[args.index('--node') + 1]
            i = PARTIES.index(args[args.index('--public-key') + 1])
            queried[role].append(i)
            row = balance(i, 1, [(2, 0, 10**24)] if i == 0 else [])
            if i == 0:
                barrier.wait()
                if disagree and role == 'observer':
                    row['outputs'][0]['components'][0]['cover'] = token(32)
            return json.dumps(row)

        self.lab.cli.side_effect = wallet
        trial.state = {'cover': None}
        disagree = True
        with self.assertRaisesRegex(Failure, 'covers differ'):
            trial.balances(1, CHECKPOINTS[0])
        self.assertIsNone(trial.state['cover'])
        disagree = False
        self.assertEqual(trial.balances(1, CHECKPOINTS[0]), {'A': str(10**24), 'B': '0', 'C': '0'})
        self.assertEqual(trial.state['cover'], COVER)
        self.assertEqual(queried, {r: [0, 1, 2] * 2 for r in p.ROLES})

    @patch('payments.Trial')
    def test_cli_limits_and_resume(self, trial):
        base = ['--work', str(self.work), '--bin-dir', str(self.work)]
        with patch.dict(os.environ, {}, clear=True):
            for invalid in ('0', '-1', '65'):
                with self.assertRaisesRegex(Failure, 'worker count'):
                    p.main(base + ['--mine-seconds', '4200', '--threads', invalid])
            trial.assert_not_called()
            for options, seconds, threads in [
                    ([], None, 1),
                    (['--mine-seconds', '4200'], 4200, 1),
                    (['--mine-seconds', '86400', '--threads', '64'], 86400, 64)]:
                p.main(base + options)
                args = trial.return_value.run.call_args.args[0]
                self.assertEqual((args.mine_seconds, args.threads), (seconds, threads))

    def test_old_client_and_nonresearch_or_single_validator(self):
        self.lab.cli.return_value = 'wallet sign'
        with self.assertRaises(Failure):
            p.check_commands(self.lab, self.work / 'settlement')
        self.lab.cli.side_effect = ['--checkpoint --height --domain --request --currency --output '
                                    '--tls-pin --tls-certificate', '--stop-on-stdin-eof']
        with self.assertRaisesRegex(Failure, 'single-submission'):
            p.check_commands(self.lab, self.work / 'settlement')
        for network, validators in [('research', 1), ('monetary', 4)]:
            initial = dict(BINDINGS, status='INITIALIZED', network=network,
                           height=0, issued_RLD='0', validators=validators)
            self.lab.resume.return_value = initial
            save(self.work / 'initialized.json', initial)
            with self.assertRaises(Failure):
                p.admission(self.lab)
            (self.work / 'initialized.json').unlink()
        self.lab.assemble.assert_not_called()

    def test_refuse_missing_receipt_or_different_genesis(self):
        initial = dict(BINDINGS, status='INITIALIZED', network='research',
                       height=0, issued_RLD='0', validators=4)
        self.lab.resume.return_value = initial
        save(self.work / 'initialized.json', initial)
        self.lab.assemble.side_effect = FileNotFoundError()
        with self.assertRaises(FileNotFoundError):
            p.admission(self.lab)
        self.lab.assemble.side_effect = lambda record, receipt, dest: save(dest, {'id': 'new'})
        save(self.work / 'genesis.json', {'id': 'old'})
        with self.assertRaisesRegex(Failure, 'Different genesis'):
            p.admission(self.lab)

    def test_only_distinct_pinned_loopback_endpoints(self):
        info = dict(BINDINGS, network='research', session='session-test',
                    replicas=['replica-2', 'replica-3', 'replica-4'])
        session = self.work / info['session']
        session.mkdir(0o700)
        for i, role in enumerate((*p.ROLES, *info['replicas'])):
            cert = session / (role + '.pem')
            # Only test parsing and pinning in memory. No TLS server is started.
            der = role.encode()
            write_new(cert, ssl.DER_cert_to_PEM_cert(der).encode('ascii'))
            info[role] = dict(node=f'https://127.0.0.1:{18443 + i}', read_port=18081 + i,
                              tls_certificate=str(cert), tls_pin=hashlib.sha256(der).hexdigest())
        api, ports = p.endpoints(self.work, BINDINGS, info)
        self.assertEqual(ports, dict(validator=18081, observer=18082))
        self.assertIn(info['observer']['tls_pin'], api['observer'])
        for field, value in [('node', 'https://example.com:18443'), ('read_port', 18082),
                             ('tls_pin', token(20)), ('tls_certificate', '/tmp/cert.pem')]:
            modified = copy.deepcopy(info)
            modified['validator'][field] = value
            with self.assertRaises(Failure):
                p.endpoints(self.work, BINDINGS, modified)

    def test_queued_and_behind_never_advance(self):
        statuses = {role: dict(height=1, checkpoint=CHECKPOINTS[0], journal_head=token(30 + i),
                               queued=0, latest_execution_receipt=1) for i, role in enumerate(p.ROLES)}
        snapshot = dict(nodes=statuses, synchronized=True)
        self.assertEqual(p.ready(snapshot, [], token(7), 1), CHECKPOINTS[0])
        self.assertIsNone(p.ready(snapshot, CHECKPOINTS[:1], token(7), 2))
        with self.assertRaises(Failure):
            p.ready(snapshot, [token(16)], token(7), 2)
        statuses['validator']['queued'] = 1
        with self.assertRaises(Failure):
            p.ready(snapshot, [], token(7), 1)
        statuses['validator']['queued'] = 0
        statuses['observer']['latest_execution_receipt'] = None
        self.assertIsNone(p.ready(snapshot, [], token(7), 1))

    def test_eof_on_queue_or_uncertainty(self):
        start = f'Submitting Mint: {token(2)}; outcome pending'
        for message in [f'Node acknowledged mint queueing: {token(2)}; reward requires certified inclusion',
                        f'Queue acknowledgement not confirmed for {token(2)}: error; check the certified outcome']:
            script = ('import sys; sys.stdin.buffer.readline(); print(sys.argv[1],flush=True); '
                      'sys.exit(1 if sys.stdin.buffer.read() else 0)')
            with subprocess.Popen([sys.executable, '-I', '-c', script, start + '\n' + message],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE) as idle:
                remember = Mock()
                self.assertEqual(p.monitor(idle, b'example', 3, remember), token(2))
                remember.assert_called_once_with(token(2))
                self.assertTrue(idle.stdin.closed)
        with self.assertRaises(Failure):
            p.mint_line(b'Node acknowledged mint queueing: malformed')

    def test_deadline_during_submission_retains_id(self):
        for message, expected in [('', None),
                                  (f'Submitting Mint: {token(2)}; outcome pending', token(2))]:
            script = ('import sys; sys.stdin.buffer.read(); print(sys.argv[1], flush=True)')
            with subprocess.Popen([sys.executable, '-I', '-c', script, message],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE) as idle:
                remember = Mock()
                self.assertEqual(p.monitor(idle, b'example', 0, remember), expected)
                if expected:
                    remember.assert_called_once_with(expected)
                else:
                    remember.assert_not_called()

    def test_deadline_gives_only_one_submission_a_bounded_response_window(self):
        start = f'Submitting Mint: {token(2)}; outcome pending\n'.encode()
        ack = (f'Node acknowledged mint queueing: {token(2)}; '
               'reward requires certified inclusion\n').encode()
        for reply, error in [(ack, None), (b'', None), (start, 'More than one Mint attempt'),
                             (ack + start, 'More than one Mint attempt'),
                             (ack + ack, 'More than one Mint reply'),
                             (ack.replace(token(2).encode(), token(3).encode()), 'differs')]:
            with (self.subTest(reply=reply), patch('payments.time') as clock,
                  patch('payments.os.read', side_effect=[start, reply]) as read,
                  patch('payments.selectors.DefaultSelector') as selector):
                child = Mock(stdin=io.BytesIO(), returncode=0)
                child.communicate.return_value = (b'', None)
                remember = Mock()
                clock.monotonic.return_value = 0
                waits = []

                def poll(timeout):
                    waits.append(timeout)
                    if len(waits) == 1:
                        clock.monotonic.return_value = 0.99
                        return True
                    # The response arrives well past the original 1s search
                    # limit, or the POST does not reply before its own limit.
                    self.assertEqual(len(waits), 2)
                    clock.monotonic.return_value += 5 if reply else timeout
                    return bool(reply)

                selector.return_value.__enter__.return_value.select.side_effect = poll
                if error:
                    with self.assertRaisesRegex(Failure, error):
                        p.monitor(child, b'example', 1, remember)
                else:
                    self.assertEqual(p.monitor(child, b'example', 1, remember), token(2))
                    child.communicate.assert_called_once_with(timeout=5)
                self.assertEqual(waits[0], 1)
                self.assertAlmostEqual(waits[1], 15)
                self.assertEqual(read.call_count, 2 if reply else 1)
                remember.assert_called_once_with(token(2))

    @patch('payments.monitor')
    @patch('payments.subprocess.Popen')
    def test_worker_defaults_to_one_and_is_stoppable(self, process, monitor):
        self.lab.env = {}
        p.mine(self.lab, ['--node', 'https://127.0.0.1:18444'], token(6), b'example', 10, Mock())
        args = process.call_args.args[0]
        self.assertEqual(args[args.index('--threads') + 1], '1')
        self.assertIn('--stop-on-stdin-eof', args)
        self.assertIn('--stop-after-submit', args)
        self.assertNotIn('example', args)
        self.assertEqual(monitor.call_args.args[2], 10)

    @patch('payments.monitor')
    @patch('payments.subprocess.Popen')
    def test_multiple_threads_still_submit_once_and_pass_inventory(self, process, monitor):
        lab = p.Lab(self.work, self.work)
        lab.select_backend(True)
        p.mine(lab, ['--node', 'https://127.0.0.1:18444'], token(6), b'example', 7200, Mock(),
               threads=6)
        args = process.call_args.args[0]
        self.assertEqual(args[args.index('--threads') + 1], '6')
        self.assertEqual(args.count('--stop-after-submit'), 1)
        self.assertIn('--stop-on-stdin-eof', args)
        self.assertEqual(monitor.call_args.args[2], 7200)
        self.assertEqual(process.call_args.kwargs['env']['RLD_PUBLIC_INVENTORY'],
                         str(self.work.resolve() / 'admission.cbor'))

    def test_verifier_inherits_only_selected_inventory(self):
        lab = p.Lab(self.work, self.work)
        with patch.dict(os.environ, {'RLD_PUBLIC_INVENTORY': '/wrong'}):
            for replay in (False, True, False):
                lab.select_backend(replay)
                observed = p.run_tool(lab, sys.executable, '-I', '-B', '-c',
                                      'import os,tempfile;print(tempfile.gettempdir());'
                                      'print(os.getenv("RLD_PUBLIC_INVENTORY","unset"))')
                scratch, inventory = observed.splitlines()
                self.assertEqual(Path(scratch).parent, self.work)
                self.assertFalse(Path(scratch).exists())
                self.assertEqual(inventory, str(self.work.resolve() / 'admission.cbor')
                                 if replay else 'unset')

    def test_status_retries_transient_disconnect_only(self):
        trial = object.__new__(p.Trial)
        trial.plan, trial.info, trial.checkpoints = plan(0), {}, []
        snapshot = dict(synchronized=True, nodes={
            role: dict(height=0, checkpoint=token(7), queued=0) for role in p.ROLES})
        with patch('payments.time.sleep'), patch('network.status',
                   side_effect=[ConnectionResetError(), snapshot]) as status:
            self.assertEqual(trial.wait(0, 30), token(7))
            self.assertEqual(status.call_count, 2)
        with patch('network.status', side_effect=Failure('TLS pin mismatch')) as status:
            with self.assertRaisesRegex(Failure, 'TLS pin mismatch'):
                trial.wait(0, 30)
            status.assert_called_once()
        with patch('payments.time.monotonic', side_effect=[0, 0, 1, 1]), \
                patch('network.status', side_effect=TimeoutError()):
            with self.assertRaisesRegex(p.Pending, 'connection'):
                trial.wait(0, 1)

    def test_unsigned_draft_binds_previous_checkpoint_and_input(self):
        trial = object.__new__(p.Trial)
        trial.folder, trial.plan, trial.policy = self.work, plan(1), POLICY
        trial.state, trial.password = dict(cover=COVER), b'example'
        trial.lab, trial.api = self.lab, dict(observer=['--node', 'https://127.0.0.1:18444'])
        trial.remember = Mock()

        def cli(*args, password=None):
            target = Path(args[args.index('--output') + 1])
            if args[:2] == ('wallet', 'remote-draft'):
                self.assertIsNone(password)
                for flag, value in [('--domain', token(6)), ('--height', '1'),
                                    ('--checkpoint', CHECKPOINTS[0])]:
                    self.assertEqual(args[args.index(flag) + 1], value)
                request = load(Path(args[args.index('--request') + 1]))
                self.assertEqual(request, p.request_for(plan(1), 1, COVER))
                save(target, draft())
            else:
                self.assertEqual(args[:2], ('wallet', 'sign'))
                self.assertEqual(password, b'example')
                self.assertIn('payments/A.wallet', args)
                save(target, {'test': 'signed operation placeholder'})
            return token(3)

        self.lab.cli.side_effect = cli
        trial.draft(1, CHECKPOINTS[0])
        self.assertEqual(self.lab.cli.call_count, 2)
        trial.remember.assert_called_once_with(token(3), p.digest(self.work / (token(3) + '.json')))

    @patch('payments.mine', return_value=None)
    def test_timeout_checks_for_a_late_queue_before_unlock(self, mine):
        trial = object.__new__(p.Trial)
        trial.plan, trial.ops, trial.state = plan(0), [], dict(mining=False)
        trial.lab, trial.miner_api, trial.password = self.lab, ['--expected-genesis', token(7)], b'example'
        trial.persist = Mock()
        trial.wait = Mock(side_effect=[token(7), Failure('Unexpected pending operations')])
        args = argparse.Namespace(recover_mint=None, resubmit_payment=None,
                                  wait_seconds=1, mine_seconds=1, threads=6)
        with self.assertRaisesRegex(Failure, 'pending operations'):
            trial.run(args)
        self.assertEqual(trial.wait.call_count, 2)
        self.assertTrue(trial.state['mining'])
        self.assertEqual(mine.call_args.kwargs['threads'], 6)
        self.assertEqual(mine.call_args.args[1], trial.miner_api)
        with self.assertRaisesRegex(Failure, 'Interrupted miner'):
            trial.run(args)
        mine.assert_called_once()

    def test_failure_resumes_wait_without_resending(self):
        trial = object.__new__(p.Trial)
        trial.folder = self.work
        trial.path = self.work / 'progress.json'
        trial.ops = plan(1)['operations']
        trial.plan = plan(1)
        trial.plan['operations'] = trial.ops
        trial.checkpoints = CHECKPOINTS[:1]
        trial.state = dict(plan=trial.plan, checkpoints=trial.checkpoints, cover=COVER)
        trial.lab, trial.api = self.lab, dict(validator=[])
        trial.lock = os.open(self.work, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, trial.lock)
        signed = self.work / (token(3) + '.json')
        save(signed, {'test': 'signed operation placeholder'})
        with patch('sys.stderr', io.StringIO()):
            trial.remember(token(3), p.digest(signed))
        self.lab.cli.side_effect = Failure('unknown submission result')
        with self.assertRaises(Failure):
            trial.submit(token(3))
        self.assertEqual(load(trial.path)['plan'], plan(2))
        args = argparse.Namespace(recover_mint=None, resubmit_payment=None,
                                  wait_seconds=1, mine_seconds=1)
        trial.wait = Mock(side_effect=p.Pending('receipt pending'))
        with patch('payments.mine') as mine, self.assertRaises(p.Pending):
            trial.run(args)
        mine.assert_not_called()
        trial.wait.assert_called_once_with(2, 1)
        signed.write_bytes(b'changed')
        with self.assertRaisesRegex(Failure, 'Different pending'):
            trial.submit(token(3))
        self.lab.cli.assert_called_once()

    @patch('payments.mine')
    def test_resume_checks_exact_tip_and_completed_run_can_replay_twice(self, mine):
        args = argparse.Namespace(recover_mint=None, resubmit_payment=None,
                                  wait_seconds=30, mine_seconds=None)
        for height in range(4):
            with self.subTest(height=height):
                trial = object.__new__(p.Trial)
                trial.plan = plan(height)
                trial.ops = trial.plan['operations']
                trial.checkpoints = CHECKPOINTS[:height]
                trial.state = dict(mining=False, cover=COVER if height else None)
                tip = CHECKPOINTS[height - 1] if height else BINDINGS['genesis']
                trial.wait = Mock(return_value=tip)
                trial.balances = Mock(return_value={'C': str(p.VALUES[2])})
                trial.draft = Mock(side_effect=p.Pending('pause before signing'))
                trial.submit, trial.persist = Mock(), Mock()
                trial.replay = Mock(return_value={'status': 'verified'})
                if height == 0:
                    with self.assertRaisesRegex(p.Pending, 'Explicit --mine-seconds'):
                        trial.run(args)
                    trial.balances.assert_not_called()
                elif height < 3:
                    with self.assertRaisesRegex(p.Pending, 'pause before signing'):
                        trial.run(args)
                    trial.balances.assert_called_once_with(height, tip)
                    trial.draft.assert_called_once_with(height, tip)
                else:
                    for _ in range(2):
                        self.assertEqual(trial.run(args)['status'], 'verified')
                        trial.balances.assert_called_with(3, CHECKPOINTS[2])
                    self.assertEqual(trial.replay.call_count, 2)
                    trial.draft.assert_not_called()
                trial.submit.assert_not_called()
                trial.persist.assert_not_called()
                self.assertEqual(trial.checkpoints, CHECKPOINTS[:height])
        mine.assert_not_called()

    def test_resubmit_must_still_match_tip_after_balance_queries(self):
        trial = object.__new__(p.Trial)
        trial.checkpoints = CHECKPOINTS[:1]
        trial.ops = plan(2)['operations']
        trial.wait = Mock(side_effect=CHECKPOINTS[:2])
        trial.balances, trial.submit = Mock(), Mock()
        args = argparse.Namespace(recover_mint=None, resubmit_payment=trial.ops[-1], wait_seconds=30)
        with self.assertRaisesRegex(Failure, 'Tip moved'):
            trial.run(args)
        trial.balances.assert_called_once_with(1, CHECKPOINTS[0])
        trial.submit.assert_not_called()

    def test_failed_replay_never_saves_verified_file(self):
        trial = object.__new__(p.Trial)
        trial.folder, trial.plan, trial.checkpoints = self.work, plan(3), CHECKPOINTS
        trial.lab, trial.verifier = self.lab, self.work / 'settlement'
        trial.ports = dict(validator=18081, observer=18082)
        with patch('payments.run_tool', side_effect=['COLLECTED', json.dumps({'queued': True})]) as run:
            with self.assertRaises(Failure):
                trial.replay()
        self.assertIn(p.CAPTURE, run.call_args_list[0].args)
        self.assertIn(trial.verifier, run.call_args_list[1].args)
        self.assertEqual(list(self.work.rglob('verified.json')), [])


if __name__ == '__main__':
    unittest.main()

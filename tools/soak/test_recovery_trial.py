"""Offline assertions for the four-validator V5 read/restart experiment."""
import json
import signal
import unittest
from unittest.mock import Mock, patch

import recovery_trial as trial
from network import Failure, StatusBusy


TIP = 'a' * 64
SAMPLE = dict(height=3, checkpoint=TIP, queued=0, latest_execution_receipt=3,
              last_error=False, state_index_error=False)


class RecoveryTrialTests(unittest.TestCase):
    def test_all_committed_heights_require_current_authenticated_history(self):
        trial.validate(SAMPLE, 3, TIP)
        trial.validate(dict(SAMPLE, height=0, latest_execution_receipt=None), 0, TIP)
        for error in (dict(height=2), dict(checkpoint='b' * 64), dict(queued=1),
                      dict(last_error=True), dict(state_index_error=True),
                      dict(latest_execution_receipt=None), dict(latest_execution_receipt=2)):
            with self.subTest(error), self.assertRaises(Failure):
                trial.validate({**SAMPLE, **error}, 3, TIP)

    def test_native_reopening_requires_idle_matching_stores(self):
        lab = Mock()
        initial = dict(domain='c' * 64, currency='d' * 64)
        good = {**initial, 'head': TIP, 'height': 3, 'queued': 0, 'proofs': 3,
                'failed_requests': []}
        lab.cli.return_value = json.dumps(good)
        roles = ['validator', 'observer']
        self.assertEqual(set(trial.inspect(lab, initial, roles, 3)), set(roles))
        for bad in (dict(head='e' * 64), dict(queued=2), dict(proofs=2),
                    dict(failed_requests=['operation']), dict(height=4)):
            lab.cli.side_effect = [json.dumps(good), json.dumps({**good, **bad})]
            with self.subTest(bad), self.assertRaises(Failure):
                trial.inspect(lab, initial, roles, 3)

    def test_backpressure_excluded_from_verified_latency(self):
        rows = [('a', 1.0, False), ('b', None, False), ('a', 2.0, True), ('b', 9.0, False)]
        with patch.object(trial, 'read', side_effect=rows) as read:
            out = trial.pressure({}, ['a', 'b'], 3, TIP, 1, 2)
        self.assertEqual(read.call_count, 4)
        self.assertEqual(out['attempted'], 4)
        self.assertEqual(out['verified'], 3)
        self.assertEqual(out['pre_admission_busy'], 1)
        self.assertEqual(out['verified_by_node'], {'a': 2, 'b': 1})
        self.assertEqual(out['verified_latency_ms'], {'p50': 2.0, 'p95': 9.0, 'p99': 9.0})
        self.assertEqual(out['nodes_reporting_contact_error'], ['a'])

    def test_no_silent_retry_or_fail_open_on_unavailable_node(self):
        with patch.object(trial, 'get', side_effect=StatusBusy()) as get, self.assertRaises(Failure):
            trial.pressure({'a': {}}, ['a'], 0, TIP, 1, 3)
        self.assertEqual(get.call_count, 3)
        with patch.object(trial, 'get', side_effect=ConnectionError()), self.assertRaises(ConnectionError):
            trial.read({'a': {}}, 'a', 0, TIP)

    def test_only_the_requested_lab_child_is_stopped(self):
        keep, stop = Mock(), Mock()
        keep.poll.return_value = stop.poll.return_value = None
        stop.wait.return_value = -signal.SIGKILL
        processes = {'validator': keep, 'observer': stop}
        trial.interrupt(processes, ['observer'])
        keep.kill.assert_not_called()
        stop.kill.assert_called_once()
        self.assertEqual(processes, {'validator': keep})

    def test_handoff_roster_and_signer_locations(self):
        pins = dict(currency='c' * 64, domain='d' * 64, source_digest='f' * 64)
        record = dict(validators=4, validator_keys=[str(n) * 64 for n in range(1, 5)], **pins)
        roles = trial.committee(record, 0, None)
        members = {key: [pair[0], 'e2-' + pair[1]] if pair else None
                   for key, pair in reversed(roles.items())}
        rotation = dict(epoch=2, signers=members, **pins)
        self.assertEqual(list(trial.committee(record, 2, rotation)), list(roles))
        self.assertEqual(trial.committee(record, 2, rotation)['replica-4'][1], 'e2-v4')
        for epoch in (0, 1, 3):
            with self.assertRaises(Failure):
                trial.committee(record, epoch, rotation)
        for value in (members['replica-2'], [TIP, '../another'], [TIP, 'e1-v1']):
            bad = dict(rotation, signers={**members, 'validator': value})
            with self.assertRaises(Failure):
                trial.committee(record, 2, bad)

    def test_cursor_is_epoch_relative(self):
        row = dict(epoch=2, pool_epoch=2, configuration=TIP, first_sequence=131073,
                   remaining_keys=65534)
        self.assertEqual(trial.authority(row, 131074, 2), row)
        for change in (dict(remaining_keys=65536), dict(epoch=1), dict(pool_epoch=1),
                       dict(first_sequence=131070), dict(configuration='0' * 64)):
            with self.subTest(change), self.assertRaises(Failure):
                trial.authority({**row, **change}, 131074, 2)
        with self.assertRaises(Failure):
            trial.authority({}, 131074, 2)

    def test_recovered_certificates_must_rebuild_one_state_root(self):
        lab = Mock(work=trial.Path('/tmp/fixture'), rld=trial.Path('/tmp/bin/rld'),
                   pin=dict(source_digest='1' * 64))
        initial = dict(network='research', domain='c' * 64, currency='d' * 64, genesis='2' * 64)
        current = dict(epoch=2, configuration='a' * 64, remaining_keys=65536)
        report = dict(**initial, **current, height=2, checkpoint=TIP, state_root='b' * 64,
                      format='RLD-V5-LOCAL-LEDGER-REPLAY-1', source_digest='1' * 64,
                      succinct=False, issued_atomic='0', retired_atomic='0', outputs=0, mint_records=0)
        args = lab, initial, ['validator', 'observer'], 2, TIP, current, lab.work
        with patch.object(trial.subprocess, 'check_output', return_value=json.dumps(report)):
            self.assertEqual(trial.independent_replay(*args)['verified_certificates'], 2)
        for change in (dict(state_root='f' * 64), dict(checkpoint='9' * 64), dict(epoch=1)):
            pair = [json.dumps(report), json.dumps({**report, **change})]
            with patch.object(trial.subprocess, 'check_output', side_effect=pair), self.assertRaises(Failure):
                trial.independent_replay(*args)

"""Offline tests of staging and report checks. No network, prover or generated receipt."""
import copy
import json
from pathlib import Path
import tempfile
import unittest

import meter

vm = meter.vm


def sample():
    # Synthetic timing records only. Never export these as observations.
    workload = dict(stage='prove', profile={'backend': meter.BACKEND}, source_digest='a' * 64,
                    witness_sha256='b' * 64, segment_po2=18, threads=4, machine={'arch': 'test'})
    row = dict(network='research', status='ADMISSION_VERIFIED', exit_code=0, segment_po2=18,
               source_digest='a' * 64, admission_sha256='b' * 64, receipt_bytes=123,
               receipt_sha256='c' * 64, proof_stats=dict(segments=1, total_cycles=123))
    return dict(schema=meter.SCHEMA, workload=workload, prover_sha256='d' * 64,
                runs=[dict(row, elapsed_seconds=sec) for sec in [1, 10, 3]])


class MeterChecks(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.source = Path(root.name)
        self.target = self.source / 'scratch'
        self.target.mkdir(mode=0o700)
        vm.save(self.source / 'manifest.json', dict(network='research', validators=1))
        for name in vm.sealed_files(['v1']) + ['profile.json', 'password', 'owner.wallet', 'receipt.cbor']:
            vm.write_new(self.source / name, b'input')

    def test_fixed_staging_list(self):
        meter.stage(self.source, self.target)
        names = set(vm.sealed_files(['v1'])) | {'profile.json', 'manifest.json'}
        self.assertEqual(names, {p.name for p in self.target.iterdir()})
        for name in names:
            self.assertEqual(vm.digest(self.source / name), vm.digest(self.target / name))

    def test_replay_rejected_before_cli(self):
        (self.source / 'manifest.json').unlink()
        vm.save(self.source / 'manifest.json', dict(network='research', validators=1, full_replay=True))
        with self.assertRaises(vm.Failure):
            meter.stage(self.source, self.target)
        self.assertFalse(list(self.target.iterdir()))

    def test_linked_public_inputs_rejected(self):
        path = self.source / 'admission.cbor'
        path.unlink()
        path.symlink_to(self.source / 'owner.wallet')
        with self.assertRaises(vm.Failure):
            meter.stage(self.source, self.target)
        self.assertFalse((self.target / 'admission.cbor').exists())

    def test_prover_wall_median_only(self):
        old = sample()
        new = copy.deepcopy(old)
        new['prover_sha256'] = 'f' * 64
        for row in new['runs']:
            row['elapsed_seconds'] /= 2
        result = meter.compare(old, new)
        self.assertEqual(3, result['baseline_median_seconds'])
        self.assertEqual(50, result['prover_wall_time_reduction_pct'])

    def test_workload_change_rejected(self):
        for key in sample()['workload']:
            new = sample()
            new['workload'][key] = None
            with self.subTest(key=key), self.assertRaises(vm.Failure):
                meter.compare(sample(), new)
        new = sample()
        new['runs'].pop()
        with self.assertRaises(vm.Failure):
            meter.compare(sample(), new)

    def test_failed_or_partial_runs_cannot_improve_cost(self):
        for changes in [dict(status='ADMISSION_EXECUTED_ONLY'), dict(full_replay=True),
                        dict(accepted=True, status='FAILED'), dict(exit_code=1),
                        dict(admission_sha256='0' * 64), dict(segment_po2=20),
                        dict(receipt_bytes=0), dict(receipt_sha256='0' * 64),
                        dict(proof_generated=False), dict(admission_verified=False),
                        dict(elapsed_seconds=0), dict(elapsed_seconds=float('nan'))]:
            previous = sample()
            previous['runs'][0].update(changes)
            with self.subTest(changes=changes), self.assertRaises(vm.Failure):
                meter.compare(previous, sample())

    def test_measurements_are_not_proof_results(self):
        workload = dict(sample()['workload'], stage='measure')
        row = dict(network='research', status='ADMISSION_EXECUTED_ONLY', exit_code=0,
                   segment_limit_po2=18, source_digest='a' * 64, witness_sha256='b' * 64,
                   elapsed_seconds=0.2, proof_generated=False, admission_verified=False)
        meter.validate(row, workload)
        with self.assertRaises(vm.Failure):
            meter.median_seconds(dict(schema=meter.SCHEMA, workload=workload, runs=[row]))
        with self.assertRaises(vm.Failure):
            meter.validate(dict(row, proof_generated=True), workload)

    def test_failed_sample_retains_only_public_counters(self):
        workload = sample()['workload']
        self.assertIsNone(meter.interrupted_sample(self.target, workload))
        path = self.target / 'proof-attempt.json'
        vm.save(path, dict(status='TIMEOUT', elapsed_seconds=300.1, peak_rss_kib=456,
                           private_log='sensitive', receipt_sha256='a'*64))
        row = meter.interrupted_sample(self.target, workload)
        self.assertEqual(row, dict(stage='prove', witness_sha256='b'*64, admission_verified=False,
                                   status='TIMEOUT', elapsed_seconds=300.1, peak_rss_kib=456))
        path.unlink()
        vm.save(path, dict(status='ADMISSION_VERIFIED'))
        self.assertIsNone(meter.interrupted_sample(self.target, workload))

    def test_checked_in_runtime_pin(self):
        pin = json.loads(vm.PROFILE.read_bytes())
        self.assertEqual(pin['proof_profile']['backend'], meter.BACKEND)
        vm.identifier(pin['source_digest'])
        self.assertNotEqual(pin['proof_profile']['native_image'], pin['proof_profile']['controller_image'])


if __name__ == '__main__':
    unittest.main()

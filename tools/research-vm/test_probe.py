"""Offline checks only. RLD_TEST_BIN_DIR enables a real CLI codec round-trip."""
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import genesis
import probe


class IsolatedProbe(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.work, self.scratch = root / 'work', root / 'scratch'
        self.work.mkdir(mode=0o700)
        self.scratch.mkdir(mode=0o700)
        self.args = ['--bin-dir', str(root), '--work', str(self.work),
                     '--scratch-parent', str(self.scratch), '--timeout', '1',
                     '--max-temp-mib', '20', '--max-rss-mib', '128', '--progress-seconds', '2']
        self.image = genesis.Lab(root, self.work).pin['proof_profile']['native_image']
        self.record = dict(currency='a' * 64, domain='b' * 64, source_digest='c' * 64)
        self.initial = self.work / 'admission.cbor'
        genesis.write_new(self.initial, b'preserve')

    def invoke(self, measure):
        def encode(lab, record, temp):
            self.assertEqual(record, self.record)
            self.assertEqual(temp.parent, self.scratch)
            path = temp / 'empty.cbor'
            genesis.write_new(path, b'codec-test')
            return path

        with patch.object(genesis.Lab, 'resume', return_value=self.record) as resume, \
                patch.object(probe, 'encode_empty', side_effect=encode), \
                patch.object(genesis, 'measure', side_effect=measure), \
                patch.object(genesis.Lab, 'assemble', side_effect=AssertionError):
            try:
                return probe.main(self.args)
            finally:
                resume.assert_called_once_with(proving=True)
                self.assertEqual(self.initial.read_bytes(), b'preserve')
                self.assertEqual(list(self.scratch.iterdir()), [])
                self.assertFalse((self.work / 'genesis.json').exists())
                self.assertFalse((self.work / 'initialized.json').exists())

    def read_report(self):
        path, = self.work.glob('probe-*.json')
        report = genesis.load(path)
        self.assertEqual(report['purpose'], 'EMPTY_MINT_INDEX')
        self.assertFalse(report['admission_verified'])
        return report

    def measured(self, cmd, env, temp, limits, report):
        self.assertEqual(env['RISC0_PROVER'], 'local')
        self.assertEqual(env['TMPDIR'], str(temp))
        self.assertEqual(env['HOME'], str(temp))
        self.assertNotIn('RISC0_DEV_MODE', env)
        self.assertEqual(cmd[1:5], ['native', '--input', temp / 'empty.cbor', '--output'])
        self.assertEqual(cmd[-1], temp / 'empty-index.cbor')
        self.assertEqual((limits.max_temp_mib, limits.max_rss_mib, limits.progress_seconds),
                         (20, 128, 2))
        genesis.write_new(cmd[-1], b'\x44test')
        return dict(unconditional_verified=True, image=self.image, output=str(cmd[-1]), receipt_bytes=4)

    def test_only_report_survives_and_admission_is_untouched(self):
        receipt = self.work / 'receipt.cbor'
        genesis.write_new(receipt, b'existing admission receipt')
        with patch.dict(os.environ, RISC0_DEV_MODE='1', RISC0_PROVER='remote'):
            result = self.invoke(self.measured)
        self.assertEqual(result, self.read_report())
        self.assertEqual(result['status'], 'EMPTY_MINT_INDEX_VERIFIED')
        self.assertEqual(receipt.read_bytes(), b'existing admission receipt')
        self.assertEqual(len(list(self.work.iterdir())), 3)

    def test_wrong_image_unverified_or_truncated_receipt_fails(self):
        for bad in [dict(image='0' * 64), dict(unconditional_verified=False),
                    dict(receipt_bytes=12), dict(output='receipt.cbor')]:
            with self.subTest(bad=bad):
                with self.assertRaises(genesis.Failure):
                    self.invoke(lambda *args: {**self.measured(*args), **bad})
                self.assertEqual(self.read_report()['status'], 'FAILED')
                self.assertFalse((self.work / 'receipt.cbor').exists())
                next(self.work.glob('probe-*.json')).unlink()

    def test_timeout_report_and_cleanup(self):
        measure = genesis.measure

        def sleeping(cmd, env, temp, limits, report):
            genesis.write_new(cmd[-1], b'partial')
            return measure([sys.executable, '-B', '-c', 'import time; time.sleep(8)'],
                           env, temp, limits, report)

        with self.assertRaisesRegex(genesis.Failure, 'TIMEOUT'):
            self.invoke(sleeping)
        result = self.read_report()
        self.assertEqual(result['status'], 'TIMEOUT')
        self.assertGreater(result['termination_signal'], 0)
        self.assertNotIn('receipt_sha256', result)
        self.assertFalse((self.work / 'receipt.cbor').exists())

    def test_requires_prepared_private_workspace(self):
        with patch.object(genesis, 'measure') as measure:
            with self.assertRaises(FileNotFoundError):
                probe.main(self.args)
            self.work.chmod(0o755)
            with self.assertRaises(genesis.Failure):
                probe.main(self.args)
            measure.assert_not_called()
        self.assertEqual(list(self.work.iterdir()), [self.initial])


BIN = Path(os.environ.get('RLD_TEST_BIN_DIR', genesis.ROOT / 'target' / 'debug')).resolve()


@unittest.skipUnless((BIN / 'rld').is_file(), 'set RLD_TEST_BIN_DIR for native codec check')
class NativeCodec(unittest.TestCase):
    def test_empty_index_matches_research_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            lab = genesis.Lab(BIN, work)
            lab.prepare(1)
            record = lab.resume()
            encoded = probe.encode_empty(lab, record, work)
            value = json.loads(lab.cli('decode', '--kind', 'native-input', '--input', str(encoded)))
            currency = genesis.load(work / 'currency.json')
            self.assertEqual(value, {'MintIndex': dict(currency=currency, home=currency['bootstrap'],
                                                       predecessor=None, complete=None, steps=[])})
            self.assertLess(encoded.stat().st_size, record['witness_bytes'])
            self.assertFalse((work / 'receipt.cbor').exists())


if __name__ == '__main__':
    unittest.main()

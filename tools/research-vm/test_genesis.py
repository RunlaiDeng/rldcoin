"""Offline checks. No test invokes a real prover or starts a network.

Set RLD_TEST_BIN_DIR to a trusted directory with rld for the two inventory runs.
Only the CLI from that directory is used and all identities are disposable.
"""
import argparse
import contextlib
import io
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import genesis


class PrivateWorkspace(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.bin = self.root / 'bin'
        self.bin.mkdir()
        self.work = self.root / 'trial'

    def args(self, stage):
        return [stage, '--bin-dir', self.bin.as_posix(), '--work', self.work.as_posix()]

    def test_optional_segment_setting_preserves_input_and_output(self):
        for value in (None, 18, 19, 20):
            report = {}
            limits = argparse.Namespace(segment_po2=value)
            cmd = genesis.native_command('prover', 'source', 'receipt', limits, report)
            self.assertEqual(cmd[:4], ['prover', 'native', '--input', 'source'])
            self.assertEqual(cmd[-2:], ['--output', 'receipt'])
            self.assertEqual(cmd[4:-2], [] if value is None else ['--segment-po2', str(value)])
            self.assertEqual(report['segment_po2'], value)
        for value in (True, 17, 21, '19'):
            with self.assertRaises(genesis.Failure):
                genesis.native_command('p', 'i', 'o', argparse.Namespace(segment_po2=value), {})

    def test_measurement_does_not_follow_linked_directories(self):
        outside = self.root / 'other'
        outside.mkdir()
        (outside / 'outside.bincode').write_bytes(b'a')
        (self.bin / 'linked').symlink_to(outside, target_is_directory=True)
        (self.bin / 'nested').mkdir()
        (self.bin / 'nested' / 'inside.bincode').write_bytes(b'b')
        self.assertEqual(genesis.usage(os.getpgrp(), self.bin)[2], 1)

    def test_never_overwrite_or_use_checkout(self):
        self.work.mkdir()
        marker = self.work / 'password'
        marker.write_bytes(b'old')
        with self.assertRaises(FileExistsError):
            genesis.main(self.args('prepare'))
        self.assertEqual(marker.read_bytes(), b'old')
        with self.assertRaisesRegex(genesis.Failure, 'outside Git'):
            genesis.main(['prepare', '--bin-dir', str(self.bin), '--work', str(genesis.ROOT)])

    def test_linked_or_shared_workspace_rejected(self):
        target = self.root / 'target'
        target.mkdir(mode=0o700)
        self.work.symlink_to(target, target_is_directory=True)
        with self.assertRaisesRegex(genesis.Failure, 'linked'):
            genesis.main(self.args('prove'))
        self.work.unlink()
        self.work.mkdir()
        self.work.chmod(0o750)
        with self.assertRaisesRegex(genesis.Failure, 'private'):
            genesis.main(self.args('init'))
        self.assertEqual(list(target.iterdir()), [])

    def test_private_files_and_fresh_publication(self):
        private = self.root / 'private'
        genesis.write_new(private, b'local')
        self.assertEqual(private.stat().st_mode & 0o777, 0o600)
        with self.assertRaises(FileExistsError):
            genesis.write_new(private, b'again')
        linked = self.root / 'linked'
        linked.symlink_to(private)
        with self.assertRaises(genesis.Failure):
            genesis.private_file(linked)
        os.link(private, self.root / 'second')
        with self.assertRaises(genesis.Failure):
            genesis.private_file(private)

    def test_research_only_refuses_even_before_calling_cli(self):
        self.work.mkdir(mode=0o700)
        genesis.save(self.work / 'currency.json', {'network': 'monetary'})
        genesis.save(self.work / 'config.json', {})
        lab = genesis.Lab(self.bin, self.work)
        with patch.object(lab, 'cli') as cli:
            with self.assertRaisesRegex(genesis.Failure, 'research networks'):
                lab.validate_currency({'network': 'research'})
            cli.assert_not_called()

    def test_previous_or_inconsistent_supply_is_refused_before_cli(self):
        self.work.mkdir(mode=0o700)
        genesis.save(self.work / 'config.json', {})
        lab = genesis.Lab(self.bin, self.work)
        current = dict(network='research', roots=4096, slots=1_000_000,
                       cap=str(4_096_000_000 * 10**24), atoms=str(10**24), reward=str(10**24))
        for change in (dict(cap=str(21_000_000 * 10**24), reward='5126953125000000000000'),
                       dict(cap='1'), dict(atoms='1'), dict(reward='1'),
                       dict(roots=1), dict(slots=999_999)):
            path = self.work / 'currency.json'
            genesis.save(path, {**current, **change})
            with self.subTest(change=change), patch.object(lab, 'cli') as cli:
                with self.assertRaisesRegex(genesis.Failure, 'v4 supply'):
                    lab.validate_currency({'network': 'research'})
                cli.assert_not_called()
            path.unlink()

    def test_no_external_prover_settings_inherited(self):
        with patch.dict(os.environ, {'RISC0_PROVER': 'remote', 'RISC0_DEV_MODE': '1',
                                     'BONSAI_API_KEY': 'not-a-key'}):
            env = genesis.Lab(self.bin, self.work).env
        self.assertEqual(env['RISC0_PROVER'], 'local')
        self.assertNotIn('RISC0_DEV_MODE', env)
        self.assertNotIn('BONSAI_API_KEY', env)

    def test_missing_receipt_and_receipt_overwrite(self):
        self.work.mkdir(mode=0o700)
        lab = genesis.Lab(self.bin, self.work)
        with self.assertRaises(FileNotFoundError):
            lab.assemble({'validators': 1}, self.work / 'receipt.cbor', self.work / 'g.json')
        genesis.write_new(self.work / 'receipt.cbor', b'already here')
        with self.assertRaisesRegex(genesis.Failure, 'Receipt already present'):
            lab.prove(None)
        self.assertFalse((self.work / 'initialized.json').exists())

    def test_unsupported_participant_counts(self):
        for value in (0, -1, 2, 3, True, '4', 1.0):
            with self.assertRaises(genesis.Failure):
                genesis.validator_names(value)
        self.assertEqual(genesis.validator_names(4), ['v1', 'v2', 'v3', 'v4'])

    def test_proof_failure_cannot_publish_partial_output(self):
        self.work.mkdir(mode=0o700)
        scratch = self.root / 'scratch'
        scratch.mkdir(mode=0o700)
        lab = genesis.Lab(self.bin, self.work)
        record = dict(currency='a' * 64, domain='b' * 64, source_digest='c' * 64,
                      sha256={'admission.cbor': 'd' * 64})

        def incomplete(command, env, temp, limits, report):
            self.assertEqual(temp.parent, scratch.resolve())
            self.assertEqual(env['TMPDIR'], str(temp))
            (temp / 'receipt.cbor').write_bytes(b'incomplete')
            return {'unconditional_verified': False}

        with patch.object(lab, 'resume', return_value=record), \
                patch.object(genesis, 'measure', side_effect=incomplete):
            with self.assertRaisesRegex(genesis.Failure, 'did not attest'):
                lab.prove(argparse.Namespace(scratch_parent=scratch))
        report, = self.work.glob('proof-*.json')
        self.assertEqual(genesis.load(report)['status'], 'FAILED')
        self.assertFalse((self.work / 'receipt.cbor').exists())
        self.assertEqual(list(scratch.iterdir()), [])

    def test_scratch_parent_permissions(self):
        folder = self.root / 'scratch'
        folder.mkdir()
        folder.chmod(0o755)
        with self.assertRaises(genesis.Failure):
            genesis.scratch_directory(folder)
        folder.chmod(0o700)
        self.assertEqual(genesis.scratch_directory(folder), folder.resolve())
        self.work.symlink_to(folder, target_is_directory=True)
        with self.assertRaises(genesis.Failure):
            genesis.scratch_directory(self.work)

    def test_exclusive_copy_to_separate_directory(self):
        self.work.mkdir(mode=0o700)
        source, target = self.root / 'source', self.work / 'target'
        genesis.write_new(source, b'pub-test-only')
        self.assertEqual(genesis.publish_receipt(source, target), genesis.digest(source))
        self.assertEqual(genesis.digest(target), genesis.digest(source))
        self.assertFalse(source.samefile(target))
        with self.assertRaises(FileExistsError):
            genesis.publish_receipt(source, target)
        self.assertEqual(list(self.work.iterdir()), [target])


class Limits(unittest.TestCase):
    def invoke(self, program, **kw):
        options = dict(timeout=5, max_rss_mib=0, max_temp_mib=0, max_address_mib=0,
                       progress_seconds=0)
        options.update(kw)
        report = {'status': 'FAILED'}
        with tempfile.TemporaryDirectory() as name, self.assertRaises(genesis.Failure):
            genesis.measure([sys.executable, '-B', '-c', program], {'PATH': os.defpath},
                            Path(name), argparse.Namespace(**options), report)
        return report

    def test_exit_and_signal_reported_separately(self):
        record = self.invoke('raise SystemExit(17)')
        self.assertEqual(record['exit_code'], 17)
        self.assertIsNone(record['termination_signal'])
        self.assertGreater(record['elapsed_seconds'], 0)
        self.assertGreater(record['free_before_bytes'], 0)
        self.assertGreater(record['free_after_bytes'], 0)
        record = self.invoke('import os,signal; os.kill(os.getpid(), signal.SIGTERM)')
        self.assertEqual(record['termination_signal'], signal.SIGTERM)
        self.assertIsNone(record['exit_code'])

    def test_timeout_and_group_cleanup(self):
        # A grandchild would keep the stdout pipe open if only its parent died.
        # Check with a local pipe passed by name to both disposable processes.
        with tempfile.TemporaryDirectory() as folder:
            pipe = Path(folder) / 'lifetime'
            os.mkfifo(pipe)
            reader = os.open(pipe, os.O_RDONLY | os.O_NONBLOCK)
            try:
                code = ('import time,os,subprocess,sys; '
                        f'f = open({str(pipe)!r}, "wb", buffering=0); '
                        'p = subprocess.Popen([sys.executable,"-c","import time;time.sleep(8)"],'
                        'stdout=f); f.write(b"started"); time.sleep(8)')
                notice = io.StringIO()
                with contextlib.redirect_stderr(notice):
                    result = self.invoke(code, timeout=1, progress_seconds=1)
                self.assertEqual(result['status'], 'TIMEOUT')
                self.assertEqual(result['termination_signal'], signal.SIGKILL)
                self.assertEqual(json.loads(notice.getvalue().splitlines()[0])['status'], 'PROVING')
                self.assertEqual(os.read(reader, 7), b'started')
                import select
                self.assertTrue(select.select([reader], [], [], 2)[0])
                self.assertEqual(os.read(reader, 1), b'')
            finally:
                os.close(reader)

    def test_memory_and_scratch_limits(self):
        rss = self.invoke('import time; buf = bytearray(8*1024*1024); time.sleep(5)',
                          max_rss_mib=1)
        self.assertEqual(rss['status'], 'RSS_LIMIT')
        self.assertGreater(rss['peak_rss_kib'], 1024)
        temp = self.invoke('import time; open("data","wb").write(b"x"*2097152); time.sleep(5)',
                           max_temp_mib=1)
        self.assertEqual(temp['status'], 'TEMP_LIMIT')
        self.assertGreater(temp['peak_temp_bytes'], 1024 * 1024)
        addr = self.invoke('buf = bytearray(128*1024*1024)', max_address_mib=64)
        self.assertNotEqual(addr['exit_code'], 0)


BIN = Path(os.environ.get('RLD_TEST_BIN_DIR', genesis.ROOT / 'target' / 'debug')).resolve()


@unittest.skipUnless((BIN / 'rld').is_file(), 'set RLD_TEST_BIN_DIR for native inventory tests')
class NativeInventory(unittest.TestCase):
    def run_case(self, count):
        with tempfile.TemporaryDirectory() as path:
            folder = Path(path) / 'private-research'
            command = [sys.executable, '-B', str(Path(genesis.__file__).resolve()),
                       '--bin-dir', str(BIN), '--work', str(folder)]
            result = subprocess.run([*command, 'prepare', '--validators', str(count)], check=True,
                                    capture_output=True, timeout=900)
            report = json.loads(result.stdout)
            self.assertEqual(report['inventory_keys'], count * 2 * 65536)
            self.assertEqual(report['network'], 'research')
            self.assertFalse(report['initialized'])
            self.assertEqual(report['status'], 'WITNESS_PREPARED')
            self.assertEqual(len(set(report['validator_keys'])), count)
            self.assertEqual(folder.stat().st_mode & 0o777, 0o700)
            password = genesis.private_file(folder / 'password').read_bytes()
            self.assertRegex(password, rb'^[A-Za-z0-9_-]{64}$')
            self.assertNotIn(password, result.stdout + result.stderr)
            lab = genesis.Lab(BIN, folder)
            prepared = lab.resume()
            self.assertEqual(prepared['currency'], report['currency'])
            self.assertEqual(prepared['domain'], report['domain'])
            original = folder / 'admission.cbor'
            self.assertEqual(report['witness_bytes'], original.stat().st_size)
            decoded = lab.cli('decode', '--kind', 'native-input', '--input', 'admission.cbor')
            genesis.write_new(folder / 'decoded.json', decoded.encode())
            lab.cli('encode', '--kind', 'native-input', '--input', 'decoded.json',
                    '--output', 'roundtrip.cbor')
            self.assertEqual(genesis.digest(original), genesis.digest(folder / 'roundtrip.cbor'))
            # A CBOR empty byte string must never initialize either node.
            genesis.write_new(folder / 'receipt.cbor', bytes([64]))
            denied = subprocess.run([*command, 'init'], capture_output=True, timeout=60)
            self.assertNotEqual(denied.returncode, 0)
            self.assertIn(b'rld domain assemble failed', denied.stderr)
            self.assertNotIn(password, denied.stdout + denied.stderr)
            for name in ('validator', 'observer', 'initialized.json', 'genesis.json'):
                self.assertFalse((folder / name).exists())
            with original.open('ab') as witness:
                witness.write(b'changed')
            with self.assertRaisesRegex(genesis.Failure, 'inputs changed'):
                lab.resume()

    def test_single_validator(self):
        self.run_case(1)

    def test_four_validators(self):
        self.run_case(4)


if __name__ == '__main__':
    unittest.main()

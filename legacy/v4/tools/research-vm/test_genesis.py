"""Offline checks. No test invokes a real prover or starts a network.

Set RLD_TEST_BIN_DIR to a trusted directory with rld for the native inventory runs.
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

    def test_measurement_is_bound_to_the_inventory_and_cannot_publish(self):
        self.work.mkdir(mode=0o700)
        lab = genesis.Lab(self.bin, self.work)
        witness = self.work / 'admission.cbor'
        genesis.write_new(witness, b'input')
        record = dict(validators=1, inventory_keys=131072, currency='a' * 64, domain='b' * 64,
                      source_digest=lab.pin['source_digest'], sha256={witness.name: genesis.digest(witness)})
        limits = argparse.Namespace(scratch_parent=None, segment_po2=19)
        stats = dict(status='ADMISSION_EXECUTED_ONLY', proof_generated=False, validators=1,
                     inventory_keys=131072, witness_sha256=genesis.digest(witness), journal_sha256='f' * 64,
                     image=lab.pin['proof_profile']['native_image'], segment_limit_po2=19,
                     segment_po2_counts={'19': 2, '17': 1}, segments=3, user_cycles=1100000,
                     padded_cycles=1179648, execution_ms=1)
        with patch.object(lab, 'resume', return_value=record), patch.object(genesis, 'measure') as run:
            lab.select_backend(True)
            with self.assertRaises(genesis.Failure):
                lab.measure_admission(limits)
            run.assert_not_called()
            lab.select_backend(False)
            run.return_value = stats
            measured = lab.measure_admission(limits)
            self.assertEqual(run.call_args.args[0], [lab.prover, 'measure-admission', '--input',
                                                     witness, '--segment-po2', '19'])
            self.assertFalse(measured['admission_verified'])
            self.assertFalse(measured['proof_generated'])
            self.assertEqual(measured['padded_cycles'], 1179648)
            for bad in (dict(proof_generated=True), dict(status='ADMISSION_VERIFIED'),
                        dict(witness_sha256='b' * 64), dict(image='a' * 64), dict(inventory_keys=1),
                        dict(segment_limit_po2=20), dict(segment_po2_counts={'55': 1}),
                        dict(user_cycles=2000000), dict(padded_cycles=1), dict(segments=1)):
                run.return_value = dict(stats, **bad)
                with self.assertRaises(genesis.Failure):
                    lab.measure_admission(limits)
        self.assertFalse((self.work / 'receipt.cbor').exists())
        self.assertFalse((self.work / 'genesis.json').exists())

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
                                     'RLD_PUBLIC_INVENTORY': '/untrusted', 'BONSAI_API_KEY': 'not-a-key'}):
            env = genesis.Lab(self.bin, self.work).env
        self.assertEqual(env['RISC0_PROVER'], 'local')
        self.assertNotIn('RLD_PUBLIC_INVENTORY', env)
        self.assertNotIn('RISC0_DEV_MODE', env)
        self.assertNotIn('BONSAI_API_KEY', env)

    def test_replay_is_explicit_and_keeps_the_original_host_pin(self):
        lab = genesis.Lab(self.bin, self.work)
        pinned = lab.pin['proof_profile'].copy()
        self.assertFalse(lab.full_replay)
        for stage in ('prove', 'init'):
            with self.assertRaisesRegex(genesis.Failure, 'only to prepare'):
                genesis.main([*self.args(stage), '--full-replay'])
        for value in ('true', 1, None):
            with self.assertRaisesRegex(genesis.Failure, 'boolean'):
                lab.select_backend(value)
        lab.select_backend(True)
        replay = {**pinned, 'backend': genesis.FULL_REPLAY_BACKEND}
        self.assertEqual(lab.currency_profile(), replay)
        self.assertEqual(lab.pin['proof_profile'], pinned)
        self.assertEqual(lab.env['RLD_PUBLIC_INVENTORY'], str(self.work / 'admission.cbor'))
        wrong_host = dict(proof_profile=replay, source_digest=lab.pin['source_digest'])
        with patch.object(lab, 'cli', return_value=json.dumps(wrong_host)):
            with self.assertRaisesRegex(genesis.Failure, 'Host does not match'):
                lab.check_profile()
        lab.select_backend(False)
        self.assertNotIn('RLD_PUBLIC_INVENTORY', lab.env)
        self.assertEqual(lab.currency_profile(), pinned)

    def test_index_probe_refuses_a_full_replay_ledger(self):
        import probe
        self.work.mkdir(mode=0o700)
        lab = genesis.Lab(self.bin, self.work)
        with patch.object(lab, 'resume', return_value={'full_replay': True}), \
                patch.object(genesis, 'measure') as measure:
            with self.assertRaisesRegex(genesis.Failure, 'succinct work directory'):
                probe.probe(lab, argparse.Namespace(scratch_parent=None))
            measure.assert_not_called()

    def test_replay_refuses_mixed_profiles_and_monetary_before_cli(self):
        self.work.mkdir(mode=0o700)
        lab = genesis.Lab(self.bin, self.work)
        lab.select_backend(True)
        pinned = lab.pin['proof_profile']
        replay = lab.currency_profile()
        currency = dict(network='research', roots=4096, slots=1_000_000,
                        cap=str(4_096_000_000 * 10**24), atoms=str(10**24), reward=str(10**24))
        genesis.save(self.work / 'config.json', {})
        for marker, profile, draft, network in [
            (False, replay, replay, 'research'),
            (True, pinned, replay, 'research'),
            (True, replay, pinned, 'research'),
            (True, {**replay, 'native_image': 'e' * 64}, replay, 'research'),
            (True, replay, replay, 'monetary'),
        ]:
            genesis.save(self.work / 'currency.json', {**currency, 'proof': profile, 'network': network})
            genesis.save(self.work / 'profile.json', draft)
            with self.subTest(marker=marker, network=network), patch.object(lab, 'cli') as cli:
                with self.assertRaises(genesis.Failure):
                    lab.validate_currency(dict(network=network, full_replay=marker))
                cli.assert_not_called()
            (self.work / 'currency.json').unlink()
            (self.work / 'profile.json').unlink()

    def test_replay_rejects_inconsistent_result_and_requires_assembly(self):
        self.work.mkdir(mode=0o700)
        lab = genesis.Lab(self.bin, self.work)
        lab.select_backend(True)
        witness = self.work / 'admission.cbor'
        genesis.write_new(witness, b'unit-test')
        sha = genesis.digest(witness)
        record = dict(currency='a' * 64, domain='b' * 64, source_digest='c' * 64,
                      full_replay=True, sha256={'admission.cbor': sha})
        limits = argparse.Namespace(scratch_parent=None)
        with patch.object(lab, 'resume', return_value=record):
            with self.assertRaisesRegex(genesis.Failure, 'only applies to succinct'):
                lab.prove(argparse.Namespace(scratch_parent=None, segment_po2=19))
            for change in (dict(backend='other'), dict(inventory_sha256='e' * 64),
                           dict(receipt_bytes=5), dict(receipt_bytes=True), {}):
                def result(cmd, env, temp, limits, report):
                    self.assertEqual(cmd, [lab.rld, 'domain', 'replay-admission', '--input',
                                           witness, '--output', temp / 'receipt.cbor'])
                    self.assertEqual(env['RLD_PUBLIC_INVENTORY'], str(witness))
                    genesis.write_new(cmd[-1], b'\x44test')
                    return dict(backend=genesis.FULL_REPLAY_BACKEND,
                                inventory_sha256=sha, receipt_bytes=4) | change

                with self.subTest(change=change), patch.object(genesis, 'measure', side_effect=result), \
                        patch.object(lab, 'assemble', side_effect=genesis.Failure('assembly refused')) as assemble:
                    with self.assertRaises(genesis.Failure):
                        lab.prove(limits)
                    self.assertEqual(assemble.call_count, 0 if change else 1)
                    self.assertFalse((self.work / 'receipt.cbor').exists())
                    report, = self.work.glob('proof-*.json')
                    self.assertEqual(genesis.load(report)['status'], 'FAILED')
                    report.unlink()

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

    def test_full_replay_checks_real_inventory_and_initializes_both_stores_without_prover(self):
        with tempfile.TemporaryDirectory() as path:
            root = Path(path)
            work = root / 'domain'
            (root / 'rld').symlink_to(BIN / 'rld')
            command = [sys.executable, '-I', '-B', str(Path(genesis.__file__).resolve()),
                       '--bin-dir', str(root), '--work', str(work)]

            def run(*args):
                result = subprocess.run([*command, *args], check=True, capture_output=True, timeout=900)
                return json.loads(result.stdout)

            prepared = run('prepare', '--validators', '1', '--full-replay')
            self.assertIs(prepared['full_replay'], True)
            self.assertEqual(prepared['inventory_keys'], 131072)
            lab = genesis.Lab(root, work)
            self.assertTrue(lab.resume(proving=True)['full_replay'])
            self.assertEqual(genesis.load(work / 'profile.json')['backend'], genesis.FULL_REPLAY_BACKEND)
            proof = run('prove')
            self.assertEqual(proof['status'], 'FULL_INVENTORY_VERIFIED')
            self.assertEqual(proof['admission_sha256'], genesis.digest(work / 'admission.cbor'))
            self.assertEqual(proof['receipt_sha256'], genesis.digest(work / 'receipt.cbor'))
            self.assertTrue(proof['full_replay'])
            self.assertFalse(proof['initialized'])
            self.assertFalse((root / 'rld-prover').exists())
            # A detached commitment alone is insufficient for assembly.
            without_inventory = genesis.Lab(root, work)
            with self.assertRaisesRegex(genesis.Failure, 'domain assemble'):
                without_inventory.assemble(prepared, work / 'receipt.cbor', work / 'rejected.json')
            self.assertFalse((work / 'rejected.json').exists())
            result = run('init')
            self.assertEqual(result['status'], 'INITIALIZED')
            self.assertEqual(result['backend'], genesis.FULL_REPLAY_BACKEND)
            self.assertEqual((result['height'], result['issued_RLD']), (0, '0'))
            for role in ('validator', 'observer'):
                self.assertTrue((work / role / 'store').is_dir())
            with (work / 'admission.cbor').open('ab') as witness:
                witness.write(b'changed')
            with self.assertRaisesRegex(genesis.Failure, 'inputs changed'):
                lab.resume()
            with self.assertRaisesRegex(genesis.Failure, 'domain assemble'):
                lab.assemble(prepared, work / 'receipt.cbor', work / 'rejected.json')
            self.assertFalse((work / 'rejected.json').exists())


if __name__ == '__main__':
    unittest.main()

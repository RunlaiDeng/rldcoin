"""Measure one local proof of empty Mint index correspondence on Linux.

Use a private research --work from genesis.py prepare. This diagnostic runs
the pinned native guest. Its temporary witness and receipt are discarded.
Only probe-*.json remains. This cannot establish admission, issuance or payment.
"""
import argparse
import fcntl
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile

if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import genesis


def encode_empty(lab, record, temp):
    # Same base as ProofContext::mint_index_input at height 0 before any
    # certificate exists. No append, predecessor or user-provided payload.
    currency = genesis.load(lab.work / 'currency.json')
    genesis.require(currency['network'] == 'research' and currency['bootstrap'] == record['domain']
                    and genesis.digest(lab.work / 'currency.json') == record['sha256']['currency.json'],
                    'Research currency changed')
    witness = {'MintIndex': dict(currency=currency, home=record['domain'],
                                 predecessor=None, complete=None, steps=[])}
    source, encoded = temp / 'empty.json', temp / 'empty.cbor'
    genesis.save(source, witness)
    lab.cli('encode', '--kind', 'native-input', '--input', str(source), '--output', str(encoded))
    decoded = lab.cli('decode', '--kind', 'native-input', '--input', str(encoded))
    genesis.require(json.loads(decoded) == witness, 'Empty Mint index did not round-trip')
    return genesis.private_file(encoded)


def probe(lab, limits):
    parent = genesis.scratch_directory(limits.scratch_parent or lab.work)
    record = lab.resume(proving=True)
    genesis.require(not record.get('full_replay', False),
                    'Use a succinct work directory for the empty index probe')
    attempt = 'probe-' + secrets.token_hex(8)
    report = dict(attempt=attempt, status='FAILED', purpose='EMPTY_MINT_INDEX',
                  admission_verified=False, network='research', currency=record['currency'],
                  domain=record['domain'], source_digest=record['source_digest'])
    try:
        with tempfile.TemporaryDirectory(dir=parent, prefix='empty-index-') as scratch:
            temp = Path(scratch)
            witness = encode_empty(lab, record, temp)
            report.update(witness_bytes=witness.stat().st_size, witness_sha256=genesis.digest(witness))
            output = temp / 'empty-index.cbor'
            cmd = genesis.native_command(lab.prover, witness, output, limits, report)
            env = dict(lab.env, HOME=scratch, TMPDIR=scratch)
            result = genesis.measure(cmd, env, temp, limits, report)
            # rld-prover verifies both image and exact expected journal before
            # writing its private CBOR byte string and reporting success.
            genesis.require(result['unconditional_verified'] is True
                            and result['image'] == lab.pin['proof_profile']['native_image']
                            and result['output'] == str(output), 'Native probe verification failed')
            size = result['receipt_bytes']
            genesis.require(type(size) is int and 0 < size <= genesis.MIB,
                            'Invalid native receipt size')
            header = 1 if size < 24 else 2 if size < 256 else 3 if size < 65536 else 5
            genesis.require(genesis.private_file(output).stat().st_size == size + header,
                            'Native probe receipt size mismatch')
            report.update(image=result['image'], receipt_bytes=size,
                          receipt_sha256=genesis.digest(output))
            genesis.record_proof_stats(result, report)
        report['status'] = 'EMPTY_MINT_INDEX_VERIFIED'
        return report
    finally:
        report['free_after_cleanup_bytes'] = shutil.disk_usage(parent).free
        genesis.save(lab.work / (attempt + '.json'), report)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bin-dir', type=Path, required=True)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--scratch-parent', type=Path, help='Existing private 0700 directory')
    parser.add_argument('--timeout', type=genesis.positive, default=3600)
    parser.add_argument('--progress-seconds', type=genesis.positive, default=0)
    for name in ('rss', 'temp', 'address'):
        parser.add_argument('--max-' + name + '-mib', type=genesis.nonnegative, default=0,
                            help='0 disables. RSS and temp are sampled, address per process')
    genesis.segment_option(parser)
    args = parser.parse_args(argv)
    genesis.require(sys.platform.startswith('linux'), 'Linux host required')
    work = genesis.scratch_directory(args.work)
    genesis.require(not any((p / '.git').exists() for p in (work, *work.parents)),
                    'Keep the disposable workspace outside Git')
    lab = genesis.Lab(args.bin_dir.resolve(strict=True), work)
    fd = os.open(work, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return probe(lab, args)
    finally:
        os.close(fd)


if __name__ == '__main__':
    os.umask(0o077)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    try:
        print(json.dumps(main(), sort_keys=True))
    except KeyboardInterrupt:
        sys.exit(130)
    except (genesis.Failure, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        sys.exit(f'Empty Mint index probe stopped: {exc}')

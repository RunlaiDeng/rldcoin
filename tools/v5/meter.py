"""Repeat a pinned Linux admission on a prepared research witness.

Only the 'prove' path invokes the succinct prover and checks its receipt via
a separate rld domain assemble process. Results are local observations, never
proofs. Temporary copies and receipts are deleted. No wallet files are copied.
"""
import argparse
import fcntl
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import platform
import resource
import signal
import statistics
import subprocess
import sys
import tempfile
import time

# Reuse the existing host/profile checks, resource monitor and receipt verifier.
ROOT = Path(__file__).resolve().parents[2]
# This meter measures the historical VM. Standalone exports contain their own VM.
BASE = ROOT / 'legacy/v4' if (ROOT / 'legacy/v4').is_dir() else ROOT
VM = BASE / 'tools/research-vm/genesis.py'
spec = importlib.util.spec_from_file_location('rld_research_vm', VM)
vm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vm)
require = vm.require
BACKEND = 'risc0-zkvm-3.2.0-succinct'
SCHEMA = 'RLD-ADMISSION-BENCH-1'


def sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def machine():
    cpu = Path('/proc/cpuinfo').read_text().split('\n\n')[0]
    limits = [Path('/sys/fs/cgroup') / name for name in ('cpu.max', 'memory.max')]
    return dict(arch=platform.machine(), kernel=platform.release(),
                cpu=next((s.split(':', 1)[1].strip() for s in cpu.splitlines()
                          if s.startswith(('model name', 'Processor'))), platform.processor()),
                affinity=sorted(os.sched_getaffinity(0)),
                memory_kib=os.sysconf('SC_PAGE_SIZE') * os.sysconf('SC_PHYS_PAGES') // 1024,
                cgroup={p.name: p.read_text().strip() for p in limits if p.is_file()})


def stage(source, target):
    # Fixed allowlist, never enumerate or copy the source directory.
    require(vm.private_file(source / 'manifest.json').stat().st_size <= vm.MIB, 'Oversized manifest')
    record = vm.load(source / 'manifest.json')
    require(record['network'] == 'research' and record.get('full_replay', False) is False,
            'A prepared succinct research domain is required')
    names = vm.validator_names(record['validators'])
    files = vm.sealed_files(names) + ['profile.json', 'manifest.json']
    for name in files:
        path = vm.private_file(source / name)
        limit = 20 if name == 'admission.cbor' else 1
        require(0 < path.stat().st_size <= limit * vm.MIB, 'Unexpected public input size')
        vm.write_new(target / name, path.read_bytes())
    require(record == vm.load(target / 'manifest.json'), 'Manifest changed during staging')
    return record


def interrupted_sample(directory, workload):
    """Retain only resource counters from an interrupted child, never an accepted run."""
    prefix = 'proof-' if workload['stage'] == 'prove' else 'cycles-'
    files = list(directory.glob(prefix + '*.json'))
    if len(files) != 1:
        return None
    row = vm.load(files[0])
    if row.get('status') not in ('TIMEOUT', 'RSS_LIMIT', 'TEMP_LIMIT', 'FAILED'):
        return None
    fields = ('status', 'elapsed_seconds', 'peak_rss_kib', 'peak_temp_bytes',
              'peak_bincode_files', 'exit_code', 'termination_signal')
    return dict(stage=workload['stage'], witness_sha256=workload['witness_sha256'],
                admission_verified=False, **{k: row[k] for k in fields if k in row})


def trial(lab, args, workload):
    require(lab.pin['proof_profile']['backend'] == BACKEND, 'Unexpected proof backend')
    lab.env['RAYON_NUM_THREADS'] = str(args.threads)
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    started = time.monotonic_ns()
    if args.stage == 'prove':
        result = lab.prove(args)
    else:
        result = lab.measure_admission(args)
    result['host_inclusive_ns'] = time.monotonic_ns() - started
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    result['children_cpu_seconds'] = (after.ru_utime - before.ru_utime +
                                      after.ru_stime - before.ru_stime)
    if args.stage == 'prove':
        size = result['receipt_bytes']
        require(type(size) is int and 0 < size <= vm.MIB, 'Invalid receipt size')
        receipt = vm.private_file(lab.work / 'receipt.cbor')
        header = 1 if size < 24 else 2 if size < 256 else 3 if size < 65536 else 5
        require(receipt.stat().st_size == size + header and sha(receipt) == result['receipt_sha256'],
                'Unexpected receipt file')
    validate(result, workload)
    return result


def validate(row, workload):
    proving = workload['stage'] == 'prove'
    require(row['network'] == 'research' and type(row['exit_code']) is int and row['exit_code'] == 0 and
            row['source_digest'] == workload['source_digest'] and
            row['admission_sha256' if proving else 'witness_sha256'] == workload['witness_sha256']
            and row['segment_po2' if proving else 'segment_limit_po2'] == workload['segment_po2'],
            'Run does not match workload')
    elapsed = row['elapsed_seconds']
    require(type(elapsed) in (float, int) and math.isfinite(elapsed) and elapsed > 0,
            'Missing wall time')
    if proving:
        require(row['status'] == 'ADMISSION_VERIFIED' and row.get('full_replay', False) is False
                and row.get('proof_generated', True) is True and row.get('admission_verified', True) is True
                and row['proof_stats']['segments'] > 0 and row['proof_stats']['total_cycles'] > 0
                and vm.identifier(row['receipt_sha256']) and type(row['receipt_bytes']) is int
                and 0 < row['receipt_bytes'] <= vm.MIB,
                'Expected host-verified succinct admission')
    else:
        require(row['status'] == 'ADMISSION_EXECUTED_ONLY' and row['proof_generated'] is False
                and row['admission_verified'] is False and 'receipt_sha256' not in row,
                'Expected execution only')


def median_seconds(report):
    require(report['schema'] == SCHEMA and report['workload']['stage'] == 'prove'
            and report['workload']['profile']['backend'] == BACKEND and report['runs'],
            'Only complete succinct admissions can be compared')
    for row in report['runs']:
        validate(row, report['workload'])
    return statistics.median(row['elapsed_seconds'] for row in report['runs'])


def compare(old, new):
    require(old['workload'] == new['workload'] and len(old['runs']) == len(new['runs']),
            'Need identical input, verification, hardware, limits and repeat count')
    baseline, current = median_seconds(old), median_seconds(new)
    return dict(baseline_prover_sha256=vm.identifier(old['prover_sha256']),
                baseline_median_seconds=baseline, median_seconds=current,
                prover_wall_time_reduction_pct=round(100 * (1 - current / baseline), 4))


def benchmark(args):
    require(sys.platform.startswith('linux') and 'RUST_LOG' not in os.environ,
            'Use Linux without RUST_LOG for repeatable measurements')
    work = vm.scratch_directory(args.work)
    require(not any((path / '.git').exists() for path in (work, *work.parents)),
            'Use a disposable directory outside Git')
    scratch = vm.scratch_directory(args.scratch_parent or work)
    binaries = args.bin_dir.resolve(strict=True)
    pin = json.loads(vm.PROFILE.read_bytes())
    require(pin['proof_profile']['backend'] == BACKEND, 'Unexpected proof backend')
    workload = dict(stage=args.stage, profile=pin['proof_profile'], source_digest=pin['source_digest'],
                    cli_sha256=sha(binaries / 'rld'), vm_sha256=sha(VM), meter_sha256=sha(Path(__file__)),
                    machine=machine(), threads=args.threads, segment_po2=args.segment_po2,
                    timeout=args.timeout, max_rss_mib=args.max_rss_mib,
                    max_temp_mib=args.max_temp_mib, max_address_mib=args.max_address_mib)
    report = dict(schema=SCHEMA, workload=workload, prover_sha256=sha(binaries / 'rld-prover'), runs=[])
    baseline = json.loads(args.baseline.read_bytes()) if args.baseline else None
    if args.baseline:
        median_seconds(baseline)
        require(len(baseline['runs']) == args.repeat, 'Repeat count differs from baseline')
    fd = os.open(work, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for _ in range(args.repeat):
            with tempfile.TemporaryDirectory(dir=scratch, prefix='bench-') as temp:
                local = Path(temp)
                record = stage(work, local)
                fingerprint = dict(manifest_sha256=sha(local / 'manifest.json'),
                                   validators=record['validators'], witness_sha256=sha(local / 'admission.cbor'),
                                   witness_bytes=(local / 'admission.cbor').stat().st_size)
                if not report['runs']:
                    workload.update(fingerprint)
                    if args.baseline:
                        require(baseline['workload'] == workload, 'Incompatible baseline workload')
                require(all(workload[k] == v for k, v in fingerprint.items()), 'Changed inputs')
                lab = vm.Lab(binaries, local)
                require(lab.pin == pin, 'Executable pin changed')
                try:
                    report['runs'].append(trial(lab, args, workload))
                except (vm.Failure, subprocess.SubprocessError):
                    sample = interrupted_sample(local, workload)
                    if sample is not None:
                        print(json.dumps(sample, allow_nan=False), file=sys.stderr, flush=True)
                    raise
                require(sha(binaries / 'rld') == workload['cli_sha256']
                        and sha(binaries / 'rld-prover') == report['prover_sha256'], 'Binaries changed')
    finally:
        os.close(fd)
    if args.baseline:
        report['comparison'] = compare(baseline, report)
    return report


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('stage', choices=('measure', 'prove'))
    p.add_argument('--work', type=Path, required=True, help='0700 directory from genesis.py prepare')
    p.add_argument('--bin-dir', type=Path, required=True, help='Trusted local rld and rld-prover')
    p.add_argument('--scratch-parent', type=Path)
    p.add_argument('--threads', type=vm.positive, required=True, help='RAYON_NUM_THREADS')
    p.add_argument('--segment-po2', type=int, choices=(18, 19, 20), required=True)
    p.add_argument('--repeat', type=vm.positive, default=1)
    p.add_argument('--baseline', type=Path, help='Local prove JSON from the same setup')
    p.add_argument('--timeout', type=vm.positive, default=3600)
    p.add_argument('--progress-seconds', type=vm.positive, default=0)
    for name, limit in [('rss', 6000), ('temp', 10000), ('address', 0)]:
        p.add_argument('--max-' + name + '-mib', type=vm.nonnegative, default=limit,
                       help='0 disables. RSS and temp are sampled, address per process')
    args = p.parse_args(argv)
    if args.baseline and args.stage != 'prove':
        p.error('Only prove supports a proof cost comparison')
    return benchmark(args)


if __name__ == '__main__':
    os.umask(0o077)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    try:
        print(json.dumps(main(), allow_nan=False, sort_keys=True))
    except KeyboardInterrupt:
        sys.exit(130)
    except (vm.Failure, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        sys.exit(f'Admission benchmark stopped: {exc}')

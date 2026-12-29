"""Prepare, measure, prove and initialize a disposable local Linux research domain.

Use a new private --work outside Git. Its shared test password sits NEXT TO its
temporary vaults so local processes can restart. Never use it for real assets.
The stage boundary for retrying proof generation is the complete witness.
No command starts a server, submits work, issues assets or migrates keys.
"""
import argparse
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
PROFILE = ROOT / 'spec/EXECUTABLE_PROFILE.json'
MIB = 1024 * 1024
ATOMS = 10**24
ROOTS, SLOTS = 4096, 1_000_000
CAP_RLD = ROOTS * SLOTS
FULL_REPLAY_BACKEND = 'rld-research-full-replay-1'


class Failure(Exception):
    pass


def require(condition, message):
    if not condition:
        raise Failure(message)


def private_file(path):
    st = path.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid()
            and not st.st_mode & 0o077 and st.st_nlink == 1,
            f'Expected a private regular file: {path.name}')
    return path


def digest(path):
    return hashlib.sha256(private_file(path).read_bytes()).hexdigest()


def write_new(path, data):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def save(path, record):
    write_new(path, (json.dumps(record, sort_keys=True, indent=2) + '\n').encode())


def load(path):
    return json.loads(private_file(path).read_bytes())


def scratch_directory(directory):
    require(not directory.is_symlink(), 'Refusing a linked scratch parent')
    path = directory.resolve(strict=True)
    st = path.lstat()
    require(path != ROOT and ROOT not in path.parents and stat.S_ISDIR(st.st_mode)
            and st.st_uid == os.getuid() and stat.S_IMODE(st.st_mode) == 0o700,
            'Use a dedicated 0700 scratch directory outside this checkout')
    return path


def publish_receipt(source, target):
    # The proof may be generated on a different volume. Stage the verified
    # bytes on the destination volume before an exclusive, atomic publication.
    before = digest(source)
    with tempfile.TemporaryDirectory(dir=target.parent, prefix='publish-') as staging:
        staged = Path(staging) / 'receipt.cbor'
        write_new(staged, source.read_bytes())
        require(digest(staged) == before, 'Receipt changed during copy')
        os.link(staged, target)
    return before


def identifier(value):
    require(isinstance(value, str) and re.fullmatch('[0-9a-f]{64}', value)
            and value != '0' * 64, 'Unexpected identifier')
    return value


def key_args(name):
    return ['--key', name + '.wallet', '--key-head', name + '.head', '--password-stdin']


def validator_names(total):
    require(type(total) is int and total in (1, 4), 'Select one or four test identities')
    return [f'v{i + 1}' for i in range(total)]


def sealed_files(names):
    # Public construction inputs only. Never export the workspace or signers.
    return ['currency.json', 'identity.json', 'config.json', 'admission.cbor',
            'owner.sig.json'] + [name + '.sig.json' for name in names]


class Lab:
    def __init__(self, binaries, work):
        self.work = work
        self.rld = binaries / 'rld'
        self.prover = binaries / 'rld-prover'
        self.pin = json.loads(PROFILE.read_bytes())
        # Never inherit a remote proving service, developer mode or API key.
        self.env = {'PATH': os.defpath, 'HOME': str(work), 'LANG': 'C',
                    'RISC0_PROVER': 'local'}
        self.full_replay = False

    def select_backend(self, full_replay):
        require(type(full_replay) is bool, 'Expected a boolean full_replay marker')
        self.full_replay = full_replay
        if full_replay:
            self.env['RLD_PUBLIC_INVENTORY'] = str(self.work.resolve() / 'admission.cbor')
        else:
            self.env.pop('RLD_PUBLIC_INVENTORY', None)

    def currency_profile(self):
        # The host must still match the original executable pin in both modes.
        profile = self.pin['proof_profile'].copy()
        if self.full_replay:
            profile['backend'] = FULL_REPLAY_BACKEND
        return profile

    def cli(self, *args, password=None):
        proc = subprocess.run([self.rld, *args], cwd=self.work, env=self.env,
                              input=password or b'', capture_output=True, timeout=300)
        require(proc.returncode == 0, 'rld ' + ' '.join(args[:2]) + ' failed')
        return proc.stdout.decode().strip()

    def check_profile(self, proving=False):
        args = ['--prover', str(self.prover)] if proving else []
        observed = json.loads(self.cli('profile', *args))
        require(observed == {k: self.pin[k] for k in ('proof_profile', 'source_digest')},
                'Host does not match the pinned source and programs')
        if proving:
            binding = subprocess.run([self.prover, 'binding'], cwd=self.work, env=self.env,
                                     stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
            require(binding.returncode == 0 and json.loads(binding.stdout) == self.pin,
                    'Prover binding differs from the checked-in build')

    def prepare(self, total, full_replay=False):
        names = validator_names(total)
        self.select_backend(full_replay)
        self.check_profile()
        password = secrets.token_urlsafe(48).encode('ascii')
        write_new(self.work / 'password', password)
        save(self.work / 'profile.json', self.currency_profile())
        pub = {}
        for role in ['owner', *names]:
            result = self.cli('key', 'create', *key_args(role), password=password)
            pub[role] = identifier(json.loads(result)['public_key'])
        require(len(set(pub.values())) == len(pub), 'Duplicate ephemeral identity')
        domain = identifier(self.cli('domain', 'identity', *key_args('owner'),
                                     '--output', 'identity.json', password=password))
        keys = [pub[name] for name in names]
        validators = [arg for key in keys for arg in ('--bootstrap-validator', key)]
        currency = identifier(self.cli('currency', 'draft', '--network', 'research',
                                       '--bootstrap-identity', 'identity.json', *validators,
                                       '--proof-profile', 'profile.json', '--output', 'currency.json'))
        seen = set(pub.values())
        for name in names:
            self.cli('key', 'validator', *key_args(name + '-signer'),
                     '--identity-key', name + '.wallet', '--identity-head', name + '.head',
                     '--currency', 'currency.json', '--domain', domain,
                     '--public-inventory', name + '.json', password=password)
            inventory = load(self.work / (name + '.json'))
            require(inventory['validator'] == pub[name], 'Unexpected validator')
            for lane in ('native', 'controller'):
                pool = inventory[lane]
                require(len(pool) == 65536, 'Incomplete signing inventory')
                before = len(seen)
                seen.update(pool)
                require(len(seen) == before + len(pool), 'Repeated inventory key')
        inventories = [a for name in names for a in ('--inventory', name + '.json')]
        self.cli('domain', 'draft', '--currency', 'currency.json', '--identity',
                 'identity.json', *inventories, '--output', 'config.json')
        self.cli('domain', 'admission', '--currency', 'currency.json', '--configuration',
                 'config.json', *inventories, '--output', 'admission.cbor')
        manifest = dict(network='research', currency=currency, domain=domain,
                        validators=total, validator_keys=keys, inventory_keys=len(seen) - len(pub),
                        source_digest=self.pin['source_digest'],
                        witness_bytes=(self.work / 'admission.cbor').stat().st_size)
        if self.full_replay:
            manifest['full_replay'] = True
        self.validate_currency(manifest)
        for role in pub:
            sig = role + '.sig.json'
            self.cli('domain', 'attest', *key_args(role), '--identity', 'identity.json',
                     '--configuration', 'config.json', '--output', sig, password=password)
            require(load(self.work / sig)['key'] == pub[role], 'Unexpected attestor')
        manifest['sha256'] = {file: digest(self.work / file) for file in sealed_files(names)}
        save(self.work / 'manifest.json', manifest)
        return dict(status='WITNESS_PREPARED', initialized=False, **manifest)

    def validate_currency(self, record):
        currency = load(self.work / 'currency.json')
        cfg = load(self.work / 'config.json')
        require(record['network'] == currency['network'] == 'research',
                'Only disposable research networks are supported')
        require(type(currency.get('roots')) is int and currency['roots'] == ROOTS
                and type(currency.get('slots')) is int and currency['slots'] == SLOTS
                and currency.get('cap') == str(CAP_RLD * ATOMS)
                and currency.get('atoms') == currency.get('reward') == str(ATOMS),
                'Expected the v4 supply and one RLD per certified Mint')
        require(record.get('full_replay', False) is self.full_replay
                and currency['proof'] == self.currency_profile() == load(self.work / 'profile.json'),
                'Manifest, currency and program profile must use the same research backend')
        inspected = json.loads(self.cli('currency', 'inspect', '--input', 'currency.json'))
        keys = [identifier(key) for key in record['validator_keys']]
        require(inspected['network'] == 'research' and inspected['initial_allocation_RLD'] == '0'
                and inspected['cap_RLD'] == str(CAP_RLD)
                and inspected['reward_RLD'] == '1' and inspected['unique_slots'] == ROOTS * SLOTS
                and inspected['proof'] == currency['proof']
                and inspected['currency'] == cfg['currency'] == identifier(record['currency'])
                and cfg['domain'] == currency['bootstrap'] == identifier(record['domain'])
                and len(keys) == len(set(keys)) == record['validators']
                and currency['bootstrap_validators'] == sorted(keys)
                and sorted(keys) == [v['identity'] for v in cfg['validators']]
                and record['source_digest'] == self.pin['source_digest'],
                'Research domain, issuance policy, participants or profile differs')

    def resume(self, proving=False):
        record = load(self.work / 'manifest.json')
        names = validator_names(record['validators'])
        require(record['sha256'] == {file: digest(self.work / file) for file in sealed_files(names)},
                'Prepared inputs changed')
        self.select_backend(record.get('full_replay', False))
        self.validate_currency(record)
        self.check_profile(proving and not self.full_replay)
        return record

    def assemble(self, record, receipt, genesis):
        names = validator_names(record['validators'])
        attestations = [arg for n in names for arg in ('--attestation', n + '.sig.json')]
        # State::genesis verifies the receipt, currency, initial anchor and signatures.
        self.cli('domain', 'assemble', '--currency', 'currency.json', '--identity',
                 'identity.json', '--configuration', 'config.json', '--admission',
                 str(private_file(receipt)), '--identity-signature', 'owner.sig.json',
                 *attestations, '--output', str(genesis))

    def measure_admission(self, limits):
        """Execute the pinned guest without retaining segments or publishing a receipt."""
        record = self.resume(proving=True)
        require(not self.full_replay, 'Measurement requires the succinct profile')
        parent = scratch_directory(limits.scratch_parent or self.work)
        attempt = 'cycles-' + secrets.token_hex(8)
        report = dict(attempt=attempt, status='FAILED', proof_generated=False,
                      admission_verified=False, network='research', currency=record['currency'],
                      domain=record['domain'], source_digest=record['source_digest'])
        try:
            with tempfile.TemporaryDirectory(dir=parent, prefix='cycles-') as scratch:
                witness = self.work / 'admission.cbor'
                cmd = [self.prover, 'measure-admission', '--input', witness]
                if limits.segment_po2 is not None:
                    cmd.extend(['--segment-po2', str(limits.segment_po2)])
                env = dict(self.env, HOME=scratch, TMPDIR=scratch)
                data = measure(cmd, env, Path(scratch), limits, report)
                require(data['status'] == 'ADMISSION_EXECUTED_ONLY' and data['proof_generated'] is False
                        and data['image'] == self.pin['proof_profile']['native_image']
                        and data['witness_sha256'] == record['sha256']['admission.cbor'] == digest(witness)
                        and data['validators'] == record['validators']
                        and data['inventory_keys'] == record['inventory_keys'] == 131072 * record['validators']
                        and data['segment_limit_po2'] == limits.segment_po2,
                        'Execution did not match the requested inventory and image')
                counts = data['segment_po2_counts']
                require(isinstance(counts, dict) and counts
                        and all(k in {str(i) for i in range(1, (limits.segment_po2 or 32) + 1)}
                                and type(n) is int and n > 0 for k, n in counts.items())
                        and sum(counts.values()) == data['segments']
                        and sum(n << int(k) for k, n in counts.items()) == data['padded_cycles']
                        and 0 < data['user_cycles'] <= data['padded_cycles'],
                        'Invalid execution statistics')
                report['journal_sha256'] = identifier(data['journal_sha256'])
                for key in ('image', 'witness_sha256', 'validators', 'inventory_keys', 'segment_limit_po2',
                            'segment_po2_counts', 'segments', 'user_cycles', 'padded_cycles', 'execution_ms'):
                    report[key] = data[key]
            report['status'] = 'ADMISSION_EXECUTED_ONLY'
            return report
        finally:
            save(self.work / (attempt + '.json'), report)

    def prove(self, limits):
        receipt = self.work / 'receipt.cbor'
        require(not os.path.lexists(receipt), 'Receipt already present')
        parent = scratch_directory(limits.scratch_parent or self.work)
        record = self.resume(proving=True)
        require(not self.full_replay or getattr(limits, 'segment_po2', None) is None,
                '--segment-po2 only applies to succinct proofs')
        attempt = 'proof-' + secrets.token_hex(8)
        report = dict(status='FAILED', initialized=False, network='research',
                      currency=record['currency'], domain=record['domain'],
                      admission_sha256=record['sha256']['admission.cbor'],
                      source_digest=record['source_digest'], attempt=attempt)
        try:
            with tempfile.TemporaryDirectory(dir=parent, prefix='proving-') as scratch:
                temp = Path(scratch)
                env = dict(self.env, TMPDIR=scratch)
                if 'RUST_LOG' in os.environ:
                    env['RUST_LOG'] = os.environ['RUST_LOG']
                    report['private_log'] = attempt + '.log'
                output = temp / 'receipt.cbor'
                witness = self.work / 'admission.cbor'
                if self.full_replay:
                    report.update(full_replay=True, backend=FULL_REPLAY_BACKEND)
                    cmd = [self.rld, 'domain', 'replay-admission', '--input', witness,
                           '--output', output]
                else:
                    cmd = native_command(self.prover, witness, output, limits, report)
                details = measure(cmd, env, temp, limits, report)
                if self.full_replay:
                    size = details.get('receipt_bytes')
                    require(details.get('backend') == FULL_REPLAY_BACKEND
                            and details.get('inventory_sha256') == report['admission_sha256'] == digest(witness)
                            and type(size) is int and 0 < size <= MIB,
                            'Full replay inventory verification did not match the prepared witness')
                    # receipt_bytes counts the payload of a definite CBOR byte string.
                    header = 1 if size < 24 else 2 if size < 256 else 3 if size < 65536 else 5
                    require(private_file(output).stat().st_size == size + header,
                            'Unexpected detached inventory commitment size')
                else:
                    require(details['unconditional_verified'] is True
                            and details['image'] == self.pin['proof_profile']['native_image']
                            and details['receipt_bytes'] > 0, 'Prover did not attest the expected image')
                    record_proof_stats(details, report)
                self.assemble(record, output, temp / 'checked-genesis.json')
                report['receipt_sha256'] = publish_receipt(output, receipt)
                report['receipt_bytes'] = details['receipt_bytes']
            report['status'] = 'FULL_INVENTORY_VERIFIED' if self.full_replay else 'ADMISSION_VERIFIED'
            return report
        finally:
            report['free_after_cleanup_bytes'] = shutil.disk_usage(parent).free
            save(self.work / (attempt + '.json'), report)

    def initialize(self):
        destinations = ['genesis.json', 'validator', 'observer', 'initialized.json']
        require(not any(os.path.lexists(self.work / name) for name in destinations),
                'Initialization requires fresh node stores and heads')
        record = self.resume()
        result = dict(currency=record['currency'], domain=record['domain'],
                      network='research', issued_RLD='0')
        with tempfile.TemporaryDirectory(dir=self.work, prefix='init-') as scratch:
            stage = Path(scratch)
            genesis = stage / 'genesis.json'
            self.assemble(record, self.work / 'receipt.cbor', genesis)
            heads = set()
            for role in ('validator', 'observer'):
                folder = stage / role
                folder.mkdir(mode=0o700)
                paths = ['--store', str(folder / 'store'), '--latest-head', str(folder / 'head.cbor')]
                initial = self.cli('node', 'init', *paths, '--currency', 'currency.json',
                                   '--genesis', str(genesis))
                require(json.loads(initial) == result, 'Unexpected issuance or identity')
                node = json.loads(self.cli('node', 'inspect', *paths))
                require(node['currency'] == result['currency'] and node['domain'] == result['domain']
                        and node['height'] == node['queued'] == 0, 'Unexpected initial node state')
                heads.add(identifier(node['head']))
            require(len(heads) == 1, 'Validator and observer have distinct genesis heads')
            for name in destinations[:-1]:
                (stage / name).rename(self.work / name)
        result.update(status='INITIALIZED', height=0, genesis=heads.pop(), validators=record['validators'])
        if self.full_replay:
            result.update(full_replay=True, backend=FULL_REPLAY_BACKEND)
        save(self.work / 'initialized.json', result)
        return result


def segment_option(parser):
    parser.add_argument('--segment-po2', type=int, choices=(18, 19, 20),
                        help='Optional SDK log2 cycles per proving segment. Defaults to the SDK setting.')


def native_command(prover, witness, output, limits, report):
    exponent = getattr(limits, 'segment_po2', None)
    require(exponent is None or (type(exponent) is int and 18 <= exponent <= 20),
            'Choose a supported segment size')
    report['segment_po2'] = exponent
    args = [] if exponent is None else ['--segment-po2', str(exponent)]
    return [prover, 'native', '--input', witness, *args, '--output', output]


def usage(pid, temp):
    """Approximate process group RSS and allocated temporary bytes on Linux."""
    rss = 0
    for entry in Path('/proc').iterdir():
        if entry.name.isdecimal():
            try:
                if os.getpgid(int(entry.name)) == pid:
                    rss += int((entry / 'statm').read_text().split()[1]) * os.sysconf('SC_PAGE_SIZE')
            except (FileNotFoundError, ProcessLookupError):
                pass
    size = count = 0
    directories = [temp]
    while directories:
        with contextlib.suppress(FileNotFoundError), os.scandir(directories.pop()) as entries:
            for entry in entries:
                with contextlib.suppress(FileNotFoundError):
                    info = entry.stat(follow_symlinks=False)
                    size += info.st_blocks * 512
                    if stat.S_ISDIR(info.st_mode):
                        directories.append(entry.path)
                    elif stat.S_ISREG(info.st_mode) and entry.name.endswith('.bincode'):
                        count += 1
    return rss, size, count


def record_proof_stats(details, report):
    # Older prover hosts with identical guest images may omit statistics.
    fields = ('segments', 'user_cycles', 'paging_cycles', 'reserved_cycles', 'total_cycles')
    if all(type(details.get(k)) is int and details[k] >= 0 for k in fields):
        report['proof_stats'] = {k: details[k] for k in fields}


def measure(cmd, env, temp, limits, report):
    """Bound one local native invocation. No partial result may leave temp."""
    def restrict_process():
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        if limits.max_address_mib:
            bound = limits.max_address_mib * MIB
            resource.setrlimit(resource.RLIMIT_AS, (bound, bound))

    report.update(timeout_seconds=limits.timeout, max_rss_mib=limits.max_rss_mib,
                  max_temp_mib=limits.max_temp_mib, max_address_mib=limits.max_address_mib,
                  free_before_bytes=shutil.disk_usage(temp).free,
                  peak_rss_kib=0, peak_temp_bytes=0, peak_bincode_files=0)
    log_path = Path(env['HOME']) / report['private_log'] if 'private_log' in report else temp / 'errors'
    start = time.monotonic()
    next_update = start + limits.progress_seconds
    with (temp / 'result').open('xb') as out, log_path.open('xb') as log:
        child = subprocess.Popen(cmd, cwd=temp, env=env, stdin=subprocess.DEVNULL,
                                 stdout=out, stderr=log, start_new_session=True,
                                 preexec_fn=restrict_process)
        try:
            while child.poll() is None:
                rss, size, count = usage(child.pid, temp)
                report['peak_bincode_files'] = max(report['peak_bincode_files'], count)
                if 'private_log' in report:
                    size += os.fstat(log.fileno()).st_blocks * 512
                report['peak_rss_kib'] = max(report['peak_rss_kib'], rss // 1024)
                report['peak_temp_bytes'] = max(report['peak_temp_bytes'], size)
                now = time.monotonic()
                if limits.progress_seconds and now >= next_update:
                    stage = 'MEASURING' if 'measure-admission' in cmd else 'PROVING'
                    print(json.dumps(dict(status=stage, elapsed_seconds=round(now - start, 2),
                                          rss_kib=rss // 1024, temp_bytes=size, bincode_files=count,
                                          disk_free_bytes=shutil.disk_usage(temp).free)),
                          file=sys.stderr, flush=True)
                    next_update = now + limits.progress_seconds
                if now - start >= limits.timeout:
                    report['status'] = 'TIMEOUT'
                elif limits.max_rss_mib and rss > limits.max_rss_mib * MIB:
                    report['status'] = 'RSS_LIMIT'
                elif limits.max_temp_mib and size > limits.max_temp_mib * MIB:
                    report['status'] = 'TEMP_LIMIT'
                else:
                    time.sleep(0.2)
                    continue
                raise Failure(report['status'])
        except KeyboardInterrupt:
            report['status'] = 'INTERRUPTED'
            raise
        finally:
            # The child is leader of a private process group. Include descendants
            # holding files open even if the direct child already returned.
            with contextlib.suppress(ProcessLookupError):
                os.killpg(child.pid, signal.SIGKILL)
            code = child.wait()
            report.update(exit_code=code if code >= 0 else None,
                          termination_signal=-code if code < 0 else None,
                          free_after_bytes=shutil.disk_usage(temp).free,
                          elapsed_seconds=round(time.monotonic() - start, 3))
    require(code == 0, 'Prover failed, see local attempt report')
    return load(temp / 'result')


def positive(value):
    result = int(value)
    if result <= 0:
        raise argparse.ArgumentTypeError('expected positive seconds')
    return result


def nonnegative(value):
    result = int(value)
    if result < 0:
        raise argparse.ArgumentTypeError('expected a nonnegative MiB limit')
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('stage', choices=['prepare', 'measure', 'prove', 'init'])
    parser.add_argument('--bin-dir', type=Path, required=True, help='Trusted local Linux binaries')
    parser.add_argument('--work', type=Path, required=True, help='Private local directory outside Git')
    parser.add_argument('--validators', type=int, choices=[1, 4], help='prepare only, default 4')
    parser.add_argument('--full-replay', action='store_true',
                        help='prepare only. Use native full inventory and ledger replay on a distinct research currency.')
    parser.add_argument('--timeout', type=positive, default=3600, help='Proof timeout in seconds')
    parser.add_argument('--scratch-parent', type=Path,
                        help='Existing private 0700 directory for transient local prover files')
    parser.add_argument('--progress-seconds', type=positive, default=0,
                        help='Print prover resource samples on stderr at this interval')
    for name in ('rss', 'temp', 'address'):
        parser.add_argument('--max-' + name + '-mib', type=nonnegative, default=0,
                            help='Proof limit, 0 disables. RSS and temp are sampled, address per process')
    segment_option(parser)
    args = parser.parse_args(argv)
    measuring = args.stage in ('measure', 'prove')
    require(measuring or args.segment_po2 is None, '--segment-po2 applies only to measure and prove')
    require(sys.platform.startswith('linux'), 'Linux host required')
    require(args.stage == 'prepare' or args.validators is None, '--validators applies only to prepare')
    require(args.stage == 'prepare' or not args.full_replay, '--full-replay applies only to prepare')
    require(measuring or args.scratch_parent is None, '--scratch-parent applies only to measure and prove')
    binaries = args.bin_dir.resolve(strict=True)
    require(not args.work.is_symlink(), 'Refusing a linked work directory')
    work = args.work.resolve()
    require(work != ROOT and ROOT not in work.parents and
            not any((p / '.git').exists() for p in (work, *work.parents)),
            'Keep the disposable workspace outside Git')
    if args.stage == 'prepare':
        work.mkdir(mode=0o700)
    st = work.lstat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid() and not st.st_mode & 0o077,
            'Expected a private, local test directory')
    lab = Lab(binaries, work)
    fd = os.open(work, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if args.stage == 'prepare':
            return lab.prepare(args.validators or 4, args.full_replay)
        if args.stage == 'measure':
            return lab.measure_admission(args)
        if args.stage == 'prove':
            return lab.prove(args)
        return lab.initialize()
    finally:
        os.close(fd)


if __name__ == '__main__':
    os.umask(0o077)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    try:
        print(json.dumps(main(), sort_keys=True))
    except KeyboardInterrupt:
        sys.exit(130)
    except (Failure, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        sys.exit(f'Research setup stopped: {exc}')

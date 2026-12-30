"""Concurrent pinned status reads and controlled restarts on a stopped four-validator V5 lab.

Start only local nodes owned by this run. Never request mining, submit payments, or
open an arbitrary URL. Reopen each persisted store with the native CLI before and
after interrupting the lab. Reports contain public measurements and no credentials.
"""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import fcntl
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import soak
from network import (Lab, STATUS, StatusBusy, TRANSIENT_READ, active_signers, alive, check_folder,
                     check_head, check_ports, command, config, endpoint, endpoints, get,
                     identities, load, prepare_role, private_file, replay_mode, require,
                     save, services, status, store_args)
sys.path.insert(0, str(HERE.parent / 'v5' / 'runtime'))
import check_contact


def committee(record, epoch, rotation):
    require((rotation is None and epoch == 0) or
            (rotation is not None and rotation['epoch'] == epoch > 0),
            'Expected the specified handoff epoch')
    return active_signers(record, rotation)


def authority(row, height, epoch):
    """Pin the active validator and key-pool cursor on every measured read."""
    fields = ('configuration', 'pool_epoch', 'epoch', 'first_sequence', 'remaining_keys')
    require(all(k in row for k in fields), 'Missing epoch status')
    result = {key: row[key] for key in fields}
    require(soak.identifier(result['configuration'])
            and all(soak.uint(result[k]) for k in fields[1:])
            and row['epoch'] == row['pool_epoch'] == epoch
            and epoch < row['first_sequence'] <= height + 1
            and row['remaining_keys'] == 65536 - (height + 1 - row['first_sequence']),
            'Inconsistent epoch cursor')
    return result


def independent_replay(lab, initial, roles, height, tip, current, folder):
    """Verify each recovered public certificate outside its node, with the same pinned IDs."""
    verifier = lab.rld.parent / 'verify_ledger'
    public = []
    for role in roles:
        cert = folder / (role + '.cbor')
        lab.cli('node', 'certificate', *store_args(role), '--at', str(height), '--output', cert)
        raw = subprocess.check_output(
            [verifier, '--currency', lab.work / 'currency.json', '--currency-id', initial['currency'],
             '--genesis', initial['genesis'], '--checkpoint', tip, '--certificate', cert],
            cwd=folder, env=lab.env, stdin=subprocess.DEVNULL, timeout=300)
        observed = json.loads(raw)
        require(observed['format'] == 'RLD-V5-LOCAL-LEDGER-REPLAY-1'
                and observed['source_digest'] == lab.pin['source_digest']
                and observed['checkpoint'] == tip and observed['height'] == height
                and observed['succinct'] is False and soak.identifier(observed['state_root'])
                and all(observed[k] == initial[k] for k in ('network', 'domain', 'currency', 'genesis'))
                and all(observed[k] == current[k] for k in ('configuration', 'epoch', 'remaining_keys')),
                'Replayed ledger differs from the retained checkpoint')
        public.append(observed)
    require(all(row == public[0] for row in public), 'Inconsistent public replay results')
    return dict(verified_certificates=len(public),
                **{k: public[0][k] for k in ('state_root', 'issued_atomic', 'retired_atomic',
                                             'outputs', 'mint_records')})


def inspect(lab, initial, roles, height):
    """Reopen all private stores independently, including signatures and receipt replay."""
    rows = {}
    for role in roles:
        row = json.loads(lab.cli('node', 'inspect', *store_args(role)))
        check_head(initial, row, 'head')
        require(row['height'] == height and row['queued'] == 0 and row['proofs'] == height
                and not row['failed_requests'], 'Expected an idle and fully replayed store')
        rows[role] = row
    require(len({row['head'] for row in rows.values()}) == 1, 'Different on-disk tips')
    return rows


def validate(row, height, tip):
    require(row['height'] == height and row['checkpoint'] == tip and row['queued'] == 0
            and row['latest_execution_receipt'] == (height or None)
            and not row['last_error'] and not row['state_index_error'], 'Inconsistent status')


def read(info, role, height, tip):
    start = time.monotonic_ns()
    try:
        data = get(info[role], STATUS)
    except StatusBusy:
        return role, None, False
    sample = soak.status(data, info, info['domain'])
    require(authority(soak.object_from(data), height, info['epoch']) == info['authority'],
            'Changed active committee')
    validate(sample, height, tip)
    require(all(sample[key] is not None for key in soak.STORES)
            and sample['native_history']['records'] == height, 'Incomplete status history')
    return role, (time.monotonic_ns() - start) / 1e6, sample['last_contact_error']


def pressure(info, roles, height, tip, workers, rounds):
    """No retries in the timed interval. Count explicit backpressure separately."""
    roles = list(roles)
    counts, contact_errors, latencies = Counter(), set(), []
    start = time.monotonic()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for role, duration, contact_error in pool.map(
                lambda name: read(info, name, height, tip), roles * rounds):
            if duration is not None:
                counts[role] += 1
                latencies.append(duration)
                if contact_error:
                    contact_errors.add(role)
    elapsed = time.monotonic() - start
    attempted = len(roles) * rounds
    require(set(counts) == set(roles), 'At least one node served no valid responses')
    return dict(workers=workers, attempted=attempted, verified=len(latencies),
                pre_admission_busy=attempted - len(latencies), verified_by_node=dict(counts),
                nodes_reporting_contact_error=sorted(contact_errors), elapsed_s=round(elapsed, 3),
                verified_reads_per_second=round(len(latencies) / elapsed, 2),
                verified_latency_ms={k: round(v, 3) for k, v in soak.percentiles(latencies).items()})


def launch(children, lab, folder, roles, password, role):
    child = subprocess.Popen(command(lab, role, roles[role], folder / (role + '.json')),
                             cwd=lab.work, env=dict(lab.env, TMPDIR=str(folder)),
                             stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, start_new_session=True)
    children[role] = child
    with child.stdin:
        child.stdin.write(password)


def interrupt(children, roles):
    alive(children)
    for role in roles:
        children[role].kill()
    for role in roles:
        require(children[role].wait(timeout=15) == -signal.SIGKILL,
                'Node failed to stop as requested')
        del children[role]


def ready(children, info, height, tip):
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        alive(children)
        try:
            obs = status(info, deadline=deadline)
            if obs['synchronized']:
                for row in obs['nodes'].values():
                    validate(row, height, tip)
                return obs
        except TRANSIENT_READ:
            pass
        time.sleep(0.2)
    raise TimeoutError('No synchronized five-node response within 180 seconds')


def trial(lab, base_port, height, epoch, workers, rounds):
    work = lab.work
    check_ports(base_port, None, 4)
    initial = identities(work)
    record = lab.resume()
    replay_mode(lab, record, initial)
    require(record['validators'] == 4 and
            all(record[k] == initial[k] for k in ('currency', 'domain', 'network', 'validators')),
            'Expected four local validators in the same admitted domain')
    manifest = work / 'rotation.json'
    rotated = load(manifest) if os.path.lexists(manifest) else None
    roles = committee(record, epoch, rotated)
    if height:
        require((lab.rld.parent / 'verify_ledger').is_file(), 'Install verify_ledger next to rld')
        for role in roles:
            check_folder(work / role / 'store')
    password = private_file(work / 'password').read_bytes()
    active = work / 'endpoints.json'
    require(not os.path.lexists(active), 'Stop the local lab first')
    with tempfile.TemporaryDirectory(prefix='session-', dir=work) as scratch:
        folder = Path(scratch)
        lab.assemble(record, work / 'receipt.cbor', folder / 'checked.json')
        require(load(folder / 'checked.json') == load(work / 'genesis.json'), 'Changed genesis')

        def transports():
            ids = {name: prepare_role(lab, initial, name, signer, password)
                   for name, signer in roles.items()}
            signing_keys = set(record['validator_keys']) | {pair[0] for pair in roles.values() if pair}
            require(len(set(ids.values())) == 5 and set(ids.values()).isdisjoint(signing_keys),
                    'Duplicate identities')
            return ids

        keys = transports()
        before = inspect(lab, initial, roles, height)
        tip = before['validator']['head']
        current = authority(before['validator'], height, epoch)
        require(all(authority(row, height, epoch) == current for row in before.values()),
                'Different validator configurations')
        if rotated:
            require(rotated['checkpoint'] == tip and rotated['height'] == height
                    and all(rotated[k] == current[k] for k in ('configuration', 'remaining_keys')),
                    'The supplied handoff manifest does not describe the tip')
        peers = {k: endpoint(folder, k, base_port + i, lab.env) for i, k in enumerate(roles)}
        info = dict(network='research', full_replay=True, backend=initial['backend'],
                    currency=record['currency'], domain=record['domain'], genesis=initial['genesis'],
                    source_digest=record['source_digest'], session=folder.name,
                    replicas=list(roles)[2:], epoch=epoch, authority=current, **peers)
        endpoints(work, {k: record[k] for k in ('currency', 'domain', 'source_digest')}, info)
        for role in roles:
            save(folder / (role + '.json'), config(folder, role, peers, keys, record['domain']))

        def authenticate():
            checks = check_contact.verify(work)
            require(checks == {'signed_hellos_verified': 5, 'peer_bindings_checked': 12},
                    'Incomplete signed contact check')
            return checks

        def load_test():
            return pressure(info, children, height, tip, workers, rounds)

        save(active, info)
        try:
            with services() as children:
                def start(names):
                    at = time.monotonic()
                    for name in names:
                        launch(children, lab, folder, roles, password, name)
                    ready(children, info, height, tip)
                    return dict(resync_s=round(time.monotonic() - at, 3), **authenticate())

                boot = start(roles)
                phases = {'baseline': load_test()}
                resume = {}
                for role in ('replica-4', 'observer'):
                    interrupt(children, [role])
                    phases[role + '_offline'] = load_test()
                    resume[role] = start([role])
                interrupt(children, roles)
                resume['all_nodes'] = start(roles)
                phases['restored'] = load_test()
                ready(children, info, height, tip)
        finally:
            active.unlink(missing_ok=True)
        require(keys == transports(), 'Transport identity changed on restart')
        require(before == inspect(lab, initial, roles, height), 'Persisted ledger did not recover')
        replay = (independent_replay(lab, initial, roles, height, tip, current, folder)
                  if height else None)
    return dict(format='RLD-V5-LOOPBACK-RECOVERY-1', network='research', backend=initial['backend'],
                source_digest=record['source_digest'], currency=record['currency'],
                domain=record['domain'], checkpoint=tip, height=height,
                authority=current, public_replay=replay, validators=4, observers=1, hosts=1,
                endpoint='GET /v1/status',
                submitted_operations=0, qualification=False, startup=boot, phases=phases,
                process_interruptions='SIGKILL', restart=resume, reopened_stores=5,
                unchanged_transport_identities=5)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--bin-dir', type=Path, required=True)
    ap.add_argument('--work', type=Path, required=True)
    ap.add_argument('--height', type=int, required=True)
    ap.add_argument('--epoch', type=int, default=0)
    ap.add_argument('--base-port', type=int, default=29443)
    ap.add_argument('--workers', type=int, default=16)
    ap.add_argument('--rounds', type=int, default=100, help='Requests per online node per phase')
    args = ap.parse_args()
    require(sys.platform == 'linux' and 1 <= args.workers <= 32 and 1 <= args.rounds <= 1000
            and 0 <= args.epoch <= args.height, 'Expected Linux and bounded trial parameters')
    work = check_folder(args.work).resolve(strict=True)
    require(not any((p / '.git').exists() for p in (work, *work.parents)),
            'Require an isolated workspace outside Git')
    fd = os.open(work, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return trial(Lab(args.bin_dir.resolve(strict=True), work), args.base_port, args.height,
                     args.epoch, args.workers, args.rounds)
    finally:
        os.close(fd)


if __name__ == '__main__':
    os.umask(0o077)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    print(json.dumps(main(), indent=2, sort_keys=True))

"""Run a single isolated research Mint, A -> B -> C and two-node replay.

Requires genesis.py init and a running four-validator network.py. New work
needs an explicit time limit. Repeat the command to resume waiting for receipts.
A queue acknowledgement is never a balance or a successful result.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import selectors
import signal
import ssl
import subprocess
import sys
import tempfile
import time

if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import network
from genesis import (ATOMS, ROOT, Failure, Lab, digest, identifier, key_args, load,
                     private_file, require, save)

VALUES = (ATOMS, 6 * ATOMS // 10, 4 * ATOMS // 10)
KINDS = ('service', 'work_author', 'archive')
ROLES = ('validator', 'observer')
CAPTURE = ROOT / 'tools/settlement/capture.py'
MAX_THREADS = 64  # Same upper bound as checked_mining_config in rld.
MAX_MINE_SECONDS = 86400
# The pinned TLS client has a 10-second request timeout. Once the CLI
# announces a submission it cannot resume searching (--stop-after-submit).
SUBMISSION_GRACE_SECONDS = 15


class Pending(Exception):
    """No certified result within the operator's budget."""


def output_id(currency, operation, index=0):
    # codec::tagged("RLD-OUTPUT-ID", currency, &(operation, index: u32)).
    require(type(index) is int and 0 <= index <= 3, 'Unexpected output index')
    body = (b'\x85\x6dRLD-OUTPUT-ID\x72RLD-PAYMENT-CTRL-2\x58\x20'
            + bytes.fromhex(identifier(currency)) + b'\x58\x20'
            + bytes.fromhex(identifier(operation)) + bytes([index]))
    return hashlib.sha256(body).hexdigest()


def owner(public):
    return dict(threshold=1, keys=[public])


def allocation(public, cover, amount):
    return dict(owner=owner(public), components=[dict(cover=cover, amount=str(amount))])


def prices(policy):
    fees = [policy['minimum_' + name] for name in KINDS]
    require(all(isinstance(n, str) and re.fullmatch('[1-9][0-9]{0,23}', n) for n in fees)
            and all(a > b + sum(map(int, fees)) for a, b in zip(VALUES, VALUES[1:])),
            'Fee policy leaves insufficient funds for the planned transfers and change')
    return fees


def request_for(plan, height, cover):
    require(height in (1, 2), 'Expected a paid input')
    return dict(kind='local_payment', inputs=[plan['outputs'][height - 1]], cover=cover,
                recipient=owner(plan['parties'][height]), amount=str(VALUES[height]),
                change=owner(plan['parties'][height - 1]),
                fees=dict(zip(KINDS, plan['fees']), mint_event=plan['operations'][0],
                          archive_horizon=1))


def change(plan, height):
    return VALUES[height - 1] - VALUES[height] - sum(map(int, plan['fees']))


def check_draft(op, plan, height, cover, policy):
    identifier(op['nonce'])
    require(op['currency'] == plan['currency'] and op['home'] == plan['domain']
            and op['authorizations'] == op['covers'] == []
            and set(op['command']) == {'LocalTransfer'}, 'Unexpected payment wrapper')
    transfer = op['command']['LocalTransfer']
    parties = plan['parties']
    require(transfer['inputs'] == [plan['outputs'][height - 1]] and transfer['lifts'] == []
            and transfer['outputs'] == [
                allocation(parties[height], cover, VALUES[height]),
                allocation(parties[height - 1], cover, change(plan, height))],
            'Changed payment amount, input, owner, cover or change')
    fees = transfer['fees']
    recipients = (policy['service_owner'], owner(parties[0]), policy['archive_owner'])
    require(len(fees) == len(KINDS), 'Unexpected fee count')
    for index, fee in enumerate(fees):
        payout = dict(owner=recipients[index],
                      components=[dict(cover=cover, amount=plan['fees'][index])])
        require(fee['kind'] == index and fee['payout'] == payout
                and (fee['reserve'] is None) == (index != 2)
                and (fee['mint'] is None) == (index != 1), 'Changed fee or recipient')
    mint = fees[1]['mint']['record']
    reserve = fees[2]['reserve']
    require(mint['event'] == plan['operations'][0] and mint['owner'] == recipients[1]
            and reserve['horizon'] == 1 and reserve['owner'] == recipients[2]
            and reserve['balance'] == fees[2]['payout']['components']
            and reserve['beneficiary'] == plan['domain']
            and reserve['custodians'] == policy['archive_custodians'],
            'Unexpected work-author event or archive reserve')


def check_balance(row, plan, height, party, cover, *, checkpoint, initial_anchor):
    """Compare every unspent output, including earlier change and author fees."""
    public = plan['parties'][party]
    expected = []

    def credit(step, index, amount):
        expected.append(dict(id=output_id(plan['currency'], plan['operations'][step], index),
                             home=plan['domain'], **allocation(public, cover, amount)))

    if party == height - 1:
        credit(party, 0, VALUES[party])
    if party < height - 1:
        credit(party + 1, 1, change(plan, party + 1))
    if party == 0:
        for step in range(1, height):
            credit(step, 3, int(plan['fees'][1]))
    total = str(sum(int(out['components'][0]['amount']) for out in expected))
    require(row['currency'] == plan['currency'] and row['domain'] == plan['domain']
            and type(row['height']) is int and row['height'] == height
            and row.get('checkpoint') == checkpoint and row.get('initial_anchor') == initial_anchor
            and row['spendable_atomic'] == total and row['prepared_escrow_excluded'] is True
            and row['quarantined_atomic'] == row['threshold_shared_atomic'] == '0'
            and sorted(row['outputs'], key=lambda o: o['id']) == sorted(expected, key=lambda o: o['id']),
            f'Unexpected certified balance or outputs for {"ABC"[party]} at height {height}')
    return total


def endpoints(work, bindings, record):
    require(record['network'] == 'research' and all(record[k] == v for k, v in bindings.items()),
            'Active network differs from the admitted domain')
    api, ports, pins, used = {}, {}, set(), set()
    require(record['replicas'] == ['replica-2', 'replica-3', 'replica-4']
            and re.fullmatch('session-[a-z0-9_-]+', record['session']), 'Need four local validators')
    folder = network.check_folder(work / record['session'])
    for role in (*ROLES, *record['replicas']):
        entry = record[role]
        node = entry['node']
        match = re.fullmatch(r'https://127\.0\.0\.1:([1-9][0-9]{0,4})', node)
        require(match, 'Only explicit IPv4 loopback HTTPS endpoints are accepted')
        if role in ROLES:
            ports[role] = entry['read_port']
        for port in [int(match[1])] + ([ports[role]] if role in ROLES else []):
            require(type(port) is int and 1024 <= port <= 65535 and port not in used, 'Invalid port')
            used.add(port)
        cert = Path(entry['tls_certificate'])
        require(cert == folder / (role + '.pem'),
                'Certificate outside the private workspace')
        der = ssl.PEM_cert_to_DER_cert(private_file(cert).read_text('ascii'))
        pin = identifier(entry['tls_pin'])
        require(pin not in pins and hashlib.sha256(der).hexdigest() == pin, 'TLS pin mismatch')
        pins.add(pin)
        api[role] = ['--node', node, '--tls-pin', pin, '--tls-certificate', str(cert)]
    return api, ports


def admission(lab):
    record = lab.resume(proving=True)
    init = load(lab.work / 'initialized.json')
    require(init['status'] == 'INITIALIZED' and init['height'] == 0 and init['issued_RLD'] == '0'
            and record['network'] == init['network'] == 'research'
            and init['validators'] == record['validators'] == 4
            and all(init[k] == record[k] for k in ('currency', 'domain')),
            'Need an initialized four-validator research domain')
    network.replay_mode(lab, record, init)
    bindings = {key: identifier(init[key]) for key in ('currency', 'domain', 'genesis')}
    # Independently re-check the admission receipt and height-zero head. Never
    # touch either live store, even if both have already advanced.
    with tempfile.TemporaryDirectory(dir=lab.work) as scratch:
        temp = Path(scratch)
        genesis = temp / 'genesis.json'
        lab.assemble(record, lab.work / 'receipt.cbor', genesis)
        require(digest(genesis) == digest(lab.work / 'genesis.json'), 'Different genesis material')
        paths = ['--store', str(temp / 'store'), '--latest-head', str(temp / 'head.cbor')]
        lab.cli('node', 'init', *paths, '--currency', 'currency.json', '--genesis', str(genesis))
        zero = json.loads(lab.cli('node', 'inspect', *paths))
        require(zero['height'] == zero['queued'] == 0 and zero['head'] == init['genesis']
                and all(zero[k] == init[k] for k in ('currency', 'domain')), 'Genesis mismatch')
    return bindings


def run_tool(lab, *command, timeout=600):
    # The Rust verifier builds a fresh store using std::env::temp_dir().
    # Keep its cold replay on the private lab volume even on timeout.
    with tempfile.TemporaryDirectory(prefix='settlement-', dir=lab.work) as scratch:
        proc = subprocess.run(command, cwd=lab.work, env=dict(lab.env, TMPDIR=scratch),
                              stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout)
    require(proc.returncode == 0, f'{Path(command[0]).name} failed, no settlement result')
    return proc.stdout.decode()


def check_commands(lab, verifier):
    help_text = lab.cli('wallet', 'remote-draft', '--help')
    miner = lab.cli('mine', '--help')
    require(all(flag in help_text for flag in ('--checkpoint', '--height', '--domain', '--request',
                                                '--currency', '--output', '--tls-pin', '--tls-certificate'))
            and all(flag in miner for flag in ('--threads', '--stop-on-stdin-eof',
                                                 '--stop-after-submit')),
            'Need the checkpoint-bound research wallet and single-submission miner')
    help_text = run_tool(lab, verifier, '--help', timeout=30)
    require(CAPTURE.is_file() and '--plan' in help_text and '--capture' in help_text,
            'Need capture.py and the settlement verifier')


def mint_line(line):
    match = re.fullmatch(rb'Node acknowledged mint queueing: ([0-9a-f]{64}); reward requires certified inclusion', line)
    if not match:
        match = re.fullmatch(rb'Queue acknowledgement not confirmed for ([0-9a-f]{64}): .*; check the certified outcome', line)
    if match:
        return identifier(match[1].decode())
    require(b'queueing:' not in line and b'Queue acknowledgement' not in line,
            'Unrecognized miner response, check the original operation before resuming')


def monitor(child, password, seconds, remember):
    """Limit CPU search, then allow one announced submission to finish."""
    attempted = None
    replied = False
    started = time.monotonic()
    deadline = started + seconds
    report_at = started + 60

    def observe(line):
        nonlocal attempted, replied, deadline, report_at
        rate = re.fullmatch(rb'Work rate: ([0-9]+\.[0-9]{2}) attempts/s', line)
        if rate and time.monotonic() >= report_at:
            now = time.monotonic()
            print(json.dumps(dict(status='SEARCHING', elapsed_seconds=int(now - started),
                                  last_round_attempts_per_second=rate[1].decode('ascii'))),
                  file=sys.stderr, flush=True)
            report_at = now + 60
        start = re.fullmatch(rb'Submitting Mint: ([0-9a-f]{64}); outcome pending', line)
        if start:
            require(attempted is None, 'More than one Mint attempt')
            attempted = identifier(start[1].decode())
            # Closing stdin terminates the worker, even in the middle of
            # its POST. Allow a bounded response window only for this ID.
            deadline = time.monotonic() + SUBMISSION_GRACE_SECONDS
            remember(attempted)
            return
        require(b'Submitting Mint:' not in line, 'Invalid pending Mint ID')
        operation = mint_line(line)
        if operation:
            require(not replied, 'More than one Mint reply')
            require(attempted == operation, 'Mint result differs from the announced submission')
            replied = True

    child.stdin.write(password + b'\n')
    child.stdin.flush()
    partial = b''
    with selectors.DefaultSelector() as poll:
        poll.register(child.stdout, selectors.EVENT_READ)
        while not replied:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not poll.select(remaining):
                break
            data = os.read(child.stdout.fileno(), 8192)
            require(data, 'Miner ended unexpectedly')
            partial += data
            require(len(partial) < 65536, 'Excessive miner output')
            while b'\n' in partial:
                line, partial = partial.split(b'\n', 1)
                observe(line)
    # Close stdin and drain the pipe. Retain any last ID even without an
    # acknowledgement, and reject extra attempts buffered after the reply.
    remaining, _ = child.communicate(timeout=5)
    require(child.returncode == 0, 'Miner stop failed')
    for line in (partial + remaining).splitlines():
        observe(line)
    return attempted


def mine(lab, api, domain, password, seconds, remember, *, threads=1):
    require(type(threads) is int and 1 <= threads <= MAX_THREADS, 'Invalid worker count')
    require(type(seconds) is int and 1 <= seconds <= MAX_MINE_SECONDS, 'Invalid mining duration')
    cmd = [lab.rld, 'mine', *api, '--currency', 'currency.json', '--expected-domain', domain,
           '--threads', str(threads), '--refresh-seconds', '1', *key_args('payments/A'),
           '--stop-on-stdin-eof', '--stop-after-submit']
    with subprocess.Popen(cmd, cwd=lab.work, env=lab.env, stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as child:
        try:
            return monitor(child, password, seconds, remember)
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=5)


def ready(snapshot, checkpoints, genesis, target):
    previous = [genesis, *checkpoints]
    rows = snapshot['nodes']
    for node in rows.values():
        height = node['height']
        require(len(checkpoints) <= height <= target, 'Unexpected height outside the recorded run')
        if height < len(previous):
            require(node['checkpoint'] == previous[height], 'Previously observed checkpoint changed')
        require(type(node['queued']) is int and node['queued'] in (0, 1), 'Unexpected queue size')
    if not snapshot['synchronized'] or rows['validator']['height'] < target:
        return None
    require(all(row['queued'] == 0 for row in rows.values()), 'Unexpected pending operations')
    if target:
        if any(rows[r]['latest_execution_receipt'] != target for r in ROLES):
            return None
        require(rows['validator']['journal_head'] != rows['observer']['journal_head'],
                'Identical journals')
    return rows['validator']['checkpoint']


def verify_result(result, plan, checkpoints):
    expected = dict(scope='isolated_research_replay_only', currency=plan['currency'],
                    genesis=plan['genesis'], checkpoints=checkpoints, operations=plan['operations'],
                    outputs=plan['outputs'], issued_atomic=str(VALUES[0]),
                    payments_atomic=plan['payments'], fees_per_payment_atomic=plan['fees'],
                    operator_independence_verified=False, mainnet_qualified=False)
    require(len(checkpoints) == 3 and result == expected
            and result['operator_independence_verified'] is False
            and result['mainnet_qualified'] is False, 'Unexpected replay report')


class Trial:
    def __init__(self, lab, lock):
        self.lab, self.lock = lab, lock
        self.folder = lab.work / 'payments'
        self.path = self.folder / 'progress.json'
        self.verifier = lab.rld.parent / 'settlement'
        # resume selects and checks the inventory before spawning wallet,
        # miner, capture and settlement commands from this same Lab.
        bindings = admission(lab)
        check_commands(lab, self.verifier)
        self.info = load(lab.work / 'endpoints.json')
        require(self.info.get('full_replay', False) is lab.full_replay,
                'Network execution profile differs from admitted profile')
        require(self.info['source_digest'] == lab.pin['source_digest'], 'Unexpected source digest')
        self.api, self.ports = endpoints(lab.work, bindings, self.info)
        cfg = load(lab.work / 'config.json')
        self.policy = cfg['fee_policy']
        self.initial_anchor = identifier(cfg['initial_anchor'])
        # Exercise the same signed genesis and work-page binding as the desktop miner.
        self.miner_api = [*self.api['observer'], '--genesis', 'genesis.json',
                          '--expected-genesis', bindings['genesis'],
                          '--expected-initial-anchor', self.initial_anchor]
        fees = prices(self.policy)
        self.password = private_file(lab.work / 'password').read_bytes()
        require(re.fullmatch(rb'[A-Za-z0-9_-]{64}', self.password), 'Invalid research password')
        new = not os.path.lexists(self.path)
        parties = []
        for letter in 'ABC':
            name = 'payments/' + letter
            wallet, head = (lab.work / (name + suffix) for suffix in ('.wallet', '.head'))
            if new and not any(map(os.path.lexists, (wallet, head))):
                lab.cli('key', 'create', *key_args(name), password=self.password)
            private_file(wallet)
            private_file(head)
            parties.append(identifier(lab.cli('key', 'public', *key_args(name), password=self.password)))
        require(len(set(parties)) == 3, 'Need distinct ephemeral wallets')
        base = dict(bindings, parties=parties, payments=list(map(str, VALUES[1:])), fees=fees)
        if new:
            self.state = dict(plan=dict(base, operations=[], outputs=[]), checkpoints=[],
                              cover=None, mining=False, pending_sha256=None)
            self.persist()
        else:
            self.state = load(self.path)
        self.plan = self.state['plan']
        self.ops = self.plan['operations']
        self.checkpoints = self.state['checkpoints']
        require(all(self.plan[k] == v for k, v in base.items())
                and self.plan['outputs'] == [output_id(bindings['currency'], op) for op in self.ops]
                and len(self.checkpoints) <= len(self.ops) <= min(3, len(self.checkpoints) + 1)
                and len(set(self.ops)) == len(self.ops)
                and (not self.checkpoints or identifier(self.state['cover'])),
                'Progress differs from the admitted domain, wallets or payment plan')

    def persist(self):
        with tempfile.TemporaryDirectory(dir=self.folder) as scratch:
            temp = Path(scratch) / 'progress'
            save(temp, self.state)
            temp.replace(self.path)
            os.fsync(self.lock)

    def remember(self, operation, signed_hash=None):
        self.ops.append(identifier(operation))
        self.plan['outputs'].append(output_id(self.plan['currency'], operation))
        self.state.update(mining=False, pending_sha256=signed_hash)
        self.persist()
        print(json.dumps(dict(status='AWAITING_RECEIPT', operation=operation)), file=sys.stderr,
              flush=True)

    def wait(self, height, timeout):
        deadline = time.monotonic() + timeout
        reason = 'synchronized nodes and execution receipt'
        while time.monotonic() < deadline:
            try:
                snapshot = network.status(self.info, deadline=deadline)
            except network.TRANSIENT_READ:
                # Only retry read-only status queries. Never replay a signed POST.
                reason = 'local node connection'
            else:
                tip = ready(snapshot, self.checkpoints, self.plan['genesis'], height)
                if tip:
                    return tip
                reason = 'synchronized nodes and execution receipt'
            remaining = deadline - time.monotonic()
            if remaining > 0:
                time.sleep(min(2, remaining))
        raise Pending(f'Waiting for {reason} at height {height}')

    def balances(self, height, checkpoint):
        def verify_role(role):
            cover = self.state['cover']
            amounts = {}
            for i, public in enumerate(self.plan['parties']):
                row = json.loads(self.lab.cli('wallet', 'remote-balance', *self.api[role],
                                             '--currency', 'currency.json', '--public-key', public))
                if cover is None:
                    require(height == 1 and len(row['outputs']) == 1, 'Missing Mint credit')
                    cover = identifier(row['outputs'][0]['components'][0]['cover'])
                amounts['ABC'[i]] = check_balance(row, self.plan, height, i, cover,
                                                  checkpoint=checkpoint,
                                                  initial_anchor=self.initial_anchor)
            return cover, amounts

        # Each replay client must load its own inventory. Overlap the two
        # independent reads while keeping one client at a time per service.
        if self.lab.full_replay:
            with ThreadPoolExecutor(max_workers=len(ROLES)) as pool:
                primary, observer = pool.map(verify_role, ROLES)
        else:
            primary, observer = map(verify_role, ROLES)
        require(primary == observer, 'Certified balances or covers differ between nodes')
        self.state['cover'], amounts = primary
        return amounts

    def draft(self, height, checkpoint):
        cover = self.state['cover']
        with tempfile.TemporaryDirectory(dir=self.folder) as scratch:
            request, draft, signed = (Path(scratch) / x for x in ('request', 'draft', 'signed'))
            save(request, request_for(self.plan, height, cover))
            operation = identifier(self.lab.cli(
                'wallet', 'remote-draft', *self.api['observer'], '--currency', 'currency.json',
                '--domain', self.plan['domain'], '--height', str(height), '--checkpoint', checkpoint,
                '--request', str(request), '--output', str(draft)))
            check_draft(load(draft), self.plan, height, cover, self.policy)
            signer = 'payments/' + 'AB'[height - 1]
            require(self.lab.cli('wallet', 'sign', *key_args(signer), '--operation', str(draft),
                                 '--output', str(signed), password=self.password) == operation,
                    'Signed operation ID differs from its draft')
            target = self.folder / (operation + '.json')
            os.link(private_file(signed), target)
            signed.unlink()
            self.remember(operation, digest(target))

    def submit(self, operation):
        path = self.folder / (identifier(operation) + '.json')
        require(operation == self.ops[-1] and len(self.ops) == len(self.checkpoints) + 1
                and digest(path) == self.state['pending_sha256'], 'Different pending payment')
        reply = json.loads(self.lab.cli('node', 'submit', *self.api['validator'],
                                        '--currency', 'currency.json', '--operation', str(path)))
        require(reply['operation'] == operation and reply['queued'] is True
                and reply['settled'] is False, 'Submission uncertain, await certified outcome')

    def replay(self):
        plan = self.folder / 'plan.json'
        if not os.path.lexists(plan):
            save(plan, self.plan)
        require(load(plan) == self.plan, 'Independent plan changed')
        capture = self.folder / ('capture-' + os.urandom(8).hex())
        run_tool(self.lab, sys.executable, '-I', '-B', CAPTURE, '--plan', plan,
                 '--validator-port', str(self.ports['validator']),
                 '--observer-port', str(self.ports['observer']), '--output', capture)
        result = json.loads(run_tool(self.lab, self.verifier, '--plan', plan, '--capture', capture))
        verify_result(result, self.plan, self.checkpoints)
        save(capture / 'verified.json', result)
        return dict(status='VERIFIED_RESEARCH_REPLAY', full_replay=self.lab.full_replay,
                    capture=str(capture), **result)

    def run(self, args):
        if args.recover_mint:
            require(not self.ops and self.state['mining'], 'No interrupted Mint to recover')
            self.remember(identifier(args.recover_mint))
        if args.resubmit_payment:
            require(len(self.checkpoints) in (1, 2) and len(self.ops) == len(self.checkpoints) + 1
                    and args.resubmit_payment == self.ops[-1], 'No such pending transfer')
            height = len(self.checkpoints)
            tip = self.wait(height, args.wait_seconds)
            self.balances(height, tip)
            require(tip == self.wait(height, args.wait_seconds), 'Tip moved before resubmission')
            self.submit(args.resubmit_payment)
        if not self.ops:
            require(not self.state['mining'], 'Interrupted miner, check the original Mint ID')
            self.wait(0, args.wait_seconds)
            if not args.mine_seconds:
                raise Pending('Explicit --mine-seconds needed for new CPU work')
            self.state['mining'] = True
            self.persist()
            if not mine(self.lab, self.miner_api, self.plan['domain'], self.password,
                        args.mine_seconds, self.remember, threads=args.threads):
                self.wait(0, args.wait_seconds)
                self.state['mining'] = False
                self.persist()
                raise Pending('Time budget ended without a Mint acknowledgement')
        while True:
            height = len(self.ops)
            tip = self.wait(height, args.wait_seconds)
            amounts = self.balances(height, tip)
            require(tip == self.wait(height, args.wait_seconds), 'Tip moved while checking balances')
            if len(self.checkpoints) < height:
                self.checkpoints.append(tip)
                self.state['pending_sha256'] = None
                self.persist()
            if height == 3:
                return dict(balances_atomic=amounts, **self.replay())
            self.draft(height, tip)
            self.submit(self.ops[-1])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--bin-dir', type=Path, required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--mine-seconds', type=int,
                      help=f'Opt in to a new bounded CPU search (1..{MAX_MINE_SECONDS})')
    parser.add_argument('--threads', type=int, default=1,
                        help=f'Workers per search (1..{MAX_THREADS}, default 1, at least 64 MiB each)')
    mode.add_argument('--recover-mint', help='Track a Mint ID from an interrupted worker')
    mode.add_argument('--resubmit-payment', help='Explicitly resend the same signed pending ID')
    parser.add_argument('--wait-seconds', type=int, default=600, help='Per receipt wait budget')
    args = parser.parse_args(argv)
    require(sys.platform.startswith('linux') and not os.environ.get('CI')
            and not os.environ.get('GITHUB_ACTIONS'), 'Manual Linux research run only')
    require(1 <= args.threads <= MAX_THREADS, 'Invalid worker count')
    require((args.mine_seconds is None or 1 <= args.mine_seconds <= MAX_MINE_SECONDS)
            and 1 <= args.wait_seconds <= 604800, 'Invalid time budget')
    work = network.check_folder(args.work).resolve(strict=True)
    require(work != ROOT and ROOT not in work.parents
            and not any((p / '.git').exists() for p in (work, *work.parents)),
            'Keep the private workspace outside Git')
    folder = work / 'payments'
    folder.mkdir(mode=0o700, exist_ok=True)
    lock = os.open(network.check_folder(folder), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return Trial(Lab(args.bin_dir.resolve(strict=True), work), lock).run(args)
    finally:
        os.close(lock)


if __name__ == '__main__':
    os.umask(0o077)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    try:
        print(json.dumps(main(), sort_keys=True))
    except Pending as exc:
        print(json.dumps(dict(status='PENDING', reason=str(exc))))
        sys.exit(2)
    except KeyboardInterrupt:
        sys.exit(130)
    except (Failure, OSError, ValueError, KeyError, IndexError, TypeError,
            subprocess.SubprocessError, http.client.HTTPException) as exc:
        sys.exit(f'Research payments stopped: {exc}')

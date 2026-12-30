"""Run bounded paired local writes AFTER the signed three-block lab receipt is sealed.

Use a four-validator + one-observer loopback lab starting at height 3.
An explicit checkpoint permits continuation after all outstanding writes settle.
The original wallets authorize their own change. Never retry a signed submission.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import fcntl
import json
import os
from pathlib import Path
import subprocess
import sys
from threading import Barrier, BrokenBarrierError
import time
from zipfile import BadZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'research-vm'))
import network
import payment_evidence as evidence
import payments
from genesis import ATOMS, ROOT, Failure, Lab, digest, identifier, key_args, load, require, save
from payments import KINDS, ROLES, allocation, output_id, owner

PAYMENT = ATOMS // 1000
SENDERS = ('A', 'C')
PEERS = {'validator', 'observer', 'replica-2', 'replica-3', 'replica-4'}


def gate(plan, report, progress, source, rounds):
    require(type(rounds) is int and 14 <= rounds <= 20, 'Choose 14 to 20 paired rounds')
    require(report['scope'] == 'isolated_research_replay_only'
            and report['operator_independence_verified'] is False and report['mainnet_qualified'] is False
            and report['reported_source_digest'] == source and report['issued_atomic'] == str(ATOMS)
            and all(report[k] == plan[k] for k in ('currency', 'genesis', 'operations', 'outputs'))
            and report['payments_atomic'] == plan['payments']
            and report['fees_per_payment_atomic'] == plan['fees'] == ['1', '1', '1']
            and progress['plan'] == plan and progress['mining'] is False
            and progress['pending_sha256'] is None and identifier(progress['cover'])
            and len(report['checkpoints']) == 3 and progress['checkpoints'] == report['checkpoints'],
            'Require the sealed three-checkpoint four-validator trial with no outstanding submissions')


class Accounts:
    """Model every A/B/C UTXO. Only spend the current change of each sender."""
    def __init__(self, plan, cover):
        self.plan = plan
        self.cover = cover
        self.parties = dict(zip('ABC', plan['parties'], strict=True))
        self.entries = {k: {} for k in self.parties}
        self.inputs = {}
        first, second = plan['operations'][1:]
        self.credit('A', first, 1, payments.change(plan, 1))
        self.credit('A', first, 3, int(plan['fees'][1]))
        self.credit('A', second, 3, int(plan['fees'][1]))
        self.credit('B', second, 1, payments.change(plan, 2))
        self.credit('C', second, 0, payments.VALUES[2])
        self.used = set(plan['operations'])

    def credit(self, who, op, index, amount):
        key = output_id(self.plan['currency'], op, index)
        require(key not in self.entries[who] and amount > 0, 'Duplicate or empty output')
        self.entries[who][key] = amount
        if who in SENDERS and index != 3:
            self.inputs[who] = key

    def balances(self):
        return {k: str(sum(v.values())) for k, v in self.entries.items()}

    def remainder(self, who):
        amount = self.entries[who][self.inputs[who]] - PAYMENT - sum(map(int, self.plan['fees']))
        require(amount > 0, 'Insufficient change')
        return amount

    def request(self, who):
        require(who in SENDERS and len(set(self.inputs.values())) == 2, 'Distinct inputs required')
        self.remainder(who)
        return dict(kind='local_payment', inputs=[self.inputs[who]], cover=self.cover,
                    recipient=owner(self.parties['B']), amount=str(PAYMENT),
                    change=owner(self.parties[who]),
                    fees=dict(zip(KINDS, self.plan['fees']), mint_event=self.plan['operations'][0],
                              archive_horizon=1))

    def check_draft(self, who, op, policy):
        identifier(op['nonce'])
        require(op['currency'] == self.plan['currency'] and op['home'] == self.plan['domain']
                and op['authorizations'] == op['covers'] == [] and set(op['command']) == {'LocalTransfer'},
                'Wrong domain or command')
        tx = op['command']['LocalTransfer']
        require(tx['inputs'] == [self.inputs[who]] and tx['lifts'] == []
                and tx['outputs'] == [allocation(self.parties['B'], self.cover, PAYMENT),
                                      allocation(self.parties[who], self.cover, self.remainder(who))],
                'Unexpected source, recipient, amount or change')
        owners = [policy['service_owner'], owner(self.parties['A']), policy['archive_owner']]
        require(len(tx['fees']) == 3, 'Unexpected fee count')
        for i, fee in enumerate(tx['fees']):
            require(fee['kind'] == i and (fee['mint'] is not None) == (i == 1)
                    and (fee['reserve'] is not None) == (i == 2)
                    and fee['payout'] == dict(owner=owners[i], components=[
                        dict(cover=self.cover, amount=self.plan['fees'][i])]), 'Incorrect fee')
        mint = tx['fees'][1]['mint']
        reserve = tx['fees'][2]['reserve']
        require(mint['record']['event'] == self.plan['operations'][0]
                and mint['record']['owner'] == owners[1]
                and mint['certified'] is mint['inclusion'] is None
                and reserve['balance'] == tx['fees'][2]['payout']['components']
                and reserve['owner'] == owners[2] and reserve['horizon'] == 1
                and reserve['custodians'] == policy['archive_custodians']
                and reserve['beneficiary'] == self.plan['domain'], 'Wrong fee evidence')

    def advance(self, ids):
        require(set(ids) == set(SENDERS) and len(set(ids.values())) == 2
                and self.used.isdisjoint(ids.values()), 'Repeated operation')
        self.used.update(ids.values())
        for who, op in ids.items():
            left = self.remainder(who)
            del self.entries[who][self.inputs[who]]
            self.credit(who, op, 1, left)
            self.credit('B', op, 0, PAYMENT)
            self.credit('A', op, 3, int(self.plan['fees'][1]))
        fees = list(map(int, self.plan['fees']))
        require(sum(map(int, self.balances().values())) + (len(self.used) - 1) * (fees[0] + fees[2])
                == ATOMS, 'Unexpected supply after fees')

    def check_wallet(self, who, row, anchor, tip):
        expected = [dict(id=oid, home=self.plan['domain'], **allocation(self.parties[who], self.cover, n))
                    for oid, n in self.entries[who].items()]
        require(row['currency'] == self.plan['currency'] and row['domain'] == self.plan['domain']
                and (row['height'], row['checkpoint']) == tip and row['initial_anchor'] == anchor
                and row['prepared_escrow_excluded'] is True
                and row['quarantined_atomic'] == row['threshold_shared_atomic'] == '0'
                and row['spendable_atomic'] == self.balances()[who]
                and sorted(row['outputs'], key=lambda x: x['id']) == sorted(expected, key=lambda x: x['id']),
                f'Different certified balance, output or tip for {who}')


# The service keeps the most recent diagnostic, including an early vote whose
# proposal is still in transit. Such a packet stays queued for normal retry.
# Never count that as confirmation. Require receipts and all wallet outputs.
EARLY_VOTE = 'proposal body not installed'


def ready(snapshot, previous, advance):
    rows = snapshot['nodes']
    require(snapshot['network'] == 'research' and set(rows) == PEERS, 'Require 4+1 research nodes')
    h, tip = previous
    for role, row in rows.items():
        require(h <= row['height'] <= h + (2 if advance else 0)
                and (row['height'] != h or row['checkpoint'] == tip)
                and 0 <= row['queued'] <= (2 if advance else 0)
                and row['last_error'] in (None, EARLY_VOTE) and not row['state_index_error'],
                f"Unexpected ledger activity at {role}: height={row['height']}, "
                f"queued={row['queued']}, node={row['last_error']}, index={row['state_index_error']}")
    if not snapshot['synchronized'] or any(
            row['queued'] or row['latest_execution_receipt'] != row['height'] for row in rows.values()):
        return None
    heads = {(row['height'], row['checkpoint']) for row in rows.values()}
    require(len(heads) == 1, 'Divergent tips')
    current = heads.pop()
    if advance and current[0] == h:
        return None
    require(rows['validator']['journal_head'] != rows['observer']['journal_head'],
            'Expected distinct proposer and observer journals')
    return current


def wait(info, previous, timeout, *, advance=False, notices=None):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            snapshot = network.status(info, deadline=end)
            if notices is not None:
                for role, row in snapshot['nodes'].items():
                    if row['last_error'] == EARLY_VOTE and role not in notices:
                        notices[role] = row['height']
            current = ready(snapshot, previous, advance)
            if current:
                return current
        except network.TRANSIENT_READ:
            pass
        time.sleep(0.5)
    raise Failure('Timed out waiting for matching execution receipts. Do not resubmit.')


def check_role(lab, api, accounts, anchor, tip):
    for who, public in accounts.parties.items():
        row = json.loads(lab.cli('wallet', 'remote-balance', *api,
                                 '--currency', 'currency.json', '--public-key', public))
        accounts.check_wallet(who, row, anchor, tip)


def check_peers(trial, accounts, tip):
    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(lambda r: check_role(trial.lab, trial.api[r], accounts, trial.initial_anchor, tip),
                      ROLES))


def draft(trial, accounts, tip, folder, who):
    request, draft, signed = (folder / (who + suffix) for suffix in ('.request', '.draft', '.signed'))
    save(request, accounts.request(who))
    height, head = tip
    role = 'validator' if who == 'A' else 'observer'
    operation = identifier(trial.lab.cli(
        'wallet', 'remote-draft', *trial.api[role], '--currency', 'currency.json',
        '--domain', trial.plan['domain'], '--height', str(height), '--checkpoint', head,
        '--request', str(request), '--output', str(draft)))
    unsigned = load(draft)
    accounts.check_draft(who, unsigned, trial.policy)
    require(trial.lab.cli('wallet', 'sign', *key_args('payments/' + who), '--operation', str(draft),
                          '--output', str(signed), password=trial.password) == operation,
            'Signed ID differs from pinned draft')
    actual = load(signed)
    auth = actual['authorizations']
    require(dict(actual, authorizations=[]) == unsigned and len(auth) == 1
            and auth[0]['owner'] == owner(accounts.parties[who])
            and len(auth[0]['signatures']) == 1
            and auth[0]['signatures'][0]['key'] == accounts.parties[who], 'Wrong signing wallet')
    return operation, digest(signed)


def submit_once(trial, folder, ids, hashes):
    """Both signed operations are journaled before either one is submitted."""
    start = Barrier(2, timeout=15)

    def send(who):
        signed = folder / (who + '.signed')
        require(digest(signed) == hashes[who], 'Signed operation changed')
        start.wait()
        reply = json.loads(trial.lab.cli('node', 'submit', *trial.api['validator'],
                                         '--currency', 'currency.json', '--operation', str(signed)))
        require(reply['operation'] == ids[who] and reply['queued'] is True and reply['settled'] is False,
                'Unconfirmed submission. Do not resubmit.')

    save(folder / 'intent.json', dict(operations=ids, signed_sha256=hashes))
    # Persist the no-repeat marker and its parent entries before either POST.
    for directory in (folder, folder.parent, folder.parent.parent):
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(send, SENDERS))


def recover(trial, accounts, tip, destination, pinned, rounds, timeout):
    """Reconcile the last submitted pair by its outputs. Never sign or resubmit here."""
    network.check_folder(destination)
    require(not os.path.lexists(destination / 'report.json'), 'Trial already completed')
    count = len(list(destination.iterdir()))
    require(1 <= count <= rounds and {f.name for f in destination.iterdir()}
            == {str(i) for i in range(1, count + 1)}, 'Incomplete trial folders')
    logs = []
    for index in range(1, count + 1):
        folder = network.check_folder(destination / str(index))
        intent = load(folder / 'intent.json')
        ids = intent['operations']
        for name in SENDERS:
            identifier(ids[name])
            require(digest(folder / (name + '.signed')) == intent['signed_sha256'][name],
                    'Different signed request')
        inputs = accounts.inputs.copy()
        accounts.advance(ids)
        expected = dict(round=index, from_height=tip[0], inputs=inputs, operations=ids,
                        balances_atomic=accounts.balances())
        confirmed = folder / 'confirmed.json'
        if os.path.lexists(confirmed):
            row = load(confirmed)
            require(all(row[k] == v for k, v in expected.items())
                    and tip[0] < row['height'] <= tip[0] + 2, 'Inconsistent prior round')
            tip = row['height'], identifier(row['checkpoint'])
            logs.append(row)
        else:
            require(index == count, 'Earlier pair unresolved')
            tip = wait(trial.info, tip, timeout, advance=True)
            logs.append(dict(**expected, height=tip[0], checkpoint=tip[1], seconds=None,
                             confirmed_after_restart=True))
    require(tip[1] == identifier(pinned), 'Checkpoint does not match the independently observed tip')
    wait(trial.info, tip, timeout)
    check_peers(trial, accounts, tip)
    wait(trial.info, tip, timeout)
    if not os.path.lexists(confirmed):
        save(confirmed, logs[-1])
    return tip, logs


def run(args, work, lock):
    lab = Lab(args.bin_dir.resolve(strict=True), work)
    destination = work / 'write-trial'
    require(os.path.lexists(destination) == bool(args.resume_at_checkpoint)
            and not os.path.lexists(work / 'rotation.json'),
            'Require a new run or an explicit continuation checkpoint with original validators.')
    archive = args.archive.resolve(strict=True)
    require(not archive.is_relative_to(work), 'Keep the sealed archive outside the lab')
    plan = load(work / 'payments/plan.json')
    progress = load(work / 'payments/progress.json')
    report = evidence.verify(evidence.read(archive, evidence.MAX_BYTES),
                             digest(work / 'payments/plan.json'), lab.rld.parent / 'settlement')
    gate(plan, report, progress, lab.pin['source_digest'], args.rounds)
    trial = payments.Trial(lab, lock)
    require(trial.plan == plan and trial.state == progress and trial.plan['fees'] == payments.prices(trial.policy),
            'Signer or policy mismatch')
    accounts = Accounts(plan, progress['cover'])
    tip = (3, report['checkpoints'][2])
    if args.resume_at_checkpoint:
        tip, logs = recover(trial, accounts, tip, destination, args.resume_at_checkpoint,
                            args.rounds, args.wait_seconds)
    else:
        wait(trial.info, tip, args.wait_seconds)
        check_peers(trial, accounts, tip)
        destination.mkdir(mode=0o700)
        logs = []
    resumed = len(logs)
    started = time.monotonic()
    for index in range(resumed + 1, args.rounds + 1):
        folder = destination / str(index)
        folder.mkdir(mode=0o700)
        tick = time.monotonic()
        with ThreadPoolExecutor(max_workers=2) as pool:
            signed = list(pool.map(lambda who: draft(trial, accounts, tip, folder, who), SENDERS))
        ids = dict(zip(SENDERS, (x[0] for x in signed)))
        hashes = dict(zip(SENDERS, (x[1] for x in signed)))
        inputs = accounts.inputs.copy()
        accounts.advance(ids)
        wait(trial.info, tip, args.wait_seconds)
        submit_once(trial, folder, ids, hashes)
        before = tip
        notices = {}
        tip = wait(trial.info, tip, args.wait_seconds, advance=True, notices=notices)
        check_peers(trial, accounts, tip)
        wait(trial.info, tip, args.wait_seconds)
        record = dict(round=index, from_height=before[0], height=tip[0], checkpoint=tip[1],
                      inputs=inputs, operations=ids, balances_atomic=accounts.balances(),
                      seconds=round(time.monotonic() - tick, 3), early_vote_status=notices)
        save(folder / 'confirmed.json', record)
        logs.append(record)
        print(json.dumps(record), file=sys.stderr, flush=True)
    require(tip[0] > 16, 'No segment transition')
    result = dict(network='research', mainnet_qualified=False, operator_independence_verified=False,
                  genesis=plan['genesis'], currency=plan['currency'], archive_sha256=report['archive_sha256'],
                  source_digest=lab.pin['source_digest'], sender_wallets=list(SENDERS), recipient_wallet='B',
                  payments_confirmed=2 * len(logs), payment_atomic=str(PAYMENT), start_height=3,
                  height=tip[0], checkpoint=tip[1], rounds=logs,
                  previous_rounds=resumed, last_session_seconds=round(time.monotonic() - started, 3))
    save(destination / 'report.json', result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--bin-dir', type=Path, required=True)
    parser.add_argument('--archive', type=Path, required=True)
    parser.add_argument('--rounds', type=int, choices=range(14, 21), required=True)
    parser.add_argument('--resume-at-checkpoint', metavar='ID',
                        help='Require prior pairs already confirmed at this tip. Never resend.')
    parser.add_argument('--wait-seconds', type=int, default=180)
    args = parser.parse_args()
    require(sys.platform.startswith('linux') and not os.environ.get('CI')
            and not os.environ.get('GITHUB_ACTIONS') and 1 <= args.wait_seconds <= 600,
            'Manual local Linux research trial only, wait 1 to 600 seconds per checkpoint')
    work = network.check_folder(args.work).resolve(strict=True)
    require(work != ROOT and ROOT not in work.parents
            and not any((p / '.git').exists() for p in (work, *work.parents)),
            'The lab must be outside Git')
    folder = network.check_folder(work / 'payments')
    lock = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return run(args, work, lock)
    finally:
        os.close(lock)


if __name__ == '__main__':
    os.umask(0o077)
    try:
        print(json.dumps(main(), indent=2))
    except (BadZipFile, BrokenBarrierError, Failure, KeyError, OSError, TypeError, ValueError,
            subprocess.SubprocessError) as exc:
        sys.exit(f'Write trial halted. Do not resubmit. {exc}')

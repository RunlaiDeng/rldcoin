"""Commit an authorized research handoff while the fourth validator is stopped.

A fresh, private, four-validator loopback lab is required. All four original
identities sign offline during preparation. Only three approvals are assembled.
The offline replica cannot vote for the block. No mining or payment is requested.
"""
import argparse
import fcntl
import json
import os
from pathlib import Path
import signal
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import recovery_trial as recovery
import network as net
import rotate
from genesis import Lab, ROOT, identifier, load, require, save


STOPPED = 'replica-4'


def authorization(body, signers):
    change = body['command']['Handoff']
    old = [s['key'] for s in change['old_authorizations']]
    new = [s['key'] for s in change['new_acknowledgments']]
    online = {pair[0] for role, pair in signers.items() if pair and role != STOPPED}
    incoming = {v['identity'] for v in change['next']['validators']}
    require(len(old) == len(online) == 3 and set(old) == online and len(incoming) == 4
            and len(set(new)) == len(new) == 3 and set(new) <= incoming,
            'Expected two distinct three-of-four approvals, excluding the stopped validator')
    return dict(old_approvals=len(old), new_approvals=len(new))


class QuorumTrial(rotate.Trial):
    def commit(self, before, op, expected):
        if op is None:
            # Standard clean restart using the newly activated signer vaults.
            return super().commit(before, op, expected)
        require(before['height'] == before['epoch'] == 0 and len(self.signers) == 5,
                'Use a fresh four-validator lab')
        self.outcome = authorization(load(self.work / op), self.signers)
        transports = {r: net.prepare_role(self.lab, self.initial, r, s, self.password)
                      for r, s in self.signers.items()}
        with tempfile.TemporaryDirectory(dir=self.work, prefix='quorum-') as tmp, net.services() as children:
            folder = Path(tmp)
            nodes = {r: net.endpoint(folder, r, self.port + i, self.lab.env)
                     for i, r in enumerate(self.signers)}
            for r in self.signers:
                save(folder / (r + '.json'), net.config(folder, r, nodes, transports, self.initial['domain']))
                recovery.launch(children, self.lab, folder, self.signers, self.password, r)
            start = rotate.wait_tip(nodes, children, self.initial, 0, 0, before['configuration'])
            require(start['checkpoint'] == before['head'] == self.initial['genesis']
                    and start['mining_proposer'] is True, 'Unexpected starting tip')
            recovery.interrupt(children, [STOPPED])
            live = {r: nodes[r] for r in children}
            require(set(live) == {'validator', 'replica-2', 'replica-3', 'observer'},
                    'Unexpected surviving roles')
            proposer = nodes['validator']
            submitted = time.monotonic()
            ack = json.loads(self.lab.cli('node', 'submit', '--currency', 'currency.json',
                                          '--operation', op, '--node', proposer['node'],
                                          '--tls-certificate', proposer['tls_certificate'],
                                          '--tls-pin', proposer['tls_pin']))
            require(ack['queued'] is True and ack['settled'] is False, 'Unconfirmed queue receipt')
            tip = rotate.wait_tip(live, children, self.initial, 1, 1, expected['configuration'])
            committed = time.monotonic()
            # Checking the offline store rules out an already-committed local block.
            stale = recovery.inspect(self.lab, self.initial, [STOPPED], 0)[STOPPED]
            require(stale['head'] == before['head'] and stale['epoch'] == 0,
                    'Expected the interrupted store still at genesis')
            restarting = time.monotonic()
            recovery.launch(children, self.lab, folder, self.signers, self.password, STOPPED)
            restored = rotate.wait_tip(nodes, children, self.initial, 1, 1, expected['configuration'])
            require(restored['checkpoint'] == tip['checkpoint'], 'Checkpoint changed during catch-up')
            self.outcome.update(operation=identifier(ack['operation']), stopped_role=STOPPED,
                                offline_height=stale['height'], online_height=tip['height'],
                                active_validators_at_commit=3, observer_at_commit=True,
                                submit_to_four_matching_tips_s=round(committed - submitted, 3),
                                restart_to_five_matching_tips_s=round(time.monotonic() - restarting, 3))
            return restored

    def execute(self):
        require(len(self.names) == 4 and not (self.work / 'endpoints.json').exists(),
                'Stop the four-validator lab before running')
        self.run(1)
        result = load(self.work / 'rotation.json')
        roles = net.active_signers(self.record, result)
        stores = recovery.inspect(self.lab, self.initial, roles, 1)
        tip = result['checkpoint']
        current = recovery.authority(stores['validator'], 1, 1)
        require(all(row['head'] == tip and recovery.authority(row, 1, 1) == current
                    for row in stores.values()) and result['active'] is True,
                'Successor committee did not activate cleanly')
        with tempfile.TemporaryDirectory(dir=self.work) as tmp:
            check = recovery.independent_replay(self.lab, self.initial, roles, 1, tip, current, Path(tmp))
        require(check['state_root'] == result['state_root'] and check['issued_atomic'] == '0',
                'Observer and recovered stores disagree on final state')
        return dict(format='RLD-V5-OFFLINE-VOTER-1', hosts=1, network='research',
                    source_digest=result['source_digest'], currency=result['currency'],
                    domain=result['domain'], genesis=result['genesis'], checkpoint=tip,
                    authority=current, replay=check, interruption='SIGKILL', successor_active=True,
                    independent_operators=False, qualification=False, **self.outcome)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bin-dir', required=True, type=Path)
    parser.add_argument('--work', required=True, type=Path)
    parser.add_argument('--base-port', default=29543, type=int)
    args = parser.parse_args()
    work = net.check_folder(args.work).resolve(strict=True)
    require(sys.platform == 'linux' and ROOT not in (work, *work.parents)
            and not any((p / '.git').exists() for p in (work, *work.parents)),
            'Expected a private Linux lab outside Git')
    bins = args.bin_dir.resolve(strict=True)
    require((bins / 'verify_ledger').is_file(), 'Install the matching verify_ledger executable')
    fd = os.open(work, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return QuorumTrial(Lab(bins, work), args.base_port).execute()
    finally:
        os.close(fd)


if __name__ == '__main__':
    os.umask(0o077)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    print(json.dumps(main(), indent=2, sort_keys=True))

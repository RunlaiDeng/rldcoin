"""Exercise planned validator rotation on a disposable local V5 research ledger.

Keep every wallet and passphrase private. This driver operates only on the
one- or four-validator lab created by genesis.py. Real deployments must keep
each signer's custody separate and distribute the public inventories.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import fcntl
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import network as net
from genesis import (Lab, ROOT, identifier, key_args, load, private_file, require, save,
                     validator_names)


def roster(pairs):
    ordered = sorted(pairs)
    require(len(ordered) in (1, 4) and len(set(k for k, _ in ordered)) == len(ordered),
            'Expected one or four distinct validators')
    roles = {'validator': ordered[0], 'observer': None}
    roles.update({f'replica-{n}': pair for n, pair in enumerate(ordered[1:], 2)})
    return roles


def wait_tip(nodes, children, initial, height, epoch, cfg):
    deadline = time.monotonic() + 150
    progress = {}
    while time.monotonic() < deadline:
        net.alive(children)
        try:
            rows = {name: json.loads(net.get(node, net.STATUS)) for name, node in nodes.items()}
        except net.TRANSIENT_READ:
            time.sleep(0.25)
            continue
        for row in rows.values():
            net.check_head(initial, row, 'checkpoint')
            require(row['height'] <= height and row['epoch'] <= epoch, 'Unexpected extra block')
        progress = {k: (v['height'], v['epoch'], v['last_error']) for k, v in rows.items()}
        if all(r['height'] == height and r['epoch'] == r['pool_epoch'] == epoch
               and r['configuration'] == cfg and (height == 0 or r['latest_execution_receipt'] == height)
               for r in rows.values()):
            require(len({r['checkpoint'] for r in rows.values()}) == 1, 'Diverged checkpoints')
            return rows['validator']
        time.sleep(0.25)
    raise TimeoutError(f'No common certified height {height}. Observations {progress}')


class Trial:
    def __init__(self, lab, port):
        self.lab, self.work, self.port = lab, lab.work, port
        self.initial = net.identities(self.work)
        self.record = lab.resume()
        net.replay_mode(lab, self.record, self.initial)
        net.check_ports(port, None, self.initial['validators'])
        self.password = private_file(self.work / 'password').read_bytes()
        self.names = validator_names(self.record['validators'])
        self.signers = net.signers(self.record)

    def generate(self, name, epoch):
        lab = self.lab
        key = identifier(json.loads(lab.cli('key', 'create', *key_args(name),
                                              password=self.password))['public_key'])
        lab.cli('key', 'validator', *key_args(name + '-signer'), '--identity-key', name + '.wallet',
                '--identity-head', name + '.head', '--currency', 'currency.json',
                '--domain', self.record['domain'], '--epoch', str(epoch), '--pool-epoch', str(epoch),
                '--public-inventory', name + '.json', password=self.password)
        return key, name

    def plan(self, epoch, previous):
        prefix = f'e{epoch}'
        names = [prefix + '-' + name for name in self.names]
        with ThreadPoolExecutor(max_workers=len(names)) as pool:
            incoming = roster(pool.map(lambda name: self.generate(name, epoch), names))
        inventories = [a for name in names for a in ('--inventory', name + '.json')]
        draft, inventory = prefix + '-draft.json', prefix + '-inventory.cbor'
        receipt, op = prefix + '-receipt.cbor', prefix + '-handoff.json'
        cli = self.lab.cli
        cli('handoff', 'draft', *net.store_args('validator'), *inventories, '--output', draft)
        cli('handoff', 'inventory', '--draft', draft, *inventories, '--output', inventory)
        installed = json.loads(cli('handoff', 'install', '--draft', draft,
                                   '--input', inventory, '--output', receipt))
        require(installed['epoch'] == epoch and installed['first_sequence'] == previous['height'] + 2,
                'Bad incoming epoch or activation point')
        attestations = []
        for is_new, signers in ((False, self.signers), (True, incoming)):
            for pair in signers.values():
                if pair is None:
                    continue
                identity, name = pair
                suffix = 'new' if is_new else 'old'
                out = f'{prefix}-{suffix}-{name}.json'
                new_options = ['--new', '--signer', name + '-signer.wallet',
                               '--signer-head', name + '-signer.head'] if is_new else []
                cli('handoff', 'attest', '--draft', draft, *key_args(name), *new_options,
                    '--output', out, password=self.password)
                require(load(self.work / out)['key'] == identity, 'Unexpected approval key')
                attestations += [f'--{suffix}-attestation', out]
        cli('handoff', 'assemble', '--draft', draft, '--admission', receipt, *attestations,
            '--output', op)
        return op, incoming, installed

    def commit(self, before, op, expected):
        lab, initial, work = self.lab, self.initial, self.work
        transports = {r: net.prepare_role(lab, initial, r, s, self.password)
                      for r, s in self.signers.items()}
        with tempfile.TemporaryDirectory(dir=work, prefix='rotation-') as session, net.services() as children:
            folder = Path(session)
            nodes = {r: net.endpoint(folder, r, self.port + i, lab.env)
                     for i, r in enumerate(self.signers)}
            for role, signer in self.signers.items():
                config = folder / (role + '.json')
                save(config, net.config(folder, role, nodes, transports, initial['domain']))
                with (work / role / 'rotation.log').open('ab') as log:
                    child = subprocess.Popen(net.command(lab, role, signer, config), cwd=work,
                                             stdin=subprocess.PIPE, stdout=log, stderr=log,
                                             env=lab.env, start_new_session=True)
                children[role] = child
                with child.stdin:
                    child.stdin.write(self.password)
            first = wait_tip(nodes, children, initial, before['height'], before['epoch'],
                             before['configuration'])
            require(first['checkpoint'] == before['head'], 'Unexpected prior checkpoint')
            if op is None:
                require(first['mining_proposer'] is True, 'Incoming validator not active')
                return first
            peer = nodes['validator']
            lab.cli('node', 'submit', '--currency', 'currency.json', '--operation', op,
                    '--node', peer['node'], '--tls-certificate', peer['tls_certificate'],
                    '--tls-pin', peer['tls_pin'])
            return wait_tip(nodes, children, initial, before['height'] + 1, expected['epoch'],
                            expected['configuration'])

    def replay(self, tip, epoch):
        lab = self.lab
        height = str(tip['height'])
        dest = f'e{epoch}-certificate.cbor'
        lab.cli('node', 'certificate', *net.store_args('observer'), '--at', height, '--output', dest)
        cmd = [lab.rld.with_name('verify_ledger'), '--currency', 'currency.json',
               '--currency-id', self.initial['currency'], '--genesis', self.initial['genesis'],
               '--checkpoint', tip['checkpoint'], '--certificate', dest]
        checked = subprocess.run(cmd, cwd=self.work, env=lab.env, check=True,
                                 timeout=300, stdout=subprocess.PIPE, stdin=subprocess.DEVNULL)
        row = json.loads(checked.stdout)
        require(row['epoch'] == epoch and row['height'] == tip['height']
                and row['configuration'] == tip['configuration']
                and row['remaining_keys'] == tip['remaining_keys'] == 65536,
                'Offline replay disagrees with active committee')
        return row

    def run(self, rounds):
        require(not (self.work / 'rotation.json').exists(), 'Use a new rehearsal directory')
        checks = []
        before = json.loads(self.lab.cli('node', 'inspect', *net.store_args('validator')))
        require(before['epoch'] == 0 and before['queued'] == 0, 'Expected idle founding committee')
        for epoch in range(1, rounds + 1):
            op, incoming, expected = self.plan(epoch, before)
            tip = self.commit(before, op, expected)
            row = self.replay(tip, epoch)
            checks.append(row)
            self.signers = incoming
            before = json.loads(self.lab.cli('node', 'inspect', *net.store_args('validator')))
            require(before['head'] == tip['checkpoint'] and before['queued'] == 0,
                    'Restart recovered a different checkpoint')
        active = self.commit(before, None, None)
        result = dict(checks[-1], signers=self.signers, checks=checks, active=active['mining_proposer'],
                      synchronized_nodes=len(self.signers), validators=len(self.names))
        save(self.work / 'rotation.json', result)
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bin-dir', type=Path, required=True)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--rounds', type=int, default=2)
    parser.add_argument('--base-port', type=int, default=29143)
    args = parser.parse_args()
    work = net.check_folder(args.work).resolve(strict=True)
    require(sys.platform == 'linux' and args.rounds > 0 and ROOT not in (work, *work.parents)
            and not any((p / '.git').exists() for p in (work, *work.parents)),
            'Expected a positive round count and a private disposable lab outside Git')
    fd = os.open(work, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return Trial(Lab(args.bin_dir.resolve(strict=True), work), args.base_port).run(args.rounds)
    finally:
        os.close(fd)


if __name__ == '__main__':
    os.umask(0o077)
    print(json.dumps(main(), indent=2, sort_keys=True))

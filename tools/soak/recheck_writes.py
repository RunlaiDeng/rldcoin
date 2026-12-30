"""Read-only validation of signed wallet outputs after funded committee changes."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import sys

if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import write_trial as w


def reconstruct(plan, progress, report, rotation, source):
    rows, changes = report['rounds'], rotation['checks']
    w.require(14 <= len(rows) <= 20 and report['payments_confirmed'] == 2 * len(rows)
              and report['start_height'] == 3 and report['payment_atomic'] == str(w.PAYMENT)
              and progress['plan'] == plan and len(progress['checkpoints']) == 3
              and not progress['mining'] and progress['pending_sha256'] is None
              and rotation['active'] and rotation['validators'] == 4 and rotation['synchronized_nodes'] == 5
              and len(changes) == rotation['epoch'] > 0, 'Incomplete trial or rotation')
    for record in [report, rotation, *changes]:
        w.require(record['network'] == 'research' and record['source_digest'] == source
                  and all(record[k] == plan[k] for k in ('currency', 'genesis')), 'Wrong ledger')
    accounts = w.Accounts(plan, progress['cover'])
    height, checkpoint = 3, progress['checkpoints'][-1]
    for i, row in enumerate(rows, 1):
        w.require(row['round'] == i and row['from_height'] == height and height < row['height'] <= height + 2
                  and row['inputs'] == accounts.inputs, 'Unlinked write record')
        accounts.advance(row['operations'])
        w.require(row['balances_atomic'] == accounts.balances(), 'Wrong balance at payment round')
        height, checkpoint = row['height'], w.identifier(row['checkpoint'])
    w.require((height, checkpoint) == (report['height'], report['checkpoint']), 'Wrong payment endpoint')
    for i, row in enumerate(changes, 1):
        w.require(row['height'] == height + 1 and row['epoch'] == i and row['remaining_keys'] == 65536
                  and row['mint_records'] == 1 and row['issued_atomic'] == str(w.ATOMS)
                  and row['retired_atomic'] == '0', 'Wrong rotation history or supply')
        height, checkpoint = row['height'], w.identifier(row['checkpoint'])
    w.require((height, checkpoint) == (rotation['height'], rotation['checkpoint']), 'Wrong final checkpoint')
    return accounts, (height, checkpoint)


def main():
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.add_argument('--work', required=True, type=Path)
    p.add_argument('--bin-dir', required=True, type=Path)
    p.add_argument('--archive', required=True, type=Path)
    args = p.parse_args()
    work = w.network.check_folder(args.work).resolve(strict=True)
    w.require(w.ROOT not in (work, *work.parents) and not any(
        (d / '.git').exists() for d in (work, *work.parents)), 'Require isolated lab')
    lab = w.Lab(args.bin_dir.resolve(strict=True), work)
    record = lab.resume()
    initial = w.network.identities(work)
    w.network.replay_mode(lab, record, initial)
    bindings = {k: initial[k] for k in ('currency', 'domain', 'genesis')}
    info = w.load(work / 'endpoints.json')
    api, _ = w.network.endpoints(work, bindings, info)
    plan_path = work / 'payments/plan.json'
    plan = w.load(plan_path)
    progress = w.load(work / 'payments/progress.json')
    writes = w.load(work / 'write-trial/report.json')
    rotation = w.load(work / 'rotation.json')
    source = lab.pin['source_digest']
    sealed = w.evidence.verify(w.evidence.read(args.archive, w.evidence.MAX_BYTES),
                               w.digest(plan_path), lab.rld.parent / 'settlement')
    w.gate(plan, sealed, progress, source, len(writes['rounds']))
    w.require(all(plan[k] == v for k, v in bindings.items())
              and info['source_digest'] == source and sealed['archive_sha256'] == writes['archive_sha256']
              and progress['checkpoints'] == sealed['checkpoints'], 'Wrong funded domain')
    accounts, tip = reconstruct(plan, progress, writes, rotation, source)
    anchor = w.identifier(w.load(work / 'config.json')['initial_anchor'])
    w.wait(info, tip, 120)
    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(lambda role: w.check_role(lab, api[role], accounts, anchor, tip), sorted(w.PEERS)))
    w.wait(info, tip, 120)
    print(json.dumps(dict(network='research', currency=plan['currency'], genesis=plan['genesis'],
                          source_digest=source, archive_sha256=sealed['archive_sha256'],
                          height=tip[0], checkpoint=tip[1], epoch=rotation['epoch'],
                          payments=2 + writes['payments_confirmed'], nodes=len(w.PEERS),
                          spendable_atomic=accounts.balances(),
                          outputs_by_wallet={k: len(v) for k, v in accounts.entries.items()},
                          mainnet_qualified=False), indent=2, sort_keys=True))


if __name__ == '__main__':
    main()

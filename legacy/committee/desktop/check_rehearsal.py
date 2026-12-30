"""Read back A, B and C via the desktop adapter after a live Linux research rehearsal."""
import argparse
import json
from pathlib import Path
import shutil
import sys
import tempfile
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
if __name__ == '__main__':
    sys.path[:0] = [str(HERE), str(HERE.parent / 'tools' / 'research-vm')]

import client
import network
import payload
import payments
import prepare_profile
from genesis import Failure, identifier, load, require


def check(work, cli):
    initial = network.identities(network.check_folder(work))
    bindings = {k: identifier(initial[k]) for k in ('currency', 'genesis', 'domain')}
    info = load(work / 'endpoints.json')
    payments.endpoints(work, bindings, info)  # authenticated loopback endpoints only
    observer = info['observer']
    require(initial.get('full_replay') is True and info.get('full_replay') is True
            and initial.get('backend') == client.REPLAY_BACKEND,
            'Unexpected research backend')
    folder = network.check_folder(work / 'payments')
    progress = load(folder / 'progress.json')
    plan = load(folder / 'plan.json')
    require(plan == progress['plan'] and all(plan[k] == v for k, v in bindings.items())
            and len(progress['checkpoints']) == len(plan['operations']) == len(plan['parties']) == 3
            and len(set(plan['parties'])) == 3 and progress['pending_sha256'] is None
            and not progress['mining'] and plan['payments'] == list(map(str, payments.VALUES[1:]))
            and plan['fees'] == payments.prices(load(work / 'config.json')['fee_policy'])
            and plan['outputs'][0] == client.mint_output(plan['currency'], plan['operations'][0]),
            'Unexpected rehearsal plan or incomplete payments')
    expected = [payments.change(plan, 1) + 2 * int(plan['fees'][1]),
                payments.change(plan, 2), payments.VALUES[2]]
    checkpoint = identifier(progress['checkpoints'][-1])

    # Do not import any wallet. Build a temporary package from public artifacts
    # and check the recovered CLI and profile via the same code as the GUI.
    with tempfile.TemporaryDirectory(prefix='rld-desktop-readback-') as tmp:
        root = Path(tmp)
        source, archive, runtime = root / 'public', root / 'runtime.zip', root / 'runtime'
        prepare_profile.prepare(SimpleNamespace(
            cli=cli, network='research', currency=work / 'currency.json',
            genesis=work / 'genesis.json', tls_certificate=Path(observer['tls_certificate']),
            node=observer['node'], tls_pin=observer['tls_pin'],
            expected_currency=bindings['currency'], expected_domain=bindings['domain'],
            expected_genesis=bindings['genesis'],
            inventory=work / 'admission.cbor', output=source))
        manifest = client.parse_object((source / 'research.json').read_bytes())
        require(manifest['source_digest'] == identifier(info['source_digest']),
                'CLI does not match running nodes')
        shutil.copy2(cli, source / client.CLI_NAME)
        sealed, digest = payload.pack_payload(source, archive)
        runtime.mkdir()
        bundle = client.Bundle.inspect(*payload.unpack_payload(archive, sealed, digest, runtime))
        bundle.check()
        rows = [bundle.balance(identifier(key)) for key in plan['parties']]
        require(all(row.height == 3 and row.head == checkpoint for row in rows)
                and [row.amount for row in rows] == expected, 'Desktop balance or head mismatch')
        return dict(status='VERIFIED_DESKTOP_RESEARCH_BALANCES', network=bundle.network,
                    full_replay=True, height=3, checkpoint=checkpoint,
                    balances_atomic={name: str(row.amount) for name, row in zip('ABC', rows)},
                    mainnet_qualified=False)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--bin-dir', type=Path, required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(check(args.work.absolute(), args.bin_dir / client.CLI_NAME)))
    except (Failure, client.Unavailable) as exc:
        sys.exit(str(exc))
    except (OSError, KeyError, ValueError, TypeError, IndexError):
        sys.exit('Missing or malformed rehearsal data.')

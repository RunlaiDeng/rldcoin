"""Assemble a public mining profile for review, without connecting or using wallets."""
import argparse
import json
from pathlib import Path
import shutil
import tempfile

from client import (Bundle, CLI_NAME, REPLAY_BACKEND, certificate_chain, parse_object, require,
                    run_cli, sha256)


def prepare(args):
    mainnet = args.network == 'monetary'
    inputs = {'currency.json': args.currency, 'genesis.json': args.genesis,
              'node.pem': args.tls_certificate}
    if args.inventory is not None:
        require(not mainnet, 'Public inventory sidecars are restricted to research.')
        inputs['admission.cbor'] = args.inventory
    require(all(p.is_file() and not p.is_symlink() for p in inputs.values()))
    require(not args.output.exists() and not args.output.is_symlink(), 'Use a new output directory.')
    with tempfile.TemporaryDirectory(prefix='rld-public-profile-') as folder:
        root = Path(folder)
        for name, path in inputs.items():
            shutil.copyfile(path, root / name)
        require(certificate_chain(root / 'node.pem') == args.tls_pin, 'Certificate pin mismatch.')
        descriptor = parse_object((root / 'currency.json').read_bytes())
        require(descriptor.get('network') == args.network, 'Different network.')
        replay = descriptor['proof']['backend'] == REPLAY_BACKEND
        require(replay == (args.inventory is not None), 'Unexpected or missing research inventory.')
        signed = parse_object((root / 'genesis.json').read_bytes())
        anchor = signed['configuration']['initial_anchor']
        cli = root / CLI_NAME
        shutil.copy2(args.cli, cli)
        host = parse_object(run_cli([str(cli), 'profile']))
        manifest = dict(format='rld-earth-mainnet-v4' if mainnet else 'rld-earth-research-v4',
                        currency=args.expected_currency, domain=args.expected_domain,
                        genesis=args.expected_genesis, initial_anchor=anchor,
                        node=args.node, tls_pin=args.tls_pin, source_digest=host['source_digest'],
                        currency_sha256=sha256(root / 'currency.json'),
                        genesis_sha256=sha256(root / 'genesis.json'))
        if replay:
            manifest['inventory_sha256'] = sha256(root / 'admission.cbor')
        name = 'mainnet.json' if mainnet else 'research.json'
        (root / name).write_bytes((json.dumps(manifest, indent=2, sort_keys=True) + '\n').encode())
        sealed = {p.name: sha256(p) for p in root.iterdir()}
        # All files in the profile must pass the actual offline CLI check first.
        Bundle.inspect(root, sealed).check()
        args.output.mkdir(mode=0o700)
        for public in [*inputs, name]:
            with (root / public).open('rb') as src, (args.output / public).open('xb') as dest:
                shutil.copyfileobj(src, dest)
        return {'network': args.network, 'manifest': name, 'sha256': sealed[name],
                'status': 'awaiting_independent_review'}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cli', type=Path, default=Path('target/release') / CLI_NAME)
    parser.add_argument('--network', choices=['research', 'monetary'], required=True)
    for flag in ['currency', 'genesis', 'tls-certificate', 'output']:
        parser.add_argument('--' + flag, type=Path, required=True)
    for flag in ['node', 'tls-pin', 'expected-currency', 'expected-domain', 'expected-genesis']:
        parser.add_argument('--' + flag, required=True)
    parser.add_argument('--inventory', type=Path, help='Full-replay research only, canonical public admission.cbor.')
    print(json.dumps(prepare(parser.parse_args(argv))))


if __name__ == '__main__':
    main()

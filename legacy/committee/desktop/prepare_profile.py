"""Assemble a public mining profile for review, without connecting or using wallets."""
import argparse
import json
from pathlib import Path
import shutil
import tempfile

from client import (Bundle, CLI_NAME, RESEARCH_FORMAT, SIGNATURE_SCHEME, Unavailable,
                    certificate_chain, parse_object, require, sha256, v5_profile)


def checked_profile(cli):
    pin = parse_object((Path(__file__).resolve().parents[1] / 'spec/EXECUTABLE_PROFILE.json').read_bytes())
    host = v5_profile((str(cli),))
    require(pin.get('format') == 'RLD-V5-RESEARCH-REPLAY-1' and pin.get('succinct') is False
            and pin.get('signature_scheme') == SIGNATURE_SCHEME
            and all(host[key] == pin.get(key) for key in ('source_digest', 'proof_profile')),
            'Rebuild the V5 CLI from this checkout before packaging.')
    return host


def checked_certificate(path):
    # Build-time only. The sealed app uses the native verifier on every connection.
    from cryptography import x509
    from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey

    pin = certificate_chain(path)
    try:
        chain = x509.load_pem_x509_certificates(path.read_bytes())
        require(len(chain) == 1 and chain[0].subject == chain[0].issuer,
                'Expected one self-signed research certificate.')
        leaf = chain[0]
        key = leaf.public_key()
        require(isinstance(key, MLDSA65PublicKey)
                and leaf.signature_algorithm_oid.dotted_string == '2.16.840.1.101.3.4.3.18',
                'The V5 research certificate must use ML-DSA-65.')
        key.verify(leaf.signature, leaf.tbs_certificate_bytes)
    except (ValueError, InvalidSignature, UnsupportedAlgorithm) as exc:
        raise Unavailable('Invalid research certificate.') from exc
    return pin


def prepare(args):
    require(args.network == 'research' and args.inventory is not None,
            'Only a fresh V5 research domain with its public inventory is supported.')
    inputs = {'currency.json': args.currency, 'genesis.json': args.genesis,
              'node.pem': args.tls_certificate, 'admission.cbor': args.inventory}
    require(all(p.is_file() and not p.is_symlink() for p in inputs.values()))
    require(not args.output.exists() and not args.output.is_symlink(), 'Use a new output directory.')
    with tempfile.TemporaryDirectory(prefix='rld-public-profile-') as folder:
        root = Path(folder)
        for name, path in inputs.items():
            shutil.copyfile(path, root / name)
        require(checked_certificate(root / 'node.pem') == args.tls_pin, 'Certificate pin mismatch.')
        descriptor = parse_object((root / 'currency.json').read_bytes())
        require(descriptor.get('network') == args.network, 'Different network.')
        signed = parse_object((root / 'genesis.json').read_bytes())
        anchor = signed['configuration']['initial_anchor']
        cli = root / CLI_NAME
        shutil.copy2(args.cli, cli)
        host = checked_profile(cli)
        manifest = dict(format=RESEARCH_FORMAT,
                        currency=args.expected_currency, domain=args.expected_domain,
                        genesis=args.expected_genesis, initial_anchor=anchor,
                        node=args.node, tls_pin=args.tls_pin, source_digest=host['source_digest'],
                        currency_sha256=sha256(root / 'currency.json'),
                        genesis_sha256=sha256(root / 'genesis.json'))
        manifest['inventory_sha256'] = sha256(root / 'admission.cbor')
        name = 'research.json'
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
    parser.add_argument('--network', choices=['research'], required=True)
    for flag in ['currency', 'genesis', 'tls-certificate', 'output']:
        parser.add_argument('--' + flag, type=Path, required=True)
    for flag in ['node', 'tls-pin', 'expected-currency', 'expected-domain', 'expected-genesis']:
        parser.add_argument('--' + flag, required=True)
    parser.add_argument('--inventory', type=Path, required=True, help='Canonical public admission.cbor.')
    print(json.dumps(prepare(parser.parse_args(argv))))


if __name__ == '__main__':
    main()

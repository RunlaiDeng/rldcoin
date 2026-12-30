"""Offline checks of the desktop boundary. No public release, signatures or mining."""
import json
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import build_desktop
import client
import prepare_profile
from client import Bundle, CLI_NAME, Checkpoint, Unavailable, sha256
from payload import pack_payload, unpack_payload
from test_client import CURRENT, CURRENCY, DOMAIN, PUB
from test_cli_wallet import CERT


ANCHOR = 'e' * 64
GENESIS = '1' * 64
HEAD = '2' * 64
SPEC = json.loads((Path(__file__).resolve().parents[1] / 'spec/EXECUTABLE_PROFILE.json').read_bytes())
SOURCE = SPEC['source_digest']
# Matching the isolated-network payment fixture for CURRENCY and operation DOMAIN.
OUTPUT = 'a1cd3f96b66735b579fb8797140442c7f4bc0f433d97ec07c11b261a087863c8'


class ResearchProfileTests(unittest.TestCase):
    """Public fixture metadata only. The CLI verifier itself is tested in Rust."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.cli = self.root / CLI_NAME
        self.cli.write_bytes(b'non-executable test marker')
        self.source = self.root / 'fixture'
        self.source.mkdir()
        self.manifest = self.source / 'research.json'
        self.currency = self.source / 'currency.json'
        self.genesis = self.source / 'genesis.json'
        self.cert = self.source / 'node.pem'
        self.cert.write_bytes(CERT.read_bytes())
        self.inventory = self.source / 'admission.cbor'
        self.inventory.write_bytes(b'public test data')
        self.host = dict(source_digest=SOURCE, proof_profile=SPEC['proof_profile'])
        self.descriptor = dict(CURRENT, bootstrap=DOMAIN, proof=self.host['proof_profile'])
        self.currency.write_text(json.dumps(self.descriptor))
        self.config = dict(initial_anchor=ANCHOR, domain=DOMAIN, currency=CURRENCY,
                           signature_profile=client.SIGNATURE_PROFILE)
        self.genesis.write_text(json.dumps(dict(configuration=self.config)))
        self.record = dict(format='rld-earth-research-v5', currency=CURRENCY, domain=DOMAIN,
                           genesis=GENESIS, initial_anchor=ANCHOR, source_digest=SOURCE,
                           node='https://127.0.0.1:9944', tls_pin=client.certificate_chain(self.cert),
                           inventory_sha256=sha256(self.inventory),
                           currency_sha256=sha256(self.currency), genesis_sha256=sha256(self.genesis))
        self.manifest.write_text(json.dumps(self.record))
        self.report = dict(status='configuration_checked_offline', currency=CURRENCY,
                           expected_domain=DOMAIN, verified_genesis=GENESIS,
                           expected_initial_anchor=ANCHOR, initial_allocation_RLD='0',
                           network='research', threads=1, minimum_worker_memory_mib=64,
                           node_contacted=False, wallet_opened=False, mining_started=False)

    def native_fixture(self, command, **kwargs):
        if command[1] == 'profile':
            return json.dumps(self.host).encode()
        self.assertEqual(command[1], 'mine-check')
        self.assertEqual(kwargs['inventory'], Path(command[0]).parent / 'admission.cbor')
        return json.dumps(self.report).encode()

    def package(self):
        sealed = {p.name: sha256(p) for p in self.source.iterdir()}
        sealed[CLI_NAME] = sha256(self.cli)
        (self.source / CLI_NAME).write_bytes(self.cli.read_bytes())
        return Bundle.inspect(self.source, sealed)

    def test_v5_sealed_research_only_and_native_verification(self):
        staged = self.root / 'staged'
        with (patch('build_desktop.run_cli', return_value=b'--stop-on-stdin-eof'),
              patch('client.run_cli', side_effect=self.native_fixture)):
            build_desktop.stage(staged, self.cli, self.source)
        archive, unpacked = self.root / 'runtime.zip', self.root / 'unpacked'
        unpacked.mkdir()
        sealed, digest = pack_payload(staged, archive)
        with patch('client.run_cli', side_effect=self.native_fixture):
            bundle = Bundle.inspect(*unpack_payload(archive, sealed, digest, unpacked))
            self.assertEqual(bundle.network, 'research')
            args = bundle.check()
            for option, expected in [('--expected-genesis', GENESIS), ('--expected-domain', DOMAIN),
                                     ('--expected-initial-anchor', ANCHOR),
                                     ('--genesis', str(unpacked / 'genesis.json')),
                                     ('--tls-pin', self.record['tls_pin'])]:
                self.assertEqual(args[args.index(option) + 1], expected)

    def test_mixed_or_missing_credentials_and_mismatched_release_rejected(self):
        cases = [dict(format='rld-earth-research-v4'), dict(format='rld-earth-mainnet-v4'),
                 dict(inventory_sha256=PUB), dict(node='http://127.0.0.1:9944'),
                 dict(node='https://x@host'), dict(node='https://host/a'),
                 dict(node='https://example.org?q=1'), dict(currency_sha256=PUB), dict(domain=PUB),
                 dict(tls_pin=PUB), dict(source_digest=PUB), dict(genesis_sha256=PUB),
                 dict(initial_anchor='0'*64), dict(genesis='0'*64), dict(node='http://node.invalid'),
                 dict(node='https://node.invalid:0'), dict(extra='unreviewed')]
        for changes in cases:
            self.manifest.write_text(json.dumps({**self.record, **changes}))
            with self.subTest(changes=changes), patch('client.run_cli', side_effect=self.native_fixture):
                with self.assertRaises(Unavailable):
                    self.package()
        self.manifest.write_text(json.dumps(self.record))
        for change in [dict(cap=str(21_000_000 * 10**24), reward='5126953125000000000000'),
                       dict(cap=str(4_096_000_001 * 10**24)), dict(reward='1'), dict(roots=1),
                       dict(atoms='1'), dict(slots=1_000_001), dict(network='monetary'),
                       dict(bootstrap_validators=[]), dict(bootstrap_validators=[PUB]*4),
                       dict(encoding='RLD-CBOR-2')]:
            self.currency.write_text(json.dumps({**self.descriptor, **change}))
            with self.subTest(change=change), self.assertRaisesRegex(Unavailable, '发行参数'):
                self.package()
        self.currency.write_text(json.dumps(self.descriptor))
        self.genesis.unlink()
        with self.assertRaises(Unavailable):
            self.package()
        with self.assertRaises(Unavailable):
            client.parse_object('{"currency": "a", "currency": "b"}')

    def test_no_research_start_without_explicit_native_genesis_result(self):
        with patch('client.run_cli', side_effect=self.native_fixture):
            bundle = self.package()
            for key, incorrect in [('expected_initial_anchor', None), ('verified_genesis', PUB),
                                   ('network', 'monetary'), ('initial_allocation_RLD', '1'),
                                   ('node_contacted', True), ('expected_domain', PUB)]:
                with self.subTest(field=key), patch.dict(self.report, {key: incorrect}):
                    with self.assertRaises(Unavailable):
                        bundle.check()
        with patch('client.run_cli', side_effect=Unavailable('test')):
            with self.assertRaisesRegex(Unavailable, '创世签名'):
                bundle.check()

    def test_previous_ledger_and_mixed_profile_rejected_even_if_self_consistent(self):
        conf = dict(self.config, signature_profile=PUB)
        self.genesis.write_text(json.dumps(dict(configuration=conf)))
        self.manifest.write_text(json.dumps(dict(self.record, genesis_sha256=sha256(self.genesis))))
        with patch('client.run_cli', side_effect=self.native_fixture), self.assertRaises(Unavailable):
            self.package()
        self.genesis.write_text(json.dumps(dict(configuration=self.config)))
        for backend in ('risc0-zkvm-3.2.0-succinct', 'rld-research-full-replay-1',
                        'rld-v5-ml-dsa-65-replay-1'):
            proof = dict(SPEC['proof_profile'], backend=backend)
            self.currency.write_text(json.dumps(dict(self.descriptor, proof=proof)))
            self.manifest.write_text(json.dumps(dict(self.record, currency_sha256=sha256(self.currency))))
            with (self.subTest(backend=backend), patch.dict(self.host, proof_profile=proof),
                  patch('client.run_cli', side_effect=self.native_fixture), self.assertRaises(Unavailable)):
                self.package()

    def test_builder_rejects_old_cli_even_without_profile(self):
        with (patch('client.run_cli', return_value=json.dumps(dict(
                self.host, proof_profile={'backend': 'rld-research-full-replay-1'}))),
              self.assertRaises(Unavailable)):
            build_desktop.stage(self.root / 'offline', self.cli, None)

    def test_different_v5_build_rejected_even_with_consistent_profile(self):
        import hashlib
        digest = '3' * 64
        backend = client.REPLAY_BACKEND
        alternate = {'backend': backend}
        for field in set(SPEC['proof_profile']) - {'backend'}:
            tag = f'{backend}/{field}'.encode('ascii')
            alternate[field] = hashlib.sha256(tag + bytes.fromhex(digest)).hexdigest()
        with (patch('client.run_cli', return_value=json.dumps(dict(
                source_digest=digest, proof_profile=alternate))),
              self.assertRaisesRegex(Unavailable, 'Rebuild')):
            build_desktop.stage(self.root / 'stale', self.cli, None)

    def test_profile_cannot_open_legacy_or_mainnet_wallet(self):
        with patch('client.sys.platform', 'linux'), patch.dict('os.environ', {'XDG_DATA_HOME': str(self.root)}):
            research = client.profile_dir(CURRENCY)
            self.assertEqual(research, self.root / 'Rldcoin' / 'v5' / 'research' / CURRENCY)
            self.assertFalse(research.exists())
            with self.assertRaises(Unavailable):
                client.profile_dir(CURRENCY, 'monetary')

    def test_prepare_release_candidates_only_from_reviewed_inputs(self):
        args = SimpleNamespace(cli=self.cli, network='monetary', currency=self.currency,
                               genesis=self.genesis, tls_certificate=self.cert,
                               node=self.record['node'], tls_pin=self.record['tls_pin'],
                               expected_currency=CURRENCY, expected_genesis=GENESIS,
                               expected_domain=DOMAIN, inventory=self.inventory,
                               output=self.root / 'v5-public')
        with patch('client.run_cli', side_effect=self.native_fixture):
            with self.assertRaises(Unavailable):
                prepare_profile.prepare(args)
            args.network = 'research'
            with patch.dict(self.report, {'verified_genesis': PUB}):
                with self.assertRaises(Unavailable):
                    prepare_profile.prepare(args)
            self.assertFalse(args.output.exists())
            result = prepare_profile.prepare(args)
            self.assertEqual(result['manifest'], 'research.json')
            self.assertEqual({p.name for p in args.output.iterdir()}, client.PROFILE_FILES)
            self.assertEqual(result['sha256'], sha256(args.output / 'research.json'))
            with self.assertRaises(Unavailable):
                prepare_profile.prepare(args)
            hashes = json.loads((args.output / 'research.json').read_bytes())
            self.assertEqual(hashes['inventory_sha256'], sha256(args.inventory))
            (args.output / 'admission.cbor').write_bytes(b'changed')
            with patch('build_desktop.run_cli', return_value=b'--stop-on-stdin-eof'):
                with self.assertRaises(Unavailable):
                    build_desktop.stage(self.root / 'bad-rehearsal', self.cli, args.output)
        with patch.dict('os.environ', {'RLD_PUBLIC_INVENTORY': 'untrusted'}):
            self.assertNotIn('RLD_PUBLIC_INVENTORY', client.cli_environment())
            self.assertEqual(client.cli_environment(args.inventory)['RLD_PUBLIC_INVENTORY'],
                             str(args.inventory))

    def test_unverified_certificate_refused_at_packaging(self):
        import ssl
        der = ssl.PEM_cert_to_DER_cert(self.cert.read_text())
        self.cert.write_text(ssl.DER_cert_to_PEM_cert(der[:-1] + bytes([der[-1] ^ 1])))
        with self.assertRaises(Unavailable):
            prepare_profile.checked_certificate(self.cert)


class ConfirmedRewards(unittest.TestCase):
    def setUp(self):
        self.output = dict(id=OUTPUT, owner=dict(threshold=1, keys=[PUB]), home=DOMAIN,
                           components=[dict(cover=GENESIS, amount=str(client.ATOMS))])
        self.report = dict(currency=CURRENCY, domain=DOMAIN, height=9, checkpoint=HEAD,
                           initial_anchor=ANCHOR, spendable_atomic=str(client.ATOMS),
                           prepared_escrow_excluded=True, quarantined_atomic='0',
                           outputs=[self.output])

    def read(self, previous=None, **changes):
        return Checkpoint.read(json.dumps({**self.report, **changes}), CURRENCY, DOMAIN,
                               previous, anchor=ANCHOR, public=PUB)

    def test_confirm_exact_output_and_never_infer_from_the_balance(self):
        self.assertEqual(client.mint_output(CURRENCY, DOMAIN), OUTPUT)
        self.assertEqual(self.read().reward_outputs, {OUTPUT})
        for change in [dict(id=PUB), dict(components=[dict(cover=GENESIS, amount='1')])]:
            with self.subTest(change=change):
                self.assertNotIn(OUTPUT, self.read(outputs=[dict(self.output, **change)]).reward_outputs)
        for change in [dict(home=PUB), dict(owner=dict(threshold=1, keys=[DOMAIN])),
                       dict(owner=dict(threshold=True, keys=[PUB])), dict(id='0'*64)]:
            with self.subTest(change=change), self.assertRaises(Unavailable):
                self.read(outputs=[dict(self.output, **change)])
        with self.assertRaises(Unavailable):
            self.read(outputs=[self.output, self.output])
        self.assertFalse(self.read(quarantined_atomic='1').reward_outputs)
        self.assertFalse(self.read(outputs=[]).reward_outputs)
        with self.assertRaises(Unavailable):
            self.read(spendable_atomic='0')

    def test_certified_snapshot_must_keep_its_origin_and_head(self):
        first = self.read()
        self.assertEqual(first, self.read(first))
        for change in [dict(initial_anchor=PUB), dict(initial_anchor=None), dict(checkpoint=None),
                       dict(checkpoint=PUB), dict(checkpoint='0'*64), dict(height=8)]:
            with self.subTest(change=change), self.assertRaises(Unavailable):
                self.read(first, **change)


if __name__ == '__main__':
    unittest.main()

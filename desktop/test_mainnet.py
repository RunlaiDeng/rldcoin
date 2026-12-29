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


ANCHOR = 'e' * 64
GENESIS = '1' * 64
HEAD = '2' * 64
SOURCE = '3' * 64
# Matching the isolated-network payment fixture for CURRENCY and operation DOMAIN.
OUTPUT = '74dc76e3f222faeae23632d0953b60fb3d4fbda15c072305ed9e0833b9d40fcc'


class MainnetProfileTests(unittest.TestCase):
    """Public fixture metadata only. The CLI verifier itself is tested in Rust."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.cli = self.root / CLI_NAME
        self.cli.write_bytes(b'non-executable test marker')
        self.source = self.root / 'fixture'
        self.source.mkdir()
        self.manifest = self.source / 'mainnet.json'
        self.currency = self.source / 'currency.json'
        self.genesis = self.source / 'genesis.json'
        self.cert = self.source / 'node.pem'
        self.cert.write_bytes(b'-----BEGIN CERTIFICATE-----\nYQ==\n-----END CERTIFICATE-----\n')
        self.host = dict(source_digest=SOURCE, proof_profile={'backend': 'risc0-zkvm-3.0.6-succinct'})
        self.descriptor = dict(CURRENT, network='monetary', bootstrap=DOMAIN, proof=self.host['proof_profile'])
        self.currency.write_text(json.dumps(self.descriptor))
        self.genesis.write_text(json.dumps(dict(configuration={'initial_anchor': ANCHOR})))
        self.record = dict(format='rld-earth-mainnet-v4', currency=CURRENCY, domain=DOMAIN,
                           genesis=GENESIS, initial_anchor=ANCHOR, source_digest=SOURCE,
                           node='https://node.invalid', tls_pin=client.certificate_chain(self.cert),
                           currency_sha256=sha256(self.currency), genesis_sha256=sha256(self.genesis))
        self.manifest.write_text(json.dumps(self.record))
        self.report = dict(status='configuration_checked_offline', currency=CURRENCY,
                           expected_domain=DOMAIN, verified_genesis=GENESIS,
                           expected_initial_anchor=ANCHOR, initial_allocation_RLD='0',
                           network='monetary', threads=1, minimum_worker_memory_mib=64,
                           node_contacted=False, wallet_opened=False, mining_started=False)

    def native_fixture(self, command, **kwargs):
        if command[1] == 'profile':
            return json.dumps(self.host).encode()
        self.assertEqual(command[1], 'mine-check')
        return json.dumps(self.report).encode()

    def package(self):
        sealed = {p.name: sha256(p) for p in self.source.iterdir()}
        sealed[CLI_NAME] = sha256(self.cli)
        (self.source / CLI_NAME).write_bytes(self.cli.read_bytes())
        return Bundle.inspect(self.source, sealed)

    def test_explicit_mainnet_builder_digest_and_genesis_verification(self):
        staged = self.root / 'staged'
        with self.assertRaises(Unavailable):
            build_desktop.stage(staged, self.cli, None, mainnet=self.source)
        with patch('build_desktop.run_cli', return_value=b'--stop-on-stdin-eof'):
            with self.assertRaisesRegex(Unavailable, 'digest'):
                build_desktop.stage(self.root / 'bad', self.cli, None,
                                    mainnet=self.source, manifest_sha256=SOURCE)
            with patch('client.run_cli', side_effect=self.native_fixture):
                build_desktop.stage(staged, self.cli, None, mainnet=self.source,
                                    manifest_sha256=sha256(self.manifest))
        archive, unpacked = self.root / 'runtime.zip', self.root / 'unpacked'
        unpacked.mkdir()
        sealed, digest = pack_payload(staged, archive)
        with patch('client.run_cli', side_effect=self.native_fixture):
            bundle = Bundle.inspect(*unpack_payload(archive, sealed, digest, unpacked))
            self.assertEqual(bundle.network, 'monetary')
            args = bundle.check()
            for option, expected in [('--expected-genesis', GENESIS), ('--expected-domain', DOMAIN),
                                     ('--expected-initial-anchor', ANCHOR),
                                     ('--genesis', str(unpacked / 'genesis.json')),
                                     ('--tls-pin', self.record['tls_pin'])]:
                self.assertEqual(args[args.index(option) + 1], expected)

    def test_mixed_or_missing_credentials_and_mismatched_release_rejected(self):
        cases = [dict(format='rld-earth-research-v4'), dict(currency_sha256=PUB), dict(domain=PUB),
                 dict(tls_pin=PUB), dict(source_digest=PUB), dict(genesis_sha256=PUB),
                 dict(initial_anchor='0'*64), dict(genesis='0'*64), dict(node='http://node.invalid'),
                 dict(node='https://node.invalid:0'), dict(extra='unreviewed')]
        for changes in cases:
            self.manifest.write_text(json.dumps({**self.record, **changes}))
            with self.subTest(changes=changes), patch('client.run_cli', side_effect=self.native_fixture):
                with self.assertRaises(Unavailable):
                    self.package()
        self.manifest.write_text(json.dumps(self.record))
        self.currency.write_text(json.dumps(dict(self.descriptor, network='research')))
        with self.assertRaisesRegex(Unavailable, '发行参数'):
            self.package()
        self.currency.write_text(json.dumps(self.descriptor))
        self.genesis.unlink()
        with self.assertRaises(Unavailable):
            self.package()
        with self.assertRaises(Unavailable):
            client.parse_object('{"currency": "a", "currency": "b"}')

    def test_no_monetary_start_without_explicit_native_genesis_result(self):
        with patch('client.run_cli', side_effect=self.native_fixture):
            bundle = self.package()
            for key, incorrect in [('expected_initial_anchor', None), ('verified_genesis', PUB),
                                   ('network', 'research'), ('initial_allocation_RLD', '1'),
                                   ('node_contacted', True), ('expected_domain', PUB)]:
                with self.subTest(field=key), patch.dict(self.report, {key: incorrect}):
                    with self.assertRaises(Unavailable):
                        bundle.check()
        with self.assertRaises(Unavailable):
            Bundle(bundle.cli, CURRENCY, bundle.api, bundle.node, DOMAIN, 'monetary').check()
        with patch('client.run_cli', side_effect=Unavailable('test')):
            with self.assertRaisesRegex(Unavailable, '创世签名'):
                bundle.check()

    def test_anchored_rehearsal_cannot_open_mainnet_wallet(self):
        self.currency.write_text(json.dumps(dict(self.descriptor, network='research')))
        self.manifest.rename(self.source / 'research.json')
        (self.source / 'research.json').write_text(json.dumps(dict(
            self.record, format='rld-earth-research-v4', currency_sha256=sha256(self.currency))))
        self.report['network'] = 'research'
        with patch('client.run_cli', side_effect=self.native_fixture):
            session = self.package()
            self.assertEqual(session.network, 'research')
            self.assertIn('--genesis', session.check())
        with patch('client.sys.platform', 'linux'), patch.dict('os.environ', {'XDG_DATA_HOME': str(self.root)}):
            research = client.profile_dir(CURRENCY)
            monetary = client.profile_dir(CURRENCY, 'monetary')
            self.assertNotEqual(research, monetary)
            self.assertEqual(monetary.parent.name, 'monetary')
            self.assertEqual(research.parent.name, 'research')
            self.assertFalse(monetary.exists() or research.exists())

    def test_prepare_release_candidates_only_from_reviewed_inputs(self):
        args = SimpleNamespace(cli=self.cli, network='monetary', currency=self.currency,
                               genesis=self.genesis, tls_certificate=self.cert,
                               node=self.record['node'], tls_pin=self.record['tls_pin'],
                               expected_currency=CURRENCY, expected_genesis=GENESIS,
                               expected_domain=DOMAIN, inventory=None,
                               output=self.root / 'mainnet-public')
        with (patch('prepare_profile.run_cli', side_effect=self.native_fixture),
              patch('client.run_cli', side_effect=self.native_fixture)):
            with patch.dict(self.report, {'verified_genesis': PUB}):
                with self.assertRaises(Unavailable):
                    prepare_profile.prepare(args)
            self.assertFalse(args.output.exists())
            result = prepare_profile.prepare(args)
            self.assertEqual({p.name for p in args.output.iterdir()}, client.MAINNET_FILES)
            self.assertEqual(result['sha256'], sha256(args.output / 'mainnet.json'))
            with self.assertRaises(Unavailable):
                prepare_profile.prepare(args)
            args.output = self.root / 'rehearsal'
            args.inventory = self.root / 'admission.cbor'
            args.inventory.write_bytes(b'public test data')
            with self.assertRaises(Unavailable):
                prepare_profile.prepare(args)
            args.network = self.report['network'] = 'research'
            self.currency.write_text(json.dumps(dict(self.descriptor, network='research',
                                                     proof={'backend': client.REPLAY_BACKEND})))
            result = prepare_profile.prepare(args)
            self.assertEqual(result['manifest'], 'research.json')
            self.assertEqual({p.name for p in args.output.iterdir()}, client.REPLAY_FILES)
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
        for change in [dict(id=PUB), dict(home=PUB), dict(owner=dict(threshold=1, keys=[DOMAIN])),
                       dict(components=[dict(cover=GENESIS, amount='1')])]:
            with self.subTest(change=change):
                self.assertNotIn(OUTPUT, self.read(outputs=[dict(self.output, **change)]).reward_outputs)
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

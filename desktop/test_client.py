import json
from pathlib import Path, PureWindowsPath
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
import client
from test_cli_wallet import check_no_work, check_pipe
from client import (Bundle, CLI_NAME, Checkpoint, Wallet, Unavailable, passphrase, sha256,
                    mine, event)

CURRENCY = 'a' * 64
DOMAIN = 'd' * 64
PUB = 'b' * 64
CURRENT = dict(network='research', roots=4096, slots=1_000_000, atoms=str(10**24),
               cap=str(4_096_000_000 * 10**24), reward=str(10**24))
# This subprocess has no wallet implementation or work loop. Only the explicit
# HTTP fixture below connects, and only to the test's local 503 responder.
STUB = """
import sys, json
from pathlib import Path
args = sys.argv[1:]
def arg(key):
    return args[args.index(key)+1]
if args[0] == 'profile':
    print('{"proof_profile": {}}')
elif args[:2] == ['domain', 'identity']:
    assert sys.stdin.buffer.read() == b'test phrase'
    Path(arg('--output')).write_text('{}')
    print('d'*64)
elif args[:2] == ['currency', 'draft']:
    assert arg('--network') == 'research'
    assert arg('--issuance-start') == '1893456000'
    Path(arg('--output')).write_text('{}')
    print('a'*64)
elif args[0] == 'mine-check':
    print(json.dumps(dict(status='configuration_checked_offline', currency='a'*64,
        network='research', expected_domain=arg('--expected-domain'), threads=int(arg('--threads')), node_contacted=False,
        minimum_worker_memory_mib=64*int(arg('--threads')), wallet_opened=False,
        mining_started=False)))
elif args[0] == 'wallet':
    assert args[1] == 'remote-balance' and arg('--public-key') == 'b'*64
    assert '--expected-domain' not in args
    print(json.dumps(dict(currency='a'*64, domain='d'*64, height=2, spendable_atomic='1',
                    outputs=[{}], prepared_escrow_excluded=True)))
else:
    assert '--password-stdin' in args and 'test phrase' not in ' '.join(args)
    if args[0] == 'mine':
        assert '--stop-on-stdin-eof' in args
        assert arg('--expected-domain') == 'd'*64
        assert sys.stdin.buffer.readline() == b'test phrase' + bytes([10])
        if arg('--node') != 'https://test.invalid':
            import http.client
            from urllib.parse import urlsplit
            url = urlsplit(arg('--node'))
            assert url.hostname == '127.0.0.1'
            client = http.client.HTTPConnection(url.hostname, url.port, timeout=3)
            client.request('GET', '/v1/work')
            assert client.getresponse().status == 503
            client.close()
            print('Work endpoint temporarily unavailable; retrying.', flush=True)
            sys.stdin.buffer.read()
            sys.exit(0)
        print('Issuance frontiers available; resuming local search.', flush=True)
        print('Work rate: 5.37 attempts/s', flush=True)
        print('Node acknowledged mint queueing: ' + 'd'*64 + '; reward requires certified inclusion', flush=True)
        assert not sys.stdin.buffer.read()
        Path(arg('--key')).with_suffix('.stopped').touch()
    else:
        assert sys.stdin.buffer.read() == b'test phrase'
        if args[:2] == ['key', 'create']:
            Path(arg('--key')).touch(exist_ok=False)
            Path(arg('--key-head')).touch(exist_ok=False)
            print(json.dumps({'public_key':'b'*64}))
        else:
            assert args[:2] == ['key', 'public']
            print('b'*64)
"""


class DesktopTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        helper = self.base / 'stub.py'
        helper.write_text(STUB, encoding='utf-8')
        self.wallet = Wallet(self.base / 'test folder')
        self.bundle = Bundle((sys.executable, str(helper)), CURRENCY,
                             ('--node', 'https://test.invalid'), 'https://test.invalid', DOMAIN)

    def test_missing_changed_or_untrusted_profile(self):
        root = self.base
        with self.assertRaises(Unavailable):
            Bundle.inspect(root, {})
        (root / CLI_NAME).write_bytes(b'fixture')
        sealed = {CLI_NAME: sha256(root / CLI_NAME)}
        with self.assertRaises(Unavailable):
            Bundle.inspect(root, sealed)
        for name in ('node.pem', 'currency.json'):
            (root / name).write_bytes(json.dumps(CURRENT).encode() if name == 'currency.json' else b'fixture')
            sealed[name] = sha256(root / name)
        for node in ['http://example.org', 'https://x@host', 'https://host/a',
                     'https://example.org?q=1', 'https://test.invalid']:
            config = root / 'research.json'
            config.write_text(json.dumps(dict(node=node, currency=CURRENCY, domain=DOMAIN, tls_pin='c'*64)))
            sealed[config.name] = sha256(config)
            if node == 'https://test.invalid':
                self.assertEqual(Bundle.inspect(root, sealed).currency, CURRENCY)
                self.assertEqual(Bundle.inspect(root, sealed).domain, DOMAIN)
            else:
                with self.assertRaises(Unavailable):
                    Bundle.inspect(root, sealed)
        valid = config.read_bytes()
        config.write_text(json.dumps(dict(node=node, currency=CURRENCY, tls_pin='c'*64)))
        sealed[config.name] = sha256(config)
        with self.assertRaises(Unavailable):
            Bundle.inspect(root, sealed)
        config.write_bytes(valid)
        sealed[config.name] = sha256(config)
        for change in [dict(cap=str(21_000_000 * 10**24), reward='5126953125000000000000'),
                       dict(cap=str(4_096_000_001 * 10**24)), dict(reward='1'), dict(roots=1),
                       dict(atoms='1'), dict(slots=1_000_001), dict(network='monetary')]:
            path = root / 'currency.json'
            path.write_text(json.dumps({**CURRENT, **change}))
            sealed[path.name] = sha256(path)
            with self.subTest(change=change), self.assertRaisesRegex(Unavailable, '发行参数'):
                Bundle.inspect(root, sealed)
        (root / 'currency.json').write_bytes(b'changed')
        with self.assertRaises(Unavailable):
            Bundle.inspect(root, sealed)

    def test_local_windows_drive_only(self):
        fixed = PureWindowsPath('C:/Users/Local/AppData')
        client.check_windows_volume(fixed, lambda _: 3)
        for path, kind in [(fixed, 2), (fixed, 4), (PureWindowsPath('//server/share/user'), 3)]:
            with self.assertRaisesRegex(Unavailable, '本机固定磁盘'):
                client.check_windows_volume(path, lambda _: kind)

    def test_package_refuses_combined_node_service_file(self):
        path = self.base / 'node.pem'
        public_only = b'-----BEGIN CERTIFICATE-----\nYQ==\n-----END CERTIFICATE-----\n'
        path.write_bytes(public_only)
        client.certificate_chain(path)
        path.write_bytes(public_only + b'-----BEGIN PRIVATE KEY-----\n')
        with self.assertRaises(Unavailable):
            client.certificate_chain(path)

    def test_offline_scope_and_resources(self):
        self.bundle.check()
        for n in (0, False, 65, 1.5):
            with self.assertRaises(Unavailable):
                self.bundle.check(n)
        report = json.loads(client.run_cli([*self.bundle.cli, 'mine-check', '--threads', '1', '--expected-domain', DOMAIN]))
        for prop, value in [('currency', PUB), ('expected_domain', PUB), ('expected_domain', None), ('network', 'monetary'), ('threads', 2),
                            ('wallet_opened', True), ('node_contacted', True),
                            ('mining_started', True), ('minimum_worker_memory_mib', 0)]:
            with patch('client.run_cli', return_value=json.dumps({**report, prop:value})):
                with self.assertRaises(Unavailable):
                    self.bundle.check()

    def test_wallet_reopen_and_incomplete_publication(self):
        wallet, cli = self.wallet, self.bundle.cli
        data = passphrase('test phrase')
        self.assertFalse(wallet.exists())
        self.assertEqual(wallet.create(cli, data), PUB)
        self.assertEqual(wallet.unlock(cli, data), PUB)
        with self.assertRaises(Unavailable):
            wallet.create(cli, data)
        wallet.head.unlink()
        with self.assertRaises(Unavailable):
            wallet.exists()

    def test_passphrase_only_by_pipe(self):
        for value in ('', 'ab\ncd', 'ab\rcd', 'a\0b', 'x'*4097):
            with self.assertRaises(Unavailable):
                passphrase(value)
        data = passphrase('test phrase')
        self.wallet.create(self.bundle.cli, data)
        with self.assertRaises(Unavailable):
            self.wallet.unlock(self.bundle.cli, passphrase('not the input'))

    def test_explicit_run_stop_and_queue_never_credits(self):
        data = passphrase('test phrase')
        self.wallet.create(self.bundle.cli, data)
        stop = threading.Event()
        seen = []
        def notify(kind, arg):
            seen.append(kind)
            if kind == 'queued':
                stop.set()
        timer = threading.Timer(8, stop.set)
        timer.start()
        try:
            mine(self.bundle, self.wallet, 1, data, stop, notify)
        finally:
            timer.cancel()
        self.assertEqual(seen, ['connecting', 'working', 'rate', 'queued'])
        self.assertTrue(self.wallet.key.with_suffix('.stopped').exists())
        self.assertFalse(any(data))

    def test_early_stop(self):
        data = passphrase('test phrase')
        self.wallet.create(self.bundle.cli, data)
        stop = threading.Event()
        stop.set()
        mine(self.bundle, self.wallet, 1, data, stop, self.fail)
        self.assertFalse(any(data))
        self.assertFalse(self.wallet.key.with_suffix('.stopped').exists())

    def test_loopback_503_harness_with_non_mining_child(self):
        data = passphrase('test phrase')
        self.wallet.create(self.bundle.cli, data)
        check_no_work(self.bundle.cli, self.wallet, data, PUB)

    def test_pipe_eof_and_abrupt_parent_exit(self):
        worker = ("import sys; sys.stdin.buffer.readline(); "
                  "print('Work endpoint temporarily unavailable; retrying.', flush=True); "
                  "sys.stdin.buffer.read()")
        for parent in (False, True):
            check_pipe([sys.executable, '-B', '-c', worker], self.base,
                       passphrase('stub input'), parent)

    def test_only_parse_complete_native_rate_messages(self):
        self.assertEqual(client.work_rate(b'Work rate: 5.37 attempts/s'), '5.37')
        self.assertEqual(client.work_rate(b'Work rate: 0.00 attempts/s'), '0.00')
        for rate in [b'-1.25', b'NaN', b'inf', b'1e10', b'5', b'12345678901.12', b'1.23 X']:
            self.assertIsNone(client.work_rate(b'Work rate: ' + rate + b' attempts/s'))

    def test_unknown_and_backoff(self):
        self.assertEqual(event(b'Queue acknowledgement not confirmed for id'), 'unknown')
        self.assertEqual(event(b'Waiting for scheduled issuance.'), 'scheduled')
        self.assertEqual(event(b'Work endpoint temporarily unavailable; retrying.'), 'offline')
        self.assertEqual(event(b'No active issuance frontiers; waiting for work.'), 'waiting')
        self.assertIsNone(event(b'Node acknowledged mint queueing: text'))
        self.assertIsNone(event(b'This is an arbitrary log line.'))

    def test_balance_requires_matching_receipt_report(self):
        self.assertEqual(self.bundle.balance(PUB).rld, '0.'+'0'*23+'1')
        expected = dict(currency=CURRENCY, domain=DOMAIN, height=3, spendable_atomic=str(10**24),
                        outputs=[{}], prepared_escrow_excluded=True)
        first = Checkpoint.read(json.dumps(expected), CURRENCY, DOMAIN)
        self.assertEqual(first.rld, '1')
        self.assertEqual(Checkpoint(4, 0, DOMAIN).rld, '0')
        cap = 4_096_000_000 * 10**24
        for atoms, display in [(cap, '4096000000'), (cap - 1, '4095999999.' + '9'*24),
                               (6 * 10**23, '0.6'), (4 * 10**23, '0.4')]:
            row = dict(expected, height=4, spendable_atomic=str(atoms))
            self.assertEqual(Checkpoint.read(json.dumps(row), CURRENCY, DOMAIN, first).rld, display)
        for amount in [str(cap + 1), '9'*34, '1' + '0'*34, '01']:
            row = dict(expected, height=4, spendable_atomic=amount)
            with self.assertRaises(Unavailable):
                Checkpoint.read(json.dumps(row), CURRENCY, DOMAIN, first)
        for change in [dict(height=2), dict(height=False), dict(currency=PUB),
                       dict(domain=PUB, height=4), dict(domain=None),
                       dict(prepared_escrow_excluded=False), dict(outputs=None),
                       *(dict(spendable_atomic=bad) for bad in
                         ['0', '-1', 12, 0.2, '2.0', '1e5', '9'*34])]:
            with self.assertRaises(Unavailable):
                Checkpoint.read(json.dumps({**expected, **change}), CURRENCY, DOMAIN, first)


if __name__ == '__main__':
    unittest.main()

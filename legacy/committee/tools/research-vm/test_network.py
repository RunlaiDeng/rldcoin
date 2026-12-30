"""Local service orchestration tests. Fixtures do not establish ledger state."""
import contextlib
import fcntl
from http.server import BaseHTTPRequestHandler, HTTPServer
import io
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

import network as net


def row(observer=False):
    return dict(protocol='RLD-PAYMENT-CTRL-5', currency='a' * 64, domain='b' * 64,
                checkpoint='c' * 64, executable_source_digest='d' * 64, height=0, queued=0,
                latest_execution_receipt=None, journal_head=('e' if observer else 'f') * 64,
                mining_upstream_configured=observer, mining_upstream_synced=observer,
                last_error=None, last_contact_error=None, state_index_error=None)


class Fixture(BaseHTTPRequestHandler):
    def handle(self):
        # A certificate pin mismatch closes TLS before the first HTTP request.
        with contextlib.suppress(ConnectionError):
            super().handle()

    def log_message(self, *args):
        pass

    def do_GET(self):
        self.server.seen.append(self.path)
        status, body = self.server.replies.pop(0) if self.server.replies else (200, json.dumps(row()).encode())
        self.send_response(status)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@contextlib.contextmanager
def tls_server(work, replies=(), *, classic=False):
    with HTTPServer((net.HOST, 0), Fixture) as origin:
        node = net.endpoint(work, 'validator', origin.server_port, {'PATH': os.defpath})
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        if classic:
            ctx.set_ecdh_curve('X25519')
        ctx.load_cert_chain(node['tls_certificate'], work / 'validator.key')
        origin.socket = ctx.wrap_socket(origin.socket, server_side=True)
        origin.seen = []
        origin.replies = list(replies)
        thread = threading.Thread(target=origin.serve_forever, args=(0.05,))
        thread.start()
        try:
            yield node, origin.seen
        finally:
            origin.shutdown()
            thread.join()


class Network(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)

    def test_only_explicit_status_overload_is_transient(self):
        busy = (503, b'{"error":"public request capacity exhausted before admission","settled":false}')
        with tls_server(self.work, [busy, busy, (503, b'{}'), (401, busy[1])]) as (node, seen):
            with self.assertRaises(net.StatusBusy):
                net.get(node, net.STATUS)
            self.assertIsInstance(net.StatusBusy(), net.TRANSIENT_READ)
            for path in ('/v1/initial', net.STATUS, net.STATUS):
                with self.assertRaises(net.Failure):
                    net.get(node, path)
            self.assertEqual(json.loads(net.get(node, net.STATUS)), row())
            self.assertEqual(seen, [net.STATUS, '/v1/initial', net.STATUS, net.STATUS, net.STATUS])

    def test_tls_and_capture(self):
        with tls_server(self.work) as (node, seen):
            with self.assertRaises(net.Failure):
                net.get(dict(node, tls_pin='1' * 64), net.STATUS)
            with self.assertRaises(net.Failure):
                net.get(dict(node, node='https://example.invalid'), net.STATUS)
            self.assertEqual(seen, [])
            routes = [net.STATUS, '/v1/blocks?after=0&limit=4', '/v1/initial',
                      '/v1/state-proof?at=3&collection=outputs&key=' + 'd' * 64]
            for path in routes:
                self.assertEqual(json.loads(net.get(node, path)), row())
            for path in ('/v1/submit', routes[-1] + '&other=1', '/v1/blocks?after=0&limit=5'):
                with self.assertRaises(net.Failure):
                    net.get(node, path)
            with self.assertRaises(net.Failure):
                net.get(dict(node, node=node['node'].replace('https:', 'http:')), net.STATUS)
            self.assertEqual(seen, routes)

    def test_classical_only_key_exchange_rejected_before_http(self):
        with tls_server(self.work, classic=True) as (node, seen):
            with self.assertRaisesRegex(net.Failure, 'TLS negotiation'):
                net.get(node, net.STATUS)
            self.assertEqual(seen, [])

    @unittest.skipUnless(os.getenv('RLD_TEST_BIN_DIR'), 'Set RLD_TEST_BIN_DIR for native TLS check')
    def test_native_tls(self):
        lab = net.Lab(Path(os.environ['RLD_TEST_BIN_DIR']).resolve(), self.work)
        with tls_server(self.work) as (node, seen):
            args = ['node', 'status', '--node', node['node'], '--tls-certificate',
                    node['tls_certificate'], '--tls-pin']
            self.assertEqual(json.loads(lab.cli(*args, node['tls_pin'])), row())
            with self.assertRaises(net.Failure):
                lab.cli(*args, '0' * 64)
            self.assertEqual(seen, [net.STATUS])

    def test_roles(self):
        lab = net.Lab(self.work, self.work)
        for count in (1, 4):
            record = dict(validator_keys=['4', '2', '3', '1'][:count], validators=count)
            roles = net.signers(record)
            self.assertEqual(roles['validator'][1], 'v4' if count == 4 else 'v1')
            nodes = {r: dict(node=f'https://127.0.0.1:{18000+i}', tls_certificate=r,
                             tls_pin=str(i)) for i, r in enumerate(roles)}
            transports = {r: r + '-transport' for r in roles}
            for role, signer in roles.items():
                cfg = net.config(self.work, role, nodes, transports, 'domain')
                cmd = net.command(lab, role, signer, self.work / 'test.json')
                self.assertIn('--password-stdin', cmd)
                self.assertEqual(cmd.count('--signer'), int(role != 'observer'))
                self.assertEqual(set(cfg), {'listen', 'tls_certificate', 'tls_key', 'peers',
                                            'mining_upstream', 'spool', 'spool_bytes'})
                if role == 'observer':
                    self.assertEqual(cfg['peers'], [])
                    upstream = cfg['mining_upstream']
                    self.assertEqual(upstream['endpoint'], nodes['validator']['node'])
                    self.assertEqual(set(upstream), {'domain', 'endpoint', 'certificate_pem',
                                                      'certificate_sha256'})
                else:
                    self.assertIsNone(cfg['mining_upstream'])
                    self.assertEqual({p['identity'] for p in cfg['peers']},
                                     {transports[s] for s in roles if s not in ('observer', role)})

    def test_replay_binding_is_explicit_and_local(self):
        lab = net.Lab(self.work, self.work)
        with self.assertRaises(net.Failure):
            net.replay_mode(lab, {}, {})
        lab.select_backend(True)
        manifest = dict(network='research', full_replay=True)
        initial = dict(network='research', full_replay=True, backend=net.FULL_REPLAY_BACKEND)
        with self.assertRaises(FileNotFoundError):
            net.replay_mode(lab, manifest, initial)
        net.write_new(self.work / 'admission.cbor', b'path binding fixture')
        self.assertTrue(net.replay_mode(lab, manifest, initial))
        for bad in [{}, dict(initial, network='monetary'), dict(initial, backend='wrong'),
                    dict(initial, full_replay=1), dict(initial, full_replay=False)]:
            with self.assertRaises(net.Failure):
                net.replay_mode(lab, manifest, bad)
        lab.env['RLD_PUBLIC_INVENTORY'] = '/unrelated'
        with self.assertRaises(net.Failure):
            net.replay_mode(lab, manifest, initial)
        with self.assertRaises(net.Failure):
            lab.select_backend(False)

    def test_expired_status_deadline_does_not_contact_more_nodes(self):
        with patch.object(net, 'get') as get, self.assertRaises(TimeoutError):
            net.status(dict(replicas=[], network='research', full_replay=True,
                            backend=net.FULL_REPLAY_BACKEND), deadline=net.time.monotonic() - 1)
        get.assert_not_called()

    def test_replay_supervisor_passes_inventory_to_all_five_nodes(self):
        lab = net.Lab(self.work, self.work)
        initial = dict(currency='a' * 64, domain='b' * 64, genesis='c' * 64, validators=4,
                       network='research', full_replay=True, backend=net.FULL_REPLAY_BACKEND)
        record = dict(initial, validator_keys=['4', '2', '3', '1'], source_digest='d' * 64)
        for role in net.signers(record):
            (self.work / role).mkdir(mode=0o700)
        parent = self.work / 'scratch'
        parent.mkdir(mode=0o700)
        inventory = self.work / 'admission.cbor'
        net.write_new(inventory, b'path fixture')
        net.write_new(self.work / 'password', b'x' * 64)
        net.save(self.work / 'genesis.json', {'id': 'fixture'})
        lab.select_backend(True)
        lab.resume = Mock(return_value=record)
        lab.assemble = lambda rec, receipt, dest: net.save(dest, {'id': 'fixture'})

        def spawn(cmd, **kwargs):
            scratch = Path(kwargs['env']['TMPDIR'])
            self.assertEqual(scratch.parent, parent)
            self.assertTrue(scratch.is_dir())
            self.assertEqual(kwargs['env']['RLD_PUBLIC_INVENTORY'], str(inventory))
            config = net.load(cmd[cmd.index('--config') + 1])
            self.assertEqual(set(config), {'listen', 'tls_certificate', 'tls_key', 'peers',
                                           'mining_upstream', 'spool', 'spool_bytes'})
            child = Mock(stdin=io.BytesIO())
            child.poll.return_value = None
            return child

        def ready(info, *, deadline):
            self.assertTrue(info['full_replay'])
            self.assertEqual(info['backend'], net.FULL_REPLAY_BACKEND)
            self.assertNotIn('read_port', info['validator'])
            net.write_new(self.work / info['session'] / 'stop', b'')
            return {'synchronized': True}

        def endpoint(folder, role, port, env):
            return dict(node=f'https://127.0.0.1:{port}', tls_certificate=role, tls_pin='a' * 64)

        args = net.argparse.Namespace(base_port=18443, read_port=18081,
                                      scratch_parent=parent)
        with (patch.object(net, 'identities', return_value=initial),
              patch.object(net, 'prepare_role', side_effect=lambda *a: a[2]),
              patch.object(net, 'endpoint', side_effect=endpoint),
              patch.object(net, 'services', return_value=contextlib.nullcontext({})),
              patch.object(net.subprocess, 'Popen', side_effect=spawn) as popen,
              patch.object(net, 'status', side_effect=ready),
              patch.object(sys, 'stdout', io.StringIO())):
            self.assertEqual(net.run(lab, args), {'status': 'STOPPED'})
        self.assertEqual(popen.call_count, 5)
        lab.resume.assert_called_once_with()
        self.assertEqual(list(parent.iterdir()), [])

    def test_status_requires_same_domain_and_synced_observer(self):
        info = dict(network='research', full_replay=True, backend=net.FULL_REPLAY_BACKEND,
                    validator={}, observer={}, replicas=[], currency='a' * 64, domain='b' * 64,
                    genesis='c' * 64, source_digest='d' * 64)

        def observe(**changes):
            rows = [row(), dict(row(True), **changes)]
            with patch.object(net, 'get', side_effect=list(map(json.dumps, rows))):
                return net.status(info)['synchronized']

        self.assertTrue(observe())
        self.assertFalse(observe(mining_upstream_synced=False))
        self.assertFalse(observe(height=1, checkpoint='9' * 64))
        for bad in [dict(checkpoint='9' * 64), dict(domain='2' * 64), dict(height=-1),
                    dict(latest_execution_receipt=1), dict(mining_upstream_configured=False)]:
            with self.assertRaises(net.Failure):
                observe(**bad)

    def test_fail_closed_before_launch(self):
        for args in [(80, 2000, 1), (65532, 2000, 4), (18080, 18084, 4)]:
            with self.assertRaises(net.Failure):
                net.check_ports(*args)
        args = ['run', '--work', str(self.work), '--bin-dir', str(self.work)]
        with patch.object(net.subprocess, 'Popen') as spawn:
            with self.assertRaises(FileNotFoundError):
                net.main(args)
            for file in ['genesis.json', 'receipt.cbor']:
                net.write_new(self.work / file, b'')
            net.save(self.work / 'initialized.json', dict(status='INITIALIZED', network='production'))
            with self.assertRaises(net.Failure):
                net.main(args)
            spawn.assert_not_called()
        with self.assertRaises(net.Failure):
            net.main(['stop', '--work', str(self.work)])

    def test_stop_waits_for_supervisor(self):
        session = self.work / 'session-local'
        session.mkdir(mode=0o700)
        net.save(self.work / 'endpoints.json', dict(network='research', session=session.name,
                                                      full_replay=True, backend=net.FULL_REPLAY_BACKEND))
        fd = os.open(self.work, os.O_RDONLY | os.O_DIRECTORY)
        fcntl.flock(fd, fcntl.LOCK_EX)
        with subprocess.Popen([sys.executable, '-B', net.__file__, 'stop', '--work', self.work],
                              stdout=subprocess.PIPE) as stop:
            try:
                for _ in range(100):
                    if (session / 'stop').exists():
                        break
                    net.time.sleep(0.02)
                self.assertTrue((session / 'stop').exists())
                self.assertIsNone(stop.poll())
            finally:
                os.close(fd)
            self.assertEqual(json.loads(stop.communicate(timeout=3)[0]), {'status': 'STOPPED'})

    def test_supervisor_reaps_separate_group(self):
        script = """
import network, subprocess
with network.services() as procs:
    child = subprocess.Popen(['sh', '-c', 'setsid sleep 10 & echo ready; wait'],
                             stdout=subprocess.PIPE, start_new_session=True)
    procs['validator'] = child
    assert child.stdout.readline() == b'ready\\n'
    child.stdout.close()
assert child.returncode is not None and not network.child_pids()
"""
        subprocess.run([sys.executable, '-B', '-c', script], check=True, timeout=5,
                       cwd=Path(net.__file__).parent)


if __name__ == '__main__':
    unittest.main()
